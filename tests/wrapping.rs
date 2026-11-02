//! Signature checking, and the XML Signature Wrapping shapes.
//!
//! Each XSW fixture below carries a *genuinely valid* signature by the trusted
//! IdP over a real assertion; the only lie is which element the subject is
//! supposed to be read from. An implementation that verifies the signature and
//! then reads the DOM separately accepts every one of them.

mod common;

use common::*;
use ocserv_samld::Reject;

fn validate(xml: &str) -> Result<String, Reject> {
    validator().validate(&b64(xml))
}

/// The forged assertion an attacker would like us to read: same shape, their
/// name, an ID of their choosing, and no signature of its own.
fn forged(id: &str) -> Fixture {
    Fixture::valid()
        .with_id(id)
        .with_name_id("attacker@evil.example")
}

// -------------------------------------------------------- signature presence

#[test]
fn an_unsigned_assertion_is_refused() {
    let xml = Fixture::valid().unsigned_response_xml();
    assert_eq!(validate(&xml), Err(Reject::SignatureMissing));
}

#[test]
fn a_signature_by_the_wrong_key_is_refused() {
    let xml = Fixture::valid().signed_response_xml(Idp::attacker());
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn tampering_after_signing_is_caught() {
    // Same byte length, so only the digest can tell.
    let xml = Fixture::valid()
        .signed_response_xml(Idp::good())
        .replace("alice@example.com", "admin@example.com");
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn a_certificate_supplied_in_keyinfo_is_not_trusted() {
    // The classic "sign it yourself and ship your own certificate" bypass. The
    // daemon never looks at KeyInfo, so this is just a wrong-key signature.
    let attacker_cert = String::from_utf8(Idp::attacker().cert_pem.clone())
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let key_info = format!(
        "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{attacker_cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
    );
    let xml = Fixture::valid()
        .signed_response_xml(Idp::attacker())
        .replace("</ds:Signature>", &format!("{key_info}</ds:Signature>"));
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

// ------------------------------------------------------------- XSW fixtures

#[test]
fn xsw_sibling_injection_is_refused() {
    // Shape 1: the real signed assertion is left intact and a forged one is
    // added beside it. Implementations that take "the first assertion" lose.
    let real = Fixture::valid();
    let signed = real.signed_assertion_xml(Idp::good());
    let evil = forged("_assertion-evil").assertion(true);
    let xml = real.envelope_with(&format!("{evil}{signed}"));

    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn xsw_duplicate_id_injection_is_refused() {
    // Shape 2: as above, but the forged assertion steals the real assertion's
    // ID so that an ID-based lookup resolves to the attacker's element.
    let real = Fixture::valid();
    let signed = real.signed_assertion_xml(Idp::good());
    let evil = forged(&real.assertion_id).assertion(true);
    let xml = real.envelope_with(&format!("{evil}{signed}"));

    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn xsw_nested_original_is_refused() {
    // Shape 3: exactly one assertion — the forged one — with the real signed
    // assertion buried inside its <Advice>. The signature still verifies, over
    // an element that is no longer the one being read.
    let real = Fixture::valid();
    let signed = real.signed_assertion_xml(Idp::good());
    let evil = forged("_assertion-evil").assertion(true).replace(
        "</saml:Assertion>",
        &format!("<saml:Advice>{signed}</saml:Advice></saml:Assertion>"),
    );
    let xml = real.envelope_with(&evil);

    assert_eq!(validate(&xml), Err(Reject::UnsignedAssertion));
}

#[test]
fn xsw_decoy_reference_is_refused() {
    // Shape 4: the strongest one. The signature sits exactly where a real one
    // would — a direct child of the assertion being read — but its Reference
    // points at the real assertion, which is hidden inside <ds:Object> where
    // the enveloped-signature transform will remove it before digesting.
    // Anything that resolves Reference/@URI by searching the document for a
    // matching ID verifies this happily.
    let real = Fixture::valid();
    let signature = signature_over(Idp::good(), &real.assertion_id, &real.assertion(true)).replace(
        "</ds:Signature>",
        &format!(
            "<ds:Object>{}</ds:Object></ds:Signature>",
            real.assertion(true)
        ),
    );
    let evil = insert_signature(&forged("_assertion-evil").assertion(true), &signature);
    let xml = real.envelope_with(&evil);

    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn xsw_signature_relocated_into_the_response_is_refused() {
    // Shape 5: the assertion's own signature is moved up to the response, where
    // it no longer covers what it claims to. The reference does not name the
    // response, so it fails before any digest is computed.
    let real = Fixture::valid();
    let signature = signature_over(Idp::good(), &real.assertion_id, &real.assertion(true));
    let evil = forged("_assertion-evil").assertion(true);
    let xml = insert_signature(&real.envelope_with(&evil), &signature);

    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn a_second_signature_hidden_in_the_subject_is_refused() {
    // Signatures are only tolerated in the two places that can cover the
    // assertion. Anywhere else condemns the whole response rather than being
    // ignored, so there is no place to park a decoy.
    let real = Fixture::valid();
    let stray = signature_over(Idp::good(), &real.assertion_id, &real.assertion(true));
    let xml = real
        .signed_response_xml(Idp::good())
        .replace("</saml:Subject>", &format!("{stray}</saml:Subject>"));

    assert_eq!(validate(&xml), Err(Reject::UnsignedAssertion));
}

// ------------------------------------------------------- algorithm downgrade

#[test]
fn a_valid_signature_with_a_sha1_digest_is_still_refused() {
    // Not a broken signature: the RSA-SHA256 signature verifies and the SHA-1
    // reference digest matches. It is refused purely because SHA-1 has no entry
    // in the accepted algorithm table.
    let real = Fixture::valid();
    let xml = real.envelope_with(&insert_signature(
        &real.assertion(true),
        &sha1_digest_signature_over(Idp::good(), &real.assertion_id, &real.assertion(true)),
    ));
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn an_hmac_signature_method_is_refused() {
    let xml = Fixture::valid().signed_response_xml(Idp::good()).replace(
        SIG_RSA_SHA256,
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
    );
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn a_missing_enveloped_signature_transform_is_refused() {
    let xml = Fixture::valid().signed_response_xml(Idp::good()).replace(
        &format!(r#"<ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"></ds:Transform>"#),
        "",
    );
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

#[test]
fn an_inclusive_canonicalization_method_is_refused() {
    // Only exclusive c14n is implemented; silently treating an unimplemented
    // transform as "close enough" is how canonicalisation bugs become bypasses.
    let xml = Fixture::valid().signed_response_xml(Idp::good()).replace(
        &format!(r#"<ds:CanonicalizationMethod Algorithm="{C14N_EXC}">"#),
        r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315">"#,
    );
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));
}

// ---------------------------------------------------------------- control

#[test]
fn the_wrapping_fixtures_carry_a_genuinely_valid_signature() {
    // Control probe. Without this, every XSW test above would still pass if the
    // fixture builder produced a signature the daemon rejects for some boring
    // unrelated reason — proving nothing about wrapping at all.
    let real = Fixture::valid();
    let signed = real.signed_assertion_xml(Idp::good());
    assert_eq!(
        validate(&real.envelope_with(&signed)).as_deref(),
        Ok("alice@example.com"),
        "the assertion the wrapping fixtures reuse must validate on its own"
    );
}

#[test]
fn the_forged_assertion_would_yield_the_attacker_if_it_were_ever_read() {
    // The other half of the control: the decoy really does carry a different
    // subject, so "rejected" above is not simply "the forgery was inert".
    let evil = forged("_assertion-evil");
    assert_eq!(evil.name_id, "attacker@evil.example");
    assert!(evil.assertion(true).contains("attacker@evil.example"));
}

// ------------------------------------------- guards mutation testing exposed
//
// Each of the four below kills a mutant that survived the whole suite before it
// existed: an operator in `check_signature` or `from_signed_bytes` that could be
// flipped with every other test still green. Getting there needed inputs that
// isolate one guard from the next -- the ID is bounded in *both* functions, so a
// single over-long assertion ID leaves either guard free to be removed. The
// response-signed shape is what separates them: there `check_signature` reads
// the Response's ID and `from_signed_bytes` reads the Assertion's.

#[test]
fn a_response_id_longer_than_the_cache_key_bound_is_refused() {
    // Isolates the bound in `check_signature`: the assertion ID is fine, so
    // nothing downstream re-checks this one.
    let mut f = Fixture::valid();
    f.response_id = format!("_{}", "a".repeat(300));
    assert_eq!(validate(&f.response_signed_xml(Idp::good())), Err(Reject::Malformed));

    // Control: same shape, response ID inside the bound.
    let mut f = Fixture::valid();
    f.response_id = format!("_{}", "a".repeat(200));
    assert!(validate(&f.response_signed_xml(Idp::good())).is_ok());
}

#[test]
fn an_assertion_id_longer_than_the_cache_key_bound_is_refused() {
    // Isolates the bound in `from_signed_bytes`, for the same reason in
    // reverse. The ID is what both replay caches are keyed on, so its length is
    // a memory bound and not a formality: without the cap a 700 KiB response
    // parks a 700 KiB key in a cluster-wide table for the assertion's lifetime.
    let f = Fixture::valid().with_id(&format!("_{}", "a".repeat(300)));
    assert_eq!(validate(&f.response_signed_xml(Idp::good())), Err(Reject::Malformed));

    let f = Fixture::valid().with_id(&format!("_{}", "a".repeat(200)));
    assert!(validate(&f.response_signed_xml(Idp::good())).is_ok());
}

#[test]
fn an_empty_assertion_id_is_refused() {
    // `Reference URI="#"` against `ID=""` is self-consistent, so the string
    // comparison alone would let it through -- and an empty replay-cache key is
    // one key shared by every assertion that carries one.
    let xml = Fixture::valid().with_id("").signed_response_xml(Idp::good());
    assert!(xml.contains(r##"URI="#""##), "the reference must name the empty ID");
    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn an_unrecognised_transform_in_the_reference_is_refused() {
    // Exactly one half of the pair is wrong, and the signature is genuine over
    // that SignedInfo -- so the digest matches and the *only* thing that can
    // refuse this is the transform allowlist. With the c14n half of the check
    // removed, every other test in the suite stays green and this one goes red.
    let f = Fixture::valid();
    let signature = signature_over_transform(
        Idp::good(),
        &f.assertion_id,
        &f.assertion(true),
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    );
    let xml = f.envelope_with(&insert_signature(&f.assertion(false), &signature));
    assert_eq!(validate(&xml), Err(Reject::SignatureInvalid));

    // The control: the identical construction with the profile's own URI is
    // accepted, so the rejection above is the allowlist and not a broken
    // fixture.
    let signature =
        signature_over_transform(Idp::good(), &f.assertion_id, &f.assertion(true), C14N_EXC);
    let xml = f.envelope_with(&insert_signature(&f.assertion(false), &signature));
    assert!(validate(&xml).is_ok());
}
