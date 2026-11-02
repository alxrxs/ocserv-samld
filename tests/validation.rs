//! Positive cases, condition checking, replay, and malformed input.
//!
//! Every negative case asserts the *exact* token, not merely "not ok": a check
//! that fires for the wrong reason is a check that is not really there.

mod common;

use common::*;
use ocserv_samld::Reject;

fn validate(xml: &str) -> Result<String, Reject> {
    validator().validate(&b64(xml))
}

// ------------------------------------------------------------------ accepted

#[test]
fn signed_assertion_is_accepted() {
    let fixture = Fixture::valid();
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml).as_deref(), Ok("alice@example.com"));
}

#[test]
fn signed_response_covering_the_assertion_is_accepted() {
    let fixture = Fixture::valid();
    let xml = fixture.response_signed_xml(Idp::good());
    assert_eq!(validate(&xml).as_deref(), Ok("alice@example.com"));
}

// ------------------------------------------------- accepted, signed by xmlsec1
//
// Everything else in this suite is signed by the fixture builder in
// `tests/common/`, so it proves the two implementations in this repository agree
// with each other. These four run the same code against octets a *different*
// canonicaliser produced, which is the only check that catches both of ours
// being wrong in the same way.

#[test]
fn a_real_xmlsec1_signature_on_the_assertion_is_accepted() {
    let validator = xmlsec1_validator(config_toml(""));
    assert_eq!(
        validator
            .validate_at(XMLSEC1_ASSERTION_SIGNED_B64, XMLSEC1_PINNED_NOW)
            .as_deref(),
        Ok("alice@example.com")
    );
}

#[test]
fn a_real_xmlsec1_signature_on_the_response_with_a_prefix_list_is_accepted() {
    // The other apex, and the only fixture exercising
    // `InclusiveNamespaces/@PrefixList` against a real signer — on both the
    // `CanonicalizationMethod` and the reference transform, which are
    // canonicalised separately and can disagree independently.
    let validator = xmlsec1_validator(config_toml(""));
    assert_eq!(
        validator
            .validate_at(XMLSEC1_RESPONSE_SIGNED_B64, XMLSEC1_PINNED_NOW)
            .as_deref(),
        Ok("alice@example.com")
    );
}

#[test]
fn tampering_with_a_real_xmlsec1_signed_assertion_is_caught() {
    // Control probe: without it the two tests above would still pass if the
    // digest were never compared at all.
    let tampered =
        unb64(XMLSEC1_ASSERTION_SIGNED_B64).replace("alice@example.com", "root@example.com");
    assert_eq!(
        xmlsec1_validator(config_toml("")).validate_at(&b64(&tampered), XMLSEC1_PINNED_NOW),
        Err(Reject::SignatureInvalid)
    );
}

#[test]
fn an_attribute_of_a_real_xmlsec1_signed_assertion_can_supply_the_username() {
    // `xsi:type="xs:string"` on every value, with `xmlns:xs` declared on the
    // assertion and visibly utilised nowhere: exclusive c14n drops it, so the
    // signed octets carry a prefix with no declaration and still have to reparse.
    let validator = xmlsec1_validator(config_toml(r#"username_from = "attribute:uid""#));
    assert_eq!(
        validator
            .validate_at(XMLSEC1_ASSERTION_SIGNED_B64, XMLSEC1_PINNED_NOW)
            .as_deref(),
        Ok("alice")
    );
}

#[test]
fn base64_may_be_wrapped_and_unpadded() {
    let fixture = Fixture::valid();
    let encoded = b64(&fixture.signed_response_xml(Idp::good()));
    let wrapped = encoded
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("\r\n");
    assert_eq!(
        validator().validate(&wrapped).as_deref(),
        Ok("alice@example.com")
    );
}

#[test]
fn username_can_come_from_an_attribute() {
    let fixture = Fixture::valid().with_attribute("uid", &["bob@example.com"]);
    let xml = fixture.signed_response_xml(Idp::good());
    let validator = validator_with(config_toml(r#"username_from = "attribute:uid""#));
    assert_eq!(
        validator.validate(&b64(&xml)).as_deref(),
        Ok("bob@example.com")
    );
}

#[test]
fn a_multi_valued_username_attribute_is_ambiguous_and_refused() {
    let fixture = Fixture::valid().with_attribute("uid", &["alice@example.com", "root"]);
    let xml = fixture.signed_response_xml(Idp::good());
    let validator = validator_with(config_toml(r#"username_from = "attribute:uid""#));
    assert_eq!(validator.validate(&b64(&xml)), Err(Reject::SubjectMissing));
}

#[test]
fn two_attributes_with_the_same_name_are_ambiguous() {
    // One `Name`, two `Attribute` elements. Reading "the first one" would let
    // the IdP's element order decide who logs in, which is the same defect the
    // multi-valued case above rejects.
    let fixture = Fixture::valid()
        .with_attribute("uid", &["alice@example.com"])
        .with_attribute("uid", &["root"]);
    let xml = fixture.signed_response_xml(Idp::good());
    let validator = validator_with(config_toml(r#"username_from = "attribute:uid""#));
    assert_eq!(validator.validate(&b64(&xml)), Err(Reject::SubjectMissing));
}

#[test]
fn an_unreadable_attribute_value_still_counts_toward_ambiguity() {
    // An `AttributeValue` with no text is still a value. Dropping it would leave
    // exactly one readable value and turn an ambiguous attribute into an
    // accepted login as whichever value survived.
    let fixture = Fixture::valid().with_attribute("uid", &["", "root"]);
    let xml = fixture.signed_response_xml(Idp::good());
    let validator = validator_with(config_toml(r#"username_from = "attribute:uid""#));
    assert_eq!(validator.validate(&b64(&xml)), Err(Reject::SubjectMissing));
}

#[test]
fn clock_skew_is_tolerated_at_both_edges() {
    let now = ocserv_samld::time::now_unix();
    let validator = validator_with(config_toml("clock_skew_secs = 60"));

    let mut just_expired = Fixture::valid();
    just_expired.not_on_or_after = now - 30;
    just_expired.scd_not_on_or_after = now - 30;
    let xml = just_expired.signed_response_xml(Idp::good());
    assert!(validator.validate(&b64(&xml)).is_ok());

    let mut just_early = Fixture::valid().with_id("_assertion-early");
    just_early.not_before = now + 30;
    let xml = just_early.signed_response_xml(Idp::good());
    assert!(validator.validate(&b64(&xml)).is_ok());
}

#[test]
fn an_id_collision_on_an_unrelated_element_is_inert() {
    // Verification never looks an ID up across the document, so a decoy element
    // carrying the assertion's ID changes nothing.
    let fixture = Fixture::valid();
    let signed = fixture.signed_response_xml(Idp::good());
    let decoy = format!(
        r#"<samlp:Extensions ID="{}"></samlp:Extensions>"#,
        fixture.assertion_id
    );
    let xml = signed.replace("<saml:Assertion", &format!("{decoy}<saml:Assertion"));
    assert_eq!(validate(&xml).as_deref(), Ok("alice@example.com"));
}

// ------------------------------------------------------------- status/audience

#[test]
fn status_other_than_success_is_refused() {
    let mut fixture = Fixture::valid();
    fixture.status = "urn:oasis:names:tc:SAML:2.0:status:Requester".to_owned();
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::StatusNotSuccess));
}

#[test]
fn a_missing_status_is_refused() {
    let fixture = Fixture::valid();
    let xml = fixture.signed_response_xml(Idp::good()).replace(
        &format!(r#"<samlp:StatusCode Value="{STATUS_SUCCESS}">"#),
        "<samlp:StatusCode>",
    );
    assert_eq!(validate(&xml), Err(Reject::StatusNotSuccess));
}

#[test]
fn a_different_audience_is_refused() {
    let mut fixture = Fixture::valid();
    fixture.audience = Some("https://someone-else.example/sp".to_owned());
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::AudienceMismatch));
}

#[test]
fn an_assertion_with_no_audience_restriction_is_refused() {
    // Correctly signed, simply unrestricted: an assertion that names no
    // audience is never treated as "addressed to everyone".
    let mut fixture = Fixture::valid();
    fixture.audience = None;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::AudienceMismatch));
}

// ------------------------------------------------------------------ addressing

#[test]
fn a_response_addressed_elsewhere_is_refused() {
    let mut fixture = Fixture::valid();
    fixture.destination = Some("https://evil.example/acs".to_owned());
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::DestinationMismatch));
}

#[test]
fn a_bearer_recipient_pointing_elsewhere_is_refused() {
    let mut fixture = Fixture::valid();
    fixture.recipient = "https://evil.example/acs".to_owned();
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::DestinationMismatch));
}

// ----------------------------------------------------------------- lifetimes

#[test]
fn an_expired_assertion_is_refused() {
    let now = ocserv_samld::time::now_unix();
    let mut fixture = Fixture::valid();
    fixture.not_before = now - 7200;
    fixture.not_on_or_after = now - 3600;
    fixture.scd_not_on_or_after = now - 3600;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::Expired));
}

#[test]
fn an_assertion_from_the_future_is_refused() {
    let now = ocserv_samld::time::now_unix();
    let mut fixture = Fixture::valid();
    fixture.not_before = now + 3600;
    fixture.not_on_or_after = now + 7200;
    fixture.scd_not_on_or_after = now + 7200;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::NotYetValid));
}

/// An assertion may be inside its window and still claim an absurd life. The
/// ceiling bounds two things at once — how long a captured bearer assertion
/// stays replayable, and how long its entry occupies either replay cache — so
/// without it one misissued assertion sits in the shared table for years.
#[test]
fn an_assertion_claiming_an_absurd_lifetime_is_refused() {
    let now = ocserv_samld::time::now_unix();

    // Currently valid, but good for a decade.
    let mut fixture = Fixture::valid();
    fixture.not_before = now - 60;
    fixture.not_on_or_after = now + 10 * 365 * 86_400;
    fixture.scd_not_on_or_after = now + 10 * 365 * 86_400;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::LifetimeTooLong));

    // The bearer window is checked separately: a short Conditions window with a
    // decade-long SubjectConfirmationData must not slip past, because it is the
    // confirmation expiry that actually sizes the cache entry.
    let mut fixture = Fixture::valid();
    fixture.not_before = now - 60;
    fixture.not_on_or_after = now + 300;
    fixture.scd_not_on_or_after = now + 10 * 365 * 86_400;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::LifetimeTooLong));

    // A normal Keycloak-shaped lifetime is nowhere near the ceiling.
    let mut fixture = Fixture::valid();
    fixture.not_before = now - 60;
    fixture.not_on_or_after = now + 300;
    fixture.scd_not_on_or_after = now + 300;
    let xml = fixture.signed_response_xml(Idp::good());
    assert!(validate(&xml).is_ok());
}

#[test]
fn an_expired_bearer_confirmation_is_refused_even_when_conditions_still_hold() {
    let now = ocserv_samld::time::now_unix();
    let mut fixture = Fixture::valid();
    fixture.scd_not_on_or_after = now - 3600;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::Expired));
}

#[test]
fn an_assertion_without_conditions_is_refused() {
    // No Conditions means no lifetime, and therefore no bound on how long the
    // replay cache would have to remember it.
    let mut fixture = Fixture::valid();
    fixture.include_conditions = false;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn an_assertion_without_a_bearer_confirmation_is_refused() {
    let mut fixture = Fixture::valid();
    fixture.include_bearer = false;
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::SubjectMissing));
}

// -------------------------------------------------------------------- replay

#[test]
fn the_same_assertion_cannot_be_used_twice() {
    let validator = validator();
    let xml = b64(&Fixture::valid().signed_response_xml(Idp::good()));
    assert!(validator.validate(&xml).is_ok());
    assert_eq!(validator.validate(&xml), Err(Reject::Replayed));
    assert_eq!(validator.validate(&xml), Err(Reject::Replayed));
}

#[test]
fn a_rejected_response_does_not_burn_its_assertion_id() {
    let validator = validator();
    let good = Fixture::valid();
    let mut wrong_audience = good.clone();
    wrong_audience.audience = Some("https://someone-else.example/sp".to_owned());

    assert_eq!(
        validator.validate(&b64(&wrong_audience.signed_response_xml(Idp::good()))),
        Err(Reject::AudienceMismatch)
    );
    // Same ID, now with the right audience: it must still be usable once.
    assert!(validator
        .validate(&b64(&good.signed_response_xml(Idp::good())))
        .is_ok());
}

// ----------------------------------------------------------------- malformed

#[test]
fn malformed_base64_is_refused() {
    let v = validator();
    assert_eq!(v.validate("this is not base64!!"), Err(Reject::Malformed));
    assert_eq!(v.validate(""), Err(Reject::Malformed));
}

#[test]
fn malformed_xml_is_refused() {
    assert_eq!(
        validate("<samlp:Response><unclosed>"),
        Err(Reject::Malformed)
    );
    assert_eq!(validate("not xml at all"), Err(Reject::Malformed));
    assert_eq!(
        validate("<html><body>hi</body></html>"),
        Err(Reject::Malformed)
    );
}

#[test]
fn an_external_entity_is_never_resolved() {
    let xxe = format!(
        concat!(
            r#"<!DOCTYPE samlp:Response [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>"#,
            r#"<samlp:Response xmlns:samlp="{ns}"><leak>&xxe;</leak></samlp:Response>"#,
        ),
        ns = NS_SAMLP
    );
    assert_eq!(validate(&xxe), Err(Reject::Malformed));
}

#[test]
fn a_remote_entity_is_never_fetched() {
    let xxe = format!(
        concat!(
            r#"<!DOCTYPE samlp:Response [<!ENTITY xxe SYSTEM "http://127.0.0.1:1/pwn">]>"#,
            r#"<samlp:Response xmlns:samlp="{ns}"><leak>&xxe;</leak></samlp:Response>"#,
        ),
        ns = NS_SAMLP
    );
    assert_eq!(validate(&xxe), Err(Reject::Malformed));
}

#[test]
fn entity_expansion_cannot_run_away() {
    let bomb = concat!(
        r#"<!DOCTYPE lolz [<!ENTITY lol "lol">"#,
        r#"<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">"#,
        r#"<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">"#,
        r#"<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">"#,
        r#"]><lolz>&lol4;</lolz>"#,
    );
    assert_eq!(validate(bomb), Err(Reject::Malformed));
}

#[test]
fn a_comment_inside_the_assertion_is_refused() {
    // The comment-truncation family of wrapping attacks relies on the signature
    // and the DOM reader disagreeing about a text node. No comments, no
    // disagreement.
    let fixture = Fixture::valid();
    let xml = fixture
        .signed_response_xml(Idp::good())
        .replace("alice@example.com", "alice<!---->@evil.example");
    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn a_numeric_character_reference_is_refused() {
    // After unescaping, `&#64;` and a literal `@` are the same infoset, so
    // honouring both would give one signed element two canonical forms. The
    // reader refuses them outright instead — see `saml/xml.rs`.
    let fixture = Fixture::valid();
    let xml = fixture
        .signed_response_xml(Idp::good())
        .replace("alice@example.com", "alice&#64;example.com");
    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn a_cdata_section_around_the_subject_changes_nothing() {
    // The other half: CDATA *is* insignificant under c14n, so wrapping the
    // NameID in one must fold back to the same octets the IdP signed and the
    // signature must still verify. A canonicaliser that emitted the section
    // markers, or a reader that kept them in the subject, fails here.
    let fixture = Fixture::valid();
    let xml = fixture
        .signed_response_xml(Idp::good())
        .replace("alice@example.com", "<![CDATA[alice@example.com]]>");
    assert_eq!(validate(&xml).as_deref(), Ok("alice@example.com"));
}

#[test]
fn oversized_input_is_refused_before_parsing() {
    let v = validator();
    let huge = "A".repeat(2 * 1024 * 1024);
    assert_eq!(v.validate(&huge), Err(Reject::TooLarge));
}

#[test]
fn a_non_response_root_is_refused() {
    let fixture = Fixture::valid();
    assert_eq!(validate(&fixture.assertion(true)), Err(Reject::Malformed));
}

#[test]
fn a_username_outside_the_allowlist_is_refused() {
    for name in [
        "alice bob",
        "alice;rm -rf /",
        "alice\nadmin",
        "",
        "../../etc/passwd",
        // Inside the character allowlist but rejected on position: each of these
        // is a path primitive once it is used to build <dir>/<username>, and the
        // ocserv shim refuses them too -- returning one here would be a 401 with
        // no diagnostic on either side.
        "..",
        ".",
        ".ssh",
        "-rf",
        "a..b",
        // 64 bytes: ocserv's MAX_USERNAME_SIZE counts the NUL, so this is one
        // too many and the shim would discard the whole reply.
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let fixture = Fixture::valid().with_name_id(name);
        let xml = fixture.signed_response_xml(Idp::good());
        assert_eq!(
            validate(&xml),
            Err(Reject::SubjectMissing),
            "username {name:?} must be refused"
        );
    }
}

#[test]
fn a_username_at_the_length_limit_is_still_accepted() {
    let name = "a".repeat(63);
    let fixture = Fixture::valid().with_name_id(&name);
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Ok(name));
}

#[test]
fn a_condition_we_do_not_implement_invalidates_the_assertion() {
    // SAML 2.0 core 2.5.1: a Condition the SP does not understand makes the
    // assertion Invalid. Signed along with the rest, so this is not a mutation
    // the signature check would catch first.
    // Written expanded, not self-closing: the fixture digests this string as-is,
    // and exclusive c14n expands empty elements -- a self-closing tag here fails
    // the signature check before ever reaching the Conditions rule.
    for condition in [
        "<saml:OneTimeUse></saml:OneTimeUse>",
        r#"<saml:ProxyRestriction Count="0"></saml:ProxyRestriction>"#,
        "<saml:Condition>whatever</saml:Condition>",
    ] {
        let mut fixture = Fixture::valid();
        fixture.extra_condition = Some(condition.to_owned());
        let xml = fixture.signed_response_xml(Idp::good());
        assert_eq!(
            validate(&xml),
            Err(Reject::Malformed),
            "condition {condition:?} must invalidate the assertion"
        );
    }
}

// ------------------------------------------------------------ configuration

#[test]
fn keys_load_from_a_pem_file_named_in_a_config_file() {
    let dir = std::env::temp_dir().join(format!("samld-cfg-pem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("idp-cert.pem");
    std::fs::write(&cert, &Idp::good().cert_pem).unwrap();
    let config_path = dir.join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "sp_entity_id = \"{SP_ENTITY_ID}\"\nacs_url = \"{ACS_URL}\"\nidp_cert = \"{}\"\n",
            cert.display()
        ),
    )
    .unwrap();

    let config = ocserv_samld::Config::load(&config_path).expect("config");
    let validator = ocserv_samld::Validator::from_config(config).expect("validator");
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    assert_eq!(
        validator.validate(&b64(&xml)).as_deref(),
        Ok("alice@example.com")
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn keys_load_from_idp_metadata() {
    let der = openssl::x509::X509::from_pem(&Idp::good().cert_pem)
        .unwrap()
        .to_der()
        .unwrap();
    let metadata = format!(
        concat!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer}">"#,
            r#"<md:IDPSSODescriptor protocolSupportEnumeration="{ns_samlp}">"#,
            r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{ns_ds}"><ds:X509Data>"#,
            r#"<ds:X509Certificate>{cert}</ds:X509Certificate>"#,
            r#"</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
            r#"</md:IDPSSODescriptor></md:EntityDescriptor>"#,
        ),
        issuer = ISSUER,
        ns_samlp = NS_SAMLP,
        ns_ds = NS_DS,
        cert = b64_bytes(&der),
    );

    let dir = std::env::temp_dir().join(format!("samld-cfg-md-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let metadata_path = dir.join("idp-metadata.xml");
    std::fs::write(&metadata_path, metadata).unwrap();
    let config_path = dir.join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "sp_entity_id = \"{SP_ENTITY_ID}\"\nacs_url = \"{ACS_URL}\"\nidp_metadata = \"{}\"\n",
            metadata_path.display()
        ),
    )
    .unwrap();

    let config = ocserv_samld::Config::load(&config_path).expect("config");
    let validator = ocserv_samld::Validator::from_config(config).expect("validator");
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    assert_eq!(
        validator.validate(&b64(&xml)).as_deref(),
        Ok("alice@example.com")
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_key_rollover_accepts_either_signing_key() {
    // Two trusted keys, as during an IdP rollover: both must work.
    let validator = ocserv_samld::Validator::with_keys(
        config_toml(""),
        vec![Idp::attacker().public_key(), Idp::good().public_key()],
    )
    .expect("validator");
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    assert!(validator.validate(&b64(&xml)).is_ok());
}

// ------------------------------------------------------------------ fuzzing

#[test]
fn arbitrary_mutations_never_authenticate_anyone_else_and_never_panic() {
    // A cheap deterministic fuzz over a known-good response. Mutating the
    // envelope's slack (whitespace, the response ID, the issuer text) can leave
    // a perfectly valid login, so the property under test is not "always
    // rejected" — it is that no byte an attacker can flip ever changes *who*
    // gets logged in, and that nothing on the path panics.
    let base = Fixture::valid()
        .signed_response_xml(Idp::good())
        .into_bytes();
    let validator = validator();

    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut rand = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for _ in 0..4000 {
        let mut mutant = base.clone();
        for _ in 0..1 + rand() % 4 {
            if mutant.is_empty() {
                break;
            }
            let at = rand() as usize % mutant.len();
            match rand() % 3 {
                0 => mutant[at] = (rand() % 256) as u8,
                1 => {
                    mutant.remove(at);
                }
                _ => mutant.insert(at, (rand() % 256) as u8),
            }
        }
        if let Ok(username) = validator.validate(&b64_bytes(&mutant)) {
            assert_eq!(
                username, "alice@example.com",
                "a mutation produced a different subject"
            );
        }
    }
}

// ------------------------------------------------- unsolicited login only

#[test]
fn a_response_claiming_to_answer_a_request_is_refused() {
    // ocserv never issues an AuthnRequest, so an InResponseTo can only be
    // answering somebody else's — PROTOCOL.md, and SAML 2.0 core 3.2.2.
    let xml = Fixture::valid().signed_response_xml(Idp::good()).replace(
        "<samlp:Response ",
        r#"<samlp:Response InResponseTo="_someone-elses-request" "#,
    );
    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

#[test]
fn a_bearer_confirmation_claiming_to_answer_a_request_is_refused() {
    let mut fixture = Fixture::valid();
    fixture.scd_in_response_to = Some("_someone-elses-request".to_owned());
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate(&xml), Err(Reject::Malformed));
}

// ------------------------------------------------------- SP-initiated login

const REQUEST: &str = "_0123456789abcdef0123456789abcdef01234567";

fn solicited() -> Fixture {
    let mut fixture = Fixture::valid();
    fixture.scd_in_response_to = Some(REQUEST.to_owned());
    fixture.response_in_response_to = Some(REQUEST.to_owned());
    fixture
}

fn validate_answer(xml: &str, request: Option<&str>) -> Result<String, Reject> {
    validator()
        .validate_answer(&b64(xml), request)
        .map(|login| login.username)
}

#[test]
fn a_response_to_our_request_is_accepted() {
    for xml in [
        solicited().signed_response_xml(Idp::good()),
        solicited().response_signed_xml(Idp::good()),
    ] {
        assert_eq!(validate_answer(&xml, Some(REQUEST)).as_deref(), Ok("alice@example.com"));
    }
}

#[test]
fn a_response_to_another_request_is_refused() {
    let xml = solicited().signed_response_xml(Idp::good());
    assert_eq!(
        validate_answer(&xml, Some("_ffffffffffffffffffffffffffffffffffffffff")),
        Err(Reject::RequestMismatch)
    );
}

#[test]
fn a_solicited_login_refuses_an_unsolicited_response() {
    // An unsolicited assertion captured elsewhere must not complete a login
    // that ocserv started: it names no request, so it answers none of ours.
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    assert_eq!(validate_answer(&xml, Some(REQUEST)), Err(Reject::RequestMismatch));
}

#[test]
fn both_the_response_and_the_confirmation_must_name_our_request() {
    let mut only_scd = Fixture::valid();
    only_scd.scd_in_response_to = Some(REQUEST.to_owned());
    let xml = only_scd.signed_response_xml(Idp::good());
    assert_eq!(validate_answer(&xml, Some(REQUEST)), Err(Reject::RequestMismatch));

    // The response's attribute is outside the signature when only the
    // assertion is signed, so it alone must not be enough either.
    let mut only_response = Fixture::valid();
    only_response.response_in_response_to = Some(REQUEST.to_owned());
    let xml = only_response.signed_response_xml(Idp::good());
    assert_eq!(validate_answer(&xml, Some(REQUEST)), Err(Reject::RequestMismatch));
}

#[test]
fn a_confirmation_naming_another_request_is_refused() {
    let mut fixture = solicited();
    fixture.scd_in_response_to = Some("_ffffffffffffffffffffffffffffffffffffffff".to_owned());
    let xml = fixture.signed_response_xml(Idp::good());
    assert_eq!(validate_answer(&xml, Some(REQUEST)), Err(Reject::RequestMismatch));
}

#[test]
fn an_unsolicited_check_still_refuses_a_solicited_response() {
    let xml = solicited().signed_response_xml(Idp::good());
    assert_eq!(validate_answer(&xml, None), Err(Reject::Malformed));
}

#[test]
fn an_assertion_with_no_in_response_to_is_the_normal_case() {
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    assert!(!xml.contains("InResponseTo"));
    assert!(validate(&xml).is_ok());
}

// ------------------------------------------------------- exact time boundaries
//
// The tests above put fixtures comfortably inside or outside each window, which
// leaves every comparison in `validate_at_full` free to move by one second with
// the suite still green -- mutation testing found all of them. These pin the
// exact instant each verdict flips, using `validate_at` so the boundary is a
// number and not a race with the wall clock.

/// `now`, chosen so every timestamp in these tests is a fixed, readable number.
const T: i64 = 1_785_501_296; // 2026-07-31T12:34:56Z
const SKEW: i64 = 60;

fn boundary_validator() -> ocserv_samld::Validator {
    validator_with(config_toml(&format!("clock_skew_secs = {SKEW}")))
}

#[test]
fn expiry_flips_exactly_one_second_after_the_skew_allowance_runs_out() {
    // `now - skew >= not_on_or_after` is the test, so with the window closing at
    // T the last accepted `now` is T + skew - 1.
    let mut fixture = Fixture::valid();
    fixture.not_before = T - 3600;
    fixture.not_on_or_after = T;
    fixture.scd_not_on_or_after = T;
    let xml = b64(&fixture.signed_response_xml(Idp::good()));

    assert!(
        boundary_validator().validate_at(&xml, T + SKEW - 1).is_ok(),
        "one second inside the allowance must still authenticate"
    );
    assert_eq!(
        boundary_validator().validate_at(&xml, T + SKEW),
        Err(Reject::Expired),
        "the allowance is exclusive at its far edge"
    );
}

#[test]
fn conditions_expiry_is_enforced_even_while_the_bearer_window_is_still_open() {
    // Isolates the `Conditions/@NotOnOrAfter` check from the bearer one. With
    // both windows closing together, either check alone produces `Expired` and
    // the Conditions comparison can be mutated away unnoticed -- so here the
    // bearer window stays open for another ten minutes and only the Conditions
    // check can refuse this.
    let mut fixture = Fixture::valid();
    fixture.not_before = T - 3600;
    fixture.not_on_or_after = T;
    fixture.scd_not_on_or_after = T + 600;
    let xml = b64(&fixture.signed_response_xml(Idp::good()));

    assert!(boundary_validator().validate_at(&xml, T + SKEW - 1).is_ok());
    assert_eq!(
        boundary_validator().validate_at(&xml, T + SKEW),
        Err(Reject::Expired),
        "an expired Conditions window must refuse even with the bearer window open"
    );
}

#[test]
fn not_before_flips_exactly_one_second_beyond_the_skew_allowance() {
    // `now + skew < not_before`, so the earliest accepted `now` is nb - skew.
    // The window is kept short: evaluated at a `now` before T, a long one would
    // trip the lifetime ceiling first and this test would pass for the wrong
    // reason.
    let mut fixture = Fixture::valid();
    fixture.not_before = T;
    fixture.not_on_or_after = T + 600;
    fixture.scd_not_on_or_after = T + 600;
    let xml = b64(&fixture.signed_response_xml(Idp::good()));

    assert!(
        boundary_validator().validate_at(&xml, T - SKEW).is_ok(),
        "exactly one skew early must still authenticate"
    );
    assert_eq!(
        boundary_validator().validate_at(&xml, T - SKEW - 1),
        Err(Reject::NotYetValid)
    );
}

#[test]
fn the_lifetime_ceiling_is_inclusive_at_exactly_the_ceiling() {
    // `not_on_or_after > now + max_life` rejects, so a window ending exactly at
    // the ceiling is still good.
    let max_life = 3600i64;
    let cfg = format!("clock_skew_secs = {SKEW}\nmax_assertion_lifetime_secs = {max_life}");

    let at = |noa: i64, scd: i64| {
        let mut fixture = Fixture::valid();
        fixture.not_before = T - 60;
        fixture.not_on_or_after = noa;
        fixture.scd_not_on_or_after = scd;
        let xml = b64(&fixture.signed_response_xml(Idp::good()));
        validator_with(config_toml(&cfg)).validate_at(&xml, T)
    };

    assert!(at(T + max_life, T + max_life).is_ok(), "exactly at the ceiling");
    assert_eq!(
        at(T + max_life + 1, T + max_life),
        Err(Reject::LifetimeTooLong),
        "one second past it, via Conditions"
    );
    // The bearer window is bounded separately, and by the same one second.
    assert_eq!(
        at(T + max_life, T + max_life + 1),
        Err(Reject::LifetimeTooLong),
        "one second past it, via SubjectConfirmationData"
    );
}

#[test]
fn the_bearer_window_closes_on_its_own_exact_second() {
    // `check_bearer_confirmation` applies the skew independently of Conditions:
    // `now - skew < not_on_or_after`.
    let mut fixture = Fixture::valid();
    fixture.not_before = T - 3600;
    fixture.not_on_or_after = T + 3600; // Conditions stay open throughout
    fixture.scd_not_on_or_after = T;
    let xml = b64(&fixture.signed_response_xml(Idp::good()));

    assert!(boundary_validator().validate_at(&xml, T + SKEW - 1).is_ok());
    assert_eq!(
        boundary_validator().validate_at(&xml, T + SKEW),
        Err(Reject::Expired)
    );
}

#[test]
fn the_entitlement_group_is_matched_exactly_and_by_the_allowlist_order() {
    let cfg = r#"group_from = "attribute:groups"
groups = ["client-split-vpn-users", "client-full-vpn-users"]"#;

    let with_groups = |values: &[&str]| {
        let fixture = Fixture::valid().with_attribute("groups", values);
        let xml = b64(&fixture.signed_response_xml(Idp::good()));
        validator_with(config_toml(cfg))
            .validate_full(&xml)
            .map(|(_, g)| g)
    };

    // An entitled group is returned...
    assert_eq!(
        with_groups(&["client-full-vpn-users"]),
        Ok(Some("client-full-vpn-users".into()))
    );
    // ...the allowlist's order wins over the IdP's, so the more conservative
    // label is applied to an account that holds both...
    assert_eq!(
        with_groups(&["client-full-vpn-users", "client-split-vpn-users"]),
        Ok(Some("client-split-vpn-users".into()))
    );
    // ...matching is exact, not a prefix or substring...
    assert_eq!(with_groups(&["client-full-vpn-users-extra"]), Ok(None));
    assert_eq!(with_groups(&["client-full"]), Ok(None));
    // ...and an unentitled account still authenticates, with no group. That is
    // an authorisation decision for the gateway, not an authentication failure.
    assert_eq!(with_groups(&["some-other-group"]), Ok(None));
}

#[test]
fn the_replay_entry_outlives_the_assertion_it_records() {
    // `expires_at` sizes the replay-cache entry, and it is the assertion's own
    // expiry *plus* the clock skew for a reason: the assertion stays acceptable
    // until `now - skew >= not_on_or_after`, so an entry that expired any
    // earlier would leave a window in which the assertion is still time-valid
    // and no longer remembered -- which is a replay that succeeds.
    //
    // Mutation found this: with `+ skew` flipped to `- skew` the entry dies
    // 2 * skew early and nothing in the suite noticed.
    let mut fixture = Fixture::valid();
    fixture.not_before = T - 60;
    fixture.not_on_or_after = T + 300;
    fixture.scd_not_on_or_after = T + 300;
    let xml = b64(&fixture.signed_response_xml(Idp::good()));

    let validator = boundary_validator();
    assert!(validator.validate_at(&xml, T).is_ok(), "the first use is fine");

    // Every instant at which the assertion is still inside its own window must
    // still be refused as a replay -- including the last one.
    for now in [T + 1, T + 240, T + 299, T + 300, T + 300 + SKEW - 1] {
        assert_eq!(
            validator.validate_at(&xml, now),
            Err(Reject::Replayed),
            "a replay at {} must still be refused",
            now - T
        );
    }
    // Past its own window it is refused on time instead, which is equally
    // fail-closed -- the point is that it is never accepted twice.
    assert_eq!(
        validator.validate_at(&xml, T + 300 + SKEW),
        Err(Reject::Expired)
    );
}
