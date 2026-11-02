//! The verify-before-read boundary.
//!
//! # Why this is a module and not a set of functions
//!
//! Rust privacy is per-module, so putting the parser, the canonicaliser, the
//! signature check and the two response types in one module (with its helpers
//! as private submodules) is what makes the central rule mechanical rather than
//! advisory:
//!
//! * [`parse`] yields an [`UnverifiedResponse`]. It owns the DOM, the DOM type
//!   is not visible outside this module, and the only thing an
//!   `UnverifiedResponse` will tell you is its [`Envelope`] — the response-level
//!   `Status` and `Destination`, which can only ever *reject*. There is no
//!   accessor for a subject, an attribute or a condition, so no caller can read
//!   one, correctly or otherwise.
//! * [`verify`] *consumes* the `UnverifiedResponse` and is the only constructor
//!   of [`VerifiedAssertion`]. The unverified handle does not survive the call.
//! * [`VerifiedAssertion`] is not built from the parsed document. It is built by
//!   re-parsing the canonical byte string whose digest the signature covered.
//!   The document the attacker sent is dropped at that point.
//!
//! That last step is what makes signature wrapping unrepresentable rather than
//! merely tested for. An XSW attack works by getting a verifier to check a
//! signature over element A and then read the subject from element B; here the
//! subject is read out of the verified octets themselves, so "the element the
//! signature covers" and "the element the subject comes from" are the same
//! object by construction. Even a hypothetical hole in the structural checks
//! below cannot produce a subject that the IdP did not sign.
//!
//! # Accepted profile
//!
//! Deliberately narrow — every construct that is not implemented is a construct
//! that cannot be mis-canonicalised:
//!
//! * Exactly one `saml:Assertion`, a direct child of `samlp:Response`.
//! * `ds:Signature` may appear only as a direct child of that `Response` or of
//!   that `Assertion`. Anywhere else the whole response is rejected.
//! * The assertion signature is preferred; a response-level signature is
//!   accepted because canonicalising the response demonstrably covers the
//!   assertion nested inside it.
//! * `Reference/@URI` must be `#` + the `ID` of the element the signature is
//!   enveloped in. No document-wide ID lookup is ever performed, so duplicate
//!   or attacker-chosen IDs have nothing to confuse.
//! * Transforms must be exactly enveloped-signature then exclusive c14n, and
//!   `CanonicalizationMethod` must be exclusive c14n.
//! * `ds:KeyInfo` is ignored. Trust comes from the configured IdP certificate
//!   and nothing that arrived in the message.
//! * `InResponseTo` is read here and judged in `validate.rs`, against the
//!   request the caller says the response answers: none for an unsolicited
//!   login, where any `InResponseTo` is answering somebody else's request
//!   (SAML 2.0 core §3.2.2), or the ID of the `AuthnRequest` from `start`.

mod c14n;
mod dsig;
mod xml;

use openssl::pkey::{PKey, Public};

use crate::error::Reject;
use xml::{Document, NodeId};

const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_EC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";

const C14N_EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
pub const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/// Bounds the replay-cache key and every other identifier we retain.
const MAX_ID_LEN: usize = 256;

/// Response-level facts. Unauthenticated when only the assertion is signed, so
/// they are used exclusively to reject — never to admit anything.
#[derive(Debug, Clone)]
pub struct Envelope {
    pub status: Option<String>,
    pub destination: Option<String>,
    /// Present only if the response claims to answer an `AuthnRequest`. ocserv
    /// never issues one, so any value here is unaccountable — see [`parse`].
    pub in_response_to: Option<String>,
}

/// A syntactically valid SAML response whose signature has not been checked.
///
/// Exposes no assertion content. The only way forward is [`verify`].
#[derive(Debug)]
pub struct UnverifiedResponse {
    doc: Document,
    envelope: Envelope,
}

impl UnverifiedResponse {
    pub fn envelope(&self) -> &Envelope {
        &self.envelope
    }
}

/// A bearer `SubjectConfirmationData`, read from signature-covered bytes.
#[derive(Debug, Clone)]
pub struct BearerConfirmation {
    pub recipient: Option<String>,
    pub in_response_to: Option<String>,
    pub not_before: Option<i64>,
    pub not_on_or_after: Option<i64>,
}

/// An assertion whose contents came out of the octets the IdP signed.
///
/// Constructed only by [`verify`]; every field is private and every accessor is
/// read-only, so possessing one of these *is* the proof that verification ran.
#[derive(Debug, Clone)]
pub struct VerifiedAssertion {
    id: String,
    not_before: Option<i64>,
    not_on_or_after: i64,
    /// One entry per `AudienceRestriction`; SAML requires every restriction to
    /// be satisfied, so this is a list of lists and not a flattened set.
    audience_restrictions: Vec<Vec<String>>,
    bearer_confirmations: Vec<BearerConfirmation>,
    name_id: Option<String>,
    name_id_format: Option<String>,
    name_qualifier: Option<String>,
    sp_name_qualifier: Option<String>,
    /// The `AuthnStatement`'s, which a `LogoutRequest` names; only when there
    /// is exactly one statement carrying it, as no other is unambiguous.
    session_index: Option<String>,
    attributes: Vec<(String, Vec<String>)>,
}

impl VerifiedAssertion {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn not_before(&self) -> Option<i64> {
        self.not_before
    }

    pub fn not_on_or_after(&self) -> i64 {
        self.not_on_or_after
    }

    pub fn audience_restrictions(&self) -> &[Vec<String>] {
        &self.audience_restrictions
    }

    pub fn bearer_confirmations(&self) -> &[BearerConfirmation] {
        &self.bearer_confirmations
    }

    pub fn name_id(&self) -> Option<&str> {
        self.name_id.as_deref()
    }

    pub fn name_id_format(&self) -> Option<&str> {
        self.name_id_format.as_deref()
    }

    pub fn name_qualifier(&self) -> Option<&str> {
        self.name_qualifier.as_deref()
    }

    pub fn sp_name_qualifier(&self) -> Option<&str> {
        self.sp_name_qualifier.as_deref()
    }

    pub fn session_index(&self) -> Option<&str> {
        self.session_index.as_deref()
    }

    pub fn attribute(&self, name: &str) -> Option<&[String]> {
        self.attributes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }
}

/// Parse a `samlp:Response`. Nothing here is trusted.
pub fn parse(bytes: &[u8]) -> Result<UnverifiedResponse, Reject> {
    let doc = xml::parse(bytes)?;
    let root = doc.root();
    if !doc.is_named(root, NS_PROTOCOL, "Response") {
        return Err(Reject::Malformed);
    }

    let status = doc
        .child_named(root, NS_PROTOCOL, "Status")
        .and_then(|s| doc.child_named(s, NS_PROTOCOL, "StatusCode"))
        .and_then(|c| doc.attr(c, "Value"))
        .map(str::to_owned);
    let destination = doc.attr(root, "Destination").map(str::to_owned);
    let in_response_to = doc.attr(root, "InResponseTo").map(str::to_owned);

    Ok(UnverifiedResponse {
        doc,
        envelope: Envelope {
            status,
            destination,
            in_response_to,
        },
    })
}

/// Check the signature and, only on success, produce the readable assertion.
pub fn verify(
    unverified: UnverifiedResponse,
    keys: &[PKey<Public>],
) -> Result<VerifiedAssertion, Reject> {
    let doc = unverified.doc;
    let root = doc.root();

    // Exactly one assertion. "Pick the first of several" is how wrapping
    // attacks get a foothold, so several is a rejection.
    let assertions = doc.children_named(root, NS_ASSERTION, "Assertion");
    let assertion = match assertions.as_slice() {
        [only] => *only,
        _ => return Err(Reject::Malformed),
    };

    let response_sig = single_child(&doc, root, NS_DS, "Signature")?;
    let assertion_sig = single_child(&doc, assertion, NS_DS, "Signature")?;

    // A signature anywhere else cannot cover the assertion in a way we are
    // willing to reason about, so its presence condemns the whole response.
    for id in doc.elements() {
        if doc.is_named(id, NS_DS, "Signature")
            && Some(id) != response_sig
            && Some(id) != assertion_sig
        {
            return Err(Reject::UnsignedAssertion);
        }
    }

    let (target, signature, target_is_response) = match (assertion_sig, response_sig) {
        (Some(sig), _) => (assertion, sig, false),
        (None, Some(sig)) => (root, sig, true),
        (None, None) => return Err(Reject::SignatureMissing),
    };

    let signed_bytes = check_signature(&doc, target, signature, keys)?;
    drop(doc);

    // From here on the attacker's document is gone; only the signed octets
    // remain.
    VerifiedAssertion::from_signed_bytes(&signed_bytes, target_is_response)
}

/// Verify the enveloped signature over `target`, returning the exact octets the
/// signature was computed over.
fn check_signature(
    doc: &Document,
    target: NodeId,
    signature: NodeId,
    keys: &[PKey<Public>],
) -> Result<Vec<u8>, Reject> {
    let signed_info =
        single_child(doc, signature, NS_DS, "SignedInfo")?.ok_or(Reject::SignatureInvalid)?;

    let c14n_method = single_child(doc, signed_info, NS_DS, "CanonicalizationMethod")?
        .ok_or(Reject::SignatureInvalid)?;
    if doc.attr(c14n_method, "Algorithm") != Some(C14N_EXCLUSIVE) {
        return Err(Reject::SignatureInvalid);
    }
    let si_prefixes = inclusive_prefixes(doc, c14n_method)?;

    let sig_method = single_child(doc, signed_info, NS_DS, "SignatureMethod")?
        .ok_or(Reject::SignatureInvalid)?;
    let sig_alg = doc
        .attr(sig_method, "Algorithm")
        .and_then(dsig::SigAlg::from_uri)
        .ok_or(Reject::SignatureInvalid)?;

    let reference =
        single_child(doc, signed_info, NS_DS, "Reference")?.ok_or(Reject::SignatureInvalid)?;

    // The reference must name the element the signature is enveloped in. This
    // is checked by string comparison against that element's own ID, never by
    // searching the document for a matching ID.
    let target_id = doc
        .attr(target, "ID")
        .filter(|id| !id.is_empty() && id.len() <= MAX_ID_LEN)
        .ok_or(Reject::Malformed)?;
    if doc.attr(reference, "URI") != Some(&format!("#{target_id}")) {
        return Err(Reject::SignatureInvalid);
    }

    let transforms =
        single_child(doc, reference, NS_DS, "Transforms")?.ok_or(Reject::SignatureInvalid)?;
    let transform_list = doc.children_named(transforms, NS_DS, "Transform");
    let [enveloped, canonical] = transform_list.as_slice() else {
        return Err(Reject::SignatureInvalid);
    };
    if doc.attr(*enveloped, "Algorithm") != Some(TRANSFORM_ENVELOPED)
        || doc.attr(*canonical, "Algorithm") != Some(C14N_EXCLUSIVE)
    {
        return Err(Reject::SignatureInvalid);
    }
    let ref_prefixes = inclusive_prefixes(doc, *canonical)?;

    let digest_alg = single_child(doc, reference, NS_DS, "DigestMethod")?
        .and_then(|m| doc.attr(m, "Algorithm"))
        .and_then(dsig::DigestAlg::from_uri)
        .ok_or(Reject::SignatureInvalid)?;
    let expected_digest = single_child(doc, reference, NS_DS, "DigestValue")?
        .and_then(|d| doc.text_trimmed(d))
        .and_then(|d| crate::b64::decode(&d).ok())
        .ok_or(Reject::SignatureInvalid)?;

    let signature_value = single_child(doc, signature, NS_DS, "SignatureValue")?
        .and_then(|v| doc.text_trimmed(v))
        .and_then(|v| crate::b64::decode(&v).ok())
        .ok_or(Reject::SignatureInvalid)?;

    let signed_bytes = c14n::canonicalize(doc, target, Some(signature), &ref_prefixes)?;
    let actual_digest = digest_alg.digest(&signed_bytes)?;
    if actual_digest.len() != expected_digest.len()
        || !openssl::memcmp::eq(&actual_digest, &expected_digest)
    {
        return Err(Reject::SignatureInvalid);
    }

    let si_bytes = c14n::canonicalize(doc, signed_info, None, &si_prefixes)?;
    if !dsig::verify(keys, sig_alg, &si_bytes, &signature_value)? {
        return Err(Reject::SignatureInvalid);
    }

    Ok(signed_bytes)
}

impl VerifiedAssertion {
    /// The single constructor, private to this module.
    ///
    /// `bytes` are the canonical octets the verified signature was computed
    /// over, so every field extracted below is signed by definition.
    fn from_signed_bytes(bytes: &[u8], target_is_response: bool) -> Result<Self, Reject> {
        let doc = xml::parse(bytes)?;
        let assertion = if target_is_response {
            let root = doc.root();
            if !doc.is_named(root, NS_PROTOCOL, "Response") {
                return Err(Reject::Internal);
            }
            match doc
                .children_named(root, NS_ASSERTION, "Assertion")
                .as_slice()
            {
                [only] => *only,
                _ => return Err(Reject::Malformed),
            }
        } else {
            let root = doc.root();
            if !doc.is_named(root, NS_ASSERTION, "Assertion") {
                return Err(Reject::Internal);
            }
            root
        };

        let id = doc
            .attr(assertion, "ID")
            .filter(|id| !id.is_empty() && id.len() <= MAX_ID_LEN)
            .ok_or(Reject::Malformed)?
            .to_owned();

        // Conditions/@NotOnOrAfter is mandatory here: without an upper bound the
        // replay cache would have no expiry and the assertion no lifetime.
        let conditions =
            single_child(&doc, assertion, NS_ASSERTION, "Conditions")?.ok_or(Reject::Malformed)?;
        let not_on_or_after = doc
            .attr(conditions, "NotOnOrAfter")
            .and_then(crate::time::parse_xsd_datetime)
            .ok_or(Reject::Malformed)?;
        let not_before = match doc.attr(conditions, "NotBefore") {
            Some(v) => Some(crate::time::parse_xsd_datetime(v).ok_or(Reject::Malformed)?),
            None => None,
        };

        // SAML 2.0 core 2.5.1: an assertion carrying a Condition the SP does not
        // understand is Invalid. Anything else here would be a restriction we
        // would otherwise silently ignore -- reject rather than half-honour it.
        for c in doc
            .element(conditions)
            .map(|e| e.children.clone())
            .unwrap_or_default()
        {
            if doc.element(c).is_some() && !doc.is_named(c, NS_ASSERTION, "AudienceRestriction") {
                return Err(Reject::Malformed);
            }
        }

        let mut audience_restrictions = Vec::new();
        for r in doc.children_named(conditions, NS_ASSERTION, "AudienceRestriction") {
            let mut audiences = Vec::new();
            for a in doc.children_named(r, NS_ASSERTION, "Audience") {
                audiences.push(doc.text_trimmed(a).ok_or(Reject::Malformed)?);
            }
            audience_restrictions.push(audiences);
        }

        let subject = single_child(&doc, assertion, NS_ASSERTION, "Subject")?
            .ok_or(Reject::SubjectMissing)?;
        let name_id_node = single_child(&doc, subject, NS_ASSERTION, "NameID")?;
        let name_id = match name_id_node {
            Some(n) => Some(doc.text_trimmed(n).ok_or(Reject::SubjectMissing)?),
            None => None,
        };
        let name_id_attr = |name| {
            name_id_node
                .and_then(|n| doc.attr(n, name))
                .map(str::to_owned)
        };
        let name_id_format = name_id_attr("Format");
        let name_qualifier = name_id_attr("NameQualifier");
        let sp_name_qualifier = name_id_attr("SPNameQualifier");

        let session_indexes: Vec<String> = doc
            .children_named(assertion, NS_ASSERTION, "AuthnStatement")
            .into_iter()
            .filter_map(|s| doc.attr(s, "SessionIndex").map(str::to_owned))
            .collect();
        let session_index = match session_indexes.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        };

        let mut bearer_confirmations = Vec::new();
        for sc in doc.children_named(subject, NS_ASSERTION, "SubjectConfirmation") {
            if doc.attr(sc, "Method") != Some(CM_BEARER) {
                continue;
            }
            let Some(scd) = single_child(&doc, sc, NS_ASSERTION, "SubjectConfirmationData")? else {
                continue;
            };
            bearer_confirmations.push(BearerConfirmation {
                recipient: doc.attr(scd, "Recipient").map(str::to_owned),
                in_response_to: doc.attr(scd, "InResponseTo").map(str::to_owned),
                not_before: parse_optional_time(doc.attr(scd, "NotBefore"))?,
                not_on_or_after: parse_optional_time(doc.attr(scd, "NotOnOrAfter"))?,
            });
        }

        let mut attributes: Vec<(String, Vec<String>)> = Vec::new();
        for statement in doc.children_named(assertion, NS_ASSERTION, "AttributeStatement") {
            for attribute in doc.children_named(statement, NS_ASSERTION, "Attribute") {
                let Some(name) = doc.attr(attribute, "Name") else {
                    continue;
                };
                // A value with element content or no text at all still counts as
                // a value: dropping it would turn a multi-valued attribute into
                // a single one and defeat the ambiguity rule in `validate.rs`.
                // It lands as the empty string, which the username allowlist
                // refuses on its own.
                let values: Vec<String> = doc
                    .children_named(attribute, NS_ASSERTION, "AttributeValue")
                    .into_iter()
                    .map(|v| doc.text_trimmed(v).unwrap_or_default())
                    .collect();
                // Two `Attribute` elements with the same `Name` are one
                // attribute holding both value sets, never the first one quietly
                // winning.
                match attributes.iter_mut().find(|(n, _)| n == name) {
                    Some((_, existing)) => existing.extend(values),
                    None => attributes.push((name.to_owned(), values)),
                }
            }
        }

        Ok(Self {
            id,
            not_before,
            not_on_or_after,
            audience_restrictions,
            bearer_confirmations,
            name_id,
            name_id_format,
            name_qualifier,
            sp_name_qualifier,
            session_index,
            attributes,
        })
    }
}

fn parse_optional_time(value: Option<&str>) -> Result<Option<i64>, Reject> {
    match value {
        Some(v) => Ok(Some(
            crate::time::parse_xsd_datetime(v).ok_or(Reject::Malformed)?,
        )),
        None => Ok(None),
    }
}

/// At most one child with this name; more than one is a rejection rather than a
/// silent choice.
fn single_child(
    doc: &Document,
    parent: NodeId,
    ns: &str,
    local: &str,
) -> Result<Option<NodeId>, Reject> {
    match doc.children_named(parent, ns, local).as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        _ => Err(Reject::Malformed),
    }
}

fn inclusive_prefixes(doc: &Document, transform: NodeId) -> Result<Vec<String>, Reject> {
    let Some(node) = single_child(doc, transform, NS_EC, "InclusiveNamespaces")? else {
        return Ok(Vec::new());
    };
    Ok(doc
        .attr(node, "PrefixList")
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect())
}

/// DER certificates from a locally installed IdP metadata document.
///
/// The metadata file is root-owned configuration, so the trust is the file
/// permission; this only has to read it safely, which the same hardened parser
/// gives us for free.
pub fn signing_certs_from_metadata(bytes: &[u8]) -> Result<Vec<Vec<u8>>, Reject> {
    let doc = xml::parse(bytes)?;
    let mut out = Vec::new();
    for id in doc.elements() {
        if !doc.is_named(id, NS_MD, "KeyDescriptor") {
            continue;
        }
        // `use` absent means the key serves both roles.
        if matches!(doc.attr(id, "use"), Some(u) if u != "signing") {
            continue;
        }
        for key_info in doc.children_named(id, NS_DS, "KeyInfo") {
            for x509_data in doc.children_named(key_info, NS_DS, "X509Data") {
                for cert in doc.children_named(x509_data, NS_DS, "X509Certificate") {
                    let text = doc.text_trimmed(cert).ok_or(Reject::Malformed)?;
                    out.push(crate::b64::decode(&text).map_err(|_| Reject::Malformed)?);
                }
            }
        }
    }
    Ok(out)
}

/// The reader for the file that decides which key authenticates the VPN.
///
/// The fixtures are IdP metadata reduced to its signing `KeyDescriptor`s, the
/// shape a deployment's trust-anchor writer produces, so a change to the
/// reader that such a file cannot follow fails here rather than at startup.
#[cfg(test)]
mod trust_anchor {
    use super::*;

    /// base64 of a DER SEQUENCE header — enough to be a distinguishable blob;
    /// `X509::from_der` is `config.rs`'s job, not this function's.
    const A: &str = "MIIBAGE=";
    const B: &str = "MIIBAGI=";

    fn anchor(keys: &[(&str, Option<&str>)]) -> String {
        let mut s = String::from(concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<md:EntityDescriptor xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"",
            " xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\"",
            " entityID=\"https://idp.example.com/realms/example\">\n",
            "  <md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\n",
        ));
        for (cert, use_) in keys {
            let attr = match use_ {
                Some(u) => format!(" use=\"{u}\""),
                None => String::new(),
            };
            s.push_str(&format!(
                concat!(
                    "    <md:KeyDescriptor{}>\n      <ds:KeyInfo>\n        <ds:X509Data>\n",
                    "          <ds:X509Certificate>{}</ds:X509Certificate>\n",
                    "        </ds:X509Data>\n      </ds:KeyInfo>\n    </md:KeyDescriptor>\n",
                ),
                attr, cert
            ));
        }
        s.push_str("  </md:IDPSSODescriptor>\n</md:EntityDescriptor>\n");
        s
    }

    #[test]
    fn reads_every_signing_key_the_reducer_emits() {
        // Two keys is the rollover case: the daemon must trust both or the
        // rollover is an outage.
        let ders = signing_certs_from_metadata(anchor(&[
            (A, Some("signing")),
            (B, Some("signing")),
        ])
        .as_bytes())
        .expect("anchor parses");
        assert_eq!(
            ders,
            vec![crate::b64::decode(A).unwrap(), crate::b64::decode(B).unwrap()]
        );
    }

    #[test]
    fn a_key_with_no_use_serves_both_roles() {
        assert_eq!(
            signing_certs_from_metadata(anchor(&[(A, None)]).as_bytes()).unwrap(),
            vec![crate::b64::decode(A).unwrap()]
        );
    }

    #[test]
    fn an_encryption_key_is_never_trusted_for_signing() {
        // The reducer already drops these, so this is the second of the two
        // independent places the rule is enforced -- and the one that still
        // holds if the file is ever written by something else.
        assert!(
            signing_certs_from_metadata(anchor(&[(A, Some("encryption"))]).as_bytes())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_hardened_parser_is_the_one_reading_the_anchor() {
        // The anchor is root-owned, but it is derived from a live network fetch,
        // so it gets no more trust from this reader than an assertion does.
        for hostile in [
            &br#"<!DOCTYPE md [<!ENTITY x SYSTEM "file:///etc/shadow">]><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">&x;</md:EntityDescriptor>"#[..],
            b"<md:EntityDescriptor",
            &br#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><!--x--></md:EntityDescriptor>"#[..],
        ] {
            assert!(
                signing_certs_from_metadata(hostile).is_err(),
                "{} must be refused",
                String::from_utf8_lossy(hostile)
            );
        }
    }

    #[test]
    fn a_certificate_that_is_not_base64_fails_loudly() {
        // Never a silent skip: a key the anchor names and this cannot read must
        // stop the daemon, not quietly shrink the trusted set.
        assert!(signing_certs_from_metadata(anchor(&[("not base64!!", Some("signing"))]).as_bytes()).is_err());
    }
}
