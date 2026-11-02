//! Self-contained SAML fixtures, signed with a throwaway key generated in the
//! test process. Nothing here reads a file or the network.
//!
//! The fixtures are written **already in exclusive-canonical form** — attributes
//! in sorted order, namespaces declared exactly where they are first visibly
//! utilised, empty elements as a start/end pair — and the digest is taken over
//! those literal bytes. The daemon's canonicaliser is therefore checked against
//! an independently written serialisation rather than against itself: if the two
//! disagree by a single byte, every positive test fails.

#![allow(dead_code)]

use std::sync::OnceLock;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::x509::{X509NameBuilder, X509};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use ocserv_samld::{Config, Validator};

pub const SP_ENTITY_ID: &str = "https://vpn.example.com/saml/sp/metadata";
pub const ACS_URL: &str = "https://vpn.example.com/+CSCOE+/saml/sp/acs";
pub const ISSUER: &str = "https://idp.example.com/realms/example";

pub const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
pub const C14N_EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const SIG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

// ---------------------------------------------------------------- test IdP

pub struct Idp {
    key: PKey<Private>,
    pub cert_pem: Vec<u8>,
}

impl Idp {
    fn generate(cn: &str) -> Self {
        let rsa = Rsa::generate(2048).expect("rsa keygen");
        let key = PKey::from_rsa(rsa).expect("pkey");

        let mut name = X509NameBuilder::new().expect("name builder");
        name.append_entry_by_text("CN", cn).expect("cn");
        let name = name.build();

        let mut serial = BigNum::new().expect("bn");
        serial
            .rand(64, MsbOption::MAYBE_ZERO, false)
            .expect("serial");

        let mut builder = X509::builder().expect("x509 builder");
        builder.set_version(2).expect("version");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder.set_pubkey(&key).expect("pubkey");
        builder
            .set_serial_number(&serial.to_asn1_integer().expect("asn1 serial"))
            .expect("serial");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(365).expect("not after"))
            .expect("not after");
        builder.sign(&key, MessageDigest::sha256()).expect("sign");

        let cert_pem = builder.build().to_pem().expect("pem");
        Self { key, cert_pem }
    }

    /// The configured IdP.
    pub fn good() -> &'static Self {
        static IDP: OnceLock<Idp> = OnceLock::new();
        IDP.get_or_init(|| Self::generate("test-idp"))
    }

    /// A different IdP, whose signatures must never be accepted.
    pub fn attacker() -> &'static Self {
        static IDP: OnceLock<Idp> = OnceLock::new();
        IDP.get_or_init(|| Self::generate("attacker-idp"))
    }

    pub fn public_key(&self) -> PKey<Public> {
        PKey::public_key_from_pem(
            &X509::from_pem(&self.cert_pem)
                .expect("cert")
                .public_key()
                .expect("pubkey")
                .public_key_to_pem()
                .expect("pubkey pem"),
        )
        .expect("public key")
    }
}

// ------------------------------------------------------------- the fixture

#[derive(Clone)]
pub struct Fixture {
    pub assertion_id: String,
    pub response_id: String,
    pub issue_instant: i64,
    pub not_before: i64,
    pub not_on_or_after: i64,
    pub scd_not_before: Option<i64>,
    /// The request the bearer confirmation answers, for an SP-initiated login.
    pub scd_in_response_to: Option<String>,
    /// The request the response answers, for an SP-initiated login.
    pub response_in_response_to: Option<String>,
    pub scd_not_on_or_after: i64,
    /// `None` emits `Conditions` with no `AudienceRestriction` at all.
    pub audience: Option<String>,
    /// An extra child of `Conditions`, signed along with everything else --
    /// the only way to exercise a Condition the SP does not implement.
    pub extra_condition: Option<String>,
    pub include_conditions: bool,
    pub include_bearer: bool,
    pub recipient: String,
    pub destination: Option<String>,
    pub status: String,
    pub name_id: String,
    /// Attributes added to the NameID, verbatim (` NameQualifier="…"`).
    pub name_id_qualifiers: String,
    /// One `AuthnStatement` for each `SessionIndex`.
    pub session_indexes: Vec<String>,
    pub attributes: Vec<(String, Vec<String>)>,
}

impl Fixture {
    /// A response that should validate cleanly right now.
    pub fn valid() -> Self {
        let now = ocserv_samld::time::now_unix();
        Self {
            assertion_id: "_assertion-0000000000000001".to_owned(),
            response_id: "_response-0000000000000001".to_owned(),
            issue_instant: now,
            not_before: now - 30,
            not_on_or_after: now + 300,
            scd_not_before: None,
            scd_in_response_to: None,
            response_in_response_to: None,
            scd_not_on_or_after: now + 300,
            audience: Some(SP_ENTITY_ID.to_owned()),
            extra_condition: None,
            include_conditions: true,
            include_bearer: true,
            recipient: ACS_URL.to_owned(),
            destination: Some(ACS_URL.to_owned()),
            status: STATUS_SUCCESS.to_owned(),
            name_id: "alice@example.com".to_owned(),
            name_id_qualifiers: String::new(),
            session_indexes: Vec::new(),
            attributes: Vec::new(),
        }
    }

    pub fn with_id(mut self, id: &str) -> Self {
        self.assertion_id = id.to_owned();
        self
    }

    pub fn with_name_id(mut self, name: &str) -> Self {
        self.name_id = name.to_owned();
        self
    }

    pub fn with_attribute(mut self, name: &str, values: &[&str]) -> Self {
        self.attributes.push((
            name.to_owned(),
            values.iter().map(|v| (*v).to_owned()).collect(),
        ));
        self
    }

    /// The assertion, in canonical form. `declare_ns` controls whether the
    /// `saml` prefix is declared here or inherited from an ancestor.
    pub fn assertion(&self, declare_ns: bool) -> String {
        let ns = if declare_ns {
            format!(r#" xmlns:saml="{NS_SAML}""#)
        } else {
            String::new()
        };
        let scd_nb = match self.scd_not_before {
            Some(t) => format!(r#" NotBefore="{}""#, ts(t)),
            None => String::new(),
        };
        let scd_irt = match &self.scd_in_response_to {
            Some(v) => format!(r#" InResponseTo="{v}""#),
            None => String::new(),
        };
        let subject_confirmation = if self.include_bearer {
            format!(
                concat!(
                    r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                    r#"<saml:SubjectConfirmationData{scd_irt}{scd_nb} NotOnOrAfter="{scd_noa}" Recipient="{recipient}">"#,
                    r#"</saml:SubjectConfirmationData></saml:SubjectConfirmation>"#,
                ),
                scd_irt = scd_irt,
                scd_nb = scd_nb,
                scd_noa = ts(self.scd_not_on_or_after),
                recipient = self.recipient,
            )
        } else {
            String::new()
        };
        let conditions = if self.include_conditions {
            let restriction = match &self.audience {
                Some(audience) => format!(
                    r#"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"#
                ),
                None => String::new(),
            };
            let restriction = format!("{restriction}{}", self.extra_condition.as_deref().unwrap_or(""));
            format!(
                r#"<saml:Conditions NotBefore="{}" NotOnOrAfter="{}">{restriction}</saml:Conditions>"#,
                ts(self.not_before),
                ts(self.not_on_or_after),
            )
        } else {
            String::new()
        };
        let authn_statement: String = self
            .session_indexes
            .iter()
            .map(|index| {
                format!(
                    r#"<saml:AuthnStatement AuthnInstant="{}" SessionIndex="{index}"></saml:AuthnStatement>"#,
                    ts(self.issue_instant),
                )
            })
            .collect();
        let mut attribute_statement = String::new();
        if !self.attributes.is_empty() {
            attribute_statement.push_str("<saml:AttributeStatement>");
            for (name, values) in &self.attributes {
                attribute_statement.push_str(&format!(r#"<saml:Attribute Name="{name}">"#));
                for value in values {
                    attribute_statement.push_str(&format!(
                        "<saml:AttributeValue>{value}</saml:AttributeValue>"
                    ));
                }
                attribute_statement.push_str("</saml:Attribute>");
            }
            attribute_statement.push_str("</saml:AttributeStatement>");
        }

        format!(
            concat!(
                r#"<saml:Assertion{ns} ID="{id}" IssueInstant="{ii}" Version="2.0">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<saml:Subject>"#,
                r#"<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"{qualifiers}>{name_id}</saml:NameID>"#,
                r#"{subject_confirmation}"#,
                r#"</saml:Subject>"#,
                r#"{conditions}{authn_statement}{attribute_statement}</saml:Assertion>"#,
            ),
            ns = ns,
            id = self.assertion_id,
            ii = ts(self.issue_instant),
            issuer = ISSUER,
            name_id = self.name_id,
            qualifiers = self.name_id_qualifiers,
            subject_confirmation = subject_confirmation,
            conditions = conditions,
            authn_statement = authn_statement,
            attribute_statement = attribute_statement,
        )
    }

    /// Response envelope that declares both prefixes itself, so the assertion
    /// inside inherits `saml`. Used when the assertion carries the signature and
    /// the envelope's own canonical form is irrelevant.
    fn envelope_inheriting(&self, assertion_xml: &str) -> String {
        let destination = match &self.destination {
            Some(d) => format!(r#" Destination="{d}""#),
            None => String::new(),
        };
        // Between ID and IssueInstant: exclusive c14n orders attributes, and the
        // response-signed fixture is built in its canonical form.
        let irt = match &self.response_in_response_to {
            Some(r) => format!(r#" InResponseTo="{r}""#),
            None => String::new(),
        };
        format!(
            concat!(
                r#"<samlp:Response xmlns:saml="{ns_saml}" xmlns:samlp="{ns_samlp}"{destination}"#,
                r#" ID="{rid}"{irt} IssueInstant="{ii}" Version="2.0">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="{status}"></samlp:StatusCode></samlp:Status>"#,
                r#"{assertion}</samlp:Response>"#,
            ),
            ns_saml = NS_SAML,
            ns_samlp = NS_SAMLP,
            destination = destination,
            rid = self.response_id,
            irt = irt,
            ii = ts(self.issue_instant),
            issuer = ISSUER,
            status = self.status,
            assertion = assertion_xml,
        )
    }

    /// Response envelope in canonical form: exclusive c14n renders a prefix on
    /// the first element that visibly uses it, so `saml` is declared on
    /// `saml:Issuer` and again on `saml:Assertion`, never on the Response.
    fn envelope_canonical(&self, assertion_xml: &str) -> String {
        let destination = match &self.destination {
            Some(d) => format!(r#" Destination="{d}""#),
            None => String::new(),
        };
        // Between ID and IssueInstant: exclusive c14n orders attributes, and the
        // response-signed fixture is built in its canonical form.
        let irt = match &self.response_in_response_to {
            Some(r) => format!(r#" InResponseTo="{r}""#),
            None => String::new(),
        };
        format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="{ns_samlp}"{destination}"#,
                r#" ID="{rid}"{irt} IssueInstant="{ii}" Version="2.0">"#,
                r#"<saml:Issuer xmlns:saml="{ns_saml}">{issuer}</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="{status}"></samlp:StatusCode></samlp:Status>"#,
                r#"{assertion}</samlp:Response>"#,
            ),
            ns_samlp = NS_SAMLP,
            destination = destination,
            rid = self.response_id,
            irt = irt,
            ii = ts(self.issue_instant),
            issuer = ISSUER,
            ns_saml = NS_SAML,
            status = self.status,
            assertion = assertion_xml,
        )
    }

    /// The normal shape: a signed assertion inside an unsigned response.
    pub fn signed_response_xml(&self, idp: &Idp) -> String {
        let signature = signature_over(idp, &self.assertion_id, &self.assertion(true));
        self.envelope_inheriting(&insert_signature(&self.assertion(false), &signature))
    }

    /// The other accepted shape: the response is signed, which demonstrably
    /// covers the assertion nested inside it.
    pub fn response_signed_xml(&self, idp: &Idp) -> String {
        let canonical = self.envelope_canonical(&self.assertion(true));
        let signature = signature_over(idp, &self.response_id, &canonical);
        insert_signature(&canonical, &signature)
    }

    /// The signed assertion on its own, namespace-complete so it can be moved
    /// anywhere in a wrapping fixture.
    pub fn signed_assertion_xml(&self, idp: &Idp) -> String {
        let signature = signature_over(idp, &self.assertion_id, &self.assertion(true));
        insert_signature(&self.assertion(true), &signature)
    }

    /// An unsigned response, for the "no signature at all" case.
    pub fn unsigned_response_xml(&self) -> String {
        self.envelope_inheriting(&self.assertion(false))
    }

    /// Wrap arbitrary assertion XML in this fixture's envelope.
    pub fn envelope_with(&self, assertion_xml: &str) -> String {
        self.envelope_inheriting(assertion_xml)
    }
}

/// Insert a signature immediately after the first `</saml:Issuer>`, which is
/// where the SAML schema puts it in both an Assertion and a Response.
pub fn insert_signature(xml: &str, signature: &str) -> String {
    let marker = "</saml:Issuer>";
    let at = xml.find(marker).expect("issuer") + marker.len();
    format!("{}{}{}", &xml[..at], signature, &xml[at..])
}

/// Build a `ds:Signature` whose reference names `reference_id` and whose digest
/// is taken over `canonical_target`.
pub fn signature_over(idp: &Idp, reference_id: &str, canonical_target: &str) -> String {
    signature_over_algs(
        idp,
        reference_id,
        canonical_target,
        SIG_RSA_SHA256,
        DIGEST_SHA256,
        MessageDigest::sha256(),
        MessageDigest::sha256(),
    )
}

/// A fully valid RSA-SHA256 signature whose *reference digest* is SHA-1: the
/// digest matches, the signature verifies, and the only thing wrong is an
/// algorithm the daemon declines to implement.
///
/// The signature itself stays SHA-256 because OpenSSL 3.5 on AlmaLinux 10
/// refuses to produce an RSA-SHA1 signature at all — a second, independent
/// layer of the same protection.
pub fn sha1_digest_signature_over(idp: &Idp, reference_id: &str, canonical_target: &str) -> String {
    signature_over_algs(
        idp,
        reference_id,
        canonical_target,
        SIG_RSA_SHA256,
        "http://www.w3.org/2000/09/xmldsig#sha1",
        MessageDigest::sha1(),
        MessageDigest::sha256(),
    )
}

pub fn signature_over_algs(
    idp: &Idp,
    reference_id: &str,
    canonical_target: &str,
    sig_uri: &str,
    digest_uri: &str,
    digest_md: MessageDigest,
    signing_md: MessageDigest,
) -> String {
    let digest = openssl::hash::hash(digest_md, canonical_target.as_bytes()).expect("digest");
    let digest_b64 = STANDARD.encode(digest);
    let canonical_signed_info =
        signed_info_algs(reference_id, &digest_b64, true, sig_uri, digest_uri);
    let mut signer = Signer::new(signing_md, &idp.key).expect("signer");
    signer
        .update(canonical_signed_info.as_bytes())
        .expect("update");
    let signature = signer.sign_to_vec().expect("sign");
    format!(
        r#"<ds:Signature xmlns:ds="{NS_DS}">{}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>"#,
        signed_info_algs(reference_id, &digest_b64, false, sig_uri, digest_uri),
        STANDARD.encode(signature),
    )
}

/// A signature whose Reference declares `transform_c14n` as its second
/// transform. Everything else is the accepted profile, and the signature is
/// genuine over that SignedInfo -- so a daemon that reaches the digest at all
/// computes a matching one, and only the transform allowlist can refuse it.
pub fn signature_over_transform(
    idp: &Idp,
    reference_id: &str,
    canonical_target: &str,
    transform_c14n: &str,
) -> String {
    let digest =
        openssl::hash::hash(MessageDigest::sha256(), canonical_target.as_bytes()).expect("digest");
    let digest_b64 = STANDARD.encode(digest);
    let signed = signed_info_transforms(
        reference_id,
        &digest_b64,
        true,
        SIG_RSA_SHA256,
        DIGEST_SHA256,
        transform_c14n,
    );
    let mut signer = Signer::new(MessageDigest::sha256(), &idp.key).expect("signer");
    signer.update(signed.as_bytes()).expect("update");
    let signature = signer.sign_to_vec().expect("sign");
    format!(
        r#"<ds:Signature xmlns:ds="{NS_DS}">{}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>"#,
        signed_info_transforms(
            reference_id,
            &digest_b64,
            false,
            SIG_RSA_SHA256,
            DIGEST_SHA256,
            transform_c14n,
        ),
        STANDARD.encode(signature),
    )
}

/// `ds:SignedInfo` in canonical form. `declare_ns` distinguishes the standalone
/// canonical octets that get signed from the copy embedded under `ds:Signature`,
/// which inherits the prefix.
pub fn signed_info(reference_id: &str, digest_b64: &str, declare_ns: bool) -> String {
    signed_info_algs(
        reference_id,
        digest_b64,
        declare_ns,
        SIG_RSA_SHA256,
        DIGEST_SHA256,
    )
}

pub fn signed_info_algs(
    reference_id: &str,
    digest_b64: &str,
    declare_ns: bool,
    sig_uri: &str,
    digest_uri: &str,
) -> String {
    signed_info_transforms(
        reference_id,
        digest_b64,
        declare_ns,
        sig_uri,
        digest_uri,
        C14N_EXC,
    )
}

/// As [`signed_info_algs`], with the c14n URI *declared in the Reference's
/// transform list* set separately from `CanonicalizationMethod`. They are two
/// different fields and the daemon checks them independently; only a fixture
/// that can vary one without the other proves that.
pub fn signed_info_transforms(
    reference_id: &str,
    digest_b64: &str,
    declare_ns: bool,
    sig_uri: &str,
    digest_uri: &str,
    transform_c14n: &str,
) -> String {
    let ns = if declare_ns {
        format!(r#" xmlns:ds="{NS_DS}""#)
    } else {
        String::new()
    };
    format!(
        concat!(
            r#"<ds:SignedInfo{ns}>"#,
            r#"<ds:CanonicalizationMethod Algorithm="{c14n}"></ds:CanonicalizationMethod>"#,
            r#"<ds:SignatureMethod Algorithm="{sig}"></ds:SignatureMethod>"#,
            r##"<ds:Reference URI="#{reference}">"##,
            r#"<ds:Transforms>"#,
            r#"<ds:Transform Algorithm="{enveloped}"></ds:Transform>"#,
            r#"<ds:Transform Algorithm="{transform_c14n}"></ds:Transform>"#,
            r#"</ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="{digest_alg}"></ds:DigestMethod>"#,
            r#"<ds:DigestValue>{digest}</ds:DigestValue>"#,
            r#"</ds:Reference></ds:SignedInfo>"#,
        ),
        ns = ns,
        c14n = C14N_EXC,
        sig = sig_uri,
        reference = reference_id,
        enveloped = TRANSFORM_ENVELOPED,
        transform_c14n = transform_c14n,
        digest_alg = digest_uri,
        digest = digest_b64,
    )
}

// ------------------------------------------------ real signatures, from xmlsec1
//
// The fixtures above are ours end to end, which proves this canonicaliser agrees
// with the independent serialiser in this file but not that either agrees with a
// real signer. The two responses below were produced by `xmlsec1 --sign` (the
// libxml2 canonicaliser) over a Keycloak-shaped document — indented, `xmlns:xs`
// declared but visibly utilised only inside an `xsi:type` attribute *value* so
// exclusive c14n must drop it, `saml` inherited from the response, a `KeyInfo`
// carrying the signer's own certificate, and `AuthnStatement`/`AttributeStatement`
// elements the profile ignores.
//
// They are byte-frozen, so their timestamps are too: the tests that use them pass
// a pinned `now` to `validate_at`.

/// Signature on the assertion, no `InclusiveNamespaces` — the Keycloak default.
pub const XMLSEC1_ASSERTION_SIGNED_B64: &str = concat!(
    "PD94bWwgdmVyc2lvbj0iMS4wIj8+CjxzYW1scDpSZXNwb25zZSB4bWxuczpzYW1scD0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6",
    "Mi4wOnByb3RvY29sIiB4bWxuczpzYW1sPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YXNzZXJ0aW9uIiBEZXN0aW5hdGlv",
    "bj0iaHR0cHM6Ly92cG4uZXhhbXBsZS5jb20vK0NTQ09FKy9zYW1sL3NwL2FjcyIgSUQ9IklEXzlmMGM0ZDExLTc3YWEtNGQwYi04",
    "YTljLTZjZjFiMmE0ZTMxMCIgSXNzdWVJbnN0YW50PSIyMDI2LTA4LTAxVDEyOjAwOjAwLjAwMFoiIFZlcnNpb249IjIuMCI+CiAg",
    "PHNhbWw6SXNzdWVyPmh0dHBzOi8vaWRwLmV4YW1wbGUuY29tL3JlYWxtcy9leGFtcGxlPC9zYW1sOklzc3Vlcj4KICA8c2FtbHA6",
    "U3RhdHVzPgogICAgPHNhbWxwOlN0YXR1c0NvZGUgVmFsdWU9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpzdGF0dXM6U3Vj",
    "Y2VzcyIvPgogIDwvc2FtbHA6U3RhdHVzPgogIDxzYW1sOkFzc2VydGlvbiB4bWxuczp4cz0iaHR0cDovL3d3dy53My5vcmcvMjAw",
    "MS9YTUxTY2hlbWEiIHhtbG5zOnhzaT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS9YTUxTY2hlbWEtaW5zdGFuY2UiIElEPSJJRF8y",
    "YjNkMGUyZi04YjMwLTRjNmEtOWYyMS0wZDllMmMxYTdiNTUiIElzc3VlSW5zdGFudD0iMjAyNi0wOC0wMVQxMjowMDowMC4wMDBa",
    "IiBWZXJzaW9uPSIyLjAiPgogICAgPHNhbWw6SXNzdWVyPmh0dHBzOi8vaWRwLmV4YW1wbGUuY29tL3JlYWxtcy9leGFtcGxlPC9z",
    "YW1sOklzc3Vlcj4KICAgIDxkc2lnOlNpZ25hdHVyZSB4bWxuczpkc2lnPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRz",
    "aWcjIj4KICAgICAgPGRzaWc6U2lnbmVkSW5mbz4KICAgICAgICA8ZHNpZzpDYW5vbmljYWxpemF0aW9uTWV0aG9kIEFsZ29yaXRo",
    "bT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8xMC94bWwtZXhjLWMxNG4jIi8+CiAgICAgICAgPGRzaWc6U2lnbmF0dXJlTWV0aG9k",
    "IEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxkc2lnLW1vcmUjcnNhLXNoYTI1NiIvPgogICAgICAgIDxk",
    "c2lnOlJlZmVyZW5jZSBVUkk9IiNJRF8yYjNkMGUyZi04YjMwLTRjNmEtOWYyMS0wZDllMmMxYTdiNTUiPgogICAgICAgICAgPGRz",
    "aWc6VHJhbnNmb3Jtcz4KICAgICAgICAgICAgPGRzaWc6VHJhbnNmb3JtIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAw",
    "MC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLz4KICAgICAgICAgICAgPGRzaWc6VHJhbnNmb3JtIEFsZ29yaXRobT0i",
    "aHR0cDovL3d3dy53My5vcmcvMjAwMS8xMC94bWwtZXhjLWMxNG4jIi8+CiAgICAgICAgICA8L2RzaWc6VHJhbnNmb3Jtcz4KICAg",
    "ICAgICAgIDxkc2lnOkRpZ2VzdE1ldGhvZCBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMDQveG1sZW5jI3NoYTI1",
    "NiIvPgogICAgICAgICAgPGRzaWc6RGlnZXN0VmFsdWU+M3pUNmNqWUMrSGNrWGUzc0g4eFBvSkowZkdhcHd1YzhXdmszK1V4QzFY",
    "TT08L2RzaWc6RGlnZXN0VmFsdWU+CiAgICAgICAgPC9kc2lnOlJlZmVyZW5jZT4KICAgICAgPC9kc2lnOlNpZ25lZEluZm8+CiAg",
    "ICAgIDxkc2lnOlNpZ25hdHVyZVZhbHVlPm5Jek9BNGxHanE2ZzR2bDZXczRlbHVxN0Z6MkJ0TXRHd1pZWE5ZMDRzb01GUUlOY3cv",
    "OGtNMHNmdzRjaFQrREwKMG82U2V6cEU0M1dOdjhscVZXbThrMjBRWWdTTmM5cEFQeXArUk52OFdNLzRaQVF2U09CamMvb0JCQ3Jy",
    "Z3B5ZgpVQVJYb3RBM1Q4b2NlQ093VXlQaDNMNFdnSEtmeXEyazVaWmc0OUNValFrQW9NcWZaZmhlSTdVYWpCekFmWXhOCmVjMXho",
    "d00yZFhPU29QeUJxMkgrNUdpQzFiczMwWmE5b3dQbFpFZWlJb0preUpIcDZrNC83T21WYnRZNnJuNjIKbjN1QzkzdFhhbHlyckNP",
    "MmpyM0picXV6Y2dzM00yZ3pqTVBRc01Ia0JwQkFWNlhHbW1GWTUwMUt3WkNhSThoQgo2UDhKMXZLS1NGSEhzdTRYQ3hjci9nPT08",
    "L2RzaWc6U2lnbmF0dXJlVmFsdWU+CiAgICAgIDxkc2lnOktleUluZm8+PGRzaWc6WDUwOURhdGE+PGRzaWc6WDUwOUNlcnRpZmlj",
    "YXRlPk1JSURCRENDQWV5Z0F3SUJBZ0lCQVRBTkJna3Foa2lHOXcwQkFRc0ZBREFhTVJnd0ZnWURWUVFEREE5cFpIQXUKWlhoaGJY",
    "QnNaUzVqYjIwd0lCY05Nall4TURJM01UQXhPVEU1V2hnUE1qRXlOakV3TURNeE1ERTVNVGxhTUJveApHREFXQmdOVkJBTU1EMmxr",
    "Y0M1bGVHRnRjR3hsTG1OdmJUQ0NBU0l3RFFZSktvWklodmNOQVFFQkJRQURnZ0VQCkFEQ0NBUW9DZ2dFQkFLTThUYk9hL2Qrc3cv",
    "RTUvRGVNK21RUzBLSmxZWmQ1dnJNWWM3bnA0SFMweDlNN2p0VDYKVnlXbDBqRWttV1dtZ3BXZmgyY2pQaUtNOGRaZ0V2MnhvOXdK",
    "QW5jMnc2cjZXK1lyT1ZqUjNxTG9KVmpReXk5aQpzSjA1ZkRQS1pkQmhhdVo1T0hmWWxxcVdhRS9GNzlPQzdXTWJRTEpKbHp2bVFp",
    "MkZlN21HdkVFUGJwYWlZbTlnCk1zR1BhNU1PVURqRkU0emp6L0ZPTW1EZzlVVjFQQ0V1bVlYaGRaZnJCUzlmL00yeGRUQ3pGd1N6",
    "cFp1VTNoUHYKbG0xVjRjTW9yQU5HaER2SjhzUzVHM1J3U2lOVTllcFpYb2hYNFlZdTNaQ0ZlTmtJRG9qQTRVVWhvMUhrc1pFaAp0",
    "S3lmM2Uzb0RWYk8rZlBoWGZVc2hSbmZoNkI0Q01EOVo4c0NBd0VBQWFOVE1GRXdIUVlEVlIwT0JCWUVGT1pMCndzS3lVakR2QllX",
    "THVSWk1wbWNNbXhKVE1COEdBMVVkSXdRWU1CYUFGT1pMd3NLeVVqRHZCWVdMdVJaTXBtY00KbXhKVE1BOEdBMVVkRXdFQi93UUZN",
    "QU1CQWY4d0RRWUpLb1pJaHZjTkFRRUxCUUFEZ2dFQkFFYnFjcklIVndsbwo4YmVHZHFqcXJHUGJXS2pKamxNbEVHNG81OHlHLzNm",
    "VlJBQUpUa0lRU1pseEVFWVRmYlYrQ0dvQ2FWOHBNTnMyCnlPcnZ4QXZrMTRwSjl5eExmR3RtYWJqaUZhYTQzanMxVEZPQWh4Tmpq",
    "L1dpdW94bmFpS0ZBNXZpcGZIbkF6VWYKZHlrZWJPUWVkRTRsTEtZQkFNTmp4NnFJWHlCZU12R2Rwd0E3cTBDOTdTLzFSSWd3ZVlZ",
    "VmlTZGlFWlVIb0k4NApyM3ZLc3RmR3VvME1DQ1VqcjFnWkFFb3RUNzNMNmNUaW90QmdKMnVQMHpGZ0ZNTENNeWdCUWNScWFBdThl",
    "MmFMCkhhcGU1N2U3M0tXL1B5UkRLdlBLVGQ3d2p2QmhtOTVzMGlzSS9SUURISzk1NnpTTHRFYXFZamNNNFBPQWoxS2YKUFVGVXd2",
    "SGRWaWM9CjwvZHNpZzpYNTA5Q2VydGlmaWNhdGU+PC9kc2lnOlg1MDlEYXRhPjwvZHNpZzpLZXlJbmZvPgogICAgPC9kc2lnOlNp",
    "Z25hdHVyZT4KICAgIDxzYW1sOlN1YmplY3Q+CiAgICAgIDxzYW1sOk5hbWVJRCBGb3JtYXQ9InVybjpvYXNpczpuYW1lczp0YzpT",
    "QU1MOjIuMDpuYW1laWQtZm9ybWF0OnBlcnNpc3RlbnQiPmFsaWNlQGV4YW1wbGUuY29tPC9zYW1sOk5hbWVJRD4KICAgICAgPHNh",
    "bWw6U3ViamVjdENvbmZpcm1hdGlvbiBNZXRob2Q9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpjbTpiZWFyZXIiPgogICAg",
    "ICAgIDxzYW1sOlN1YmplY3RDb25maXJtYXRpb25EYXRhIE5vdE9uT3JBZnRlcj0iMjAyNi0wOC0wMVQxMjowNTowMC4wMDBaIiBS",
    "ZWNpcGllbnQ9Imh0dHBzOi8vdnBuLmV4YW1wbGUuY29tLytDU0NPRSsvc2FtbC9zcC9hY3MiLz4KICAgICAgPC9zYW1sOlN1Ympl",
    "Y3RDb25maXJtYXRpb24+CiAgICA8L3NhbWw6U3ViamVjdD4KICAgIDxzYW1sOkNvbmRpdGlvbnMgTm90QmVmb3JlPSIyMDI2LTA4",
    "LTAxVDExOjU5OjMwLjAwMFoiIE5vdE9uT3JBZnRlcj0iMjAyNi0wOC0wMVQxMjowNTowMC4wMDBaIj4KICAgICAgPHNhbWw6QXVk",
    "aWVuY2VSZXN0cmljdGlvbj4KICAgICAgICA8c2FtbDpBdWRpZW5jZT5odHRwczovL3Zwbi5leGFtcGxlLmNvbS9zYW1sL3NwL21l",
    "dGFkYXRhPC9zYW1sOkF1ZGllbmNlPgogICAgICA8L3NhbWw6QXVkaWVuY2VSZXN0cmljdGlvbj4KICAgIDwvc2FtbDpDb25kaXRp",
    "b25zPgogICAgPHNhbWw6QXV0aG5TdGF0ZW1lbnQgQXV0aG5JbnN0YW50PSIyMDI2LTA4LTAxVDEyOjAwOjAwLjAwMFoiIFNlc3Np",
    "b25JbmRleD0iSURfMmIzZDBlMmYtOGIzMC00YzZhLTlmMjEtMGQ5ZTJjMWE3YjU1OjpjMGZmZWUiPgogICAgICA8c2FtbDpBdXRo",
    "bkNvbnRleHQ+CiAgICAgICAgPHNhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY+dXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOmFj",
    "OmNsYXNzZXM6UGFzc3dvcmRQcm90ZWN0ZWRUcmFuc3BvcnQ8L3NhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY+CiAgICAgIDwvc2Ft",
    "bDpBdXRobkNvbnRleHQ+CiAgICA8L3NhbWw6QXV0aG5TdGF0ZW1lbnQ+CiAgICA8c2FtbDpBdHRyaWJ1dGVTdGF0ZW1lbnQ+CiAg",
    "ICAgIDxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJ1aWQiIE5hbWVGb3JtYXQ9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDphdHRy",
    "bmFtZS1mb3JtYXQ6YmFzaWMiPgogICAgICAgIDxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhzaTp0eXBlPSJ4czpzdHJpbmciPmFsaWNl",
    "PC9zYW1sOkF0dHJpYnV0ZVZhbHVlPgogICAgICA8L3NhbWw6QXR0cmlidXRlPgogICAgICA8c2FtbDpBdHRyaWJ1dGUgRnJpZW5k",
    "bHlOYW1lPSJSb2xlIiBOYW1lPSJSb2xlIiBOYW1lRm9ybWF0PSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YXR0cm5hbWUt",
    "Zm9ybWF0OmJhc2ljIj4KICAgICAgICA8c2FtbDpBdHRyaWJ1dGVWYWx1ZSB4c2k6dHlwZT0ieHM6c3RyaW5nIj52cG4tdXNlcnM8",
    "L3NhbWw6QXR0cmlidXRlVmFsdWU+CiAgICAgICAgPHNhbWw6QXR0cmlidXRlVmFsdWUgeHNpOnR5cGU9InhzOnN0cmluZyI+c3Rh",
    "ZmY8L3NhbWw6QXR0cmlidXRlVmFsdWU+CiAgICAgIDwvc2FtbDpBdHRyaWJ1dGU+CiAgICA8L3NhbWw6QXR0cmlidXRlU3RhdGVt",
    "ZW50PgogIDwvc2FtbDpBc3NlcnRpb24+Cjwvc2FtbHA6UmVzcG9uc2U+Cg==",
);

/// Signature on the response instead, with an `InclusiveNamespaces/@PrefixList`
/// on both the `CanonicalizationMethod` and the reference transform.
pub const XMLSEC1_RESPONSE_SIGNED_B64: &str = concat!(
    "PD94bWwgdmVyc2lvbj0iMS4wIj8+CjxzYW1scDpSZXNwb25zZSB4bWxuczpzYW1scD0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6",
    "Mi4wOnByb3RvY29sIiB4bWxuczpzYW1sPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YXNzZXJ0aW9uIiBEZXN0aW5hdGlv",
    "bj0iaHR0cHM6Ly92cG4uZXhhbXBsZS5jb20vK0NTQ09FKy9zYW1sL3NwL2FjcyIgSUQ9IklEXzlmMGM0ZDExLTc3YWEtNGQwYi04",
    "YTljLTZjZjFiMmE0ZTMxMCIgSXNzdWVJbnN0YW50PSIyMDI2LTA4LTAxVDEyOjAwOjAwLjAwMFoiIFZlcnNpb249IjIuMCI+CiAg",
    "PHNhbWw6SXNzdWVyPmh0dHBzOi8vaWRwLmV4YW1wbGUuY29tL3JlYWxtcy9leGFtcGxlPC9zYW1sOklzc3Vlcj4KICA8ZHNpZzpT",
    "aWduYXR1cmUgeG1sbnM6ZHNpZz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI+CiAgICAgIDxkc2lnOlNpZ25l",
    "ZEluZm8+CiAgICAgICAgPGRzaWc6Q2Fub25pY2FsaXphdGlvbk1ldGhvZCBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIw",
    "MDEvMTAveG1sLWV4Yy1jMTRuIyI+PGVjOkluY2x1c2l2ZU5hbWVzcGFjZXMgeG1sbnM6ZWM9Imh0dHA6Ly93d3cudzMub3JnLzIw",
    "MDEvMTAveG1sLWV4Yy1jMTRuIyIgUHJlZml4TGlzdD0ic2FtbCIvPjwvZHNpZzpDYW5vbmljYWxpemF0aW9uTWV0aG9kPgogICAg",
    "ICAgIDxkc2lnOlNpZ25hdHVyZU1ldGhvZCBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMDQveG1sZHNpZy1tb3Jl",
    "I3JzYS1zaGEyNTYiLz4KICAgICAgICA8ZHNpZzpSZWZlcmVuY2UgVVJJPSIjSURfOWYwYzRkMTEtNzdhYS00ZDBiLThhOWMtNmNm",
    "MWIyYTRlMzEwIj4KICAgICAgICAgIDxkc2lnOlRyYW5zZm9ybXM+CiAgICAgICAgICAgIDxkc2lnOlRyYW5zZm9ybSBBbGdvcml0",
    "aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIi8+CiAgICAgICAgICAgIDxk",
    "c2lnOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMTAveG1sLWV4Yy1jMTRuIyI+PGVjOkluY2x1",
    "c2l2ZU5hbWVzcGFjZXMgeG1sbnM6ZWM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMTAveG1sLWV4Yy1jMTRuIyIgUHJlZml4TGlz",
    "dD0ieHMgeHNpIi8+PC9kc2lnOlRyYW5zZm9ybT4KICAgICAgICAgIDwvZHNpZzpUcmFuc2Zvcm1zPgogICAgICAgICAgPGRzaWc6",
    "RGlnZXN0TWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxlbmMjc2hhMjU2Ii8+CiAgICAgICAg",
    "ICA8ZHNpZzpEaWdlc3RWYWx1ZT5qTG1XUXpSdnpxQzc2cE9vQ1NZS0p0cHRlVnoxcndtd3JzVWc0OU40bDNZPTwvZHNpZzpEaWdl",
    "c3RWYWx1ZT4KICAgICAgICA8L2RzaWc6UmVmZXJlbmNlPgogICAgICA8L2RzaWc6U2lnbmVkSW5mbz4KICAgICAgPGRzaWc6U2ln",
    "bmF0dXJlVmFsdWU+THM2M0ltYUtYYXQxeTBLRlhxenN0bkVJSENlR0VKUVpaNkJqTy9qaHFGMHpTcjRSdTkwVk1GWlQzMEpKWmZ5",
    "awpHVmEyN1VwZEhYZ3lZOWRQbDBSVDBuQXVjdWZGcE82Q1djMDIwUDJpNEhTT2s2UHI3L2FMUWVUUDR2aGxFTWxZClhSRlI1YlNX",
    "YVFmc1NZbThwYWlVaFBDNjh2bUNkNmRoREhKemZxUXVQUjUrdERsWWlReGt6b3F2RVVqbHNDOXcKeUJpMEltc0w4SzkwekVxRmJI",
    "UjVRUVlobVB3a254RC82b0tkYktmcXF3YjFpZzVXM3BHZkNFQUVsQWpvd1JneApsdm5hUVJTUHhMZEx1TFpuQWg4TGdpV2NsdTZx",
    "blpRUi91cGZmVzBVUTkrdDBTZzVaZGRaL2ZwMkNkdHhFUGN6Cm9ZWjZ1YTVtOEVHTDJuekhzOEE0VkE9PTwvZHNpZzpTaWduYXR1",
    "cmVWYWx1ZT4KICAgICAgPGRzaWc6S2V5SW5mbz48ZHNpZzpYNTA5RGF0YT48ZHNpZzpYNTA5Q2VydGlmaWNhdGU+TUlJREJEQ0NB",
    "ZXlnQXdJQkFnSUJBVEFOQmdrcWhraUc5dzBCQVFzRkFEQWFNUmd3RmdZRFZRUUREQTlwWkhBdQpaWGhoYlhCc1pTNWpiMjB3SUJj",
    "Tk1qWXhNREkzTVRBeE9URTVXaGdQTWpFeU5qRXdNRE14TURFNU1UbGFNQm94CkdEQVdCZ05WQkFNTUQybGtjQzVsZUdGdGNHeGxM",
    "bU52YlRDQ0FTSXdEUVlKS29aSWh2Y05BUUVCQlFBRGdnRVAKQURDQ0FRb0NnZ0VCQUtNOFRiT2EvZCtzdy9FNS9EZU0rbVFTMEtK",
    "bFlaZDV2ck1ZYzducDRIUzB4OU03anRUNgpWeVdsMGpFa21XV21ncFdmaDJjalBpS004ZFpnRXYyeG85d0pBbmMydzZyNlcrWXJP",
    "VmpSM3FMb0pWalF5eTlpCnNKMDVmRFBLWmRCaGF1WjVPSGZZbHFxV2FFL0Y3OU9DN1dNYlFMSkpsenZtUWkyRmU3bUd2RUVQYnBh",
    "aVltOWcKTXNHUGE1TU9VRGpGRTR6anovRk9NbURnOVVWMVBDRXVtWVhoZFpmckJTOWYvTTJ4ZFRDekZ3U3pwWnVVM2hQdgpsbTFW",
    "NGNNb3JBTkdoRHZKOHNTNUczUndTaU5VOWVwWlhvaFg0WVl1M1pDRmVOa0lEb2pBNFVVaG8xSGtzWkVoCnRLeWYzZTNvRFZiTytm",
    "UGhYZlVzaFJuZmg2QjRDTUQ5WjhzQ0F3RUFBYU5UTUZFd0hRWURWUjBPQkJZRUZPWkwKd3NLeVVqRHZCWVdMdVJaTXBtY01teEpU",
    "TUI4R0ExVWRJd1FZTUJhQUZPWkx3c0t5VWpEdkJZV0x1UlpNcG1jTQpteEpUTUE4R0ExVWRFd0VCL3dRRk1BTUJBZjh3RFFZSktv",
    "WklodmNOQVFFTEJRQURnZ0VCQUVicWNySUhWd2xvCjhiZUdkcWpxckdQYldLakpqbE1sRUc0bzU4eUcvM2ZWUkFBSlRrSVFTWmx4",
    "RUVZVGZiVitDR29DYVY4cE1OczIKeU9ydnhBdmsxNHBKOXl4TGZHdG1hYmppRmFhNDNqczFURk9BaHhOamovV2l1b3huYWlLRkE1",
    "dmlwZkhuQXpVZgpkeWtlYk9RZWRFNGxMS1lCQU1Oang2cUlYeUJlTXZHZHB3QTdxMEM5N1MvMVJJZ3dlWVlWaVNkaUVaVUhvSTg0",
    "CnIzdktzdGZHdW8wTUNDVWpyMWdaQUVvdFQ3M0w2Y1Rpb3RCZ0oydVAwekZnRk1MQ015Z0JRY1JxYUF1OGUyYUwKSGFwZTU3ZTcz",
    "S1cvUHlSREt2UEtUZDd3anZCaG05NXMwaXNJL1JRREhLOTU2elNMdEVhcVlqY000UE9BajFLZgpQVUZVd3ZIZFZpYz0KPC9kc2ln",
    "Olg1MDlDZXJ0aWZpY2F0ZT48L2RzaWc6WDUwOURhdGE+PC9kc2lnOktleUluZm8+CiAgICA8L2RzaWc6U2lnbmF0dXJlPgogIDxz",
    "YW1scDpTdGF0dXM+CiAgICA8c2FtbHA6U3RhdHVzQ29kZSBWYWx1ZT0idXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOnN0YXR1",
    "czpTdWNjZXNzIi8+CiAgPC9zYW1scDpTdGF0dXM+CiAgPHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnhzPSJodHRwOi8vd3d3LnczLm9y",
    "Zy8yMDAxL1hNTFNjaGVtYSIgeG1sbnM6eHNpPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxL1hNTFNjaGVtYS1pbnN0YW5jZSIgSUQ9",
    "IklEXzJiM2QwZTJmLThiMzAtNGM2YS05ZjIxLTBkOWUyYzFhN2I1NSIgSXNzdWVJbnN0YW50PSIyMDI2LTA4LTAxVDEyOjAwOjAw",
    "LjAwMFoiIFZlcnNpb249IjIuMCI+CiAgICA8c2FtbDpJc3N1ZXI+aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20vcmVhbG1zL2V4YW1w",
    "bGU8L3NhbWw6SXNzdWVyPgogICAgICAgIDxzYW1sOlN1YmplY3Q+CiAgICAgIDxzYW1sOk5hbWVJRCBGb3JtYXQ9InVybjpvYXNp",
    "czpuYW1lczp0YzpTQU1MOjIuMDpuYW1laWQtZm9ybWF0OnBlcnNpc3RlbnQiPmFsaWNlQGV4YW1wbGUuY29tPC9zYW1sOk5hbWVJ",
    "RD4KICAgICAgPHNhbWw6U3ViamVjdENvbmZpcm1hdGlvbiBNZXRob2Q9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpjbTpi",
    "ZWFyZXIiPgogICAgICAgIDxzYW1sOlN1YmplY3RDb25maXJtYXRpb25EYXRhIE5vdE9uT3JBZnRlcj0iMjAyNi0wOC0wMVQxMjow",
    "NTowMC4wMDBaIiBSZWNpcGllbnQ9Imh0dHBzOi8vdnBuLmV4YW1wbGUuY29tLytDU0NPRSsvc2FtbC9zcC9hY3MiLz4KICAgICAg",
    "PC9zYW1sOlN1YmplY3RDb25maXJtYXRpb24+CiAgICA8L3NhbWw6U3ViamVjdD4KICAgIDxzYW1sOkNvbmRpdGlvbnMgTm90QmVm",
    "b3JlPSIyMDI2LTA4LTAxVDExOjU5OjMwLjAwMFoiIE5vdE9uT3JBZnRlcj0iMjAyNi0wOC0wMVQxMjowNTowMC4wMDBaIj4KICAg",
    "ICAgPHNhbWw6QXVkaWVuY2VSZXN0cmljdGlvbj4KICAgICAgICA8c2FtbDpBdWRpZW5jZT5odHRwczovL3Zwbi5leGFtcGxlLmNv",
    "bS9zYW1sL3NwL21ldGFkYXRhPC9zYW1sOkF1ZGllbmNlPgogICAgICA8L3NhbWw6QXVkaWVuY2VSZXN0cmljdGlvbj4KICAgIDwv",
    "c2FtbDpDb25kaXRpb25zPgogICAgPHNhbWw6QXV0aG5TdGF0ZW1lbnQgQXV0aG5JbnN0YW50PSIyMDI2LTA4LTAxVDEyOjAwOjAw",
    "LjAwMFoiIFNlc3Npb25JbmRleD0iSURfMmIzZDBlMmYtOGIzMC00YzZhLTlmMjEtMGQ5ZTJjMWE3YjU1OjpjMGZmZWUiPgogICAg",
    "ICA8c2FtbDpBdXRobkNvbnRleHQ+CiAgICAgICAgPHNhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY+dXJuOm9hc2lzOm5hbWVzOnRj",
    "OlNBTUw6Mi4wOmFjOmNsYXNzZXM6UGFzc3dvcmRQcm90ZWN0ZWRUcmFuc3BvcnQ8L3NhbWw6QXV0aG5Db250ZXh0Q2xhc3NSZWY+",
    "CiAgICAgIDwvc2FtbDpBdXRobkNvbnRleHQ+CiAgICA8L3NhbWw6QXV0aG5TdGF0ZW1lbnQ+CiAgICA8c2FtbDpBdHRyaWJ1dGVT",
    "dGF0ZW1lbnQ+CiAgICAgIDxzYW1sOkF0dHJpYnV0ZSBOYW1lPSJ1aWQiIE5hbWVGb3JtYXQ9InVybjpvYXNpczpuYW1lczp0YzpT",
    "QU1MOjIuMDphdHRybmFtZS1mb3JtYXQ6YmFzaWMiPgogICAgICAgIDxzYW1sOkF0dHJpYnV0ZVZhbHVlIHhzaTp0eXBlPSJ4czpz",
    "dHJpbmciPmFsaWNlPC9zYW1sOkF0dHJpYnV0ZVZhbHVlPgogICAgICA8L3NhbWw6QXR0cmlidXRlPgogICAgICA8c2FtbDpBdHRy",
    "aWJ1dGUgRnJpZW5kbHlOYW1lPSJSb2xlIiBOYW1lPSJSb2xlIiBOYW1lRm9ybWF0PSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoy",
    "LjA6YXR0cm5hbWUtZm9ybWF0OmJhc2ljIj4KICAgICAgICA8c2FtbDpBdHRyaWJ1dGVWYWx1ZSB4c2k6dHlwZT0ieHM6c3RyaW5n",
    "Ij52cG4tdXNlcnM8L3NhbWw6QXR0cmlidXRlVmFsdWU+CiAgICAgICAgPHNhbWw6QXR0cmlidXRlVmFsdWUgeHNpOnR5cGU9Inhz",
    "OnN0cmluZyI+c3RhZmY8L3NhbWw6QXR0cmlidXRlVmFsdWU+CiAgICAgIDwvc2FtbDpBdHRyaWJ1dGU+CiAgICA8L3NhbWw6QXR0",
    "cmlidXRlU3RhdGVtZW50PgogIDwvc2FtbDpBc3NlcnRpb24+Cjwvc2FtbHA6UmVzcG9uc2U+Cg==",
);

/// The certificate `xmlsec1` signed both of those with.
pub const XMLSEC1_IDP_CERT_PEM: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MIIDBDCCAeygAwIBAgIBATANBgkqhkiG9w0BAQsFADAaMRgwFgYDVQQDDA9pZHAu\n",
    "ZXhhbXBsZS5jb20wIBcNMjYxMDI3MTAxOTE5WhgPMjEyNjEwMDMxMDE5MTlaMBox\n",
    "GDAWBgNVBAMMD2lkcC5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEP\n",
    "ADCCAQoCggEBAKM8TbOa/d+sw/E5/DeM+mQS0KJlYZd5vrMYc7np4HS0x9M7jtT6\n",
    "VyWl0jEkmWWmgpWfh2cjPiKM8dZgEv2xo9wJAnc2w6r6W+YrOVjR3qLoJVjQyy9i\n",
    "sJ05fDPKZdBhauZ5OHfYlqqWaE/F79OC7WMbQLJJlzvmQi2Fe7mGvEEPbpaiYm9g\n",
    "MsGPa5MOUDjFE4zjz/FOMmDg9UV1PCEumYXhdZfrBS9f/M2xdTCzFwSzpZuU3hPv\n",
    "lm1V4cMorANGhDvJ8sS5G3RwSiNU9epZXohX4YYu3ZCFeNkIDojA4UUho1HksZEh\n",
    "tKyf3e3oDVbO+fPhXfUshRnfh6B4CMD9Z8sCAwEAAaNTMFEwHQYDVR0OBBYEFOZL\n",
    "wsKyUjDvBYWLuRZMpmcMmxJTMB8GA1UdIwQYMBaAFOZLwsKyUjDvBYWLuRZMpmcM\n",
    "mxJTMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAEbqcrIHVwlo\n",
    "8beGdqjqrGPbWKjJjlMlEG4o58yG/3fVRAAJTkIQSZlxEEYTfbV+CGoCaV8pMNs2\n",
    "yOrvxAvk14pJ9yxLfGtmabjiFaa43js1TFOAhxNjj/WiuoxnaiKFA5vipfHnAzUf\n",
    "dykebOQedE4lLKYBAMNjx6qIXyBeMvGdpwA7q0C97S/1RIgweYYViSdiEZUHoI84\n",
    "r3vKstfGuo0MCCUjr1gZAEotT73L6cTiotBgJ2uP0zFgFMLCMygBQcRqaAu8e2aL\n",
    "Hape57e73KW/PyRDKvPKTd7wjvBhm95s0isI/RQDHK956zSLtEaqYjcM4POAj1Kf\n",
    "PUFUwvHdVic=\n",
    "-----END CERTIFICATE-----\n",
);

/// A validator trusting the key those two responses are signed with.
pub fn xmlsec1_validator(config: Config) -> Validator {
    let cert = X509::from_pem(XMLSEC1_IDP_CERT_PEM.as_bytes()).expect("cert");
    let key = PKey::public_key_from_pem(
        &cert
            .public_key()
            .expect("pubkey")
            .public_key_to_pem()
            .expect("pubkey pem"),
    )
    .expect("public key");
    Validator::with_keys(config, vec![key]).expect("validator")
}

/// The instant both frozen fixtures are valid at: 2026-08-01T12:00:00Z.
pub const XMLSEC1_PINNED_NOW: i64 = 1_785_585_600;

// ------------------------------------------------------------------ harness

pub fn ts(t: i64) -> String {
    ocserv_samld::time::format_xsd_datetime(t)
}

pub fn b64(xml: &str) -> String {
    STANDARD.encode(xml.as_bytes())
}

pub fn b64_bytes(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// The XML behind a base64 fixture, so a test can tamper with it.
pub fn unb64(encoded: &str) -> String {
    String::from_utf8(STANDARD.decode(encoded).expect("base64")).expect("utf-8")
}

pub fn config_toml(extra: &str) -> Config {
    toml::from_str(&format!(
        "sp_entity_id = \"{SP_ENTITY_ID}\"\nacs_url = \"{ACS_URL}\"\n{extra}\n"
    ))
    .expect("test config")
}

/// A validator trusting the good IdP only.
pub fn validator() -> Validator {
    validator_with(config_toml(""))
}

pub fn validator_with(config: Config) -> Validator {
    Validator::with_keys(config, vec![Idp::good().public_key()]).expect("validator")
}
