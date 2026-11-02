//! The `LogoutRequest` of an SP-initiated sign-out, for the HTTP-Redirect
//! binding.
//!
//! At login, `validate` hands ocserv a logout hint: what a `LogoutRequest`
//! names -- the assertion's NameID with its format and qualifiers, and the
//! session index. ocserv keeps it in the browser and hands it back to `logout`
//! when the user signs out. It is not trusted on the way back -- it comes from
//! a browser through the internet-facing worker -- so it is parsed strictly;
//! the request built from it is one anybody holding the hint could send to the
//! IdP themselves. Like the `AuthnRequest`, the request is unsigned, so the IdP
//! must accept unsigned requests from us, and an IdP that ends a session by
//! its SessionIndex alone makes the hint a capability to sign that user out:
//! the caller keeps it where only the user's browser has it.

use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::Compression;

use crate::authn::{new_request_id, percent_encode, xml_escape, MAX_LOGIN_URL_LEN};
use crate::config::Config;
use crate::saml::VerifiedAssertion;
use crate::time::format_xsd_datetime;

/// Each part, before encoding. A value longer than this is not one the IdP
/// would be asked about: no hint is given.
const MAX_PART_LEN: usize = 192;

const PARTS: usize = 5;

/// The longest hint: five parts of `MAX_PART_LEN` bytes, base64url, and four
/// separators. ocserv's `SSO_LOGOUT_HINT_MAX` is this.
pub const MAX_HINT_LEN: usize = PARTS * (MAX_PART_LEN.div_ceil(3) * 4) + PARTS - 1;

/// Room the startup check leaves under ocserv's limit: the request ID and the
/// instant are random and vary what deflate makes of the rest.
const URL_MARGIN: usize = 128;

const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutError {
    /// The hint is not one `validate` could have given.
    BadHint,
    /// `idp_slo_url` is not configured.
    NotConfigured,
    /// The configuration yields a URL longer than ocserv takes.
    UrlTooLong,
    Internal,
}

impl LogoutError {
    pub fn token(self) -> &'static str {
        match self {
            Self::BadHint => "bad_hint",
            Self::NotConfigured => "not_configured",
            Self::UrlTooLong => "url_too_long",
            Self::Internal => "internal",
        }
    }
}

/// What a `LogoutRequest` names. Empty optional parts are absent ones.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Session {
    name_id: String,
    format: String,
    name_qualifier: String,
    sp_name_qualifier: String,
    session_index: String,
}

impl Session {
    fn parts(&self) -> [&str; PARTS] {
        [
            &self.name_id,
            &self.format,
            &self.name_qualifier,
            &self.sp_name_qualifier,
            &self.session_index,
        ]
    }

    /// The NameID and the session index are required, the rest optional; no
    /// part may hold a control character, which XML could not carry.
    fn ok(&self) -> bool {
        let part_ok = |part: &str, required: bool| {
            (!required || !part.is_empty())
                && part.len() <= MAX_PART_LEN
                && !part
                    .chars()
                    .any(|c| c.is_control() || c == '\u{fffe}' || c == '\u{ffff}')
        };
        part_ok(&self.name_id, true)
            && part_ok(&self.format, false)
            && part_ok(&self.name_qualifier, false)
            && part_ok(&self.sp_name_qualifier, false)
            && part_ok(&self.session_index, true)
    }
}

fn b64url_encode(raw: &[u8]) -> String {
    crate::b64::encode(raw)
        .chars()
        .filter(|&c| c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect()
}

fn b64url_decode(text: &str) -> Option<String> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let mut standard: String = text
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while standard.len() % 4 != 0 {
        standard.push('=');
    }
    String::from_utf8(crate::b64::decode(&standard).ok()?).ok()
}

fn encode_hint(session: &Session) -> String {
    session
        .parts()
        .map(|p| b64url_encode(p.as_bytes()))
        .join(".")
}

/// The hint for the session `assertion` opened, when the configuration signs
/// out at the IdP and the assertion names one.
pub fn hint(config: &Config, assertion: &VerifiedAssertion) -> Option<String> {
    config.idp_slo_url.as_ref()?;
    let session = Session {
        name_id: assertion.name_id()?.to_owned(),
        format: assertion.name_id_format().unwrap_or("").to_owned(),
        name_qualifier: assertion.name_qualifier().unwrap_or("").to_owned(),
        sp_name_qualifier: assertion.sp_name_qualifier().unwrap_or("").to_owned(),
        session_index: assertion.session_index()?.to_owned(),
    };
    session.ok().then(|| encode_hint(&session))
}

fn parse_hint(hint: &str) -> Option<Session> {
    if hint.len() > MAX_HINT_LEN {
        return None;
    }
    let parts: Vec<&str> = hint.split('.').collect();
    let [name_id, format, name_qualifier, sp_name_qualifier, session_index] = parts.as_slice()
    else {
        return None;
    };
    let session = Session {
        name_id: b64url_decode(name_id)?,
        format: b64url_decode(format)?,
        name_qualifier: b64url_decode(name_qualifier)?,
        sp_name_qualifier: b64url_decode(sp_name_qualifier)?,
        session_index: b64url_decode(session_index)?,
    };
    session.ok().then_some(session)
}

/// The longest hint `hint` gives, of bytes deflate cannot shrink, so that
/// the startup check measures the worst case and not the easiest.
fn longest_hint() -> String {
    let mut x: u32 = 0x9e37_79b9;
    let mut part = || -> String {
        (0..MAX_PART_LEN)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                char::from(b'!' + (x % 94) as u8)
            })
            .collect()
    };
    encode_hint(&Session {
        name_id: part(),
        format: part(),
        name_qualifier: part(),
        sp_name_qualifier: part(),
        session_index: part(),
    })
}

/// Whether the configuration can build the sign-out of the longest hint,
/// with room to spare, within the URL ocserv takes.
pub fn check_config(config: &Config) -> Result<(), LogoutError> {
    let url = logout_at(config, &longest_hint(), 0)?;
    if url.len() + URL_MARGIN > MAX_LOGIN_URL_LEN {
        return Err(LogoutError::UrlTooLong);
    }
    Ok(())
}

fn request_xml(
    config: &Config,
    destination: &str,
    session: &Session,
    id: &str,
    now: i64,
) -> String {
    let attribute = |name: &str, value: &str| {
        if value.is_empty() {
            String::new()
        } else {
            format!(r#" {name}="{}""#, xml_escape(value))
        }
    };
    format!(
        concat!(
            r#"<samlp:LogoutRequest xmlns:samlp="{samlp}" xmlns:saml="{saml}""#,
            r#" ID="{id}" Version="2.0" IssueInstant="{instant}" Destination="{destination}">"#,
            r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
            r#"<saml:NameID{format}{nq}{spnq}>{name_id}</saml:NameID>"#,
            r#"<samlp:SessionIndex>{session_index}</samlp:SessionIndex>"#,
            r#"</samlp:LogoutRequest>"#,
        ),
        samlp = NS_SAMLP,
        saml = NS_SAML,
        id = id,
        instant = format_xsd_datetime(now),
        destination = xml_escape(destination),
        issuer = xml_escape(&config.sp_entity_id),
        format = attribute("Format", &session.format),
        nq = attribute("NameQualifier", &session.name_qualifier),
        spnq = attribute("SPNameQualifier", &session.sp_name_qualifier),
        name_id = xml_escape(&session.name_id),
        session_index = xml_escape(&session.session_index),
    )
}

/// The URL that signs the session named by `hint` out at the IdP.
pub fn logout_at(config: &Config, hint: &str, now: i64) -> Result<String, LogoutError> {
    let destination = config
        .idp_slo_url
        .as_deref()
        .ok_or(LogoutError::NotConfigured)?;
    let session = parse_hint(hint).ok_or(LogoutError::BadHint)?;
    let id = new_request_id().map_err(|_| LogoutError::Internal)?;
    let xml = request_xml(config, destination, &session, &id, now);

    // The binding's DEFLATE is the raw stream, without the zlib wrapper.
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|_| LogoutError::Internal)?;
    let deflated = encoder.finish().map_err(|_| LogoutError::Internal)?;

    let separator = if destination.contains('?') { '&' } else { '?' };
    let url = format!(
        "{destination}{separator}SAMLRequest={}",
        percent_encode(&crate::b64::encode(&deflated)),
    );
    if url.len() > MAX_LOGIN_URL_LEN {
        return Err(LogoutError::UrlTooLong);
    }
    Ok(url)
}

pub fn logout(config: &Config, hint: &str) -> Result<String, LogoutError> {
    logout_at(config, hint, crate::time::now_unix())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    fn config(slo: Option<&str>) -> Config {
        let mut text = String::from(concat!(
            "sp_entity_id = \"https://vpn.example.com/saml/sp/metadata\"\n",
            "acs_url = \"https://vpn.example.com/+CSCOE+/saml/sp/acs\"\n",
            "idp_cert = \"/nonexistent\"\n",
        ));
        if let Some(url) = slo {
            text.push_str(&format!("idp_slo_url = \"{url}\"\n"));
        }
        toml::from_str(&text).unwrap()
    }

    fn session(name_id: &str, format: &str, session_index: &str) -> Session {
        Session {
            name_id: name_id.to_owned(),
            format: format.to_owned(),
            name_qualifier: String::new(),
            sp_name_qualifier: String::new(),
            session_index: session_index.to_owned(),
        }
    }

    fn hint_of(name_id: &str, format: &str, session_index: &str) -> String {
        encode_hint(&session(name_id, format, session_index))
    }

    fn inflate(url: &str) -> String {
        let encoded = url.split_once("SAMLRequest=").unwrap().1;
        let mut decoded = Vec::new();
        let bytes = encoded.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                decoded.push(u8::from_str_radix(&encoded[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                decoded.push(bytes[i]);
                i += 1;
            }
        }
        let deflated = crate::b64::decode(std::str::from_utf8(&decoded).unwrap()).unwrap();
        let mut xml = String::new();
        DeflateDecoder::new(deflated.as_slice())
            .read_to_string(&mut xml)
            .unwrap();
        xml
    }

    const FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

    #[test]
    fn the_request_names_us_and_the_session() {
        let cfg = config(Some("https://idp.example.com/realms/x/protocol/saml"));
        let url = logout_at(&cfg, &hint_of("alice", FORMAT, "a1b2-c3"), 1_785_501_296).unwrap();
        assert!(url.starts_with("https://idp.example.com/realms/x/protocol/saml?SAMLRequest="));
        let xml = inflate(&url);
        assert!(xml.starts_with("<samlp:LogoutRequest "));
        assert!(xml.contains(r#"IssueInstant="2026-07-31T12:34:56Z""#));
        assert!(xml.contains(r#"Destination="https://idp.example.com/realms/x/protocol/saml""#));
        assert!(xml.contains("<saml:Issuer>https://vpn.example.com/saml/sp/metadata</saml:Issuer>"));
        assert!(xml.contains(&format!(
            r#"<saml:NameID Format="{FORMAT}">alice</saml:NameID>"#
        )));
        assert!(xml.contains("<samlp:SessionIndex>a1b2-c3</samlp:SessionIndex>"));
    }

    #[test]
    fn the_name_id_keeps_its_qualifiers_and_may_be_unicode() {
        let cfg = config(Some("https://idp.example.com/slo"));
        let hint = encode_hint(&Session {
            name_id: "ćirić".to_owned(),
            format: String::new(),
            name_qualifier: "https://idp.example.com".to_owned(),
            sp_name_qualifier: "https://vpn.example.com/sp".to_owned(),
            session_index: "s".to_owned(),
        });
        let xml = inflate(&logout_at(&cfg, &hint, 0).unwrap());
        assert!(xml.contains(concat!(
            r#"<saml:NameID NameQualifier="https://idp.example.com""#,
            r#" SPNameQualifier="https://vpn.example.com/sp">ćirić</saml:NameID>"#
        )));
    }

    #[test]
    fn what_the_hint_holds_cannot_break_out_of_the_request() {
        let cfg = config(Some("https://idp.example.com/slo"));
        let xml =
            inflate(&logout_at(&cfg, &hint_of(r#"a"><x/>"#, r#"f"><y/>"#, "s<z/>"), 0).unwrap());
        assert!(!xml.contains("<x/>") && !xml.contains("<y/>") && !xml.contains("<z/>"));
        assert!(xml.contains("a&quot;&gt;&lt;x/&gt;"));
    }

    #[test]
    fn hints_validate_could_not_have_given_are_refused() {
        let cfg = config(Some("https://idp.example.com/slo"));
        let long = "x".repeat(MAX_PART_LEN + 1);
        for bad in [
            String::new(),
            "a.b.c.d".to_owned(),
            "a.b.c.d.e.f".to_owned(),
            "YWxpY2U.Zg...cw=".to_owned(),
            "YWxp+2U.Zg...cw".to_owned(),
            hint_of("", FORMAT, "s"),
            hint_of("alice", FORMAT, ""),
            hint_of("al\nice", FORMAT, "s"),
            hint_of("alice", FORMAT, "s\u{7f}"),
            hint_of("al\u{fffe}ice", FORMAT, "s"),
            hint_of("alice", FORMAT, "s\u{ffff}"),
            hint_of(&long, FORMAT, "s"),
            "x".repeat(MAX_HINT_LEN + 1),
        ] {
            assert_eq!(
                logout_at(&cfg, &bad, 0),
                Err(LogoutError::BadHint),
                "{bad:?}"
            );
        }
        let not_utf8 = format!("{}.Zg...cw", b64url_encode(&[0xff, 0xfe]));
        assert_eq!(logout_at(&cfg, &not_utf8, 0), Err(LogoutError::BadHint));
    }

    #[test]
    fn the_longest_hint_is_ocservs_limit_and_round_trips() {
        let cfg = config(Some("https://idp.example.com/slo"));
        let longest = longest_hint();
        assert_eq!(longest.len(), MAX_HINT_LEN);
        // src/vpn.h's SSO_LOGOUT_HINT_MAX in ocserv; change both together
        assert_eq!(MAX_HINT_LEN, 1284);
        assert!(parse_hint(&longest).is_some());
        assert!(check_config(&cfg).is_ok());
    }

    #[test]
    fn without_an_slo_url_there_is_no_sign_out() {
        assert_eq!(
            logout_at(&config(None), &hint_of("alice", FORMAT, "s"), 0),
            Err(LogoutError::NotConfigured)
        );
    }

    #[test]
    fn every_request_has_a_fresh_id() {
        let cfg = config(Some("https://idp.example.com/slo"));
        let hint = hint_of("alice", FORMAT, "s");
        let id = |xml: String| xml.split(r#" ID=""#).nth(1).unwrap()[..41].to_owned();
        let a = id(inflate(&logout_at(&cfg, &hint, 0).unwrap()));
        let b = id(inflate(&logout_at(&cfg, &hint, 0).unwrap()));
        assert_ne!(a, b);
        assert!(crate::authn::request_id_ok(&a));
    }
}
