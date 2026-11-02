//! The `AuthnRequest` of an SP-initiated login, for the HTTP-Redirect binding.
//!
//! The request is unsigned: the binding allows it, the IdP learns nothing from
//! it that it would act on without a login, and what the login produces -- the
//! assertion -- is what is verified. Its ID is what binds that assertion to
//! this login: `validate` is told the ID and refuses a response to any other.

use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::Compression;
use openssl::rand::rand_bytes;

use crate::config::Config;
use crate::time::format_xsd_datetime;

/// SAML bindings §3.4.3: a RelayState MUST NOT exceed 80 bytes.
pub const MAX_RELAY_STATE_LEN: usize = 80;

/// The longest login URL ocserv takes: its buffer is 4096 bytes with the NUL.
pub const MAX_LOGIN_URL_LEN: usize = 4095;

const REQUEST_ID_HEX_LEN: usize = 40;

const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    /// The caller's RelayState is empty, too long or outside the alphabet.
    BadRelayState,
    /// `idp_sso_url` is not configured, so there is nowhere to send the user.
    NotConfigured,
    /// The configuration yields a login URL longer than ocserv takes.
    UrlTooLong,
    Internal,
}

impl StartError {
    pub fn token(self) -> &'static str {
        match self {
            Self::BadRelayState => "bad_relay_state",
            Self::NotConfigured => "not_configured",
            Self::UrlTooLong => "url_too_long",
            Self::Internal => "internal",
        }
    }
}

/// The URL the browser is sent to, and the ID of the request it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    pub url: String,
    pub request_id: String,
}

/// ocserv passes its own state, hex, as the RelayState. The alphabet is held to
/// what needs no escaping anywhere it travels, so nothing it carries can change
/// the meaning of the URL it is spliced into.
fn relay_state_ok(relay_state: &str) -> bool {
    !relay_state.is_empty()
        && relay_state.len() <= MAX_RELAY_STATE_LEN
        && relay_state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `id` has the shape of the IDs [`start`] issues, so that a caller
/// cannot bind a response to an empty or otherwise degenerate request ID.
pub fn request_id_ok(id: &str) -> bool {
    id.len() == 1 + REQUEST_ID_HEX_LEN
        && id.starts_with('_')
        && id[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `_` and 40 hex digits: an NCName, as the ID attribute requires, with 160
/// random bits so it cannot be guessed before the IdP answers it.
pub(crate) fn new_request_id() -> Result<String, StartError> {
    let mut raw = [0u8; REQUEST_ID_HEX_LEN / 2];
    rand_bytes(&mut raw).map_err(|_| StartError::Internal)?;
    let mut id = String::with_capacity(1 + raw.len() * 2);
    id.push('_');
    for b in raw {
        id.push_str(&format!("{b:02x}"));
    }
    Ok(id)
}

pub(crate) fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// RFC 3986 unreserved characters pass, everything else is percent-encoded.
pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn request_xml(config: &Config, destination: &str, request_id: &str, now: i64) -> String {
    format!(
        concat!(
            r#"<samlp:AuthnRequest xmlns:samlp="{samlp}" xmlns:saml="{saml}""#,
            r#" ID="{id}" Version="2.0" IssueInstant="{instant}""#,
            r#" Destination="{destination}" AssertionConsumerServiceURL="{acs}""#,
            r#" ProtocolBinding="{binding}"{force}>"#,
            r#"<saml:Issuer>{issuer}</saml:Issuer>"#,
            r#"</samlp:AuthnRequest>"#,
        ),
        samlp = NS_SAMLP,
        saml = NS_SAML,
        id = request_id,
        instant = format_xsd_datetime(now),
        destination = xml_escape(destination),
        acs = xml_escape(&config.acs_url),
        binding = BINDING_POST,
        force = if config.force_authn {
            r#" ForceAuthn="true""#
        } else {
            ""
        },
        issuer = xml_escape(&config.sp_entity_id),
    )
}

/// Build the redirect for a login whose state is `relay_state`.
pub fn start_at(config: &Config, relay_state: &str, now: i64) -> Result<Start, StartError> {
    let destination = config.idp_sso_url.as_deref().ok_or(StartError::NotConfigured)?;
    if !relay_state_ok(relay_state) {
        return Err(StartError::BadRelayState);
    }

    let request_id = new_request_id()?;
    let xml = request_xml(config, destination, &request_id, now);

    // The binding's DEFLATE is the raw stream, without the zlib wrapper.
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes()).map_err(|_| StartError::Internal)?;
    let deflated = encoder.finish().map_err(|_| StartError::Internal)?;

    let separator = if destination.contains('?') { '&' } else { '?' };
    let url = format!(
        "{destination}{separator}SAMLRequest={}&RelayState={}",
        percent_encode(&crate::b64::encode(&deflated)),
        percent_encode(relay_state),
    );
    if url.len() > MAX_LOGIN_URL_LEN {
        return Err(StartError::UrlTooLong);
    }
    Ok(Start { url, request_id })
}

pub fn start(config: &Config, relay_state: &str) -> Result<Start, StartError> {
    start_at(config, relay_state, crate::time::now_unix())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    fn config(sso: Option<&str>) -> Config {
        let mut text = String::from(concat!(
            "sp_entity_id = \"https://vpn.example.com/saml/sp/metadata\"\n",
            "acs_url = \"https://vpn.example.com/+CSCOE+/saml/sp/acs\"\n",
            "idp_cert = \"/nonexistent\"\n",
        ));
        if let Some(url) = sso {
            text.push_str(&format!("idp_sso_url = \"{url}\"\n"));
        }
        toml::from_str(&text).unwrap()
    }

    fn query_param<'a>(url: &'a str, name: &str) -> &'a str {
        let query = url.split_once('?').unwrap().1;
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
            .unwrap()
    }

    fn percent_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn inflate(url: &str) -> String {
        let deflated =
            crate::b64::decode(&percent_decode(query_param(url, "SAMLRequest"))).unwrap();
        let mut xml = String::new();
        DeflateDecoder::new(deflated.as_slice())
            .read_to_string(&mut xml)
            .unwrap();
        xml
    }

    #[test]
    fn the_request_names_us_and_carries_its_id() {
        let cfg = config(Some("https://idp.example.com/realms/x/protocol/saml"));
        let start = start_at(&cfg, "00abcdef", 1_785_501_296).unwrap();
        assert!(start.url.starts_with("https://idp.example.com/realms/x/protocol/saml?SAMLRequest="));
        assert_eq!(query_param(&start.url, "RelayState"), "00abcdef");

        let xml = inflate(&start.url);
        assert!(xml.contains(&format!(r#" ID="{}""#, start.request_id)));
        assert!(xml.contains(r#"IssueInstant="2026-07-31T12:34:56Z""#));
        assert!(xml.contains(r#"Destination="https://idp.example.com/realms/x/protocol/saml""#));
        assert!(xml.contains(r#"AssertionConsumerServiceURL="https://vpn.example.com/+CSCOE+/saml/sp/acs""#));
        assert!(xml.contains("<saml:Issuer>https://vpn.example.com/saml/sp/metadata</saml:Issuer>"));
    }

    #[test]
    fn every_request_has_a_fresh_ncname_id() {
        let cfg = config(Some("https://idp.example.com/sso"));
        let a = start_at(&cfg, "s", 0).unwrap().request_id;
        let b = start_at(&cfg, "s", 0).unwrap().request_id;
        assert_ne!(a, b);
        for id in [a, b] {
            assert_eq!(id.len(), 41);
            assert!(id.starts_with('_'));
            assert!(id[1..].bytes().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn a_url_with_a_query_gets_the_request_appended() {
        let cfg = config(Some("https://idp.example.com/sso?tenant=a"));
        let start = start_at(&cfg, "s", 0).unwrap();
        assert!(start.url.starts_with("https://idp.example.com/sso?tenant=a&SAMLRequest="));
    }

    #[test]
    fn the_relay_state_is_held_to_the_binding_and_the_alphabet() {
        let cfg = config(Some("https://idp.example.com/sso"));
        assert!(start_at(&cfg, &"a".repeat(MAX_RELAY_STATE_LEN), 0).is_ok());
        for bad in [
            String::new(),
            "a".repeat(MAX_RELAY_STATE_LEN + 1),
            "a&SAMLRequest=x".to_owned(),
            "a b".to_owned(),
            "a%20".to_owned(),
            "é".to_owned(),
        ] {
            assert_eq!(start_at(&cfg, &bad, 0), Err(StartError::BadRelayState), "{bad:?}");
        }
    }

    #[test]
    fn request_ids_are_checked_for_the_shape_start_issues() {
        let cfg = config(Some("https://idp.example.com/sso"));
        assert!(request_id_ok(&start_at(&cfg, "s", 0).unwrap().request_id));
        for bad in [
            "",
            "_",
            "0123456789abcdef0123456789abcdef012345678",
            "_0123456789ABCDEF0123456789abcdef01234567",
            "_0123456789abcdef0123456789abcdef0123456",
            "_0123456789abcdef0123456789abcdef012345678",
        ] {
            assert!(!request_id_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_login_url_longer_than_ocserv_takes_is_refused() {
        let mut cfg = config(Some("https://idp.example.com/sso"));
        // Incompressible, so deflate cannot hide the length.
        let mut x: u32 = 0x9e37_79b9;
        let noise: String = (0..8000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                char::from(b'a' + (x % 26) as u8)
            })
            .collect();
        cfg.acs_url = format!("https://vpn.example.com/{noise}");
        assert_eq!(start_at(&cfg, "s", 0), Err(StartError::UrlTooLong));
    }

    #[test]
    fn force_authn_asks_the_idp_to_authenticate_again() {
        let mut cfg = config(Some("https://idp.example.com/sso"));
        assert!(!inflate(&start_at(&cfg, "s", 0).unwrap().url).contains("ForceAuthn"));
        cfg.force_authn = true;
        assert!(inflate(&start_at(&cfg, "s", 0).unwrap().url).contains(r#" ForceAuthn="true""#));
    }

    #[test]
    fn without_an_sso_url_there_is_no_start() {
        assert_eq!(start_at(&config(None), "s", 0), Err(StartError::NotConfigured));
    }

    #[test]
    fn configured_values_cannot_break_out_of_the_request() {
        let mut cfg = config(Some("https://idp.example.com/sso"));
        cfg.sp_entity_id = r#"x"><evil/>"#.to_owned();
        let xml = inflate(&start_at(&cfg, "s", 0).unwrap().url);
        assert!(!xml.contains("<evil/>"));
        assert!(xml.contains("x&quot;&gt;&lt;evil/&gt;"));
    }
}
