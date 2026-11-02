//! The JSON request and reply of PROTOCOL.md.

use serde::{Deserialize, Serialize};

use crate::error::Reject;

pub const PROTOCOL_VERSION: u32 = 1;
pub const OP_VALIDATE: &str = "validate";
pub const OP_SEAL_TOKEN: &str = "seal_sso_token";
pub const OP_START: &str = "start";
pub const OP_LOGOUT: &str = "logout";

/// One wire type for both operations: `op` selects which fields carry meaning,
/// and `deny_unknown_fields` still rejects anything outside the union. Keeping
/// it single means the shim builds one request shape and the framing, caps and
/// timeouts stay exactly as PROTOCOL.md already specifies them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub op: String,
    /// `validate` only.
    #[serde(default)]
    pub saml_response: Option<String>,
    /// `validate` only: the ID `start` returned, when the response answers an
    /// `AuthnRequest`. Absent for an unsolicited response.
    #[serde(default)]
    pub in_response_to: Option<String>,
    /// `start` only: the caller's state, echoed back by the IdP on the ACS post.
    #[serde(default)]
    pub relay_state: Option<String>,
    /// `seal_sso_token` only: the token to seal, and the client's P-256 public
    /// key (base64 SPKI DER) as sent in its X-AnyConnect-STRAP-DH-Pubkey header.
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub client_key: Option<String>,
    /// `logout` only: the hint `validate` returned for the session.
    #[serde(default)]
    pub logout_hint: Option<String>,
    /// Advisory only: logging and rate limiting. It MUST NOT reach the
    /// validator, and it does not — nothing below `server.rs` can see it.
    #[serde(default)]
    pub client_ip: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Reply {
    pub v: u32,
    pub ok: bool,
    pub username: Option<String>,
    /// Entitlement group, when the assertion carried one the gateway allows.
    /// ocserv exposes this to its connect-script as GROUPNAME, which is how the
    /// VPN decides whether the authenticated user is actually entitled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// What `logout` needs to sign the session out at the IdP; only when the
    /// configuration does that and the assertion names a session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logout_hint: Option<String>,
    pub error: Option<&'static str>,
}

impl Reply {
    pub fn ok(username: String, group: Option<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: true,
            username: Some(username),
            group,
            logout_hint: None,
            error: None,
        }
    }

    pub fn failed(reason: Reject) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: false,
            username: None,
            group: None,
            logout_hint: None,
            error: Some(reason.token()),
        }
    }

    pub fn from_verdict(verdict: Result<crate::validate::Login, Reject>) -> Self {
        match verdict {
            Ok(login) => Self {
                logout_hint: login.logout_hint,
                ..Self::ok(login.username, login.group)
            },
            Err(reason) => Self::failed(reason),
        }
    }
}

/// The `seal_sso_token` reply. A separate shape rather than more optional keys
/// on `Reply`: the shim recognises each one strictly, and a reply that could be
/// read as either operation's is exactly what strictness is meant to prevent.
#[derive(Debug, Serialize)]
pub struct SealReply {
    pub v: u32,
    pub ok: bool,
    /// base64 of the sealed blob, ready to splice into the /api/sso/ URL.
    pub blob: Option<String>,
    pub error: Option<&'static str>,
}

impl SealReply {
    pub fn ok(blob: String) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: true,
            blob: Some(blob),
            error: None,
        }
    }

    pub fn failed(reason: &'static str) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: false,
            blob: None,
            error: Some(reason),
        }
    }
}

impl Request {
    /// Whether exactly the fields of this request's operation are present. A
    /// field of another operation is refused rather than ignored, so a caller
    /// that confuses two operations is told so instead of being half-served.
    pub fn fields_match_op(&self) -> bool {
        let has = |f: &Option<String>| f.is_some();
        match self.op.as_str() {
            OP_VALIDATE => {
                has(&self.saml_response)
                    && !has(&self.token)
                    && !has(&self.client_key)
                    && !has(&self.relay_state)
                    && !has(&self.logout_hint)
            }
            OP_SEAL_TOKEN => {
                has(&self.token)
                    && has(&self.client_key)
                    && !has(&self.saml_response)
                    && !has(&self.in_response_to)
                    && !has(&self.relay_state)
                    && !has(&self.logout_hint)
            }
            OP_START => {
                has(&self.relay_state)
                    && !has(&self.saml_response)
                    && !has(&self.in_response_to)
                    && !has(&self.token)
                    && !has(&self.client_key)
                    && !has(&self.logout_hint)
            }
            OP_LOGOUT => {
                has(&self.logout_hint)
                    && !has(&self.saml_response)
                    && !has(&self.in_response_to)
                    && !has(&self.relay_state)
                    && !has(&self.token)
                    && !has(&self.client_key)
            }
            _ => false,
        }
    }
}

/// The `start` reply: where to send the browser, and the request ID that the
/// eventual `validate` must name.
#[derive(Debug, Serialize)]
pub struct StartReply {
    pub v: u32,
    pub ok: bool,
    pub url: Option<String>,
    pub request_id: Option<String>,
    pub error: Option<&'static str>,
}

impl StartReply {
    pub fn ok(url: String, request_id: String) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: true,
            url: Some(url),
            request_id: Some(request_id),
            error: None,
        }
    }

    pub fn failed(reason: &'static str) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: false,
            url: None,
            request_id: None,
            error: Some(reason),
        }
    }
}

/// The `logout` reply: where to send the browser to sign out at the IdP.
#[derive(Debug, Serialize)]
pub struct LogoutReply {
    pub v: u32,
    pub ok: bool,
    pub url: Option<String>,
    pub error: Option<&'static str>,
}

impl LogoutReply {
    pub fn ok(url: String) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: true,
            url: Some(url),
            error: None,
        }
    }

    pub fn failed(reason: &'static str) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            ok: false,
            url: None,
            error: Some(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_match_the_documented_shape() {
        assert_eq!(
            serde_json::to_string(&Reply::ok("u@example".into(), None)).unwrap(),
            r#"{"v":1,"ok":true,"username":"u@example","error":null}"#
        );
        assert_eq!(
            serde_json::to_string(&Reply::failed(Reject::SignatureInvalid)).unwrap(),
            r#"{"v":1,"ok":false,"username":null,"error":"signature_invalid"}"#
        );
    }

    #[test]
    fn requests_are_parsed_strictly() {
        let r: Request = serde_json::from_str(
            r#"{"v":1,"op":"validate","saml_response":"eA==","client_ip":"203.0.113.7"}"#,
        )
        .unwrap();
        assert_eq!(r.v, 1);
        assert_eq!(r.op, OP_VALIDATE);
        assert_eq!(r.saml_response.as_deref(), Some("eA=="));
        assert!(serde_json::from_str::<Request>(
            r#"{"v":1,"op":"validate","saml_response":"eA==","extra":1}"#
        )
        .is_err());
        // A validate with no assertion parses but is refused by the dispatcher,
        // which is where the per-op required fields are enforced.
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"validate"}"#).unwrap();
        assert!(r.saml_response.is_none());
    }

    #[test]
    fn start_requests_and_replies_match_the_documented_shape() {
        let r: Request =
            serde_json::from_str(r#"{"v":1,"op":"start","relay_state":"00ab"}"#).unwrap();
        assert_eq!(r.op, OP_START);
        assert!(r.fields_match_op());
        assert_eq!(
            serde_json::to_string(&StartReply::ok("https://idp/x".into(), "_ab".into())).unwrap(),
            r#"{"v":1,"ok":true,"url":"https://idp/x","request_id":"_ab","error":null}"#
        );
        assert_eq!(
            serde_json::to_string(&StartReply::failed("not_configured")).unwrap(),
            r#"{"v":1,"ok":false,"url":null,"request_id":null,"error":"not_configured"}"#
        );
    }

    #[test]
    fn a_field_of_another_operation_is_refused() {
        for json in [
            r#"{"v":1,"op":"start"}"#,
            r#"{"v":1,"op":"start","relay_state":"a","saml_response":"eA=="}"#,
            r#"{"v":1,"op":"start","relay_state":"a","in_response_to":"_x"}"#,
            r#"{"v":1,"op":"validate","saml_response":"eA==","relay_state":"a"}"#,
            r#"{"v":1,"op":"validate","saml_response":"eA==","token":"t"}"#,
            r#"{"v":1,"op":"seal_sso_token","token":"t","client_key":"k","in_response_to":"_x"}"#,
            r#"{"v":1,"op":"other","relay_state":"a"}"#,
        ] {
            let r: Request = serde_json::from_str(json).unwrap();
            assert!(!r.fields_match_op(), "{json}");
        }
        let r: Request = serde_json::from_str(
            r#"{"v":1,"op":"validate","saml_response":"eA==","in_response_to":"_x"}"#,
        )
        .unwrap();
        assert!(r.fields_match_op());
    }

    #[test]
    fn seal_requests_and_replies_match_the_documented_shape() {
        let r: Request = serde_json::from_str(
            r#"{"v":1,"op":"seal_sso_token","token":"abc123","client_key":"MFkw","client_ip":"203.0.113.7"}"#,
        )
        .unwrap();
        assert_eq!(r.op, OP_SEAL_TOKEN);
        assert_eq!(r.token.as_deref(), Some("abc123"));
        assert_eq!(r.client_key.as_deref(), Some("MFkw"));
        assert_eq!(
            serde_json::to_string(&SealReply::ok("AAE=".into())).unwrap(),
            r#"{"v":1,"ok":true,"blob":"AAE=","error":null}"#
        );
        assert_eq!(
            serde_json::to_string(&SealReply::failed("bad_client_key")).unwrap(),
            r#"{"v":1,"ok":false,"blob":null,"error":"bad_client_key"}"#
        );
    }
}
