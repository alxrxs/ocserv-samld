//! TOML configuration, per PROTOCOL.md.
//!
//! `toml` is a real parser rather than a hand-rolled `key = value` reader: this
//! file decides which certificate authenticates the VPN, and silently
//! mis-reading it is a worse failure than the handful of parse-only crates it
//! costs. It runs once at startup against a root-owned file and never sees
//! network input.
//!
//! Unknown keys are a hard error. A typo in a security setting must stop the
//! daemon, not be ignored into a weaker configuration.

use std::path::{Path, PathBuf};

use openssl::pkey::{PKey, Public};
use openssl::x509::X509;
use serde::Deserialize;

use crate::error::ConfigError;

/// Upper bound on `clock_skew_secs`. The protocol calls for a *bounded*,
/// configurable skew; an operator cannot widen it into a replay window.
const MAX_CLOCK_SKEW_SECS: u64 = 600;

/// Upper bound on `read_timeout_secs`. Every knob that sizes a runtime resource
/// is bounded on both sides: the daemon holds a thread and a buffer for the
/// whole timeout, so an outsized one is a self-inflicted slow-loris. It also
/// keeps the value well clear of the `Instant + Duration` overflow the server
/// clamps against.
const MAX_READ_TIMEOUT_SECS: u64 = 300;
/// Upper bound on `max_connections`: one thread and up to a megabyte of frame
/// each. ocserv's sec-mod authenticates one session at a time, so the default of
/// 64 is already generous and this is the point past which the limit stops
/// limiting anything.
const MAX_CONNECTIONS: usize = 1024;
/// Bounds on `max_assertion_lifetime_secs`. Too low and legitimate logins fail
/// while the user is still typing at the IdP; too high and the ceiling stops
/// bounding either the replay window or the shared cache's size.
const MIN_ASSERTION_LIFETIME_SECS: u64 = 60;
const MAX_ASSERTION_LIFETIME_SECS: u64 = 86_400;

/// Upper bound on `replay_cache_capacity`. Entries are an assertion ID (capped
/// at 256 bytes) plus an expiry, so this is ~300 MB of resident memory — beyond
/// which the cache is a bigger denial of service than the replay it prevents.
const MAX_REPLAY_CAPACITY: usize = 1_000_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,

    /// Our SP entityID; must appear in every `AudienceRestriction`.
    pub sp_entity_id: String,
    /// Our ACS URL; compared against `Response/@Destination` and the bearer
    /// `SubjectConfirmationData/@Recipient`.
    pub acs_url: String,

    /// IdP signing certificates. At least one source is required; both may be
    /// given, and each may hold several certificates for key rollover.
    pub idp_metadata: Option<PathBuf>,
    pub idp_cert: Option<PathBuf>,

    /// The IdP's SingleSignOnService for the HTTP-Redirect binding, where the
    /// `start` operation sends the browser with an `AuthnRequest`. Only an
    /// SP-initiated login needs it; an unsolicited one never calls `start`.
    #[serde(default)]
    pub idp_sso_url: Option<String>,

    /// The IdP's SingleLogoutService for the HTTP-Redirect binding. When set,
    /// `validate` returns a logout hint, and the `logout` operation sends the
    /// browser there with a `LogoutRequest` that ends the user's session at
    /// the IdP; unset, a sign-out ends only the VPN's.
    #[serde(default)]
    pub idp_slo_url: Option<String>,

    /// Ask the IdP to authenticate the user on every login, whatever session
    /// it already holds (`ForceAuthn` in the `AuthnRequest`).
    #[serde(default)]
    pub force_authn: bool,

    /// `"nameid"` or `"attribute:<Name>"`.
    #[serde(default = "default_username_from")]
    pub username_from: String,

    /// SAML attribute carrying group membership, as `"attribute:<Name>"`.
    /// Unset means no group is conveyed and ocserv sees an empty GROUPNAME.
    #[serde(default)]
    pub group_from: Option<String>,

    /// Groups the VPN entitles, most specific first. The group returned is the
    /// first of these the assertion carries -- an allowlist, not a passthrough,
    /// so the IdP cannot name a group the gateway does not recognise, and the
    /// ordering is ours rather than the IdP's.
    #[serde(default)]
    pub groups: Vec<String>,

    #[serde(default = "default_clock_skew")]
    pub clock_skew_secs: u64,

    #[serde(default = "default_read_timeout")]
    pub read_timeout_secs: u64,

    /// Concurrent connections served at once; beyond this, new ones are closed.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    #[serde(default = "default_replay_capacity")]
    pub replay_cache_capacity: usize,

    /// Longest life an assertion may claim. Bounds how long a captured bearer
    /// assertion stays replayable *and* how long its entry occupies either
    /// replay cache; Keycloak issues minutes, so the default is already an
    /// order of magnitude of slack.
    #[serde(default = "default_max_assertion_lifetime")]
    pub max_assertion_lifetime_secs: u64,

    /// Cluster-wide replay cache. Absent means the in-process cache alone.
    #[serde(default)]
    pub shared_replay: Option<SharedReplayConfig>,
}

/// Where the cluster-wide replay cache lives. A soft requirement throughout —
/// see `shared_replay.rs` — so nothing here can make the daemon fail to start.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedReplayConfig {
    /// An address, never a name: it keeps the daemon free of a resolver and
    /// lets the unit's egress allowlist name exactly one host.
    pub host: String,
    #[serde(default = "default_db_port")]
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_io_timeout_ms")]
    pub io_timeout_ms: u64,
    /// Row count above which the daemon complains. Advisory: nothing is ever
    /// evicted to satisfy it, because the only safe deletion is a row past its
    /// own expiry. Measured at ~374 bytes/row including the index, so the
    /// default corresponds to a little under 1 MB.
    #[serde(default = "default_warn_above_rows")]
    pub warn_above_rows: u64,
}

fn default_db_port() -> u16 {
    3306
}
fn default_connect_timeout_ms() -> u64 {
    1_500
}
fn default_io_timeout_ms() -> u64 {
    2_000
}
fn default_warn_above_rows() -> u64 {
    2_500
}

fn default_socket_path() -> PathBuf {
    // Inside the unit's RuntimeDirectory, not /run itself: the daemon is
    // non-root and /run is root:root 0755, so binding directly there is
    // EACCES and the unit restart-loops. See PROTOCOL.md.
    PathBuf::from("/run/ocserv-samld/ocserv-samld.sock")
}
fn default_username_from() -> String {
    "nameid".to_owned()
}
fn default_clock_skew() -> u64 {
    60
}
fn default_read_timeout() -> u64 {
    5
}
fn default_max_connections() -> usize {
    64
}
fn default_replay_capacity() -> usize {
    100_000
}
fn default_max_assertion_lifetime() -> u64 {
    3600
}

/// Ceiling on `idp_sso_url`: the request is appended to it, and the whole URL
/// has to survive browsers and the client's own limits.
const MAX_IDP_SSO_URL_LEN: usize = 1024;

/// Ceiling on `shared_replay.warn_above_rows`. Past this the threshold has
/// stopped being a useful alarm on a cache whose rows live an hour at most.
const MAX_SHARED_ROWS: u64 = 100_000;

/// Upper bound on either shared-cache timeout. The cluster sits on the same LAN
/// and the check is on an authentication path, so a budget above this is not a
/// slow database, it is a hung login.
const MAX_DB_TIMEOUT_MS: u64 = 10_000;

impl SharedReplayConfig {
    fn check(&self) -> Result<(), ConfigError> {
        if self.host.trim().is_empty() {
            return Err(ConfigError::Invalid("shared_replay.host is empty".into()));
        }
        // A name here would mean a resolver in a daemon that is meant to have
        // no network reach beyond one address, and a DNS outage would become an
        // authentication delay.
        if self.host.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Invalid(format!(
                "shared_replay.host must be an IP address, got {:?}",
                self.host
            )));
        }
        if self.database.trim().is_empty() || self.user.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "shared_replay needs a database and a user".into(),
            ));
        }
        for (name, value) in [
            ("connect_timeout_ms", self.connect_timeout_ms),
            ("io_timeout_ms", self.io_timeout_ms),
        ] {
            if value == 0 || value > MAX_DB_TIMEOUT_MS {
                return Err(ConfigError::Invalid(format!(
                    "shared_replay.{name} must be between 1 and {MAX_DB_TIMEOUT_MS}"
                )));
            }
        }
        if self.warn_above_rows == 0 || self.warn_above_rows > MAX_SHARED_ROWS {
            return Err(ConfigError::Invalid(format!(
                "shared_replay.warn_above_rows must be between 1 and {MAX_SHARED_ROWS}"
            )));
        }
        Ok(())
    }
}

/// Where the username comes from once the assertion is verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernameSource {
    NameId,
    Attribute(String),
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
        let config: Self = toml::from_str(&text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), ConfigError> {
        if self.sp_entity_id.trim().is_empty() {
            return Err(ConfigError::Invalid("sp_entity_id is empty".into()));
        }
        if self.acs_url.trim().is_empty() {
            return Err(ConfigError::Invalid("acs_url is empty".into()));
        }
        // The URLs built on these reach ocserv in a JSON reply it reads
        // without escapes, and go into an XML document there, so nothing but
        // a plain https URL is accepted -- the exact set the ocserv side
        // accepts, or every login would fail.
        for (name, url) in [
            ("idp_sso_url", &self.idp_sso_url),
            ("idp_slo_url", &self.idp_slo_url),
        ] {
            if let Some(url) = url {
                if !url.starts_with("https://")
                    || url.len() > MAX_IDP_SSO_URL_LEN
                    || !url.bytes().all(|b| b.is_ascii_graphic())
                    || url.contains(['"', '\'', '\\', '<', '>', '#'])
                {
                    return Err(ConfigError::Invalid(format!(
                        "{name} must be a plain https:// URL"
                    )));
                }
            }
        }
        // The longest sign-out the configuration can build must fit ocserv.
        if self.idp_slo_url.is_some() {
            if let Err(e) = crate::logout::check_config(self) {
                return Err(ConfigError::Invalid(format!(
                    "idp_slo_url and sp_entity_id cannot build a sign-out URL: {}",
                    e.token()
                )));
            }
        }
        // The longest request the configuration can build must fit ocserv.
        if self.idp_sso_url.is_some() {
            let relay_state = "x".repeat(crate::authn::MAX_RELAY_STATE_LEN);
            if let Err(e) = crate::authn::start_at(self, &relay_state, 0) {
                return Err(ConfigError::Invalid(format!(
                    "idp_sso_url, acs_url and sp_entity_id cannot build a login URL: {}",
                    e.token()
                )));
            }
        }
        if self.idp_metadata.is_none() && self.idp_cert.is_none() {
            return Err(ConfigError::Invalid(
                "one of idp_metadata or idp_cert is required".into(),
            ));
        }
        if self.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(ConfigError::Invalid(format!(
                "clock_skew_secs must not exceed {MAX_CLOCK_SKEW_SECS}"
            )));
        }
        if self.read_timeout_secs == 0 || self.read_timeout_secs > MAX_READ_TIMEOUT_SECS {
            return Err(ConfigError::Invalid(format!(
                "read_timeout_secs must be between 1 and {MAX_READ_TIMEOUT_SECS}"
            )));
        }
        if self.max_connections == 0 || self.max_connections > MAX_CONNECTIONS {
            return Err(ConfigError::Invalid(format!(
                "max_connections must be between 1 and {MAX_CONNECTIONS}"
            )));
        }
        if self.replay_cache_capacity == 0 || self.replay_cache_capacity > MAX_REPLAY_CAPACITY {
            return Err(ConfigError::Invalid(format!(
                "replay_cache_capacity must be between 1 and {MAX_REPLAY_CAPACITY}"
            )));
        }
        if self.max_assertion_lifetime_secs < MIN_ASSERTION_LIFETIME_SECS
            || self.max_assertion_lifetime_secs > MAX_ASSERTION_LIFETIME_SECS
        {
            return Err(ConfigError::Invalid(format!(
                "max_assertion_lifetime_secs must be between \
                 {MIN_ASSERTION_LIFETIME_SECS} and {MAX_ASSERTION_LIFETIME_SECS}"
            )));
        }
        if let Some(s) = &self.shared_replay {
            s.check()?;
        }
        self.username_source()?;
        self.group_attribute()?;
        // ocserv holds the group to the username's alphabet; an entry outside
        // it would fail every login of an entitled user without a diagnostic.
        if let Some(bad) = self.groups.iter().find(|g| !crate::validate::name_is_safe(g)) {
            return Err(ConfigError::Invalid(format!(
                "groups: {bad:?} is not a name ocserv accepts"
            )));
        }
        Ok(())
    }

    /// The attribute `group_from` names, if it is set.
    pub fn group_attribute(&self) -> Result<Option<&str>, ConfigError> {
        let Some(from) = self.group_from.as_deref() else {
            return Ok(None);
        };
        match from.strip_prefix("attribute:") {
            Some(name) if !name.is_empty() => Ok(Some(name)),
            _ => Err(ConfigError::Invalid(format!(
                "group_from must be \"attribute:<Name>\", got {from:?}"
            ))),
        }
    }

    pub fn username_source(&self) -> Result<UsernameSource, ConfigError> {
        match self.username_from.as_str() {
            "nameid" => Ok(UsernameSource::NameId),
            other => match other.strip_prefix("attribute:") {
                Some(name) if !name.is_empty() => Ok(UsernameSource::Attribute(name.to_owned())),
                _ => Err(ConfigError::Invalid(format!(
                    "username_from must be \"nameid\" or \"attribute:<Name>\", got {other:?}"
                ))),
            },
        }
    }

    /// Load every configured IdP signing key.
    pub fn load_signing_keys(&self) -> Result<Vec<PKey<Public>>, ConfigError> {
        let mut keys = Vec::new();

        if let Some(path) = &self.idp_cert {
            let pem = std::fs::read(path)
                .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
            let certs = X509::stack_from_pem(&pem)
                .map_err(|e| ConfigError::Parse(format!("{}: {e}", path.display())))?;
            if certs.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "{}: no certificate found",
                    path.display()
                )));
            }
            for cert in certs {
                keys.push(public_key(&cert, &path.display().to_string())?);
            }
        }

        if let Some(path) = &self.idp_metadata {
            let xml = std::fs::read(path)
                .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
            let ders = crate::saml::signing_certs_from_metadata(&xml)
                .map_err(|e| ConfigError::Parse(format!("{}: {e}", path.display())))?;
            if ders.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "{}: no signing KeyDescriptor found",
                    path.display()
                )));
            }
            for der in ders {
                let cert = X509::from_der(&der)
                    .map_err(|e| ConfigError::Parse(format!("{}: {e}", path.display())))?;
                keys.push(public_key(&cert, &path.display().to_string())?);
            }
        }

        if keys.is_empty() {
            return Err(ConfigError::Invalid("no IdP signing key loaded".into()));
        }
        Ok(keys)
    }
}

/// Extract the public key, warning if the certificate has expired.
///
/// The certificate is a pinned trust anchor rather than a link in a chain, so
/// its own validity dates are advisory: honouring them would turn a routine
/// expiry into a total VPN outage without making key substitution any harder.
fn public_key(cert: &X509, source: &str) -> Result<PKey<Public>, ConfigError> {
    let now = openssl::asn1::Asn1Time::days_from_now(0)
        .map_err(|e| ConfigError::Invalid(format!("system clock unusable: {e}")))?;
    if matches!(cert.not_after().compare(&now), Ok(std::cmp::Ordering::Less)) {
        eprintln!(
            "warning: IdP signing certificate from {source} has expired; \
             still trusted because it is a pinned key, not a chain"
        );
    }
    cert.public_key()
        .map_err(|e| ConfigError::Parse(format!("{source}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> Config {
        toml::from_str(
            r#"
            sp_entity_id = "https://sp.example/metadata"
            acs_url = "https://sp.example/acs"
            idp_cert = "/dev/null"
        "#,
        )
        .unwrap()
    }

    #[test]
    fn defaults_match_the_protocol() {
        let c = minimal();
        assert_eq!(
            c.socket_path,
            PathBuf::from("/run/ocserv-samld/ocserv-samld.sock")
        );
        assert_eq!(c.clock_skew_secs, 60);
        assert_eq!(c.read_timeout_secs, 5);
        assert_eq!(c.username_source().unwrap(), UsernameSource::NameId);
        c.check().unwrap();
    }

    #[test]
    fn the_idp_sso_url_is_a_plain_https_url() {
        let mut c = minimal();
        c.idp_sso_url = Some("https://idp.example/realms/x/protocol/saml?a=b".into());
        c.check().unwrap();
        let too_long = format!("https://idp.example/{}", "a".repeat(MAX_IDP_SSO_URL_LEN));
        for bad in [
            "http://idp.example/sso",
            "https://idp.example/sso#frag",
            "https://idp.example/s so",
            "https://idp.example/\"x",
            "https://idp.example/'x",
            "https://idp.example/\\x",
            "https://idp.example/<x>",
            too_long.as_str(),
        ] {
            c.idp_sso_url = Some(bad.into());
            assert!(c.check().is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn the_idp_slo_url_is_held_to_the_same_rules() {
        let mut c = minimal();
        c.idp_slo_url = Some("https://idp.example/realms/x/protocol/saml".into());
        c.check().unwrap();
        for bad in ["http://idp.example/slo", "https://idp.example/'x", "https://idp.example/s o"] {
            c.idp_slo_url = Some(bad.into());
            assert!(c.check().is_err(), "{bad:?} was accepted");
        }
        // one that cannot hold the longest request ocserv must take
        c.idp_slo_url = Some(format!("https://idp.example/{}", "a".repeat(1000)));
        // incompressible, so deflate cannot hide the length
        let mut x: u32 = 0x9e37_79b9;
        let noise: String = (0..5000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                char::from(b'a' + (x % 26) as u8)
            })
            .collect();
        c.sp_entity_id = format!("https://vpn.example/{noise}");
        assert!(c.check().is_err(), "a sign-out URL too long for ocserv was accepted");
    }

    #[test]
    fn unknown_keys_are_fatal() {
        let err = toml::from_str::<Config>(
            r#"
            sp_entity_id = "a"
            acs_url = "b"
            idp_cert = "/dev/null"
            clock_skew_seconds = 60
        "#,
        );
        assert!(err.is_err());
    }

    #[test]
    fn rejects_unbounded_skew_and_bad_username_source() {
        let mut c = minimal();
        c.clock_skew_secs = MAX_CLOCK_SKEW_SECS + 1;
        assert!(c.check().is_err());

        let mut c = minimal();
        c.username_from = "attribute:".to_owned();
        assert!(c.check().is_err());
        c.username_from = "subject".to_owned();
        assert!(c.check().is_err());
        c.username_from = "attribute:mail".to_owned();
        assert_eq!(
            c.username_source().unwrap(),
            UsernameSource::Attribute("mail".to_owned())
        );
    }

    #[test]
    fn rejects_a_bad_group_source_or_group_name() {
        let mut c = minimal();
        c.group_from = Some("groups".to_owned());
        assert!(c.check().is_err(), "group_from needs the attribute: prefix");
        c.group_from = Some("attribute:".to_owned());
        assert!(c.check().is_err());
        c.group_from = Some("attribute:groups".to_owned());
        assert_eq!(c.group_attribute().unwrap(), Some("groups"));

        c.groups = vec!["vpn-staff".to_owned(), "../etc".to_owned()];
        assert!(c.check().is_err(), "every group must be a name ocserv accepts");
        c.groups = vec!["vpn-staff".to_owned()];
        assert!(c.check().is_ok());
    }

    #[test]
    fn requires_an_idp_key_source() {
        let mut c = minimal();
        c.idp_cert = None;
        assert!(c.check().is_err());
    }

    #[test]
    fn every_resource_knob_is_bounded_on_both_sides() {
        // Each of these sizes a runtime resource an unauthenticated peer can
        // consume, so none may be zero and none may be unbounded. A
        // `read_timeout_secs` of u64::MAX would also overflow the server's
        // `Instant + Duration` deadline were it not clamped.
        for (name, bad) in [
            (
                "read_timeout_secs",
                vec![0, MAX_READ_TIMEOUT_SECS + 1, u64::MAX],
            ),
            ("clock_skew_secs", vec![MAX_CLOCK_SKEW_SECS + 1]),
        ] {
            for value in bad {
                let mut c = minimal();
                match name {
                    "read_timeout_secs" => c.read_timeout_secs = value,
                    _ => c.clock_skew_secs = value,
                }
                assert!(c.check().is_err(), "{name} = {value} must be refused");
            }
        }
        for value in [0, MAX_CONNECTIONS + 1, usize::MAX] {
            let mut c = minimal();
            c.max_connections = value;
            assert!(
                c.check().is_err(),
                "max_connections = {value} must be refused"
            );
        }
        for value in [0, MAX_REPLAY_CAPACITY + 1, usize::MAX] {
            let mut c = minimal();
            c.replay_cache_capacity = value;
            assert!(
                c.check().is_err(),
                "replay_cache_capacity = {value} must be refused"
            );
        }
        // The defaults are inside every bound.
        minimal().check().expect("defaults must be valid");
    }

    #[test]
    fn a_malformed_or_missing_file_is_fatal() {
        // Fail closed on the config itself: nothing here may fall back to a
        // default that would start the daemon with a weaker posture.
        assert!(Config::load(Path::new("/nonexistent/ocserv-samld.toml")).is_err());

        let dir = std::env::temp_dir().join(format!("samld-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("config.toml");

        std::fs::write(&path, "this is not toml = = =").expect("write");
        assert!(Config::load(&path).is_err(), "malformed TOML must be fatal");

        // Syntactically fine, but says nothing about which IdP to trust.
        std::fs::write(&path, "sp_entity_id = \"a\"\nacs_url = \"b\"\n").expect("write");
        assert!(
            Config::load(&path).is_err(),
            "no IdP key source must be fatal"
        );

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
