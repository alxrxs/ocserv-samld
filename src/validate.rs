//! The whole verdict, in one place.
//!
//! Order matters only for which token comes back; every path that is not an
//! explicit `Ok` is a rejection, and there is no third outcome.

use std::sync::{Mutex, PoisonError};

use openssl::pkey::{PKey, Public};

use crate::config::{Config, UsernameSource};
use crate::error::{ConfigError, Reject};
use crate::replay::{ReplayCache, Seen};
use crate::saml::{self, STATUS_SUCCESS};
use crate::shared_replay::{Shared, SharedReplay};

/// Ceiling on the base64 field. The transport already caps a frame at 1 MiB;
/// this catches an oversized field inside an otherwise legal frame.
const MAX_B64_LEN: usize = 1024 * 1024;
/// Ceiling on the decoded XML.
const MAX_XML_LEN: usize = 768 * 1024;
/// Ceiling on the returned username. ocserv's `MAX_USERNAME_SIZE` is 64
/// including the NUL, and the shim refuses a name that would truncate -- so a
/// longer one is not "rejected downstream", it makes the shim discard the whole
/// reply and log an unparseable-reply error. Bound it here, where the diagnostic
/// is accurate.
const MAX_USERNAME_LEN: usize = 63;

/// The exact alphabet ocserv's user-name check (`saml_name_ok()`) accepts, kept in
/// lockstep with it: alphanumerics plus `. _ - @`, no leading `.` or `-`, and
/// no `..` anywhere. The positional rules matter because the value is used to
/// build `config-per-user`/`config-per-group` paths (`<dir>/<name>`), so a name
/// of `..` or `.ssh` is a traversal primitive rather than an identity.
///
/// This daemon is the one place security decisions are made, so it must not
/// return something the shim would have to reject -- a divergence here is a
/// silent 401 whose cause is invisible from either side.
fn name_is_safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_USERNAME_LEN
        && !s.starts_with('.')
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// An unsolicited response may name no request: one that does is answering
/// somebody else (SAML 2.0 core §3.2.2). A solicited one must name ours, and
/// a missing `InResponseTo` is not ours either -- otherwise an unsolicited
/// assertion captured elsewhere would complete a login we started.
fn check_in_response_to(found: Option<&str>, request_id: Option<&str>) -> Result<(), Reject> {
    match (request_id, found) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(Reject::Malformed),
        (Some(expected), Some(found)) if found == expected => Ok(()),
        (Some(_), _) => Err(Reject::RequestMismatch),
    }
}

/// What a verified login yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub username: String,
    pub group: Option<String>,
    /// For the `logout` operation, when the configuration signs out at the
    /// IdP and the assertion names a session (`logout::hint`).
    pub logout_hint: Option<String>,
}

pub struct Validator {
    config: Config,
    username_source: UsernameSource,
    keys: Vec<PKey<Public>>,
    replay: Mutex<ReplayCache>,
    /// `None` when no cluster is configured, or when its pool could not be
    /// built. Both leave the local cache as the only replay check, which is a
    /// weaker guarantee but never a wrong one.
    shared: Option<SharedReplay>,
}

impl Validator {
    /// Build from configuration, loading the IdP keys from disk.
    pub fn from_config(config: Config) -> Result<Self, ConfigError> {
        let keys = config.load_signing_keys()?;
        Self::with_keys(config, keys)
    }

    /// Build with keys supplied directly.
    pub fn with_keys(config: Config, keys: Vec<PKey<Public>>) -> Result<Self, ConfigError> {
        if keys.is_empty() {
            return Err(ConfigError::Invalid("no IdP signing key".into()));
        }
        let username_source = config.username_source()?;
        let replay = Mutex::new(ReplayCache::new(config.replay_cache_capacity));

        // A pool that cannot even be constructed disables the shared cache
        // rather than failing startup: the daemon authenticates the VPN, and
        // the cluster only improves one of its checks.
        let shared = match &config.shared_replay {
            None => None,
            Some(cfg) => match SharedReplay::new(cfg) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("shared replay cache disabled: {e}");
                    None
                }
            },
        };

        Ok(Self {
            config,
            username_source,
            keys,
            replay,
            shared,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Validate a raw, untrusted, base64 `SAMLResponse`.
    /// Username only. Kept because most callers and tests care about identity;
    /// `validate_full` is the one the server uses, since authorisation needs the
    /// group as well.
    pub fn validate(&self, saml_response_b64: &str) -> Result<String, Reject> {
        self.validate_full(saml_response_b64).map(|(u, _)| u)
    }

    /// Username and entitlement group of an unsolicited response.
    pub fn validate_full(&self, saml_response_b64: &str) -> Result<(String, Option<String>), Reject> {
        self.validate_answer_at(saml_response_b64, None, crate::time::now_unix())
            .map(|l| (l.username, l.group))
    }

    /// The login a response to the `AuthnRequest` whose ID is `request_id`
    /// opens, or an unsolicited one when it is `None`.
    pub fn validate_answer(
        &self,
        saml_response_b64: &str,
        request_id: Option<&str>,
    ) -> Result<Login, Reject> {
        if matches!(request_id, Some(id) if !crate::authn::request_id_ok(id)) {
            return Err(Reject::Malformed);
        }
        self.validate_answer_at(saml_response_b64, request_id, crate::time::now_unix())
    }

    /// As [`Validator::validate`], with the current time supplied. Splitting it
    /// out keeps the time-window tests from depending on the wall clock.
    pub fn validate_at(&self, saml_response_b64: &str, now: i64) -> Result<String, Reject> {
        self.validate_at_full(saml_response_b64, now).map(|(u, _)| u)
    }

    pub fn validate_at_full(
        &self,
        saml_response_b64: &str,
        now: i64,
    ) -> Result<(String, Option<String>), Reject> {
        self.validate_answer_at(saml_response_b64, None, now)
            .map(|l| (l.username, l.group))
    }

    pub fn validate_answer_at(
        &self,
        saml_response_b64: &str,
        request_id: Option<&str>,
        now: i64,
    ) -> Result<Login, Reject> {
        if saml_response_b64.len() > MAX_B64_LEN {
            return Err(Reject::TooLarge);
        }
        let xml = crate::b64::decode(saml_response_b64).map_err(|()| Reject::Malformed)?;
        if xml.len() > MAX_XML_LEN {
            return Err(Reject::TooLarge);
        }

        let unverified = saml::parse(&xml)?;

        // Response-level checks first. These come from unsigned octets when only
        // the assertion is signed, so they can restrict but never admit: every
        // fact the verdict actually rests on is re-checked below against the
        // signed assertion.
        let envelope = unverified.envelope();
        if envelope.status.as_deref() != Some(STATUS_SUCCESS) {
            return Err(Reject::StatusNotSuccess);
        }
        if matches!(&envelope.destination, Some(d) if *d != self.config.acs_url) {
            return Err(Reject::DestinationMismatch);
        }
        // Unsigned octets when only the assertion is signed, so this can only
        // refuse; the bearer confirmation is checked again after verification.
        check_in_response_to(envelope.in_response_to.as_deref(), request_id)?;

        let assertion = saml::verify(unverified, &self.keys)?;

        let skew = self.config.clock_skew_secs as i64;
        if let Some(not_before) = assertion.not_before() {
            if now + skew < not_before {
                return Err(Reject::NotYetValid);
            }
        }
        if now - skew >= assertion.not_on_or_after() {
            return Err(Reject::Expired);
        }
        // An assertion may not claim an unbounded life. Nothing legitimate needs
        // one -- Keycloak issues minutes -- and refusing it bounds two things at
        // once: how long a captured bearer assertion stays replayable, and how
        // long its entry occupies either replay cache. Without this ceiling a
        // single misissued assertion could sit in the shared table for years.
        let max_life = self.config.max_assertion_lifetime_secs as i64;
        if assertion.not_on_or_after() > now + max_life {
            return Err(Reject::LifetimeTooLong);
        }

        // Every AudienceRestriction must be satisfied, and there must be at
        // least one: an assertion with no stated audience is an assertion that
        // was not issued to us.
        if assertion.audience_restrictions().is_empty() {
            return Err(Reject::AudienceMismatch);
        }
        if !assertion
            .audience_restrictions()
            .iter()
            .all(|audiences| audiences.contains(&self.config.sp_entity_id))
        {
            return Err(Reject::AudienceMismatch);
        }

        // The bearer window is bounded by the same ceiling, and separately: it is
        // what actually sizes the cache entry below, so a short Conditions window
        // with a decade-long SubjectConfirmationData must not slip past.
        let confirmation_expiry =
            self.check_bearer_confirmation(&assertion, request_id, now, skew)?;
        if confirmation_expiry > now + max_life {
            return Err(Reject::LifetimeTooLong);
        }

        let username = self.extract_username(&assertion)?;
        let group = self.extract_group(&assertion);

        // Recorded last, so a response rejected for any other reason does not
        // burn its own ID and mask the real error on a retry.
        let expires_at = assertion.not_on_or_after().max(confirmation_expiry) + skew;

        // Scoped so the mutex is released before the cluster round trip below.
        // Holding it across a network call would serialise every authentication
        // on the database's latency and let a wedged cluster park every thread.
        let local = {
            let mut cache = self.replay.lock().unwrap_or_else(PoisonError::into_inner);
            cache.check_and_insert(assertion.id(), expires_at, now)
        };
        match local {
            Seen::Duplicate => return Err(Reject::Replayed),
            // Full of live entries: refuse rather than admit an unrecorded login.
            Seen::Full => return Err(Reject::Internal),
            Seen::Fresh => {}
        }

        // Strictly additional: the cluster can turn a locally-fresh assertion
        // into a rejection, and nothing else. `Unavailable` is not an error
        // here — it is the documented fallback to the local verdict, which is
        // the behaviour this daemon had before the shared cache existed.
        if let Some(shared) = &self.shared {
            if shared.check(assertion.id(), expires_at, now) == Shared::Duplicate {
                return Err(Reject::Replayed);
            }
        }

        Ok(Login {
            username,
            group,
            logout_hint: crate::logout::hint(&self.config, &assertion),
        })
    }

    /// SAML's Web SSO profile requires a bearer `SubjectConfirmationData` whose
    /// `Recipient` is our ACS URL and whose `NotOnOrAfter` is still in the
    /// future. Returns that expiry, which bounds the replay-cache entry.
    fn check_bearer_confirmation(
        &self,
        assertion: &saml::VerifiedAssertion,
        request_id: Option<&str>,
        now: i64,
        skew: i64,
    ) -> Result<i64, Reject> {
        let confirmations = assertion.bearer_confirmations();
        if confirmations.is_empty() {
            return Err(Reject::SubjectMissing);
        }
        let addressed_to_us: Vec<_> = confirmations
            .iter()
            .filter(|c| c.recipient.as_deref() == Some(self.config.acs_url.as_str()))
            .collect();
        if addressed_to_us.is_empty() {
            return Err(Reject::DestinationMismatch);
        }
        for c in &addressed_to_us {
            check_in_response_to(c.in_response_to.as_deref(), request_id)?;
        }
        // Report the most specific reason among the confirmations meant for us.
        let mut not_yet_valid = false;
        for c in &addressed_to_us {
            if matches!(c.not_before, Some(nb) if now + skew < nb) {
                not_yet_valid = true;
                continue;
            }
            if let Some(noa) = c.not_on_or_after {
                if now - skew < noa {
                    return Ok(noa);
                }
            }
        }
        if not_yet_valid {
            Err(Reject::NotYetValid)
        } else {
            Err(Reject::Expired)
        }
    }

    /// Pull the username out of the verified assertion and hold it to the same
    /// allowlist the ocserv shim applies, so we never hand back something the
    /// shim would have to reject.
    /// The entitlement group, or None. Never an error: a valid assertion from a
    /// user with no entitled group is a successful authentication that the
    /// gateway then declines to authorise, and conflating the two would report
    /// an authentication failure for what is really a membership problem.
    ///
    /// Matching is allowlist-ordered rather than taking whatever the attribute
    /// happens to list first, so neither the IdP's ordering nor an extra group
    /// on the account can change which entitlement is applied.
    fn extract_group(&self, assertion: &saml::VerifiedAssertion) -> Option<String> {
        let name = self.config.group_from.as_deref()?.strip_prefix("attribute:")?;
        let values = assertion.attribute(name)?;
        self.config
            .groups
            .iter()
            .find(|allowed| values.iter().any(|v| v == *allowed))
            // Safe by construction -- the value returned is the *config* string,
            // never the IdP's -- but the shim holds the group to the same
            // alphabet as the username, so a typo in `groups` would otherwise
            // fail every login of an entitled user with no usable diagnostic.
            .filter(|allowed| name_is_safe(allowed))
            .cloned()
    }

    fn extract_username(&self, assertion: &saml::VerifiedAssertion) -> Result<String, Reject> {
        let raw = match &self.username_source {
            UsernameSource::NameId => assertion.name_id().map(str::to_owned),
            UsernameSource::Attribute(name) => match assertion.attribute(name) {
                Some([single]) => Some(single.clone()),
                // Zero values is missing; several is ambiguous, and picking one
                // would let the IdP's ordering decide who you log in as.
                _ => None,
            },
        };
        let username = raw.ok_or(Reject::SubjectMissing)?;
        if !name_is_safe(&username) {
            return Err(Reject::SubjectMissing);
        }
        Ok(username)
    }
}
