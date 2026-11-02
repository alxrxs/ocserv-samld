//! Rejection reasons.
//!
//! Every failure inside the daemon collapses to one of these. The type is a
//! fieldless enum on purpose: there is no place to put a parser message, an
//! offset, or a fragment of the attacker's document, so the protocol's "never a
//! raw parser message and never attacker text" rule cannot be broken by
//! forgetting to sanitise something.

use std::fmt;

/// The complete set of `error` tokens in PROTOCOL.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    TooLarge,
    StatusNotSuccess,
    SignatureMissing,
    SignatureInvalid,
    UnsignedAssertion,
    AudienceMismatch,
    DestinationMismatch,
    Expired,
    NotYetValid,
    LifetimeTooLong,
    Replayed,
    SubjectMissing,
    /// The response or its bearer confirmation answers a request other than
    /// the one the caller is waiting for.
    RequestMismatch,
    /// The operation is not served on the socket it was asked on.
    Forbidden,
    Internal,
}

impl Reject {
    pub fn token(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::TooLarge => "too_large",
            Self::StatusNotSuccess => "status_not_success",
            Self::SignatureMissing => "signature_missing",
            Self::SignatureInvalid => "signature_invalid",
            Self::UnsignedAssertion => "unsigned_assertion",
            Self::AudienceMismatch => "audience_mismatch",
            Self::DestinationMismatch => "destination_mismatch",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::LifetimeTooLong => "lifetime_too_long",
            Self::Replayed => "replayed",
            Self::SubjectMissing => "subject_missing",
            Self::RequestMismatch => "request_mismatch",
            Self::Forbidden => "forbidden",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// Startup-time failures. These are operator-facing and never reach the wire.
#[derive(Debug)]
pub enum ConfigError {
    Io(String),
    Parse(String),
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "config i/o: {m}"),
            Self::Parse(m) => write!(f, "config parse: {m}"),
            Self::Invalid(m) => write!(f, "config invalid: {m}"),
        }
    }
}

impl std::error::Error for ConfigError {}
