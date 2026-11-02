//! One base64 decoder, configured once.
//!
//! `SAMLResponse` arrives from a browser form post, so line wrapping is normal
//! and padding is occasionally omitted. Whitespace is stripped and padding is
//! accepted either way; neither affects what bytes come out, and being liberal
//! here only changes *whether* we get to the signature check, not its outcome.

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};

const ENGINE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Encode, standard alphabet with padding. Used for the sealed SSO token, which
/// the shim percent-encodes into a URL and the client base64-decodes after
/// url-decoding it -- so the standard alphabet is what the other side expects,
/// not the URL-safe one.
pub fn encode(input: &[u8]) -> String {
    ENGINE.encode(input)
}

/// Decode, ignoring ASCII whitespace anywhere in the input.
pub fn decode(input: &str) -> Result<Vec<u8>, ()> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    ENGINE.decode(compact.as_bytes()).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_round_trips() {
        assert_eq!(encode(b"hello"), "aGVsbG8=");
        assert_eq!(decode(&encode(&[0u8, 1, 250, 255])).unwrap(), [0, 1, 250, 255]);
    }

    #[test]
    fn accepts_wrapped_and_unpadded() {
        assert_eq!(decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode("aGVs\nbG8=\n").unwrap(), b"hello");
        assert_eq!(decode("aGVsbG8").unwrap(), b"hello");
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("not base64!!").is_err());
        assert!(decode("aGVsbG8==").is_err());
    }
}
