//! Cisco's "AC_ECIES" SSO-token sealing, for the external-browser login flow.
//!
//! In that flow the client cannot watch an embedded webview for the token
//! cookie: the browser is the user's own. Cisco's answer is that the client
//! runs a local HTTP server and the gateway finishes by redirecting the browser
//! to `http://localhost:29786/api/sso/<blob>`, where `<blob>` is the session
//! token sealed to a public key the client sent us in a header at init. Only
//! that client can open it, so the token survives a trip through a browser the
//! gateway does not control.
//!
//! The construction is fixed by the client, not by us -- this is written to
//! match what Cisco Secure Client and openconnect implement, and each step is
//! pinned by the interoperability tests rather than chosen:
//!
//! * ephemeral P-256 key, ECDH against the client's key, shared secret is the
//!   X coordinate, big-endian, 32 bytes (raw ECDH -- no KDF inside it);
//! * HKDF-SHA256 over that secret with an EMPTY salt and `info = "AC_ECIES"`,
//!   32 bytes out;
//! * AES-256-GCM, 12-byte IV, and an authentication tag TRUNCATED TO 12 BYTES
//!   -- the client compares only 12, and rejects the blob on any other length;
//! * a big-endian TLV envelope, `0x0001` then (tag, len, value) records.
//!
//! Nothing here parses attacker-shaped input except the client's public key,
//! which is handed to OpenSSL's DER parser -- the same one the TLS stack on
//! this host already runs on every handshake.

use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, Crypter, Mode};

/// TLV tags, in the order the client's decoder indexes them.
const TAG_PUBKEY: u16 = 1;
const TAG_AEAD_TAG: u16 = 2;
const TAG_CIPHERTEXT: u16 = 3;
const TAG_IV: u16 = 4;

/// Both fixed by the client's decoder, which rejects anything else.
const IV_LEN: usize = 12;
const TAG_LEN: usize = 12;

const HKDF_INFO: &[u8] = b"AC_ECIES";

/// The client's decoder refuses a token that is not alphanumeric, so the caller
/// must hand us one -- hex, not base64. Enforced here because the failure is
/// otherwise invisible: the blob decrypts perfectly and is then discarded.
const MAX_TOKEN_LEN: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    /// The client's key was absent, not DER, or not a P-256 public key.
    BadKey,
    /// The token was empty, over-long, or not alphanumeric.
    BadToken,
    /// A primitive failed. Never attacker-triggerable in isolation.
    Crypto,
}

impl SealError {
    pub fn token(self) -> &'static str {
        match self {
            Self::BadKey => "bad_client_key",
            Self::BadToken => "bad_token",
            Self::Crypto => "internal",
        }
    }
}

/// HKDF-SHA256, empty salt, 32 bytes out — OpenSSL's own EVP implementation
/// rather than a hand-assembled extract-and-expand.
///
/// The empty salt is passed explicitly as a zero-filled block of the hash
/// length, which is what RFC 5869 §2.2 says an absent salt means and what the
/// client's HKDF does with a NULL one. Stating it beats relying on the default,
/// because the two are only equal by that rule.
fn hkdf_sha256(secret: &[u8], info: &[u8]) -> Result<[u8; 32], SealError> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF).map_err(|_| SealError::Crypto)?;
    ctx.derive_init().map_err(|_| SealError::Crypto)?;
    ctx.set_hkdf_md(Md::sha256()).map_err(|_| SealError::Crypto)?;
    ctx.set_hkdf_salt(&[0u8; 32]).map_err(|_| SealError::Crypto)?;
    ctx.set_hkdf_key(secret).map_err(|_| SealError::Crypto)?;
    ctx.add_hkdf_info(info).map_err(|_| SealError::Crypto)?;

    let mut out = [0u8; 32];
    ctx.derive(Some(&mut out)).map_err(|_| SealError::Crypto)?;
    Ok(out)
}

fn put_tlv(out: &mut Vec<u8>, tag: u16, value: &[u8]) -> Result<(), SealError> {
    let len = u16::try_from(value.len()).map_err(|_| SealError::Crypto)?;
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// Seal `token` to the client's P-256 public key (SPKI DER).
///
/// `ephemeral` is injectable so the tests can pin a known key and compare
/// against a fixed expectation; production always passes `None`.
pub fn seal(
    token: &str,
    client_spki_der: &[u8],
    ephemeral: Option<EcKey<Private>>,
) -> Result<Vec<u8>, SealError> {
    if token.is_empty()
        || token.len() > MAX_TOKEN_LEN
        || !token.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(SealError::BadToken);
    }

    let peer: PKey<Public> =
        PKey::public_key_from_der(client_spki_der).map_err(|_| SealError::BadKey)?;
    let peer_ec = peer.ec_key().map_err(|_| SealError::BadKey)?;
    if peer_ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
        return Err(SealError::BadKey);
    }
    // Rejects a point that is not on the curve, which is the one piece of this
    // an attacker chooses. Without it a crafted key can leak private-key bits
    // across repeated exchanges (invalid-curve attack) -- our key is ephemeral
    // and single-use, but the check costs nothing and removes the question.
    peer_ec.check_key().map_err(|_| SealError::BadKey)?;

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| SealError::Crypto)?;
    let eph_ec = match ephemeral {
        Some(k) => k,
        None => EcKey::generate(&group).map_err(|_| SealError::Crypto)?,
    };
    let eph = PKey::from_ec_key(eph_ec).map_err(|_| SealError::Crypto)?;

    let mut deriver = Deriver::new(&eph).map_err(|_| SealError::Crypto)?;
    deriver.set_peer(&peer).map_err(|_| SealError::BadKey)?;
    let secret = deriver.derive_to_vec().map_err(|_| SealError::Crypto)?;

    let key = hkdf_sha256(&secret, HKDF_INFO)?;

    let mut iv = [0u8; IV_LEN];
    rand_bytes(&mut iv).map_err(|_| SealError::Crypto)?;

    let mut crypter = Crypter::new(Cipher::aes_256_gcm(), Mode::Encrypt, &key, Some(&iv))
        .map_err(|_| SealError::Crypto)?;
    let mut ciphertext = vec![0u8; token.len() + Cipher::aes_256_gcm().block_size()];
    let mut n = crypter
        .update(token.as_bytes(), &mut ciphertext)
        .map_err(|_| SealError::Crypto)?;
    n += crypter
        .finalize(&mut ciphertext[n..])
        .map_err(|_| SealError::Crypto)?;
    ciphertext.truncate(n);

    // 12 bytes, not the full 16: the client compares exactly this many.
    let mut aead_tag = [0u8; TAG_LEN];
    crypter
        .get_tag(&mut aead_tag)
        .map_err(|_| SealError::Crypto)?;

    let eph_spki = eph.public_key_to_der().map_err(|_| SealError::Crypto)?;

    let mut blob = Vec::with_capacity(eph_spki.len() + ciphertext.len() + 40);
    blob.extend_from_slice(&1u16.to_be_bytes()); // leading marker, not a TLV
    put_tlv(&mut blob, TAG_PUBKEY, &eph_spki)?;
    put_tlv(&mut blob, TAG_AEAD_TAG, &aead_tag)?;
    put_tlv(&mut blob, TAG_CIPHERTEXT, &ciphertext)?;
    put_tlv(&mut blob, TAG_IV, &iv)?;
    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::bn::BigNumContext;

    fn keypair() -> (EcKey<Private>, Vec<u8>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let k = EcKey::generate(&group).unwrap();
        let pk = PKey::from_ec_key(k.clone()).unwrap();
        (k, pk.public_key_to_der().unwrap())
    }

    /// Decrypt exactly as the client does, from the wire format alone: parse the
    /// TLVs, ECDH, HKDF, AES-GCM with a 12-byte tag. If this and `seal` ever
    /// drift apart the test fails, which is the point -- it is written against
    /// the format, not against the encoder's internals.
    fn open(blob: &[u8], client_priv: &EcKey<Private>) -> Result<String, String> {
        assert_eq!(&blob[..2], &1u16.to_be_bytes(), "leading marker");
        let mut pos = 2usize;
        let (mut pubkey, mut tag, mut ct, mut iv) = (None, None, None, None);
        while pos + 4 <= blob.len() {
            let t = u16::from_be_bytes([blob[pos], blob[pos + 1]]);
            let l = u16::from_be_bytes([blob[pos + 2], blob[pos + 3]]) as usize;
            let v = &blob[pos + 4..pos + 4 + l];
            match t {
                TAG_PUBKEY => pubkey = Some(v),
                TAG_AEAD_TAG => tag = Some(v),
                TAG_CIPHERTEXT => ct = Some(v),
                TAG_IV => iv = Some(v),
                _ => return Err(format!("unknown tag {t}")),
            }
            pos += 4 + l;
        }
        let (pubkey, tag, ct, iv) = (
            pubkey.ok_or("no pubkey")?,
            tag.ok_or("no tag")?,
            ct.ok_or("no ciphertext")?,
            iv.ok_or("no iv")?,
        );
        assert_eq!(tag.len(), 12, "client requires a 12-byte tag");
        assert_eq!(iv.len(), 12, "client requires a 12-byte IV");

        let server_pub = PKey::public_key_from_der(pubkey).map_err(|e| e.to_string())?;
        let me = PKey::from_ec_key(client_priv.clone()).map_err(|e| e.to_string())?;
        let mut d = Deriver::new(&me).map_err(|e| e.to_string())?;
        d.set_peer(&server_pub).map_err(|e| e.to_string())?;
        let secret = d.derive_to_vec().map_err(|e| e.to_string())?;
        let key = hkdf_sha256(&secret, HKDF_INFO).map_err(|e| format!("{e:?}"))?;

        let mut c = Crypter::new(Cipher::aes_256_gcm(), Mode::Decrypt, &key, Some(iv))
            .map_err(|e| e.to_string())?;
        c.set_tag(tag).map_err(|e| e.to_string())?;
        let mut out = vec![0u8; ct.len() + Cipher::aes_256_gcm().block_size()];
        let mut n = c.update(ct, &mut out).map_err(|e| e.to_string())?;
        n += c.finalize(&mut out[n..]).map_err(|e| e.to_string())?;
        out.truncate(n);
        String::from_utf8(out).map_err(|e| e.to_string())
    }

    #[test]
    fn a_sealed_token_opens_with_the_clients_key() {
        let (priv_k, spki) = keypair();
        let token = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let blob = seal(token, &spki, None).unwrap();
        assert_eq!(open(&blob, &priv_k).unwrap(), token);
    }

    #[test]
    fn the_envelope_matches_the_documented_layout() {
        let (_priv_k, spki) = keypair();
        let blob = seal("abc123", &spki, None).unwrap();
        // 0x0001 marker, then pubkey / tag / ciphertext / IV in that order --
        // the order Cisco's own example blob uses.
        assert_eq!(&blob[..2], &[0x00, 0x01]);
        assert_eq!(u16::from_be_bytes([blob[2], blob[3]]), TAG_PUBKEY);
        let pk_len = u16::from_be_bytes([blob[4], blob[5]]) as usize;
        let after_pk = 6 + pk_len;
        assert_eq!(
            u16::from_be_bytes([blob[after_pk], blob[after_pk + 1]]),
            TAG_AEAD_TAG
        );
        assert_eq!(
            u16::from_be_bytes([blob[after_pk + 2], blob[after_pk + 3]]) as usize,
            TAG_LEN
        );
        // Ciphertext is the same length as the token: GCM is a stream cipher.
        let after_tag = after_pk + 4 + TAG_LEN;
        assert_eq!(
            u16::from_be_bytes([blob[after_tag], blob[after_tag + 1]]),
            TAG_CIPHERTEXT
        );
        assert_eq!(
            u16::from_be_bytes([blob[after_tag + 2], blob[after_tag + 3]]) as usize,
            "abc123".len()
        );
    }

    #[test]
    fn every_sealing_is_fresh() {
        let (_p, spki) = keypair();
        let a = seal("abc123", &spki, None).unwrap();
        let b = seal("abc123", &spki, None).unwrap();
        assert_ne!(a, b, "ephemeral key and IV must not repeat");
    }

    #[test]
    fn a_token_the_client_would_reject_is_refused_here() {
        let (_p, spki) = keypair();
        // The client's decoder requires alphanumeric, so base64 padding and the
        // base64 alphabet's + and / are all out.
        for bad in ["", "abc=", "a+b", "a/b", "a b", "a-b", "aä"] {
            assert_eq!(seal(bad, &spki, None), Err(SealError::BadToken), "{bad:?}");
        }
        assert_eq!(
            seal(&"a".repeat(MAX_TOKEN_LEN + 1), &spki, None),
            Err(SealError::BadToken)
        );
    }

    #[test]
    fn a_key_that_is_not_a_p256_point_is_refused() {
        assert_eq!(seal("abc123", b"", None), Err(SealError::BadKey));
        assert_eq!(seal("abc123", b"not der at all", None), Err(SealError::BadKey));

        // A well-formed RSA key: right container, wrong algorithm.
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let rsa_der = PKey::from_rsa(rsa).unwrap().public_key_to_der().unwrap();
        assert_eq!(seal("abc123", &rsa_der, None), Err(SealError::BadKey));

        // A P-384 key: right algorithm, wrong curve.
        let g384 = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let k384 = PKey::from_ec_key(EcKey::generate(&g384).unwrap()).unwrap();
        assert_eq!(
            seal("abc123", &k384.public_key_to_der().unwrap(), None),
            Err(SealError::BadKey)
        );
    }

    #[test]
    fn a_point_off_the_curve_is_refused() {
        // Take a valid encoding and corrupt the point. check_key() is what
        // stops this reaching the ECDH.
        let (_p, spki) = keypair();
        let mut bad = spki.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        assert_eq!(seal("abc123", &bad, None), Err(SealError::BadKey));
    }

    /// RFC 5869 Test Case 3: SHA-256, zero-length salt, zero-length info. An
    /// absent salt is defined as HashLen zero octets, which is exactly the salt
    /// this function passes, so the published OKM applies verbatim — and HKDF's
    /// expand is a prefix-stable stream, so the first 32 bytes of that 42-byte
    /// vector are what a 32-byte derivation must produce.
    ///
    /// A published vector rather than one captured from our own previous
    /// implementation: this proves the construction is really HKDF, not merely
    /// that it still does whatever it used to.
    #[test]
    fn hkdf_matches_rfc5869_test_case_3() {
        const IKM: [u8; 22] = [0x0b; 22];
        const OKM_32: [u8; 32] = [
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
            0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
            0x3c, 0x73, 0x8d, 0x2d,
        ];
        assert_eq!(hkdf_sha256(&IKM, b"").unwrap(), OKM_32);
    }

    /// The AC_ECIES derivation itself, pinned to the byte. Every Cisco Secure
    /// Client already enrolled decrypts against this; a change here is a silent
    /// fleet-wide login failure, so it is a fixed vector and not a round trip
    /// through our own encoder.
    #[test]
    fn the_ac_ecies_derivation_is_byte_for_byte_unchanged() {
        const EXPECTED: [u8; 32] = [
            0x6f, 0x8d, 0x66, 0x7c, 0xc6, 0x32, 0xdd, 0xba, 0x92, 0x0d, 0x38, 0xb1, 0x41, 0x57,
            0x86, 0x84, 0xb3, 0xc5, 0x8a, 0xa5, 0xa3, 0x0f, 0x1d, 0x17, 0x86, 0xdd, 0x16, 0x20,
            0x23, 0xdc, 0x6c, 0x51,
        ];
        assert_eq!(hkdf_sha256(&[7u8; 32], HKDF_INFO).unwrap(), EXPECTED);

        // Both inputs are load-bearing.
        assert_ne!(hkdf_sha256(&[7u8; 32], b"OTHER").unwrap(), EXPECTED);
        assert_ne!(hkdf_sha256(&[8u8; 32], HKDF_INFO).unwrap(), EXPECTED);
    }

    #[test]
    fn the_ephemeral_key_is_a_valid_uncompressed_p256_point() {
        // The client imports this with a strict DER parser; make sure we emit a
        // plain uncompressed SPKI rather than anything exotic.
        let (_p, spki) = keypair();
        let blob = seal("abc123", &spki, None).unwrap();
        let pk_len = u16::from_be_bytes([blob[4], blob[5]]) as usize;
        let der = &blob[6..6 + pk_len];
        let pk = PKey::public_key_from_der(der).unwrap();
        let ec = pk.ec_key().unwrap();
        ec.check_key().unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let point = ec
            .public_key()
            .to_bytes(
                ec.group(),
                openssl::ec::PointConversionForm::UNCOMPRESSED,
                &mut ctx,
            )
            .unwrap();
        assert_eq!(point.len(), 65, "uncompressed P-256 point");
        assert_eq!(point[0], 0x04);
    }
}
