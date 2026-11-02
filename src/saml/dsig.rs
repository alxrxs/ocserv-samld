//! Algorithm identifiers and the raw crypto for XML Signature.
//!
//! The primitives come from the distribution's OpenSSL 3 (via the `openssl`
//! crate) rather than a bundled Rust implementation: it is the library the
//! rest of the host already depends on, and it is patched by the same updates
//! as everything else there.
//!
//! Only algorithms this daemon is willing to accept are listed. Anything else —
//! SHA-1, RSA-MD5, and in particular the HMAC family, where treating a
//! symmetric algorithm as if it were a signature is a total bypass — has no
//! mapping and is rejected as an unknown URI. The URI also has to agree with
//! the configured key's own type, so an `rsa-*` SignatureMethod cannot end up
//! running ECDSA against an EC IdP key.

use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Public};
use openssl::rsa::Padding;
use openssl::sign::Verifier;

use crate::error::Reject;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    pub(super) fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            "http://www.w3.org/2001/04/xmlenc#sha256" => Some(Self::Sha256),
            "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some(Self::Sha384),
            "http://www.w3.org/2001/04/xmlenc#sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    fn md(self) -> MessageDigest {
        match self {
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha384 => MessageDigest::sha384(),
            Self::Sha512 => MessageDigest::sha512(),
        }
    }

    pub(super) fn digest(self, data: &[u8]) -> Result<Vec<u8>, Reject> {
        openssl::hash::hash(self.md(), data)
            .map(|d| d.to_vec())
            .map_err(|_| Reject::Internal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SigAlg {
    Rsa(DigestAlg),
    Ecdsa(DigestAlg),
}

impl SigAlg {
    pub(super) fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => {
                Some(Self::Rsa(DigestAlg::Sha256))
            }
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => {
                Some(Self::Rsa(DigestAlg::Sha384))
            }
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => {
                Some(Self::Rsa(DigestAlg::Sha512))
            }
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => {
                Some(Self::Ecdsa(DigestAlg::Sha256))
            }
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => {
                Some(Self::Ecdsa(DigestAlg::Sha384))
            }
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => {
                Some(Self::Ecdsa(DigestAlg::Sha512))
            }
            _ => None,
        }
    }

    fn digest(self) -> DigestAlg {
        match self {
            Self::Rsa(d) | Self::Ecdsa(d) => d,
        }
    }

    /// The key type this URI names. `Verifier` is willing to check whatever
    /// signature the key's own algorithm implies, so without this the URI would
    /// pin the digest but not the signature algorithm actually run.
    fn key_id(self) -> Id {
        match self {
            Self::Rsa(_) => Id::RSA,
            Self::Ecdsa(_) => Id::EC,
        }
    }
}

/// True when `signature` is a valid signature over `data` under any of `keys`.
///
/// Multiple keys exist so that an IdP signing-key rollover does not need a
/// flag-day: metadata routinely publishes the outgoing and incoming key at once.
pub(super) fn verify(
    keys: &[PKey<Public>],
    alg: SigAlg,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, Reject> {
    for key in keys {
        // A key of another type is not a candidate for this URI at all: an EC
        // key otherwise verifies a DER ECDSA signature under an `rsa-*`
        // SignatureMethod, which is the allowlist failing to bind.
        if key.id() != alg.key_id() {
            continue;
        }
        let ok = match alg {
            SigAlg::Rsa(_) => verify_one(key, alg, data, signature)?,
            // XML Signature carries ECDSA as the raw r||s pair (IEEE P1363),
            // while OpenSSL expects the DER SEQUENCE.
            SigAlg::Ecdsa(_) => match p1363_to_der(signature) {
                Some(der) => verify_one(key, alg, data, &der)?,
                None => false,
            },
        };
        if ok {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_one(
    key: &PKey<Public>,
    alg: SigAlg,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, Reject> {
    // A key OpenSSL will not build a Verifier for is a rejected signature, not
    // an internal error.
    let Ok(mut verifier) = Verifier::new(alg.digest().md(), key) else {
        return Ok(false);
    };
    // Already the default for an RSA key; set anyway so the `rsa-*` URIs mean
    // PKCS#1 v1.5 by statement rather than by OpenSSL's choice. RSA-PSS has its
    // own URIs and this daemon implements none of them.
    if matches!(alg, SigAlg::Rsa(_)) && verifier.set_rsa_padding(Padding::PKCS1).is_err() {
        return Ok(false);
    }
    if verifier.update(data).is_err() {
        return Ok(false);
    }
    Ok(verifier.verify(signature).unwrap_or(false))
}

fn p1363_to_der(signature: &[u8]) -> Option<Vec<u8>> {
    if signature.is_empty() || signature.len() % 2 != 0 {
        return None;
    }
    let (r, s) = signature.split_at(signature.len() / 2);
    let r = BigNum::from_slice(r).ok()?;
    let s = BigNum::from_slice(s).ok()?;
    EcdsaSig::from_private_components(r, s).ok()?.to_der().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::rsa::Rsa;

    /// Sign `data` with `key` under `md`, in whatever form OpenSSL emits — DER
    /// for ECDSA, which is exactly the shape the confusion test needs.
    fn sign(key: &PKey<openssl::pkey::Private>, md: MessageDigest, data: &[u8]) -> Vec<u8> {
        let mut signer = openssl::sign::Signer::new(md, key).unwrap();
        signer.update(data).unwrap();
        signer.sign_to_vec().unwrap()
    }

    fn public_of(key: &PKey<openssl::pkey::Private>) -> PKey<Public> {
        PKey::public_key_from_pem(&key.public_key_to_pem().unwrap()).unwrap()
    }

    /// Every accepted algorithm actually verifies a real signature.
    ///
    /// Without this the allowlist is only tested in the *negative*: mutation
    /// testing could delete the SHA-384, SHA-512 and all three ECDSA arms and
    /// the whole suite stayed green, because every other test signs with
    /// RSA-SHA256. Deleting an arm is fail-closed, so this was never a
    /// vulnerability -- it was six accepted algorithms nothing proved the
    /// daemon could accept, which is exactly what an IdP key or digest rollover
    /// would land on.
    #[test]
    fn every_accepted_algorithm_verifies_a_real_signature() {
        let rsa = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("pkey");
        let ec = |nid| {
            let group = EcGroup::from_curve_name(nid).expect("group");
            PKey::from_ec_key(EcKey::generate(&group).expect("ec")).expect("pkey")
        };
        let p256 = ec(Nid::X9_62_PRIME256V1);
        let p384 = ec(Nid::SECP384R1);
        let p521 = ec(Nid::SECP521R1);

        let cases: [(&str, &PKey<openssl::pkey::Private>, MessageDigest, usize); 6] = [
            ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", &rsa, MessageDigest::sha256(), 0),
            ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", &rsa, MessageDigest::sha384(), 0),
            ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", &rsa, MessageDigest::sha512(), 0),
            // The P-1363 pair is field-sized, not digest-sized: P-521 rounds up
            // to 66 bytes per component.
            ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", &p256, MessageDigest::sha256(), 32),
            ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", &p384, MessageDigest::sha384(), 48),
            ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", &p521, MessageDigest::sha512(), 66),
        ];

        for (uri, key, md, field) in cases {
            let alg = SigAlg::from_uri(uri).unwrap_or_else(|| panic!("{uri} must map"));
            let der = sign(key, md, b"payload");
            let signature = if field == 0 {
                der
            } else {
                // XML Signature carries ECDSA as r||s, each left-padded to the
                // field size; OpenSSL signs to DER.
                let parsed = EcdsaSig::from_der(&der).expect("der ecdsa");
                let mut p1363 = vec![0u8; field * 2];
                let (r, s) = (parsed.r().to_vec(), parsed.s().to_vec());
                p1363[field - r.len()..field].copy_from_slice(&r);
                p1363[field * 2 - s.len()..].copy_from_slice(&s);
                p1363
            };
            let pubkey = public_of(key);
            assert!(
                verify(&[pubkey], alg, b"payload", &signature).expect("verify"),
                "{uri} must verify its own signature"
            );
            // And the same signature over different data must not.
            assert!(
                !verify(&[public_of(key)], alg, b"other", &signature).expect("verify"),
                "{uri} must reject a signature over other data"
            );
        }
    }

    /// `DigestMethod` is a separate allowlist from `SignatureMethod` and needs
    /// its own coverage: the SHA-384 and SHA-512 arms of `DigestAlg::from_uri`
    /// survived mutation because every signature test drives `SigAlg::from_uri`
    /// instead, and the two are only wired together inside `check_signature`.
    #[test]
    fn every_accepted_digest_maps_and_produces_its_own_length() {
        for (uri, len) in [
            ("http://www.w3.org/2001/04/xmlenc#sha256", 32usize),
            ("http://www.w3.org/2001/04/xmldsig-more#sha384", 48),
            ("http://www.w3.org/2001/04/xmlenc#sha512", 64),
        ] {
            let alg = DigestAlg::from_uri(uri).unwrap_or_else(|| panic!("{uri} must map"));
            let digest = alg.digest(b"payload").expect("digest");
            assert_eq!(digest.len(), len, "{uri}");
            // Distinct from the others, so a wrong arm cannot pass by accident.
            assert_ne!(digest, alg.digest(b"other").expect("digest"), "{uri}");
        }
    }

    /// The P-1363 pair has to split evenly into r and s.
    ///
    /// This guard is an early-out, not a correctness gate, and mutation makes
    /// that explicit: dropping it lets an odd-length pair reach `split_at`,
    /// which is safe, produces a nonsensical r/s and fails verification anyway.
    /// The test therefore pins the *observable* behaviour -- refused -- and the
    /// `||`-to-`&&` mutant on the guard is a documented equivalent, because both
    /// forms return `false` for every input.
    #[test]
    fn an_ecdsa_signature_of_odd_length_is_refused() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("group");
        let ec = PKey::from_ec_key(EcKey::generate(&group).expect("ec")).expect("pkey");
        let alg = SigAlg::Ecdsa(DigestAlg::Sha256);
        for bad in [vec![], vec![0u8; 63], vec![0u8; 65]] {
            assert!(
                !verify(&[public_of(&ec)], alg, b"payload", &bad).expect("verify"),
                "a {}-byte P-1363 pair must be refused",
                bad.len()
            );
        }
    }

    #[test]
    fn unsafe_algorithms_have_no_mapping() {
        for uri in [
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
        ] {
            assert!(SigAlg::from_uri(uri).is_none(), "{uri} must be rejected");
        }
        assert!(DigestAlg::from_uri("http://www.w3.org/2000/09/xmldsig#sha1").is_none());
    }

    #[test]
    fn rsa_roundtrip_and_wrong_key() {
        let a = Rsa::generate(2048).unwrap();
        let b = Rsa::generate(2048).unwrap();
        let priv_a = PKey::from_rsa(a.clone()).unwrap();
        let pub_a = PKey::public_key_from_pem(&a.public_key_to_pem().unwrap()).unwrap();
        let pub_b = PKey::public_key_from_pem(&b.public_key_to_pem().unwrap()).unwrap();

        let sig = sign(&priv_a, MessageDigest::sha256(), b"payload");

        let alg = SigAlg::Rsa(DigestAlg::Sha256);
        assert!(verify(&[pub_a], alg, b"payload", &sig).unwrap());
        assert!(!verify(&[pub_b], alg, b"payload", &sig).unwrap());
    }

    #[test]
    fn an_rsa_signature_method_never_runs_ecdsa() {
        // The SignatureMethod URI has to bind the algorithm, not merely the
        // digest: `Verifier` will happily check a DER ECDSA signature under an
        // EC key whatever URI asked for it, so an `rsa-*` method against an EC
        // IdP key must be refused before the key is ever used.
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let der = sign(&ec, MessageDigest::sha256(), b"payload");

        assert!(!verify(
            &[public_of(&ec)],
            SigAlg::Rsa(DigestAlg::Sha256),
            b"payload",
            &der
        )
        .unwrap());
    }

    #[test]
    fn an_ecdsa_signature_method_never_runs_rsa() {
        let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let sig = sign(&rsa, MessageDigest::sha256(), b"payload");

        assert!(!verify(
            &[public_of(&rsa)],
            SigAlg::Ecdsa(DigestAlg::Sha256),
            b"payload",
            &sig
        )
        .unwrap());
    }

    #[test]
    fn ecdsa_roundtrips_through_the_p1363_pair() {
        // The control for the two tests above: the matching URI still works, so
        // "refused" there is the key-type check and not a broken ECDSA path.
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let der = sign(&ec, MessageDigest::sha256(), b"payload");

        // XML Signature carries r||s, each padded to the field size.
        let parsed = EcdsaSig::from_der(&der).unwrap();
        let mut p1363 = vec![0u8; 64];
        let (r, s) = (parsed.r().to_vec(), parsed.s().to_vec());
        p1363[32 - r.len()..32].copy_from_slice(&r);
        p1363[64 - s.len()..].copy_from_slice(&s);

        let alg = SigAlg::Ecdsa(DigestAlg::Sha256);
        assert!(verify(&[public_of(&ec)], alg, b"payload", &p1363).unwrap());
        assert!(!verify(&[public_of(&ec)], alg, b"other", &p1363).unwrap());
    }
}
