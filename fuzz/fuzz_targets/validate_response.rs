#![no_main]
//! Totality of the whole attacker-reachable path.
//!
//! One `validate_at` call is base64, the XML reader, exclusive
//! canonicalisation, digest and signature verification, and then every window,
//! audience and replay check. The property is not "it rejects" -- every input
//! here is expected to be rejected -- it is that it *returns*: no panic, no
//! overflow (the crate builds with `overflow-checks`), no unbounded allocation
//! and no hang, whatever arrives.
//!
//! A panic on this path drops one connection and the shim reads that as an
//! authentication failure, so containment is real. It is still a bug, because
//! the input that causes it is free for an unauthenticated peer to repeat.
//!
//! The IdP key is generated per process, so a fuzzed input will not carry a
//! valid signature and the post-verification code is not what this explores.
//! That half is covered by `tests/validation.rs`, which mutates the bytes of a
//! *genuinely signed* assertion and asserts no flipped byte changes who is
//! logged in.

use std::sync::OnceLock;

use base64::Engine;
use libfuzzer_sys::fuzz_target;
use ocserv_samld::config::Config;
use ocserv_samld::validate::Validator;

fn validator() -> &'static Validator {
    static V: OnceLock<Validator> = OnceLock::new();
    V.get_or_init(|| {
        let config: Config = toml::from_str(
            r#"
sp_entity_id = "https://vpn.example.com/saml"
acs_url = "https://vpn.example.com/saml/acs"
username_from = "nameid"
"#,
        )
        .expect("fuzz config parses");
        let rsa = openssl::rsa::Rsa::generate(2048).expect("keygen");
        let key = openssl::pkey::PKey::public_key_from_pem(
            &rsa.public_key_to_pem().expect("public pem"),
        )
        .expect("public key");
        Validator::with_keys(config, vec![key]).expect("validator")
    })
}

fuzz_target!(|data: &[u8]| {
    // A fixed `now` rather than the wall clock: an input that only reproduces
    // at one instant is not a reproducer.
    const NOW: i64 = 1_785_501_296; // 2026-07-31T12:34:56Z

    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 2 {
        // The field exactly as it arrives from the browser form post: the
        // base64 decoder's own grammar, whitespace and padding included.
        0 => {
            if let Ok(s) = std::str::from_utf8(rest) {
                let _ = validator().validate_at(s, NOW);
            }
        }
        // The decoded document, so the mutator spends its budget on XML rather
        // than on producing valid base64. This is the mode that reaches the
        // parser, the canonicaliser and the digest.
        _ => {
            let _ = validator().validate_at(&base64::engine::general_purpose::STANDARD.encode(rest), NOW);
        }
    }
});
