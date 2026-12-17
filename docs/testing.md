# Testing

| Suite | Command | Needs |
|-------|---------|-------|
| Unit and integration tests | `cargo test` | `python3` with `lxml` |
| Lints | `cargo clippy --all-targets -- -D warnings` | |
| Fuzzing | `cargo +nightly fuzz run <target>` | nightly Rust, `cargo-fuzz` |
| Bounded proofs | `cargo kani` | [Kani](https://github.com/model-checking/kani) |
| Mutation testing | `cargo mutants` | `cargo-mutants` |
| Adversarial corpus | `tests/adversarial/run.py` | a running daemon, `python3`, `openssl` |

## `cargo test`

The suite needs no network and no fixtures on disk: a throwaway RSA key and certificate are generated in-process.

Most fixtures are written directly in exclusive-canonical form by a separate, hand-written serialiser in [`tests/common/`](../tests/common/mod.rs), and the digest is taken over those literal bytes. The daemon's canonicaliser is therefore checked against an independent implementation, and a one-byte disagreement fails every positive test. Two further fixtures, an assertion-signed and a response-signed response in the shape a common IdP produces, were signed by `xmlsec1` and are kept byte for byte.

- [`tests/wrapping.rs`](../tests/wrapping.rs): XML signature-wrapping attacks, each carrying a genuinely valid signature by the trusted IdP: a forged sibling assertion, a forged sibling reusing the real ID, the real assertion buried in the forgery's `Advice`, a decoy `Reference` pointing at an assertion hidden in `ds:Object`, a signature relocated to the response, and a second signature hidden in the subject. Also a wrong key, tampering after signing, a certificate offered in `KeyInfo`, a SHA-1 digest, an HMAC signature method, a missing or unrecognised transform, inclusive canonicalisation, and ID length bounds. Two control tests check that the reused signature is valid on its own and that the forged assertion carries a different subject, so the attack tests cannot pass for the wrong reason.
- [`tests/validation.rs`](../tests/validation.rs): both accepted signature placements; every validity check at its exact boundary second, with `now` pinned rather than read from the clock; status, audience, destination, recipient, both lifetimes, solicited and unsolicited `InResponseTo`; replay, including that a refused response does not consume its ID; user name and group extraction and their character rules; loading keys from PEM and from metadata, and key rollover; external entities, entity-expansion bombs, comments, numeric character references, malformed base64 and XML, oversized input; and a deterministic mutation test asserting that no altered byte ever authenticates a different user or panics.
- [`tests/transport.rs`](../tests/transport.rs): framing, the 1 MiB limit, empty and short frames, a length prefix that understates the body, stalling and slowly dribbling clients against the absolute deadline, one request per connection, the connection limit and its recovery, socket mode `0600` with nothing left behind, binding under the example unit's umask, the reply shapes of `start` and `logout`, and malformed or wrongly versioned requests.
- Unit tests next to the code: one real signature per accepted algorithm (RSA and ECDSA at SHA-256, SHA-384 and SHA-512) and per digest, so no accepted algorithm is untested; the namespace-declaration rules; reading signing keys from metadata, never an `encryption` key; the parser's resource limits and entity handling; the replay cache's capacity rule under churn and under a flood around a live entry; configuration bounds and fail-closed loading; and the server's framing, connection slots and logging, including that a log line never carries the user name.

## Canonicalisation against libxml2 and `xmlsec1`

Canonicalisation is the bridge between what the IdP signed and what the daemon reads, so a single disagreeing byte is a signature-wrapping bug. It is checked three ways, all within `cargo test`:

- **Pinned `xmlsec1` output.** 22 cases in [`src/saml/c14n.rs`](../src/saml/c14n.rs) carry the exact bytes that `xmlsec1 --sign --store-references --print-debug` digested. They cover namespace propagation and `InclusiveNamespaces/@PrefixList` including `#default`, attribute and namespace ordering, `xmlns=""`, `xml:*` attributes, line-ending and attribute-value normalisation, entity and CDATA folding, pruning of unused declarations, and the enveloped-signature omission.
- **Differential against libxml2.** [`tests/c14n-differential/`](../tests/c14n-differential/) generates a deterministic cartesian product of namespace scopes, prefixes, redeclarations, `xml:*` attributes, attribute orders, text, CDATA, entity references and whitespace: 4,527 documents. Each is canonicalised from every one of its elements, not only the root, because a signature's apex is a subtree with partly inherited namespace scope. The resulting 14,900 cases must match libxml2 (through `lxml`) byte for byte, and the test fails if the corpus shrinks.
- **Fixed point.** Over the same corpus, re-parsing and re-canonicalising the canonical output must give the same bytes. The verify-before-read design depends on this: the subject is read by re-parsing the signed canonical bytes, which must mean the same document that was digested. The test also requires that more than half the cases are actually rewritten by the first pass, so it cannot pass on already-canonical input alone.

`lxml` silently ignores a `#default` entry in `PrefixList`, so it is not used as the reference for `PrefixList`; those cases are pinned to `xmlsec1` output instead.

## Fuzzing

Two [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets live in [`fuzz/`](../fuzz/), with seed corpora in `fuzz/seeds/`:

- `validate_response` runs the whole client-reachable path in one call: base64, the XML reader, canonicalisation, digest and signature verification, then every window, audience and replay check. The property is totality: no panic, overflow or unbounded allocation. A panic would only drop one connection, but an unauthenticated peer could repeat it freely.
- `parse_xsd_datetime` checks that the hand-written `xs:dateTime` parser never panics and that every value it parses round-trips through the formatter within years 0000 to 9999. The two instants a UTC offset can push outside that range are pinned as unit tests in [`src/time.rs`](../src/time.rs).

```bash
cargo +nightly fuzz run validate_response
cargo +nightly fuzz run parse_xsd_datetime
```

## Bounded proofs

`cargo kani` checks four harnesses in [`src/time.rs`](../src/time.rs), the code that turns attacker-supplied timestamps into numbers:

- `digits_cannot_overflow`: four digit bytes always give a value in 0 to 9999.
- `civil_days_round_trip`: the date conversions are inverses of each other over every date the grammar can express.
- `accepted_field_values_are_bounded`: every timestamp the parser accepts lies within a day of years 0000 to 9999, far from `i64` overflow, so the time arithmetic in validation cannot overflow.
- `prefix_checks_force_ascii`: any 19-byte prefix that passes the parser's separator and digit checks is all ASCII, so slicing at byte 19 cannot panic.

Each harness has been checked for vacuity by negating its conclusion and confirming that Kani refutes it. Proving totality of the parser over arbitrary UTF-8 is not tractable with Kani, because the cost is dominated by unrolling the standard library's UTF-8 validation; that property is covered by the fuzz target and unit tests instead.

## Mutation testing

[`.cargo/mutants.toml`](../.cargo/mutants.toml) scopes `cargo mutants` to the client-reachable code (`src/saml/`, `validate.rs`, `time.rs`, `b64.rs`, `proto.rs`) and excludes the Kani harnesses, which `cargo test` does not compile. The mutants that survive are equivalent, for example an off-by-one on a resource limit that no input can reach exactly, a guard that the XML parser already enforces, or the wall-clock read that every decision takes as a parameter instead. Each is documented in a comment at the code it concerns.

## Adversarial corpus

[`tests/adversarial/`](../tests/adversarial/README.md) is an independent client that speaks the wire protocol to a running daemon. It was not written against this implementation's internals. It sends signature-wrapping, replay, wrong-key, XXE, entity-expansion, validity-window, audience and framing attacks, and requires a valid control assertion to be accepted so that a wall of refusals cannot pass for the wrong reason. Its wrapping fixtures verify under `xmlsec1`, so they are live attacks rather than broken XML. See its README for how to run it.
