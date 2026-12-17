# Design

ocserv-samld does the part of a SAML login that is dangerous to do in ocserv: parsing, canonicalising and verifying XML that arrives from unauthenticated users. This document explains how the code is structured to make that safe. The wire protocol is specified in [PROTOCOL.md](../PROTOCOL.md).

## Verify before read, in the type system

All XML handling lives in one module, [`src/saml/`](../src/saml/mod.rs). Rust's privacy is per module, which lets the compiler enforce the rule that nothing in an assertion is read before its signature is verified:

1. **`parse()` returns an `UnverifiedResponse`.** It owns the parsed document, whose type is not visible outside the module. The only thing it exposes is its `Envelope`: the response-level `Status`, `Destination` and `InResponseTo`, which are used only to reject. There is no accessor for a subject, an attribute or a condition.
2. **`verify()` consumes the `UnverifiedResponse`** and is the only constructor of `VerifiedAssertion`. The unverified handle does not outlive the call.
3. **`VerifiedAssertion` is built by re-parsing the canonical bytes whose digest the signature covers.** The document the client sent is dropped at that point.

Step 3 makes XML signature wrapping unrepresentable rather than merely tested for. Every wrapping attack gets a verifier to check a signature over one element and then read the subject from another. Here the subject is read from the verified bytes themselves, so the signed element and the element the subject comes from are the same bytes by construction. This relies on canonicalisation being a fixed point (re-parsing and re-canonicalising its output gives the same bytes), which the test suite checks; see [testing.md](testing.md).

The same principle applies to errors and logs. `Reject` is an enum without fields, so an error token cannot carry parser output or text from the request. `client_ip` is only logged, after being re-rendered from a parsed IP address.

## Accepted XML and XML-DSig

The accepted profile is deliberately narrow. Every construct that is not implemented cannot be mis-canonicalised, and refusing something valid fails a login, which is the safe direction.

| | |
|---|---|
| Response | Exactly one `saml:Assertion`, a direct child of `samlp:Response`. |
| Signature placement | A direct child of that response or of that assertion, nowhere else. |
| Signature choice | The assertion's signature if present; otherwise the response's, which covers the assertion inside it. |
| Reference | `URI` must be `#` followed by the `ID` of the element the signature is enveloped in. No document-wide ID lookup is performed, so duplicate or attacker-chosen IDs have nothing to confuse. |
| Transforms | Exactly enveloped-signature, then exclusive canonicalisation. |
| Canonicalisation | Exclusive XML Canonicalization 1.0 without comments; `InclusiveNamespaces/@PrefixList` is honoured. |
| Algorithms | RSA PKCS#1 v1.5 and ECDSA, with SHA-256, SHA-384 or SHA-512. SHA-1, MD5 and HMAC are not accepted. |
| `ds:KeyInfo` | Ignored. Trust comes only from the configured certificates. |
| `InResponseTo` | Solicited: must equal the request ID on the response and on the bearer confirmation; a missing value is a mismatch. Unsolicited: must be absent on both. |
| XML | UTF-8 only. No DTD, no processing instructions, no comments, no numeric character references; only the five predefined entities. An XML declaration only before the root. Depth at most 64, at most 10,000 nodes, 64 attributes per element and 128 namespace declarations in scope. |

The numeric limits bound memory and CPU, not syntax, because all of this is parsed before authentication. The parsed document costs about 200 bytes for a six-byte element such as `<p:x/>`, so the node limit is what keeps a 1 MiB request from costing tens of megabytes. Prefix resolution scans the namespaces in scope once per element and per prefixed attribute, so the scope limit keeps a pile of `xmlns:` declarations from making it quadratic. A real SAML response has about 50 nodes and six prefixes in scope, two orders of magnitude below the limits.

Refusing comments removes the comment-truncation family of signature-wrapping attacks (CVE-2017-11427 and related): they rely on the canonicaliser and the reader disagreeing about where a text node ends. Refusing numeric character references removes a similar ambiguity: once unescaped, a literal tab and `&#9;` are indistinguishable, so accepting both would make the canonical form depend on how the input was written.

The response envelope is not covered by the signature when only the assertion is signed, which is common. `Status`, `Destination` and `InResponseTo` on the response are therefore used only to reject; the audience, recipient and validity windows come from the signed assertion, and the bearer confirmation's `InResponseTo` is checked as well as the response's.

## Dependencies

The crate has eight direct dependencies, each justified in [`Cargo.toml`](../Cargo.toml), and `Cargo.lock` is committed. There is no async runtime, date library, logging framework or SAML library.

| Crate | Use |
|-------|-----|
| `openssl` | Digests, RSA and ECDSA verification, X.509, and TLS to the database. Links the system's OpenSSL 3. |
| `quick-xml` | XML pull parser with no DTD support at all; DOCTYPE and entity references surface as events the daemon refuses. |
| `base64` | Decoding the `SAMLResponse` and encoding requests. |
| `flate2` | DEFLATE for the HTTP-Redirect binding, using the system's zlib. |
| `serde`, `serde_json` | The JSON wire protocol. |
| `toml` | The configuration file. |
| `mysql` | The optional shared replay cache. |

`mysql` accounts for most of the dependency tree. It is reached only after a signature has been verified, the only client-influenced value passed to it is the assertion ID (at most 256 bytes, as a bound parameter), and its own untrusted input is the reply of a database the operator runs.

### Why not an existing SAML library

`samael`, the maintained Rust SAML crate, was not used, for three reasons:

- Its signature verification calls `xmlsec1` and `libxml2` through FFI, which would put a large C parser back on the pre-authentication path that this daemon exists to remove from ocserv. libxml2 is [effectively unmaintained](https://lwn.net/Articles/1025971/) and no longer handles security reports under embargo.
- Its API returns a parsed `Response` whose assertions are readable before verification, so the guarantee above would have to be built on top of it anyway.
- It is a `0.0.x` crate with a single maintainer and no security policy.

It has no published advisory; this is a judgement about attack surface and API shape. The pure-Rust XML-DSig crates are less mature still. The cost of this choice is that canonicalisation and the signature profile are implemented here, about 200 lines for canonicalisation, which is why they are tested against libxml2 and `xmlsec1` (see [testing.md](testing.md)).

## Failure handling

- The crate is `#![forbid(unsafe_code)]`. The daemon reads its uids from `/proc/self/status` rather than calling into libc to refuse running as root.
- Outside tests, `clippy::unwrap_used` and `clippy::expect_used` are denied, so the request path has no unchecked panics.
- Each connection runs on its own thread, and the release profile unwinds on panic, so a panic drops only that connection, which ocserv reads as an authentication failure. The connection slot is released by a `Drop` guard, so a panic cannot leak it.
- The release profile enables `overflow-checks`, so an integer overflow becomes a dropped connection rather than a wrong number in a security decision.
- Running out of file descriptors or memory in `accept` makes the daemon back off briefly and continue, rather than exit.

## Transport

- One request per connection, framed by a 4-byte big-endian length. A declared length above 1 MiB closes the connection before anything is allocated. The body buffer grows in 16 KiB steps as bytes arrive, so declaring a large frame and sending nothing costs little.
- Reading the request and writing the reply share one absolute deadline set when the connection is accepted, so a peer that sends one byte at a time is still disconnected after `read_timeout_secs`.
- At most `max_connections` connections are served at once; any beyond that are closed immediately rather than queued.
- The socket is bound inside a fresh private directory created with mode `0700`, set to mode `0600` there, and then renamed into place. It is therefore never reachable with a wider mode at any path, whatever the process umask.
