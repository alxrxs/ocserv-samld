# ocserv-samld — interface contract

**This file is the coordination point between the Rust daemon and the ocserv C shim. Both sides implement exactly this. Do not change it unilaterally.**

## Shape

ocserv keeps only the AnyConnect *protocol* in C (it must — Secure Client requires the headend itself to emit the ASA `sso-v2` handshake). Everything security-relevant — XML parsing, signature verification, condition checking, replay defence — lives in `ocserv-samld`, a Rust daemon reached over a unix socket. The C side never parses XML.

## Transport

- `SOCK_STREAM` unix sockets, which decide who may ask for what. Daemon runs **non-root**.
  - The **main socket** (`socket_path`) serves every operation. It is `0600`, owned by the daemon's user, so only root — the ocserv process that authenticates (sec-mod) — can connect. ocserv's internet-facing workers must never reach it: one that could would be able to ask for verdicts and spend the replay entry of every assertion it carries.
  - The optional **seal socket** (`seal_socket_path`) serves `seal_sso_token` alone, for a client whose worker seals the token itself. It is `0660`, its group the daemon's process group (`Group=ocserv` under the shipped unit). Any other operation on it is answered `forbidden`, in that operation's shape.
- The daemon's built-in default is `/run/ocserv-samld.sock`, but **under the shipped systemd unit both sockets must be inside `/run/ocserv-samld/`**: the daemon is non-root and `/run` is `root:root 0755`, so it cannot create a socket directly there — `bind()` is `EACCES`. The unit gives it `RuntimeDirectory=ocserv-samld` (`0710 ocserv-samld:ocserv`) to bind inside, which systemd also tears down on stop so no stale inode survives.
- One request per connection; daemon closes after replying. No keep-alive, no pipelining.
- Framing: **4-byte big-endian unsigned length**, then that many bytes of UTF-8 JSON.
- **Hard cap 1 MiB** per frame on both sides. Over-long frame ⇒ close immediately, no reply.
- Daemon applies a read timeout (default 5s) and drops slow clients.

## Request

Four operations, selected by `op`. All are framed identically and all are subject to every transport rule above. Each operation's own fields are required, and a field belonging to another operation is refused as `malformed`.

```json
{ "v": 1, "op": "start", "relay_state": "<the caller's state>" }
{ "v": 1, "op": "validate", "saml_response": "<base64 as received from the client>", "in_response_to": "<request_id from start>", "client_ip": "203.0.113.7" }
{ "v": 1, "op": "seal_sso_token", "token": "<alphanumeric>", "client_key": "<base64url SPKI DER>" }
{ "v": 1, "op": "logout", "logout_hint": "<logout_hint from validate>" }
```

`start` begins an SP-initiated login (see below). `relay_state` is 1–80 characters of `A–Z a–z 0–9 - _`: SAML bindings §3.4.3 caps RelayState at 80 bytes, and the alphabet needs no escaping anywhere the value travels.

`saml_response` is the raw, untrusted, base64 `SAMLResponse` form field; ASCII whitespace in it is ignored, as identity providers may wrap it. `in_response_to` is the `request_id` that `start` returned for this login — anything not of that shape is `malformed` — and absent for an unsolicited one. `client_ip` is advisory, for logging/rate-limiting only — it MUST NOT affect the validation verdict.

`logout` signs a session out at the IdP (see below). `logout_hint` is the value `validate` returned for the login; it comes back from the user's browser, so it is not trusted: anything `validate` could not have returned is `bad_hint`.

`seal_sso_token` carries no authentication decision: the token has already been issued by ocserv to an already-authenticated session, and sealing only puts it in an envelope the browser cannot read. `client_key` is the client's ephemeral P-256 public key from its `X-AnyConnect-STRAP-DH-Pubkey` header, base64url (the shim carries it through a URL and a cookie, where standard base64's `+` does not survive form-decoding).

## Response

```json
{ "v": 1, "ok": true,  "username": "user@example.com", "error": null }
{ "v": 1, "ok": false, "username": null, "error": "signature_invalid" }
```

- `ok: true` ⇒ and only ⇒ every check below passed. `username` is then non-empty and safe to use.
- `username` MAY be accompanied by `group`, the entitlement the assertion carried, when the daemon is configured with `group_from`. It is absent when the account holds no entitled group — a successful authentication the gateway then declines to authorise.
- `username` MAY also be accompanied by `logout_hint`, when the daemon is configured with `idp_slo_url` and the assertion names a session (a NameID and exactly one `AuthnStatement/@SessionIndex`). It is opaque to the caller: five base64url parts — the NameID, its `Format`, `NameQualifier` and `SPNameQualifier` (empty when absent), and the session index — joined by `.`, at most 1284 bytes, which the caller keeps until the user signs out and passes back to `logout`.
- `error` is a short stable machine token, never a raw parser message and never attacker text. Allowed values: `malformed`, `too_large`, `status_not_success`, `signature_missing`, `signature_invalid`, `unsigned_assertion`, `audience_mismatch`, `destination_mismatch`, `expired`, `not_yet_valid`, `lifetime_too_long`, `replayed`, `subject_missing`, `request_mismatch`, `forbidden`, `internal`.
- On **any** doubt the daemon returns `ok: false`. There is no third outcome.

`start` answers in its own shape:

```json
{ "v": 1, "ok": true,  "url": "https://idp.example.com/sso?SAMLRequest=…&RelayState=…", "request_id": "_3f…", "error": null }
{ "v": 1, "ok": false, "url": null, "request_id": null, "error": "not_configured" }
```

- `url` is where the browser is sent: the configured `idp_sso_url` with a DEFLATE-compressed, base64, percent-encoded `AuthnRequest` and the caller's `RelayState`, per the HTTP-Redirect binding.
- `request_id` is the request's ID: `_` and 40 hex digits. The caller keeps it and passes it as `in_response_to` when the assertion comes back.
- `error` is one of `malformed`, `bad_relay_state`, `not_configured` (no `idp_sso_url`), `url_too_long` (the configuration builds a URL longer than the 4095 bytes ocserv takes; the daemon also refuses such a configuration at startup), `forbidden`, `internal`.

`logout` answers in its own shape:

```json
{ "v": 1, "ok": true,  "url": "https://idp.example.com/slo?SAMLRequest=…", "error": null }
{ "v": 1, "ok": false, "url": null, "error": "bad_hint" }
```

- `url` is where the browser is sent: the configured `idp_slo_url` with a DEFLATE-compressed, base64, percent-encoded `LogoutRequest` naming the session, per the HTTP-Redirect binding.
- `error` is one of `malformed`, `bad_hint`, `not_configured` (no `idp_slo_url`), `url_too_long` (refused at startup as for `start`), `forbidden`, `internal`.

`seal_sso_token` answers in its own shape too, so a reply can never be read as another operation's. A request whose `op` can be read is answered in that operation's shape whatever is wrong with it; only one that is not JSON at all gets the `validate` shape:

```json
{ "v": 1, "ok": true,  "blob": "<base64>", "error": null }
{ "v": 1, "ok": false, "blob": null, "error": "bad_client_key" }
```

- `blob` is the sealed token, base64, ready to be percent-encoded into the client's `/api/sso/` URL.
- `error` is one of `malformed`, `bad_client_key`, `bad_token`, `internal`.
- The token MUST be alphanumeric: the client's decoder discards anything else after a perfectly successful decrypt, so the daemon refuses it up front rather than producing a blob that cannot work.

### The seal construction

Fixed by the client, not by us — Cisco Secure Client and openconnect both implement exactly this, and each step is pinned by interoperability tests rather than chosen:

- ephemeral P-256 key, ECDH against `client_key`; the shared secret is the X coordinate, big-endian, 32 bytes (raw ECDH, no KDF inside it);
- HKDF-SHA256 over that secret, **empty salt**, `info = "AC_ECIES"`, 32 bytes out;
- AES-256-GCM, 12-byte IV, authentication tag **truncated to 12 bytes** — the client compares only 12 and rejects any other length;
- a big-endian TLV envelope: the two bytes `0x0001`, then `(tag, len, value)` records for the ephemeral public key (`1`, SPKI DER), the AEAD tag (`2`), the ciphertext (`3`) and the IV (`4`).

## Mandatory security properties (non-negotiable)

1. **Fail closed.** Any error, timeout, unparseable input, or unexpected state ⇒ `ok:false`. The C side treats a socket error, malformed reply, or `ok != true` as authentication failure.
2. **Verify before read.** The signature MUST be verified against the configured IdP certificate before any assertion content is used. Enforce this *in the type system*: parsing yields an unverified type that exposes no subject/attributes; only verification produces the type that does. This is what makes XML signature wrapping unrepresentable rather than merely tested-for.
3. **Signature must cover the data used.** The subject returned MUST come from the same element the verified signature covers.
4. Enforce all of: `samlp:Status` == `Success`; `Audience` == our SP entityID; `Destination`/`Recipient` == our ACS URL; `NotBefore`/`NotOnOrAfter` with a bounded, configurable clock skew (default 60s); assertion is signed (reject unsigned, and reject "signed response, unsigned assertion" unless the response signature demonstrably covers the assertion).
5. **Replay defence.** Cache assertion IDs until their `NotOnOrAfter`; a repeat ⇒ `replayed`. Cache is bounded — never grows without limit. The in-process cache is authoritative and fail-closed. A cluster-wide cache on MariaDB Galera may be configured alongside it (`[shared_replay]`), and is a **soft** requirement in both directions: it can only turn a locally-fresh assertion into a `replayed`, never admit one, and a cluster that cannot answer leaves the local verdict standing. Authentication never depends on the database being up.
6. **XXE / entity expansion.** No DTD processing, no external entity resolution, no network access during parse. Bound recursion and total expanded size.
7. **No secrets in logs.** Never log the assertion body, private keys, or cookies. Log the verdict, the error token, and the client IP.
8. Daemon holds no privilege it does not need: non-root, no capabilities, read-only access to its config and the IdP cert.

## Configuration (daemon, TOML)

```toml
socket_path   = "/run/ocserv-samld/ocserv-samld.sock"   # must be inside the unit's RuntimeDirectory
seal_socket_path = "/run/ocserv-samld/seal.sock"         # optional; only for a client whose worker seals
sp_entity_id  = "https://vpn.example.com/saml/sp/metadata"
acs_url       = "https://vpn.example.com/+CSCOE+/saml/sp/acs"
idp_metadata  = "/etc/ocserv-samld/idp-metadata.xml"   # or idp_cert
idp_cert      = "/etc/ocserv-samld/idp-cert.pem"
idp_sso_url   = "https://idp.example.com/realms/example/protocol/saml"   # only for `start`
idp_slo_url   = "https://idp.example.com/realms/example/protocol/saml"   # only for `logout`
force_authn   = false           # true: the IdP authenticates the user on every login
username_from = "nameid"        # or "attribute:<Name>"
clock_skew_secs = 60
```

## Unsolicited and SP-initiated logins — `InResponseTo`

Both are supported, and the caller chooses per login by whether it passes `in_response_to`. Everything else either flow relies on for integrity is enforced the same way: signature, `Audience`, `Destination`/`Recipient`, validity window, and the replay cache.

- **SP-initiated.** The caller asks `start` for the URL, sends the browser there, and passes the returned `request_id` as `in_response_to` when the assertion comes back. The daemon builds the `AuthnRequest` because building XML is what the split keeps out of C; it is unsigned, which the HTTP-Redirect binding allows. Both `Response/@InResponseTo` and the bearer `SubjectConfirmationData/@InResponseTo` MUST equal `in_response_to`, or the verdict is `request_mismatch` — including when they are absent, so an unsolicited assertion captured elsewhere cannot complete a login the caller started. The response attribute alone is not enough, because it lies outside the signature when only the assertion is signed.
- **Unsolicited (IdP-initiated).** No `start`, no `in_response_to`. The daemon accepts an assertion with no `InResponseTo`, and — per SAML 2.0 core §3.2.2 — rejects one that carries any as `malformed`, since it is answering somebody else's request.

## Signing out — `logout`

With `idp_slo_url` configured, a login's `validate` reply carries a `logout_hint`, and `logout` turns it into the URL that ends the session at the IdP: an unsigned `LogoutRequest`, from our entity ID, naming the NameID (with its format and qualifiers) and the session index the assertion carried. The IdP must accept unsigned requests from us, as SAML profiles §4.4.3.1 requires a signed one unless the binding vouches for it (in Keycloak, the client's "Client signature required" is off). The caller sends the user's browser there when the user signs out, and the IdP ends the session. Nothing in the hint is trusted when it comes back, and the request built from it is one anybody holding the hint could send to the IdP. As the request is unsigned, an IdP that ends a session by its `SessionIndex` alone (Keycloak does, when the browser carries none of its cookies) makes the hint a capability to sign that user out for as long as the session lasts: the caller keeps it where only the user's browser has it. The IdP's `LogoutResponse` goes wherever the IdP is configured to send it; the daemon does not read it.

`force_authn` is the other half of the same concern: it adds `ForceAuthn="true"` to every `AuthnRequest`, so the IdP authenticates the user on every login whatever session it already holds.

## Clients

What every client must do, since it builds the requests and believes the replies:

- Place nothing in a request that could need escaping: hold every value to an alphabet without a quote, a backslash or a control character first — the `SAMLResponse` to base64, the RelayState to `[A-Za-z0-9_-]`, a client address to a bare numeric address (else `unknown`). The values come from the network or from an untrusted process.
- Recognise a reply as exactly one documented shape: every key present once, no unknown key, no escapes or nesting, nothing trailing, `ok:true` with no error and `ok:false` with no result. Anything else is a refusal.
- Hold the user name and the group to `[A-Za-z0-9._@-]`, with no leading `.` or `-` and no `..`: they select per-user and per-group configuration files, and reach logs and scripts.
- Bound every exchange with one deadline on a monotonic clock, and treat a timeout, a refused connection or a short read as a refusal.
- Keep `validate` and `start` in the authenticating process, on the main socket.

The client is **ocserv** (`auth = "saml[socket=…]"`, `src/auth/saml.c`), which builds the SP-initiated login on its browser-login framework: sec-mod calls `start` when the client asks for the login URL and `validate` with `in_response_to` when the assertion is posted to `/+CSCOE+/saml/sp/acs`, and seals the token for an external browser itself. It uses the main socket only. `seal_sso_token` and the seal socket serve a client whose worker seals the token, as an earlier ocserv patch did; the unsolicited `validate` serves an IdP-initiated login.
