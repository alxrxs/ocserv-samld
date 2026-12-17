# ocserv-samld protocol

This document specifies the protocol between ocserv-samld and its client, ocserv. ocserv-samld is the SAML 2.0 service provider for ocserv: ocserv's security module (sec-mod) asks it, over a unix socket, to build the `AuthnRequest` that starts a login, to verify the `SAMLResponse` that comes back, and to build the `LogoutRequest` that ends the session at the identity provider (IdP). ocserv itself never parses XML.

The protocol is version 1. It has three operations:

| `op` | Purpose |
|------|---------|
| `start` | Build the IdP login URL for an SP-initiated login, and the ID of the request it carries. |
| `validate` | Verify a `SAMLResponse` and return the user name, and optionally a group and a logout hint. |
| `logout` | Build the IdP sign-out URL for a session, from the logout hint `validate` returned. |

## Transport

- The daemon listens on a `SOCK_STREAM` unix socket (see [Socket and access](#socket-and-access)).
- Each connection carries exactly one request and one reply. The daemon closes the connection after replying; there is no keep-alive and no pipelining.
- A frame is a 4-byte unsigned length in network byte order (big-endian), followed by that many bytes of UTF-8 JSON. Requests and replies use the same framing.
- The daemon reads exactly the declared number of bytes. Anything sent after the frame is ignored; it is never read as a second request.

### Limits and timeouts

| Limit | Daemon | ocserv |
|-------|--------|--------|
| Request frame | At most 1 MiB (1048576 bytes). A larger declared length closes the connection with no reply, before any of the body is read. A zero-length frame is answered `malformed`. | Never sends an empty request or one above 1 MiB. |
| Reply frame | Never above 1 MiB. In practice a reply is a few KiB at most. | Refuses an empty reply or one above 8 KiB (8192 bytes). |
| Time | `read_timeout_secs` (default 5, 1–300): one absolute deadline, from when the daemon takes the connection, for reading the request and writing the reply. A peer that has not sent a complete frame by then is disconnected with no reply. | `timeout` (default 5, 1–60): one deadline on a monotonic clock covering connect, send and receive. |
| Concurrency | `max_connections` (default 64, 1–1024). A connection beyond the limit is closed at once with no reply. | One exchange at a time. |

## Socket and access

The default socket path is `/run/ocserv-samld/ocserv-samld.sock`, on both sides (`socket_path` in the daemon's configuration, `socket=` in ocserv's `saml[...]`).

The daemon refuses to run as root. Because an unprivileged process cannot create a socket directly in `/run`, the socket lives in a directory the daemon's account owns; the example systemd unit creates `/run/ocserv-samld` with `RuntimeDirectory=ocserv-samld`. At startup an existing socket at the path is replaced, and any other kind of file there is a fatal error.

The socket has mode `0600` and is owned by the daemon's account, so only that account and root can connect. The daemon binds it inside a private `0700` directory, sets the mode there, and only then renames it into place, so the socket is never reachable with a wider mode at any path.

Access control is the socket mode: the daemon does not authenticate its peer. Only ocserv's sec-mod, which runs as root, must reach it. ocserv's worker processes face the network and are assumed compromisable; a worker that could reach the socket could request verdicts directly and use up the replay-cache entry of any assertion it handles. Never give the account or group that ocserv's workers run as access to the socket or its directory.

ocserv in turn checks that it is talking to the daemon. With `saml[user=<account>]`, it reads the peer's credentials (`SO_PEERCRED`) on every connection and refuses a socket served by any other account, root included. Without `user=`, it refuses a socket whose directory is writable by others.

## Requests

A request is one JSON object.

| Field | Type | `start` | `validate` | `logout` |
|-------|------|---------|------------|----------|
| `v` | number | required, `1` | required, `1` | required, `1` |
| `op` | string | `"start"` | `"validate"` | `"logout"` |
| `relay_state` | string | required | not allowed | not allowed |
| `saml_response` | string | not allowed | required | not allowed |
| `in_response_to` | string | not allowed | optional | not allowed |
| `logout_hint` | string | not allowed | not allowed | required |
| `client_ip` | string | optional | optional | optional |

Parsing is strict:

- An unknown key, a duplicate key, a value of the wrong type, a missing `v` or `op`, invalid UTF-8, or anything after the object makes the request `malformed`.
- A `v` other than `1`, an unknown `op`, a missing required field, or a field that belongs to another operation also makes it `malformed`.
- A field whose value is `null` is treated as absent.

`client_ip` is the address of the user's client. The daemon only logs it, after re-rendering it as a parsed IP address (`-` if it is not one); it never influences a verdict.

## Replies

A reply is one JSON object. Each operation has its own reply shape, so a reply cannot be mistaken for another operation's:

| Operation | Keys |
|-----------|------|
| `start` | `v`, `ok`, `url`, `request_id`, `error` |
| `validate` | `v`, `ok`, `username`, `error`; and, only when present, `group` and `logout_hint` |
| `logout` | `v`, `ok`, `url`, `error` |

- `v` is always `1`.
- With `ok: true`, `error` is `null` and the result fields are strings.
- With `ok: false`, `error` is a token from [Error tokens](#error-tokens) and the result fields are `null` (`group` and `logout_hint` are omitted).
- Every string the daemon returns is printable ASCII and contains no character that JSON would escape.

Which shape a refusal takes depends on how far the request was understood:

- A request that is valid JSON of the right structure, with an `op` of `start` or `logout`, is answered in that operation's shape, whatever else is wrong with it (for example `"v": 2` or a missing field).
- Everything else is answered in the `validate` shape with `"error": "malformed"`: a frame that is not JSON, that fails the strict parsing above, or that names an unknown `op`.

A client must treat a reply that does not exactly match the expected shape as a refusal.

## Operations

### `start`

Begins an SP-initiated login. The daemon builds an unsigned `AuthnRequest` and returns the URL for the HTTP-Redirect binding: the configured `idp_sso_url` with the DEFLATE-compressed, base64-encoded, percent-encoded request in `SAMLRequest` and the caller's `RelayState`. The request names the configured `sp_entity_id` as its issuer and `acs_url` as the assertion consumer, asks for the HTTP-POST binding, and carries `ForceAuthn="true"` when `force_authn` is set.

```json
{"v": 1, "op": "start", "relay_state": "00013c9d5e1fa0b74c28e6d1f09a3b8c7e4d5a2f8e1c9b0d7a634f2e8c1b9d0a7f35"}
```

```json
{"v": 1, "ok": true, "url": "https://idp.example.com/saml/sso?SAMLRequest=fZJdT4MwFIb%2FS...&RelayState=00013c9d5e1fa0b74c28e6d1f09a3b8c7e4d5a2f8e1c9b0d7a634f2e8c1b9d0a7f35", "request_id": "_1571f8b1f501bcb726a7dff13d59ab13371eb8f0", "error": null}
```

```json
{"v": 1, "ok": false, "url": null, "request_id": null, "error": "not_configured"}
```

- `relay_state`: 1 to 80 characters from `A–Z a–z 0–9 - _`. SAML bindings §3.4.3 limits RelayState to 80 bytes, and the alphabet needs no escaping wherever the value travels.
- `url`: the login URL, at most 4095 bytes.
- `request_id`: the ID of the `AuthnRequest`: `_` followed by 40 lowercase hex digits (160 random bits). The caller keeps it and passes it as `in_response_to` when the response arrives.
- Errors: `malformed`, `not_configured` (no `idp_sso_url`), `bad_relay_state`, `url_too_long`, `internal`. The daemon refuses at startup a configuration that could produce a URL over 4095 bytes, so `url_too_long` is not expected in operation.

### `validate`

Verifies a `SAMLResponse` received at the assertion consumer service.

```json
{"v": 1, "op": "validate", "saml_response": "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46b2FzaXM6...", "in_response_to": "_1571f8b1f501bcb726a7dff13d59ab13371eb8f0", "client_ip": "203.0.113.7"}
```

```json
{"v": 1, "ok": true, "username": "alice@example.com", "group": "vpn-staff", "logout_hint": "YWxpY2VAZXhhbXBsZS5jb20.dXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOm5hbWVpZC1mb3JtYXQ6cGVyc2lzdGVudA...YTFiMmMzZDQtZTVmNg", "error": null}
```

```json
{"v": 1, "ok": false, "username": null, "error": "signature_invalid"}
```

- `saml_response`: the `SAMLResponse` form field exactly as received, base64. ASCII whitespace in it is ignored, and padding may be present or absent.
- `in_response_to`: the `request_id` from `start`, for an SP-initiated login. It must have the shape `start` issues, or the request is `malformed`. Omit it for an unsolicited (IdP-initiated) response.
- `username`: the user name, taken from the NameID or, with `username_from = "attribute:<Name>"`, from that attribute, which must have exactly one value. It is 1 to 63 characters from `A–Z a–z 0–9 . _ - @`, does not start with `.` or `-`, and does not contain `..`. An assertion whose user name does not meet these rules is refused with `subject_missing`.
- `group`: present when `group_from` and `groups` are configured and the assertion's group attribute contains one of the configured `groups`. The value is the first entry of `groups`, in configuration order, that the attribute contains, so the IdP cannot introduce a group the configuration does not list. It follows the same character rules as `username`. When the account holds none of the configured groups, the login still succeeds without `group`; authorisation is then the caller's decision.
- `logout_hint`: present when `idp_slo_url` is configured and the assertion carries a NameID and exactly one `AuthnStatement/@SessionIndex`. It is opaque to the caller, who keeps it and passes it to `logout` when the user signs out. It consists of five unpadded base64url parts joined by `.`: the NameID, its `Format`, `NameQualifier` and `SPNameQualifier` (each empty when absent), and the session index. Each part is at most 192 bytes before encoding, so the hint is at most 1284 characters. When a value is longer, or contains a control character, no hint is returned.

#### Solicited and unsolicited responses

The caller chooses per request by passing or omitting `in_response_to`. Everything else is checked identically in both cases.

- **Solicited.** `Response/@InResponseTo` and the `InResponseTo` of every bearer `SubjectConfirmationData` addressed to `acs_url` must equal `in_response_to`. A missing attribute counts as a mismatch, so an unsolicited assertion captured elsewhere cannot complete a login the caller started. The confirmation is checked as well as the response because the response element is outside the signature when only the assertion is signed. A mismatch is `request_mismatch`.
- **Unsolicited.** Neither element may carry `InResponseTo`: a response that names a request is answering someone else's (SAML 2.0 core §3.2.2), and is `malformed`.

#### Checks

`ok: true` is returned only if every check passes; any error, unexpected input or internal failure is a refusal.

- The `samlp:Response` contains exactly one `saml:Assertion`. The XML must be UTF-8 and is held to a narrow subset: no DTD, no entity or numeric character references, no comments or processing instructions, and bounds on depth, node count, attributes and namespace declarations.
- The status is `urn:oasis:names:tc:SAML:2.0:status:Success`.
- The assertion is signed, or the response is signed and its signature covers the assertion. The signature is verified against the configured IdP certificates (`ds:KeyInfo` is ignored) before any content of the assertion is read, and everything returned comes from the signed octets.
- `Response/@Destination`, if present, equals `acs_url`.
- There is at least one bearer `SubjectConfirmationData` whose `Recipient` equals `acs_url`, and at least one of those has a `NotOnOrAfter` and is within its validity window.
- `Conditions/@NotOnOrAfter` is present, and the `Conditions` window holds at the current time, allowing `clock_skew_secs` (default 60, at most 600) either way. `Conditions` contains no condition other than `AudienceRestriction`.
- There is at least one `AudienceRestriction`, and every one lists `sp_entity_id`.
- Neither `Conditions/@NotOnOrAfter` nor the bearer confirmation's `NotOnOrAfter` lies more than `max_assertion_lifetime_secs` (default 3600, 60–86400) in the future.
- The assertion ID has not been accepted before (see [Replay protection](#replay-protection)).

### `logout`

Builds the URL that ends the session at the IdP. The daemon parses the hint, builds an unsigned `LogoutRequest` with `sp_entity_id` as its issuer naming the NameID (with its format and qualifiers) and the session index, and returns the configured `idp_slo_url` with the DEFLATE-compressed, base64-encoded, percent-encoded request in `SAMLRequest`, per the HTTP-Redirect binding.

```json
{"v": 1, "op": "logout", "logout_hint": "YWxpY2VAZXhhbXBsZS5jb20.dXJuOm9hc2lzOm5hbWVzOnRjOlNBTUw6Mi4wOm5hbWVpZC1mb3JtYXQ6cGVyc2lzdGVudA...YTFiMmMzZDQtZTVmNg"}
```

```json
{"v": 1, "ok": true, "url": "https://idp.example.com/saml/slo?SAMLRequest=fZFBT8MwDIXv%2FIo...", "error": null}
```

```json
{"v": 1, "ok": false, "url": null, "error": "bad_hint"}
```

- `logout_hint`: the hint `validate` returned. It comes back through the user's browser and is not trusted: anything `validate` could not have produced is `bad_hint`.
- `url`: the sign-out URL, at most 4095 bytes.
- Errors: `malformed`, `not_configured` (no `idp_slo_url`), `bad_hint`, `url_too_long`, `internal`. As with `start`, a configuration that could produce a URL over 4095 bytes is refused at startup.

The IdP must accept unsigned `LogoutRequest`s from the service provider; SAML profiles §4.4.3.1 requires a signed request unless the binding authenticates it, so some IdPs have to be configured to allow it. Because the request is unsigned, anyone holding the hint can send it. If the IdP ends a session by its `SessionIndex` alone, the hint lets its holder sign that user out for as long as the session lasts, so the caller should keep it where only the user's browser has it. The daemon does not process the IdP's `LogoutResponse`.

## Error tokens

`error` is one of a fixed set of lowercase tokens. It never contains parser output or any text from the request.

| Token | Operations | Meaning |
|-------|------------|---------|
| `malformed` | all | The request breaks this protocol (see [Requests](#requests)), or the `SAMLResponse` is not valid base64, not acceptable XML, or not a structurally valid response; also an unsolicited response that carries `InResponseTo`. |
| `internal` | all | An internal failure, including a replay cache full of live entries. |
| `bad_relay_state` | `start` | `relay_state` is empty, longer than 80 characters, or outside the alphabet. |
| `not_configured` | `start`, `logout` | `idp_sso_url` (for `start`) or `idp_slo_url` (for `logout`) is not configured. |
| `url_too_long` | `start`, `logout` | The resulting URL would exceed 4095 bytes. |
| `bad_hint` | `logout` | The hint is not one `validate` could have returned. |
| `too_large` | `validate` | `saml_response` exceeds 1 MiB, or decodes to more than 768 KiB. The 1 MiB frame limit is reached first, so a request over the socket cannot trigger this. |
| `status_not_success` | `validate` | The response status is missing or not `Success`. |
| `signature_missing` | `validate` | Neither the assertion nor the response is signed. |
| `signature_invalid` | `validate` | The signature does not verify against the configured keys, or uses an unsupported algorithm, transform or reference. |
| `unsigned_assertion` | `validate` | The response contains a signature other than the response's or the assertion's own, so the assertion cannot be shown to be covered. |
| `audience_mismatch` | `validate` | There is no `AudienceRestriction`, or one does not list `sp_entity_id`. |
| `destination_mismatch` | `validate` | `Response/@Destination` differs from `acs_url`, or no bearer confirmation has `Recipient` equal to `acs_url`. |
| `expired` | `validate` | The `Conditions` window or every applicable bearer confirmation has expired. |
| `not_yet_valid` | `validate` | The `Conditions` window or the bearer confirmation is not yet valid. |
| `lifetime_too_long` | `validate` | The assertion claims a lifetime beyond `max_assertion_lifetime_secs`. |
| `replayed` | `validate` | The assertion ID has already been accepted. |
| `subject_missing` | `validate` | There is no subject or no bearer confirmation, or no usable user name (absent, multi-valued, or not within the user-name rules). |
| `request_mismatch` | `validate` | A solicited response, or one of its bearer confirmations, does not answer the request named by `in_response_to`. |

## Replay protection

The daemon records the ID of every accepted assertion until the later of its `Conditions/@NotOnOrAfter` and its bearer confirmation's `NotOnOrAfter`, plus the clock skew. A repeated ID is `replayed`. An ID is recorded only once every other check has passed, so a refused response does not consume it.

The in-process cache holds at most `replay_cache_capacity` entries (default 100000). Only expired entries are evicted; if the cache is full of live entries, the login is refused with `internal` rather than accepted unrecorded.

Optionally, `[shared_replay]` adds a cache shared by several gateways in a MySQL-compatible database, which also covers a daemon restart. It can only turn an assertion that is fresh locally into `replayed`, never admit one. If the database is unreachable, slow or returns an error, the local verdict stands, so authentication never depends on it. Its connect and I/O timeouts add to the time `validate` takes, so keep them well within the client's timeout.

## Logging

The daemon writes one line per connection to standard error: the operation (for `start` and `logout`), the verdict, the error token, the re-rendered client address, and the time taken. A connection dropped before a complete request is logged with a fixed reason (`incomplete_length_prefix`, `oversized_frame` or `incomplete_frame`). The daemon never logs the assertion, the user name, the logout hint or the URLs.

```
verdict=ok error=- client_ip=203.0.113.7 elapsed_ms=4
op=start verdict=ok error=- client_ip=- elapsed_ms=1
verdict=drop reason=oversized_frame
```

## Client requirements

A client builds requests and acts on replies, so it must:

- Place only values that need no JSON escaping in a request: hold the `SAMLResponse` to the base64 alphabet, the RelayState to `A–Z a–z 0–9 - _`, the logout hint to the base64url alphabet and `.`, and the client address to an IP address.
- Accept a reply only if it exactly matches the operation's shape: each key present at most once, every required key present, no unknown keys, `ok: true` with a `null` error, and nothing after the object. Anything else, a connection error, a timeout or a short read is a refusal.
- Hold `username` and `group` to the user-name rules above before using them; they may select per-user and per-group configuration files and reach logs and scripts.
- Bound each exchange with one deadline on a monotonic clock.
- Make every request from the authenticating process only.

## Use by ocserv

ocserv enables the method with `auth = "saml[socket=/run/ocserv-samld/ocserv-samld.sock,user=ocserv-samld]"`; see ocserv's `doc/README-saml.md`. Its security module uses the operations as follows:

1. When a client asks to log in, sec-mod creates a pending login, identified by a 68-hex-digit state that only that sec-mod can have issued, and sends `start` with that state as `relay_state`. It keeps the returned `request_id` with the pending login and sends the client to `url`.
2. When the IdP posts the response to `/+CSCOE+/saml/sp/acs`, sec-mod takes the pending login named by the RelayState and sends `validate` with `in_response_to` set to the kept `request_id` and `client_ip` set to the client's address (`unknown` if it is not a bare numeric address). ocserv therefore only makes solicited logins; an IdP-initiated login has no pending login and is refused.
3. On `ok: true`, the session gets `username` and, if present, `group`. `logout_hint` is given to the browser in a cookie sent only to the sign-out page.
4. When the user signs out, sec-mod sends `logout` with the hint from the cookie and redirects the browser to `url`.

ocserv additionally refuses a `start` reply whose `url` is not `https://` or contains `<`, `>`, `"`, `'` or a space, or whose `request_id` is not `_` and 40 lowercase hex digits; a `validate` reply whose `username`, `group` or `logout_hint` break the rules above; and a `logout` reply whose `url` fails the same URL check.

## Configuration

The daemon reads a TOML file (`/etc/ocserv-samld/config.toml` by default). An unknown key, a missing IdP key source, or a value outside its bounds stops the daemon at startup. The keys that affect the protocol:

```toml
socket_path   = "/run/ocserv-samld/ocserv-samld.sock"    # the default
sp_entity_id  = "https://vpn.example.com/saml/sp/metadata"
acs_url       = "https://vpn.example.com/+CSCOE+/saml/sp/acs"
idp_metadata  = "/etc/ocserv-samld/idp-metadata.xml"      # idp_metadata, idp_cert, or both
idp_cert      = "/etc/ocserv-samld/idp-cert.pem"
idp_sso_url   = "https://idp.example.com/saml/sso"        # enables start
idp_slo_url   = "https://idp.example.com/saml/slo"        # enables logout and logout_hint
force_authn   = false                                     # ForceAuthn in every AuthnRequest
username_from = "nameid"                                  # or "attribute:<Name>"
group_from    = "attribute:groups"                        # optional
groups        = ["vpn-admins", "vpn-staff"]               # most specific first
clock_skew_secs             = 60     # 0..600
max_assertion_lifetime_secs = 3600   # 60..86400
read_timeout_secs           = 5      # 1..300
max_connections             = 64     # 1..1024
```

`idp_sso_url` and `idp_slo_url` must be plain `https://` URLs of at most 1024 characters, without whitespace, quotes, `\`, `<`, `>` or `#`. The full configuration reference, including `[shared_replay]`, is in [docs/configuration.md](docs/configuration.md).
