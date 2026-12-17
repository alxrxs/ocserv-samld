# ocserv-samld

ocserv-samld is a SAML 2.0 service provider for [ocserv](https://gitlab.com/openconnect/ocserv), the OpenConnect VPN server. It runs as a separate, unprivileged daemon so that ocserv itself never parses XML: ocserv's security module asks it over a unix socket to build the `AuthnRequest` that starts a login, to verify the `SAMLResponse` that comes back, and to build the `LogoutRequest` that ends the session at the identity provider (IdP). It is written in Rust, without a SAML library or `unsafe` code of its own.

## How it works

```
VPN client ──► ocserv worker ──► ocserv sec-mod (root) ◄── unix socket (0600) ──► ocserv-samld
    │
    └── browser ◄── AuthnRequest (HTTP-Redirect) / SAMLResponse (HTTP-POST) ──► IdP
```

1. When a client logs in, sec-mod sends `start`; the daemon returns the IdP login URL and the request ID.
2. The user authenticates at the IdP in a browser, which posts the `SAMLResponse` back to ocserv.
3. sec-mod sends `validate` with the response and the request ID; the daemon returns a verdict, the user name, and optionally a group and a logout hint.
4. On sign-out, sec-mod sends `logout` with the hint; the daemon returns the IdP sign-out URL.

The wire protocol (framing, requests, replies, error tokens) is specified in [`PROTOCOL.md`](PROTOCOL.md).

## What it verifies

- The response holds exactly one assertion, and its status is `Success`.
- The XML signature, on the assertion or on the response covering it, verifies against the configured IdP certificates; `ds:KeyInfo` is ignored.
- RSA (PKCS#1 v1.5) and ECDSA with SHA-256, SHA-384 or SHA-512, exclusive canonicalisation, enveloped signatures only.
- Destination, bearer `Recipient`, audience, and the `Conditions` and bearer validity windows, with a bounded clock skew and a ceiling on the lifetime an assertion may claim.
- For an SP-initiated login, that the response answers the `AuthnRequest` this caller issued (`InResponseTo`).
- That the assertion has not been accepted before, in a local replay cache and optionally a cache shared by several gateways.
- That the user name and group fit a strict character set, and that the group is one the configuration lists.

Nothing from the assertion is read until its signature has verified, and everything returned comes from the signed bytes; the type system enforces this. The XML parser accepts a narrow subset: no DTDs, entities, comments or processing instructions, with bounds on depth and size. See [docs/design.md](docs/design.md).

## Requirements

- Linux. The example unit is for systemd.
- Rust 1.85 or later.
- OpenSSL 3 and zlib development headers and `pkg-config` (`openssl-devel` and `zlib-ng-compat-devel`, or `libssl-dev` and `zlib1g-dev`). The binary links the system's OpenSSL and zlib dynamically, so their security updates apply without a rebuild.
- `python3` with `lxml` to run the test suite.
- An ocserv build with the `saml` authentication method.

## Building

```bash
cargo build --release --locked
cargo test
cargo clippy --all-targets -- -D warnings
```

The binary is `target/release/ocserv-samld`.

## Installing and running

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin ocserv-samld
install -m 0755 target/release/ocserv-samld /usr/local/sbin/
install -d -m 0750 -g ocserv-samld /etc/ocserv-samld
# config.toml and the IdP certificates: root:ocserv-samld, mode 0640
ocserv-samld --config /etc/ocserv-samld/config.toml --check-config
```

[`contrib/ocserv-samld.service`](contrib/ocserv-samld.service) is an example systemd unit with a strict sandbox. Install it in `/etc/systemd/system/` and run `systemctl enable --now ocserv-samld`.

- The daemon refuses to run as root.
- The socket is `/run/ocserv-samld/ocserv-samld.sock` by default, in the directory the unit creates with `RuntimeDirectory=`.
- The socket has mode `0600` and is owned by the daemon's account, so only that account and root (ocserv's sec-mod) can connect. Never give ocserv's worker processes access to it.
- Without `[shared_replay]`, set `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX` in the unit.
- The daemon logs one line per connection to standard error, never the assertion or the user name.

## Configuration

The daemon reads a TOML file, `/etc/ocserv-samld/config.toml` by default. Unknown keys and out-of-range values stop it at startup.

```toml
sp_entity_id  = "https://vpn.example.com/saml/sp/metadata"
acs_url       = "https://vpn.example.com/+CSCOE+/saml/sp/acs"
idp_metadata  = "/etc/ocserv-samld/idp-metadata.xml"
idp_sso_url   = "https://idp.example.com/saml/sso"
idp_slo_url   = "https://idp.example.com/saml/slo"
username_from = "nameid"
group_from    = "attribute:groups"
groups        = ["vpn-admins", "vpn-staff"]
```

| Key | Purpose |
|-----|---------|
| `sp_entity_id` | The service provider's entity ID; every `AudienceRestriction` must list it. Required. |
| `acs_url` | The assertion consumer URL; checked against `Destination` and `Recipient`. Required. |
| `idp_metadata`, `idp_cert` | The IdP signing certificates, from SAML metadata, a PEM file, or both. At least one is required. |
| `idp_sso_url` | The IdP login endpoint (HTTP-Redirect). Enables `start`. |
| `idp_slo_url` | The IdP sign-out endpoint (HTTP-Redirect). Enables `logout` and the logout hint. |
| `username_from` | `"nameid"` (default) or `"attribute:<Name>"`. |
| `group_from`, `groups` | The group attribute, and the groups it may yield, most specific first. |
| `socket_path` | Default `/run/ocserv-samld/ocserv-samld.sock`. |
| `[shared_replay]` | Optional replay cache in a MySQL-compatible database, shared by several gateways. |

Every key, the resource limits and the shared replay cache are described in [docs/configuration.md](docs/configuration.md).

## Using it with ocserv

ocserv's `saml` authentication method is proposed for [ocserv](https://gitlab.com/openconnect/ocserv) and documented in `doc/README-saml.md` of that change. It is enabled with `auth = "saml[socket=/run/ocserv-samld/ocserv-samld.sock,user=ocserv-samld]"`. With `user=`, ocserv checks the peer credentials of the socket on every connection and refuses a daemon running as any other account. ocserv makes only SP-initiated logins, so every response is bound to the request that started it.

## Security model

The daemon handles input from unauthenticated users, so it runs unprivileged and sandboxed, it accepts a deliberately small subset of XML and XML-DSig, every resource an unauthenticated peer can consume is bounded, and every failure is a refusal. Access control is the socket mode: only root and the daemon's account can connect. The threat model and the known limits are in [docs/security.md](docs/security.md); the design is in [docs/design.md](docs/design.md).

## Testing

`cargo test` runs the unit and integration tests, including XML signature-wrapping attacks, every validation boundary, the transport limits, and a differential test of the canonicaliser against libxml2. The repository also carries fuzz targets, bounded proofs, a mutation-testing configuration, and an [adversarial corpus](tests/adversarial/README.md) that attacks a running daemon over its socket. See [docs/testing.md](docs/testing.md).

## License

ocserv-samld is licensed under the GNU General Public License, version 2 or later. See [LICENSE](LICENSE).
