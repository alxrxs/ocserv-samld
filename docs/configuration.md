# Configuration reference

ocserv-samld reads one TOML file, given with `--config` (default `/etc/ocserv-samld/config.toml`). `--check-config` loads the file and the IdP certificates, reports the result and exits. The file holds the identity of the service provider and, with `[shared_replay]`, a database password, so keep it `root:ocserv-samld` with mode `0640`.

The configuration fails closed. The daemon refuses to start on an unknown key (a misspelt security setting must not be silently ignored), a missing or unreadable file, a missing IdP key source, a certificate it cannot read, or any value outside the bounds below.

## Example

```toml
socket_path   = "/run/ocserv-samld/ocserv-samld.sock"
sp_entity_id  = "https://vpn.example.com/saml/sp/metadata"
acs_url       = "https://vpn.example.com/+CSCOE+/saml/sp/acs"
idp_metadata  = "/etc/ocserv-samld/idp-metadata.xml"
idp_cert      = "/etc/ocserv-samld/idp-cert.pem"
idp_sso_url   = "https://idp.example.com/saml/sso"
idp_slo_url   = "https://idp.example.com/saml/slo"
force_authn   = false
username_from = "nameid"
group_from    = "attribute:groups"
groups        = ["vpn-admins", "vpn-staff"]

clock_skew_secs             = 60
max_assertion_lifetime_secs = 3600
read_timeout_secs           = 5
max_connections             = 64
replay_cache_capacity       = 100000

[shared_replay]
host     = "192.0.2.10"
port     = 3306
database = "ocserv_saml"
user     = "ocserv_samld"
password = "change-me"
connect_timeout_ms = 1500
io_timeout_ms      = 2000
warn_above_rows    = 2500
```

## Service provider and IdP

| Key | Default | Description |
|-----|---------|-------------|
| `socket_path` | `/run/ocserv-samld/ocserv-samld.sock` | The unix socket. It must be in a directory the daemon's account owns, since an unprivileged process cannot create a socket in `/run` itself. An existing socket at the path is replaced; any other kind of file there is an error. |
| `sp_entity_id` | required | The service provider's entity ID. It is the issuer of every request, and every `AudienceRestriction` in an assertion must list it. |
| `acs_url` | required | The assertion consumer service URL. `Response/@Destination`, if present, and the `Recipient` of a bearer confirmation must equal it. |
| `idp_metadata` | | SAML metadata of the IdP. Only certificates in `KeyDescriptor`s usable for signing are trusted; an `encryption` key is not. |
| `idp_cert` | | A PEM file of one or more IdP signing certificates. |
| `idp_sso_url` | | The IdP's SingleSignOnService for the HTTP-Redirect binding. Required for `start`. |
| `idp_slo_url` | | The IdP's SingleLogoutService for the HTTP-Redirect binding. Required for `logout`, and for `validate` to return a logout hint. |
| `force_authn` | `false` | Sets `ForceAuthn="true"` in every `AuthnRequest`, so the IdP authenticates the user on each login. |
| `username_from` | `"nameid"` | Where the user name comes from: the NameID, or `"attribute:<Name>"`, an attribute that must carry exactly one value. |
| `group_from` | | The group attribute, as `"attribute:<Name>"`. |
| `groups` | `[]` | The groups the VPN recognises, most specific first. The group returned is the first entry of this list that the attribute contains, so the IdP can neither introduce a group nor choose between them by ordering the attribute's values. Without a match the login still succeeds, with no group. |

At least one of `idp_metadata` and `idp_cert` is required. Both may be given and each may hold several certificates, so an IdP key rollover is a configuration change and a restart. A certificate is a pinned key, not a chain: an expired certificate logs a warning at startup and is still trusted, because its expiry does not make substituting the key any easier.

`idp_sso_url` and `idp_slo_url` must be plain `https://` URLs of at most 1024 characters, without whitespace, quotes, `\`, `<`, `>` or `#`. The daemon also refuses, at startup, a configuration whose longest possible login or sign-out URL would exceed 4095 bytes.

The rules for user names and groups returned to ocserv are in [PROTOCOL.md](../PROTOCOL.md#validate).

## Validation and resource limits

Each of these bounds a resource that an unauthenticated peer can consume, so none can be zero or unbounded.

| Key | Default | Range | Description |
|-----|---------|-------|-------------|
| `clock_skew_secs` | 60 | 0–600 | Allowed clock difference with the IdP, applied to every validity window. |
| `max_assertion_lifetime_secs` | 3600 | 60–86400 | Refuses an assertion whose `Conditions` or bearer confirmation `NotOnOrAfter` lies further in the future (`lifetime_too_long`). |
| `read_timeout_secs` | 5 | 1–300 | One absolute deadline per connection for reading the request and writing the reply. |
| `max_connections` | 64 | 1–1024 | Connections served at once. A connection beyond it is closed immediately. |
| `replay_cache_capacity` | 100000 | 1–1000000 | Entries in the in-process replay cache. |

`max_assertion_lifetime_secs` is checked against the `Conditions` window and the bearer confirmation separately, because the later of the two decides how long the assertion's replay entry is kept. It bounds how long a captured assertion could be replayed and how long its entry occupies either replay cache. IdPs typically issue assertions valid for a few minutes.

The replay cache keeps each accepted assertion ID until the assertion expires, plus the clock skew. It removes only expired entries; when it is full of live entries, the login is refused with `internal` rather than admitted unrecorded. Only an assertion with a valid IdP signature reaches the cache, so an unauthenticated peer cannot fill it.

## Shared replay cache

The in-process cache cannot see an assertion presented to another gateway, or to the same gateway after a restart. `[shared_replay]` adds a cache shared through a MySQL-compatible database (MariaDB, MySQL, or a Galera cluster) that closes both gaps.

| Key | Default | Range | Description |
|-----|---------|-------|-------------|
| `host` | required | | The database server, as an IP address. Names are refused: the daemon does no DNS resolution. |
| `port` | 3306 | | |
| `database` | required | | |
| `user` | required | | |
| `password` | required | | |
| `connect_timeout_ms` | 1500 | 1–10000 | |
| `io_timeout_ms` | 2000 | 1–10000 | Read and write timeout per statement. |
| `warn_above_rows` | 2500 | 1–100000 | Logs a warning when the table holds more rows. Advisory only. |

The connection uses TLS, and the server's certificate must verify against the system's trust store for the configured address.

### Behaviour

- The shared cache is consulted only after the local cache has accepted the assertion, and it can only turn that into `replayed`. It never admits an assertion.
- If the database is unreachable, slow or returns an error, the local verdict stands: authentication never depends on the database. The failure is logged at most once a minute.
- The daemon connects lazily, on the first assertion, so a database that is down does not stop it from starting.
- The check is a single `INSERT` against the primary key, not a `SELECT` followed by an `INSERT`, so the test and the record are one atomic operation on the server. A duplicate key (error 1062) and, on Galera, a certification conflict (error 1213, two nodes committing the same key) both mean the assertion has been seen.
- At most every 5 minutes, the daemon deletes rows whose assertions expired more than 5 minutes ago. The margin covers small clock differences between gateways. A failed sweep is logged.
- A live row is never deleted. Evicting live rows to meet a size limit would let anyone able to log in flush another user's entry and replay that assertion at a different gateway. The table is bounded by `max_assertion_lifetime_secs` instead: it holds the successful logins of one assertion lifetime. A row takes about 374 bytes including the index, so the default `warn_above_rows` is roughly 1 MB.
- The connect and I/O timeouts add to the time `validate` can take, so keep them well within ocserv's `timeout`.

### Database setup

```sql
CREATE TABLE saml_replay (
  assertion_id VARBINARY(256) NOT NULL,
  expires_at   BIGINT NOT NULL,
  seen_at      BIGINT NOT NULL,
  seen_by      VARCHAR(64) NOT NULL,
  PRIMARY KEY (assertion_id),
  KEY idx_expires_at (expires_at)
) ENGINE=InnoDB;

GRANT SELECT, INSERT, DELETE ON ocserv_saml.saml_replay TO 'ocserv_samld'@'192.0.2.%';
```

The daemon needs `INSERT` to record an assertion, `DELETE` to sweep expired rows, and `SELECT` only to count rows for `warn_above_rows`. `seen_by` records the host name of the gateway that accepted the assertion, for diagnostics.

With `[shared_replay]` the daemon needs network access, so the example unit leaves `PrivateNetwork=` off. Confine its egress to the database instead, for example with an nftables rule matching `meta skuid ocserv-samld`.
