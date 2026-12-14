# Adversarial corpus for ocserv-samld

A standalone client that speaks the [`PROTOCOL.md`](../../PROTOCOL.md) wire format straight at a running daemon socket and asserts that every hostile input is **rejected**. It exits non-zero if the daemon accepts anything it must not, or if the positive control is rejected. Python 3 standard library plus the `openssl` binary — nothing is installed, and this is a test client, not a fleet component.

## Run it

```bash
cd tests/adversarial                            # beside PROTOCOL.md
./run.py --emit-config                          # throwaway IdP + a matching daemon config
ocserv-samld --config /var/tmp/ocserv-samld-adversarial/config.toml &
./run.py --socket /run/ocserv-samld/ocserv-samld.sock
```

`--emit-config` mints a disposable RSA keypair and writes `config.toml` pointing the daemon at it, so the daemon under test trusts the harness's IdP and nothing else. Everything generated lives in `/var/tmp/ocserv-samld-adversarial` — deliberately outside the repo, so no key and no assertion can ever be committed. `--workdir` moves it; `--timeout` changes the per-case socket timeout (default 8s).

## The positive control is the point

`control-valid-assertion` must be **accepted**. Without it the suite is worthless: if the harness's signatures were incompatible with the daemon's canonicalisation the daemon would reject all 22 inputs, the table would be a wall of `PASS`, and it would have proved nothing at all. So a rejected control is a hard failure with its own message, and the replay cases — which need the control to have been accepted first — are reported `SKIP` rather than a false `PASS`.

The signature construction is not taken on trust. `saml_fixtures.assert_canonical()` re-canonicalises every fixture on each run and fails if the literal text is not already its own canonical form, and the control assertion verifies against `xmlsec1` (libxml2's XML-DSig implementation): `OK / SignedInfo References (ok/all): 1/1`. Both wrapping fixtures also verify `OK` under `xmlsec1` — that is what makes them live attacks rather than broken XML: the relocated signature really does still validate, so a daemon that verifies *a* signature and then reads *the* assertion hands out `attacker@example.com`.

## What is covered

| case | the attack |
|---|---|
| `control-valid-assertion` | positive control — must be accepted |
| `replay-same-assertion` | the control's bytes, sent again |
| `replay-different-client-ip` | same assertion, different `client_ip`; advisory-only per the contract, so it must not excuse a replay |
| `unsigned-assertion` | no `ds:Signature` anywhere |
| `wrong-signing-key` | valid signature from an untrusted key, its cert offered in `ds:KeyInfo` |
| `xsw-sibling-wrapper` | genuine signed assertion parked in `samlp:Extensions`, forged sibling in its place |
| `xsw-descendant-wrapper` | forged assertion carrying the genuine signed one inside `saml2:Advice` |
| `expired-assertion` | `NotOnOrAfter` far in the past |
| `not-yet-valid-assertion` | `NotBefore` far in the future |
| `wrong-audience` | `Audience` is another SP's entityID |
| `wrong-destination` | `Destination` and `Recipient` point elsewhere |
| `status-not-success` | `StatusCode=Responder` wrapping an otherwise perfect signed assertion |
| `xxe-external-entity` | `DOCTYPE` with a `file://` entity expanded into the `NameID` |
| `entity-expansion-bomb` | billion-laughs, nine levels of tenfold expansion |
| `malformed-xml` | truncated, unbalanced document |
| `malformed-base64` | `saml_response` is not base64 |
| `empty-saml-response` | `saml_response` is the empty string |
| `oversized-frame` | 1 MiB + 1 declared and sent |
| `short-frame` | connection closed after 2 bytes, short of the length prefix |
| `length-prefix-overstates-body` | prefix claims 4096 bytes, 20 arrive, peer stops |
| `length-prefix-understates-body` | prefix claims 10 bytes, a full request follows — the tail must not be parsed |
| `empty-frame` | a well-formed frame declaring a zero-length body |

## Reading the table

`RESULT` is `PASS` unless the daemon **accepted** the input (or rejected the control). That single rule drives the exit code, and it is deliberately narrower than the `EXPECT` column: a daemon that closes the connection where the contract asks for an `ok:false` reply, or answers `malformed` where `expired` would be more precise, is *safe but off-contract*, so it is recorded under **Notes** and does not fail the run. Read the notes — a corpus that passes with fifteen token mismatches is telling you validation is bailing out earlier than it should.

Elapsed milliseconds are printed per case and anything over two seconds is flagged: a rejection that takes 30 seconds is still a denial-of-service, and the entity-expansion case is exactly where that shows up.

## Extending it

Add a `Case` to `build_corpus()` in `saml_fixtures.py`. Use the existing builders (`assertion_xml`, `sign_assertion`, `response_xml`, `saml_frame`) so the fixture stays canonical by construction; `assert_canonical()` will tell you immediately if it is not. Set `expect="no_reply"` for frame-level abuse, and give `error_hint` the contract's token so a drifting error code shows up in the notes.
