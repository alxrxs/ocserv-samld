# Security model

## Threat model

- **Users and the network are untrusted.** Every `SAMLResponse` is attacker-controlled until its signature verifies, and is parsed before the user is authenticated.
- **ocserv's worker processes are untrusted.** They face the network and are assumed compromisable. A worker that could reach the socket could request verdicts and use up the replay-cache entry of any assertion it handles, so it must not have access.
- **ocserv's security module (sec-mod) is trusted.** It runs as root and is the only intended client.
- **The IdP is trusted** for the assertions signed by its configured keys, and for nothing it sends unsigned.
- **The database behind `[shared_replay]`, if used, is trusted to store rows.** It can only cause a refusal, never an acceptance.

## Controls

- **Privilege.** The daemon refuses to run as root and needs no capabilities. The [example unit](../README.md#installing-and-running) runs it under its own account with a strict systemd sandbox, memory and task limits.
- **Access.** The socket has mode `0600` and belongs to the daemon's account, so only that account and root can connect. The daemon does not authenticate its peer; the socket mode is the access control. With `saml[user=...]`, ocserv checks in turn that the socket is served by the expected account.
- **Verification.** Nothing in an assertion is read before its signature verifies, and the user name, group and logout hint come from the signed bytes. Only a narrow subset of XML and XML-DSig is accepted. See [design.md](design.md).
- **Bounded resources.** Frame size, connection count, per-connection time, parser depth and size, replay-cache size and assertion lifetime are all bounded, and every bound is enforced at startup to be finite.
- **Fail closed.** Any error, unexpected input, panic or timeout is a refusal. A full replay cache refuses logins rather than admitting them unrecorded.
- **No leakage.** Error replies are fixed tokens. Logs carry the verdict, the error token, the client address and the elapsed time, never the assertion, the user name, the logout hint or the URLs.
- **Patching.** OpenSSL and zlib are linked dynamically from the system, so their security updates apply without rebuilding the daemon.

## Known limits

- **An unsolicited (IdP-initiated) login has no request binding.** Without an `AuthnRequest` there is no request ID to bind the assertion to, so a bearer assertion captured within its validity window can be used once by whoever holds it. The replay cache prevents a second use, across gateways with `[shared_replay]`. While the shared database is unreachable that protection is per gateway again, so that a database outage does not stop logins. SP-initiated logins close this gap, and ocserv makes only those.
- **The response envelope is unauthenticated** when only the assertion is signed. Its `Status`, `Destination` and `InResponseTo` are therefore only used to reject.
- **The shared replay cache adds a large dependency.** The `mysql` client and its dependency tree run in this pre-authentication daemon. Its exposure is limited: it is reached only after signature verification, receives only the assertion ID as a bound parameter, and talks only to an operator-run database over TLS. It also means the daemon needs network access; confine it to the database with a firewall rule.
- **Canonicalisation is implemented here,** not taken from `xmlsec1`. It is tested byte for byte against libxml2 and `xmlsec1` (see [testing.md](testing.md)), but an IdP that produces a construct outside the tested space could still disagree with it. Such a disagreement fails the signature and refuses the login; it cannot admit one.
- **RSA-PSS is not supported,** only RSA PKCS#1 v1.5 and ECDSA.
- **The logout request is unsigned.** Anyone holding a logout hint can send the sign-out to the IdP, so the hint must be kept where only the user's browser has it. The IdP must be configured to accept unsigned `LogoutRequest`s. The daemon does not process the IdP's `LogoutResponse`.
- **A local peer can hold every connection slot.** `max_connections` bounds the threads and memory this costs, but idle connections block authentication for up to `read_timeout_secs`. This requires local access as root or as the daemon's account.

## Reporting a vulnerability

Please report security issues privately through GitHub's [private vulnerability reporting](https://github.com/alxrxs/ocserv-samld/security/advisories/new) rather than in a public issue.
