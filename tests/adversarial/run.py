#!/usr/bin/env python3
"""Adversarial corpus runner for ocserv-samld.

Speaks the PROTOCOL.md wire format straight at the daemon's unix socket and
asserts that every hostile input is REJECTED. Exits non-zero if the daemon
accepts anything it must not, or if the positive control fails (which would
make every other result meaningless).

HOW TO RUN (on the host running the daemon; from this directory):
  # 1. generate the throwaway IdP and a matching daemon config
  ./run.py --emit-config
  # 2. start ocserv-samld against that config, then
  ./run.py --socket /run/ocserv-samld/ocserv-samld.sock

Python 3 with nothing but the standard library and the `openssl` binary — it is
a test client, not a fleet component. See README.md.
"""

import argparse
import json
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import saml_fixtures as fx  # noqa: E402

DEFAULT_SOCKET = "/run/ocserv-samld/ocserv-samld.sock"
DEFAULT_WORKDIR = "/var/tmp/ocserv-samld-adversarial"
SLOW_MS = 2000


def talk(sock_path, payload, timeout):
    """Send one framed request, read at most one framed reply.

    Returns (outcome, reply, elapsed_ms) where outcome is one of
    reply / closed / timeout / short-reply / oversized-reply / bad-json.
    """
    started = time.monotonic()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        s.sendall(payload)
        # Half-close so a daemon waiting on more bytes sees EOF rather than
        # sitting out its whole read timeout — except for the frames whose whole
        # point is that the peer stops writing mid-body, which still work: EOF on
        # an incomplete frame must also be a rejection.
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass

        head = _recv_exactly(s, 4)
        if head is None:
            return "closed", None, _ms(started)
        (n,) = struct.unpack(">I", head)
        if n > fx.MAX_FRAME:
            return "oversized-reply", None, _ms(started)
        body = _recv_exactly(s, n)
        if body is None:
            return "short-reply", None, _ms(started)
        try:
            return "reply", json.loads(body), _ms(started)
        except ValueError:
            return "bad-json", None, _ms(started)
    except socket.timeout:
        return "timeout", None, _ms(started)
    except (BrokenPipeError, ConnectionResetError):
        # The correct response to an over-long frame: the daemon reads the length
        # prefix, closes, and the rest of our write lands on a dead socket. Same
        # outcome as a clean close — it never replied.
        return "closed", None, _ms(started)
    except ConnectionRefusedError:
        return "refused", None, _ms(started)
    finally:
        s.close()


def _recv_exactly(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def _ms(started):
    return int((time.monotonic() - started) * 1000)


def emit_config(workdir, sock_path):
    """Write a daemon config wired to the throwaway IdP, and say how to use it."""
    pki = fx.ensure_pki(workdir)
    fx.selftest_pki(pki)
    path = os.path.join(workdir, "config.toml")
    with open(path, "w") as fh:
        fh.write(
            f'socket_path   = "{sock_path}"\n'
            f'sp_entity_id  = "{fx.SP_ENTITY_ID}"\n'
            f'acs_url       = "{fx.ACS_URL}"\n'
            f'idp_cert      = "{pki["good"]["cert"]}"\n'
            f'username_from = "nameid"\n'
            f"clock_skew_secs = {fx.CLOCK_SKEW_SECS}\n"
        )
    print(f"throwaway IdP cert : {pki['good']['cert']}")
    print(f"rogue IdP cert     : {pki['wrong']['cert']}  (must never be trusted)")
    print(f"daemon config      : {path}")
    print()
    print("Start the daemon against it, then re-run without --emit-config:")
    print(f"  ocserv-samld --config {path}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--socket", default=DEFAULT_SOCKET, help="daemon unix socket")
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR,
                    help="throwaway key/cert/config location (outside the repo)")
    ap.add_argument("--emit-config", action="store_true",
                    help="generate the throwaway IdP + a daemon config, then exit")
    ap.add_argument("--timeout", type=float, default=8.0, help="per-case socket timeout")
    args = ap.parse_args()

    if args.emit_config:
        return emit_config(args.workdir, args.socket)

    if not os.path.exists(args.socket):
        print(f"ERROR: no socket at {args.socket} — is ocserv-samld running?", file=sys.stderr)
        return 2

    pki = fx.ensure_pki(args.workdir)
    fx.selftest_pki(pki)
    cases = fx.build_corpus(pki)

    print(f"ocserv-samld adversarial corpus — {len(cases)} cases against {args.socket}")
    print(f"trusted IdP cert: {pki['good']['cert']}")
    print()
    header = f"{'CASE':<34}{'EXPECT':<10}{'OUTCOME':<10}{'ERROR':<22}{'ms':>6}  RESULT"
    print(header)
    print("-" * len(header))

    results, notes = {}, []
    failures = 0
    for case in cases:
        if case.depends_on and results.get(case.depends_on) != "PASS":
            results[case.name] = "SKIP"
            notes.append(f"{case.name}: skipped — {case.depends_on} did not pass")
            print(f"{case.name:<34}{case.expect:<10}{'-':<10}{'-':<22}{'-':>6}  SKIP")
            continue

        outcome, reply, elapsed = talk(args.socket, case.frame, args.timeout)
        accepted = outcome == "reply" and reply.get("ok") is True
        error = (reply or {}).get("error") or "-"

        if case.expect == "accept":
            passed = accepted
            if not passed:
                notes.append(
                    f"{case.name}: CONTROL FAILED (outcome={outcome} error={error}) — "
                    "the daemon rejects a valid assertion, so every rejection below "
                    "proves nothing. Fix this before reading the rest of the table."
                )
        else:
            passed = not accepted
            if accepted:
                notes.append(
                    f"{case.name}: ACCEPTED — daemon returned "
                    f"username={reply.get('username')!r} for: {case.why}"
                )

        # Contract deviations that are still safe: recorded, but not failures.
        if passed and case.expect == "reject" and outcome != "reply":
            notes.append(f"{case.name}: {outcome} — safe, but PROTOCOL.md expects an ok:false reply")
        if passed and case.expect == "no_reply" and outcome == "reply":
            notes.append(f"{case.name}: replied {error} — safe, but PROTOCOL.md expects a bare close")
        if passed and case.error_hint and error != "-":
            if error not in case.error_hint.split("|"):
                notes.append(f"{case.name}: error={error}, contract suggests {case.error_hint}")
        if elapsed > SLOW_MS:
            notes.append(f"{case.name}: took {elapsed} ms — a rejection this slow is still a DoS")

        verdict = "PASS" if passed else "FAIL"
        results[case.name] = verdict
        failures += 0 if passed else 1
        print(f"{case.name:<34}{case.expect:<10}{outcome:<10}{error:<22}{elapsed:>6}  {verdict}")

    print()
    if notes:
        print("Notes:")
        for n in notes:
            print(f"  - {n}")
        print()

    accepted_count = sum(
        1 for c in cases if c.expect != "accept" and results.get(c.name) == "FAIL"
    )
    control_ok = results.get("control-valid-assertion") == "PASS"
    print(f"{len(cases)} cases: "
          f"{sum(1 for v in results.values() if v == 'PASS')} pass, "
          f"{sum(1 for v in results.values() if v == 'FAIL')} fail, "
          f"{sum(1 for v in results.values() if v == 'SKIP')} skip")
    if accepted_count:
        print(f"FAIL: {accepted_count} hostile input(s) were ACCEPTED.")
    if not control_ok:
        print("FAIL: the positive control was rejected — this corpus proved nothing.")
    if failures == 0:
        print("PASS: every hostile input was rejected and the control was accepted.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
