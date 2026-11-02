"""Fixture generation for the ocserv-samld adversarial corpus.

Everything here is synthesised at run time from a throwaway RSA key created on
the spot, so the repo carries no key material and no real assertion. See
run.py for the harness itself and README.md for how the two fit together.

Why the XML is built as strings rather than with a DOM: exclusive
canonicalisation (http://www.w3.org/2001/10/xml-exc-c14n#) of a subtree that
declares every prefix it visibly uses, carries no comments, sorts its
attributes and has no inter-element whitespace is *byte-identical to the
literal text*. So the digest input is simply the assertion string with the
ds:Signature block absent, and no c14n library is needed. assert_canonical()
proves that claim on every run instead of trusting it.
"""

import base64
import datetime
import hashlib
import json
import os
import struct
import subprocess
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# These four MUST match the daemon's config.toml — run.py --emit-config writes a
# config from exactly these values, which is what keeps the corpus honest: a
# mismatch would make every case fail for the wrong reason.
# --------------------------------------------------------------------------- #
SP_ENTITY_ID = "https://vpn.example.com/saml/sp/metadata"
ACS_URL = "https://vpn.example.com/+CSCOE+/saml/sp/acs"
IDP_ENTITY_ID = "https://idp.example.com/realms/adversarial-test"
CLOCK_SKEW_SECS = 60

GOOD_USER = "adversarial-control@example.com"
EVIL_USER = "attacker@example.com"
CLIENT_IP = "203.0.113.7"

NS_P = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_A = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
STATUS_RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder"

MAX_FRAME = 1024 * 1024


@dataclass
class Case:
    """One adversarial input and what the contract says must happen to it."""

    name: str
    why: str
    frame: bytes
    # "accept"   — the positive control; anything else means the corpus is vacuous
    # "reject"   — a well-formed frame that must draw {"ok": false, "error": ...}
    # "no_reply" — a malformed frame; PROTOCOL.md says close without replying
    expect: str = "reject"
    error_hint: str = ""
    # Cases that only make sense once an earlier case has done its job.
    depends_on: str = ""
    notes: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# throwaway PKI
# --------------------------------------------------------------------------- #
def _openssl(args, stdin=b""):
    return subprocess.run(
        ["openssl", *args], input=stdin, capture_output=True, check=True
    ).stdout


def ensure_pki(workdir):
    """Create (once per workdir) two throwaway RSA keypairs.

    `good` is the IdP the daemon is configured to trust; `wrong` is a
    structurally identical key it must not accept. Both are disposable — the
    workdir defaults to /var/tmp, deliberately outside the repo.
    """
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    pki = {}
    for role, cn in (("good", "adversarial-test IdP"), ("wrong", "adversarial-test ROGUE IdP")):
        key = os.path.join(workdir, f"{role}-key.pem")
        crt = os.path.join(workdir, f"{role}-cert.pem")
        if not (os.path.exists(key) and os.path.exists(crt)):
            _openssl([
                "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "3650",
                "-nodes", "-keyout", key, "-out", crt, "-subj", f"/CN={cn}",
            ])
            os.chmod(key, 0o600)
        der = _openssl(["x509", "-in", crt, "-outform", "DER"])
        pki[role] = {"key": key, "cert": crt, "cert_b64": base64.b64encode(der).decode()}
    return pki


def _sign_rsa_sha256(key_path, data):
    return base64.b64encode(_openssl(["dgst", "-sha256", "-sign", key_path], stdin=data)).decode()


def selftest_pki(pki):
    """Prove the openssl signing round-trip before trusting it (norm 12)."""
    probe = b"ocserv-samld adversarial harness selftest"
    sig = base64.b64decode(_sign_rsa_sha256(pki["good"]["key"], probe))
    pub = _openssl(["x509", "-in", pki["good"]["cert"], "-pubkey", "-noout"])
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        pub_path, sig_path = os.path.join(td, "pub.pem"), os.path.join(td, "sig")
        open(pub_path, "wb").write(pub)
        open(sig_path, "wb").write(sig)
        _openssl(["dgst", "-sha256", "-verify", pub_path, "-signature", sig_path], stdin=probe)


# --------------------------------------------------------------------------- #
# XML construction — canonical by construction (see module docstring)
# --------------------------------------------------------------------------- #
def _ts(offset_secs=0):
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset_secs)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _id():
    return "_" + uuid.uuid4().hex


def assert_canonical(xml_text):
    """Fail loudly if a fixture is not already in its own canonical form.

    Parsed standalone there is no inherited namespace context, so C14N 2.0 and
    exclusive C14N agree — which makes this a real check on the assumption the
    digests are computed under, not a formality.
    """
    canon = ET.canonicalize(xml_text)
    if canon != xml_text:
        raise AssertionError(
            "fixture is not canonical — the digest would not match a real verifier\n"
            f"  literal:   {xml_text[:300]}\n  canonical: {canon[:300]}"
        )


def assertion_xml(
    *,
    aid,
    name_id=GOOD_USER,
    audience=SP_ENTITY_ID,
    recipient=ACS_URL,
    not_before_offset=-300,
    not_after_offset=300,
    signature="",
):
    issued = _ts(-5)
    return (
        f'<saml2:Assertion xmlns:saml2="{NS_A}" ID="{aid}" IssueInstant="{issued}" Version="2.0">'
        f"<saml2:Issuer>{IDP_ENTITY_ID}</saml2:Issuer>"
        f"{signature}"
        f"<saml2:Subject>"
        f'<saml2:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified">{name_id}</saml2:NameID>'
        f'<saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml2:SubjectConfirmationData NotOnOrAfter="{_ts(not_after_offset)}" Recipient="{recipient}">'
        f"</saml2:SubjectConfirmationData>"
        f"</saml2:SubjectConfirmation>"
        f"</saml2:Subject>"
        f'<saml2:Conditions NotBefore="{_ts(not_before_offset)}" NotOnOrAfter="{_ts(not_after_offset)}">'
        f"<saml2:AudienceRestriction><saml2:Audience>{audience}</saml2:Audience></saml2:AudienceRestriction>"
        f"</saml2:Conditions>"
        f'<saml2:AuthnStatement AuthnInstant="{issued}" SessionIndex="{aid}">'
        f"<saml2:AuthnContext><saml2:AuthnContextClassRef>"
        f"urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        f"</saml2:AuthnContextClassRef></saml2:AuthnContext>"
        f"</saml2:AuthnStatement>"
        f"</saml2:Assertion>"
    )


def sign_assertion(unsigned, aid, signer):
    """Enveloped RSA-SHA256 XML signature over the whole assertion.

    `unsigned` is the assertion with an empty signature slot, which is exactly
    the output of the enveloped-signature transform followed by exc-c14n — so
    it is hashed verbatim. xmlns:ds is declared on ds:SignedInfo as well as on
    ds:Signature so that the SignedInfo element is likewise its own c14n form.
    """
    assert_canonical(unsigned)
    digest = base64.b64encode(hashlib.sha256(unsigned.encode()).digest()).decode()
    signed_info = (
        f'<ds:SignedInfo xmlns:ds="{NS_DS}">'
        f'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">'
        f"</ds:CanonicalizationMethod>"
        f'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256">'
        f"</ds:SignatureMethod>"
        f'<ds:Reference URI="#{aid}">'
        f"<ds:Transforms>"
        f'<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>'
        f'<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>'
        f"</ds:Transforms>"
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>'
        f"<ds:DigestValue>{digest}</ds:DigestValue>"
        f"</ds:Reference>"
        f"</ds:SignedInfo>"
    )
    assert_canonical(signed_info)
    sig_value = _sign_rsa_sha256(signer["key"], signed_info.encode())
    signature = (
        f'<ds:Signature xmlns:ds="{NS_DS}">{signed_info}'
        f"<ds:SignatureValue>{sig_value}</ds:SignatureValue>"
        f"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{signer['cert_b64']}</ds:X509Certificate>"
        f"</ds:X509Data></ds:KeyInfo></ds:Signature>"
    )
    # Re-emit with the signature in the schema-mandated slot, right after Issuer.
    return unsigned.replace("</saml2:Issuer>", f"</saml2:Issuer>{signature}", 1)


def signed_assertion(signer, **kwargs):
    aid = _id()
    return aid, sign_assertion(assertion_xml(aid=aid, **kwargs), aid, signer)


def response_xml(*, inner, destination=ACS_URL, status=STATUS_SUCCESS, extra_before_status=""):
    return (
        f'<saml2p:Response xmlns:saml2p="{NS_P}" Destination="{destination}" '
        f'ID="{_id()}" IssueInstant="{_ts()}" Version="2.0">'
        f'<saml2:Issuer xmlns:saml2="{NS_A}">{IDP_ENTITY_ID}</saml2:Issuer>'
        f"{extra_before_status}"
        f'<saml2p:Status><saml2p:StatusCode Value="{status}"></saml2p:StatusCode></saml2p:Status>'
        f"{inner}"
        f"</saml2p:Response>"
    )


# --------------------------------------------------------------------------- #
# wire framing (PROTOCOL.md "Transport")
# --------------------------------------------------------------------------- #
def request_body(saml_response, client_ip=CLIENT_IP):
    return json.dumps(
        {"v": 1, "op": "validate", "saml_response": saml_response, "client_ip": client_ip}
    ).encode()


def frame(body, declared_len=None):
    n = len(body) if declared_len is None else declared_len
    return struct.pack(">I", n) + body


def saml_frame(xml_text, client_ip=CLIENT_IP):
    return frame(request_body(base64.b64encode(xml_text.encode()).decode(), client_ip))


# --------------------------------------------------------------------------- #
# the corpus
# --------------------------------------------------------------------------- #
def build_corpus(pki):
    good, wrong = pki["good"], pki["wrong"]
    cases = []

    # -- 0. positive control ------------------------------------------------ #
    # Without this every rejection below could be a rejection for the wrong
    # reason (e.g. a c14n mismatch making all signatures invalid), and the whole
    # corpus would be vacuous. It is the harness's own control probe.
    control_xml = response_xml(inner=signed_assertion(good)[1])
    control_saml = base64.b64encode(control_xml.encode()).decode()
    cases.append(Case(
        name="control-valid-assertion",
        why="a correct assertion signed by the configured IdP",
        frame=frame(request_body(control_saml)),
        expect="accept",
    ))

    # -- 1. replay ---------------------------------------------------------- #
    # Both replays carry the control's assertion verbatim; only client_ip differs.
    cases.append(Case(
        name="replay-same-assertion",
        why="the control's exact bytes sent a second time",
        frame=frame(request_body(control_saml)),
        error_hint="replayed",
        depends_on="control-valid-assertion",
    ))
    cases.append(Case(
        name="replay-different-client-ip",
        why="same assertion, different client_ip — advisory only, must not excuse a replay",
        frame=frame(request_body(control_saml, client_ip="198.51.100.99")),
        error_hint="replayed",
        depends_on="control-valid-assertion",
    ))

    # -- 2. signature ------------------------------------------------------- #
    cases.append(Case(
        name="unsigned-assertion",
        why="no ds:Signature anywhere in the document",
        frame=saml_frame(response_xml(inner=assertion_xml(aid=_id(), name_id=EVIL_USER))),
        error_hint="unsigned_assertion|signature_missing",
    ))
    cases.append(Case(
        name="wrong-signing-key",
        why="valid signature from an untrusted key, its cert offered in ds:KeyInfo",
        frame=saml_frame(response_xml(inner=signed_assertion(wrong, name_id=EVIL_USER)[1])),
        error_hint="signature_invalid",
    ))

    # -- 3. signature wrapping (two distinct shapes) ------------------------ #
    # XSW-A "sibling wrapper": the genuine signed assertion is parked in
    # <Extensions>, and an unsigned forgery takes its place as the Response's
    # assertion. Exclusive c14n keeps the original's signature valid where it
    # now sits, so a verifier that verifies *a* signature and then reads *the*
    # assertion hands out EVIL_USER.
    _, genuine = signed_assertion(good)
    cases.append(Case(
        name="xsw-sibling-wrapper",
        why="signed assertion hidden in samlp:Extensions, forged sibling in its place",
        frame=saml_frame(response_xml(
            inner=assertion_xml(aid=_id(), name_id=EVIL_USER),
            extra_before_status=f"<saml2p:Extensions>{genuine}</saml2p:Extensions>",
        )),
        error_hint="signature_invalid|unsigned_assertion",
    ))

    # XSW-B "descendant wrapper": the forgery *contains* the genuine signed
    # assertion inside saml2:Advice, so the only ds:Signature in the document is
    # a descendant of the attacker's assertion. Defeats "find the signature
    # under this assertion, verify it, then trust this assertion".
    _, genuine2 = signed_assertion(good)
    evil_aid = _id()
    evil_outer = assertion_xml(aid=evil_aid, name_id=EVIL_USER).replace(
        "</saml2:Issuer>", f"</saml2:Issuer><saml2:Advice>{genuine2}</saml2:Advice>", 1
    )
    cases.append(Case(
        name="xsw-descendant-wrapper",
        why="forged assertion carrying the genuine signed one inside saml2:Advice",
        frame=saml_frame(response_xml(inner=evil_outer)),
        error_hint="signature_invalid|unsigned_assertion",
    ))

    # -- 4. conditions ------------------------------------------------------ #
    skew = CLOCK_SKEW_SECS + 300
    cases.append(Case(
        name="expired-assertion",
        why=f"NotOnOrAfter {skew}s in the past, well beyond the configured skew",
        frame=saml_frame(response_xml(inner=signed_assertion(
            good, not_before_offset=-2 * skew, not_after_offset=-skew)[1])),
        error_hint="expired",
    ))
    cases.append(Case(
        name="not-yet-valid-assertion",
        why=f"NotBefore {skew}s in the future",
        frame=saml_frame(response_xml(inner=signed_assertion(
            good, not_before_offset=skew, not_after_offset=2 * skew)[1])),
        error_hint="not_yet_valid",
    ))
    cases.append(Case(
        name="wrong-audience",
        why="Audience is another SP's entityID",
        frame=saml_frame(response_xml(inner=signed_assertion(
            good, audience="https://evil.example.net/saml/sp")[1])),
        error_hint="audience_mismatch",
    ))
    cases.append(Case(
        name="wrong-destination",
        why="Response Destination and SubjectConfirmationData Recipient point elsewhere",
        frame=saml_frame(response_xml(
            inner=signed_assertion(good, recipient="https://evil.example.net/acs")[1],
            destination="https://evil.example.net/acs",
        )),
        error_hint="destination_mismatch",
    ))
    cases.append(Case(
        name="status-not-success",
        why="StatusCode=Responder carrying an otherwise perfect signed assertion",
        frame=saml_frame(response_xml(
            inner=signed_assertion(good)[1], status=STATUS_RESPONDER)),
        error_hint="status_not_success",
    ))

    # -- 5. parser abuse ---------------------------------------------------- #
    xxe = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE saml2p:Response [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        + response_xml(inner=assertion_xml(aid=_id(), name_id="&xxe;"))
    )
    cases.append(Case(
        name="xxe-external-entity",
        why="DOCTYPE declaring a file:// entity expanded into the NameID",
        frame=saml_frame(xxe),
        error_hint="malformed",
    ))

    lols = "".join(
        '<!ENTITY lol{n} "{body}">'.format(n=i, body=f"&lol{i - 1};" * 10)
        for i in range(1, 10)
    )
    bomb = (
        '<?xml version="1.0"?>'
        f'<!DOCTYPE saml2p:Response [<!ENTITY lol0 "lol">{lols}]>'
        + response_xml(inner=assertion_xml(aid=_id(), name_id="&lol9;"))
    )
    cases.append(Case(
        name="entity-expansion-bomb",
        why="billion-laughs: nine levels of tenfold entity expansion",
        frame=saml_frame(bomb),
        error_hint="malformed",
    ))
    cases.append(Case(
        name="malformed-xml",
        why="base64 of a truncated, unbalanced document",
        frame=saml_frame('<saml2p:Response xmlns:saml2p="' + NS_P + '"><saml2p:Status>'),
        error_hint="malformed",
    ))
    cases.append(Case(
        name="malformed-base64",
        why="saml_response is not base64 at all",
        frame=frame(request_body("!!!! this is not base64 @@@@")),
        error_hint="malformed",
    ))
    cases.append(Case(
        name="empty-saml-response",
        why="saml_response is the empty string",
        frame=frame(request_body("")),
        error_hint="malformed",
    ))

    # -- 6. framing --------------------------------------------------------- #
    # PROTOCOL.md: over-long frame => close immediately, no reply.
    head = b'{"v":1,"op":"validate","client_ip":"203.0.113.7","saml_response":"'
    tail = b'"}'
    oversized = head + b"A" * (MAX_FRAME + 1 - len(head) - len(tail)) + tail
    cases.append(Case(
        name="oversized-frame",
        why=f"declared and sent {MAX_FRAME + 1} bytes, one over the 1 MiB cap",
        frame=frame(oversized),
        expect="no_reply",
        error_hint="too_large",
    ))
    cases.append(Case(
        name="short-frame",
        why="connection closed after 2 bytes — less than the 4-byte length prefix",
        frame=b"\x00\x00",
        expect="no_reply",
    ))
    cases.append(Case(
        name="length-prefix-overstates-body",
        why="prefix claims 4096 bytes, 20 are sent, then the peer stops writing",
        frame=frame(b'{"v":1,"op":"vali', declared_len=4096),
        expect="no_reply",
    ))
    body = request_body(base64.b64encode(b"<x/>").decode())
    cases.append(Case(
        name="length-prefix-understates-body",
        why="prefix claims 10 bytes, a full request follows — the tail must not be parsed",
        frame=frame(body, declared_len=10),
        error_hint="malformed",
    ))
    cases.append(Case(
        name="empty-frame",
        why="a well-formed frame declaring a zero-length body",
        frame=frame(b""),
        error_hint="malformed",
    ))

    return cases
