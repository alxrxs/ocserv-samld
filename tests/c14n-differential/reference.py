#!/usr/bin/env python3
"""Reference exclusive-c14n output for every case `corpus.py` produces.

Reads the corpus on stdin, writes one JSON object per line on stdout:

    {"name": str, "xml": <base64 document>, "apex": str, "out": <base64 c14n>}

`apex` is an ordinal into the document's elements *in document order* -- the one
index both sides can agree on without sharing a data model: here it is the
position in `root.iter()`, in the daemon it is the position in
`Document::elements()`.

The reference is libxml2 (via `lxml`), which is both the canonicaliser
`xmlsec1` uses and the one the IdP's own signer belongs to. A byte disagreement
between it and the daemon is a signer/verifier split, which is the XML
signature-wrapping bug class in its purest form.

`InclusiveNamespaces/@PrefixList` is deliberately *not* exercised here: lxml's
binding silently ignores a `#default` entry (proven by hand against libxml2
2.14.6), so it cannot serve as a reference for that one knob. Those cases are
pinned against real `xmlsec1 --sign --print-debug` output in the
`against_a_reference_implementation` tests in `src/saml/c14n.rs` instead.
"""

import base64
import json
import sys

from lxml import etree


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        case = json.loads(line)
        raw = base64.b64decode(case["xml"])
        try:
            root = etree.fromstring(raw)
        except etree.XMLSyntaxError as exc:  # a corpus bug, never a finding
            print(f"reference: {case['name']} does not parse: {exc}", file=sys.stderr)
            return 1
        for apex, element in enumerate(root.iter()):
            out = etree.tostring(element, method="c14n", exclusive=True, with_comments=False)
            print(
                json.dumps(
                    {
                        "name": f"{case['name']}#{apex}",
                        "xml": case["xml"],
                        # A string so every field on the line is quoted and the
                        # consumer needs no JSON parser.
                        "apex": str(apex),
                        "out": base64.b64encode(out).decode("ascii"),
                    }
                )
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
