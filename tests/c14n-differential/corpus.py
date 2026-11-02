#!/usr/bin/env python3
"""Structured XML corpus for the exclusive-c14n differential test.

Emits one JSON object per line on stdout:

    {"name": str, "xml": <base64 of the UTF-8 document>}

`reference.py` expands each document into one case per element -- see there for
the apex ordinal the two sides agree on.

The generation is a cartesian product, not a random walk. Canonicalisation bugs
live in the interaction between namespace scope and the apex the signature
happens to be rooted at, so every document is canonicalised from *every* one of
its elements rather than only its root -- that is where the fleet of subtree
apexes with partially inherited scope comes from.

Nothing here may leave the grammar `xml.rs` accepts (no DOCTYPE, no comments,
no processing instructions, no numeric character references): those are refused
outright and a rejection is not a canonicalisation to compare.
"""

import base64
import itertools
import json
import sys

# Namespace scaffolding placed on the wrapper, so every inner apex inherits a
# different slice of it depending on how deep it sits.
SCOPES = [
    ("none", ""),
    ("default", ' xmlns="urn:d"'),
    ("prefixed", ' xmlns:p="urn:p"'),
    ("both", ' xmlns="urn:d" xmlns:p="urn:p"'),
    ("unused", ' xmlns:un="urn:unused"'),
    # A prefix bound to the same URI as the default: the two are distinct
    # declarations that canonicalise independently.
    ("aliased", ' xmlns="urn:d" xmlns:p="urn:d"'),
    ("xml-attrs", ' xmlns="urn:d" xml:lang="en" xml:space="preserve" xml:base="urn:b"'),
    ("many", ' xmlns="urn:d" xmlns:p="urn:p" xmlns:q="urn:q" xmlns:un="urn:unused"'),
]

# The element under test. Each entry is a start-tag name plus its attributes.
HEADS = [
    ("plain", "T", ""),
    ("prefixed", "p:T", ""),
    ("redeclare-same", "p:T", ' xmlns:p="urn:p"'),
    ("redeclare-different", "p:T", ' xmlns:p="urn:other"'),
    ("undeclare-default", "T", ' xmlns=""'),
    ("redeclare-default", "T", ' xmlns="urn:inner"'),
    ("declare-unused", "T", ' xmlns:leak="urn:leak"'),
    ("xml-lang", "T", ' xml:lang="fr"'),
    ("xml-space", "T", ' xml:space="default"'),
    # Attribute ordering: unnamespaced sort before namespaced, then by URI.
    ("attr-order", "T", ' z="3" p:z="1" q:z="2" a="4" p:a="5"'),
    ("attr-normalise", "T", ' v="a\tb\nc\r\nd" w="  spaced  "'),
    ("attr-escapes", "T", ' v="&lt;&amp;&quot;&gt;\'" w="a&#9;b"'.replace("&#9;", "\t")),
    ("attr-unicode", "T", ' v="é中\U0001f600"'),
]

# Content of the element under test.
BODIES = [
    ("empty", ""),
    ("text", "hello"),
    ("text-escapes", "&lt;&amp;&gt;&quot;&apos;"),
    ("text-cr", "a\r\nb\rc\n"),
    ("text-cdata", "<![CDATA[<&>\r\n]]>"),
    ("text-mixed-cdata", "x&amp;y<![CDATA[<&>]]>z"),
    ("text-unicode", "é中\U0001f600 "),
    ("whitespace", "   \n\t  "),
    ("child-plain", "<K/>"),
    ("child-prefixed", "<p:K/>"),
    ("child-scoped", '<K xmlns="urn:k"><L/></K>'),
    ("child-undeclared", '<K xmlns=""><L/></K>'),
    ("child-redeclared", '<p:K xmlns:p="urn:deep"><p:L/></p:K>'),
    ("children-mixed", "a<K/>  <p:L>t</p:L>\n<M/>"),
    ("child-xml-attr", '<K xml:lang="de"><L xml:space="preserve">t</L></K>'),
    ("child-attrs", '<K a="1" p:b="2" q:c="3"><L z="9"/></K>'),
    ("siblings-deep", "<K><L><M><N>deep</N></M></L></K>"),
]

# Every wrapper the element under test is embedded in, so the same subtree is
# canonicalised at the root, one level down and two levels down.
WRAPPERS = [
    ("bare", "{T}"),
    ("wrapped", "<R{S}>{T}</R>"),
    # Only emitted when the scope binds `p`; the wrapper's own name uses it.
    ("wrapped-prefixed", "<p:R{S}>{T}</p:R>"),
    ("nested", "<R{S}><M>{T}</M></R>"),
    ("nested-shadowed", '<R{S}><M xmlns="urn:mid" xmlns:p="urn:mid-p">{T}</M></R>'),
    ("sibling-before", "<R{S}><A/>{T}</R>"),
]


def duplicate_attribute(attrs):
    """True if a start-tag attribute list names the same attribute twice."""
    names = [chunk.split("=")[0].strip() for chunk in attrs.split('" ') if "=" in chunk]
    return len(names) != len(set(names))


def documents():
    """Every (name, xml) the corpus is built from."""
    for (sn, scope), (wn, wrapper) in itertools.product(SCOPES, WRAPPERS):
        for (hn, head, hattrs), (bn, body) in itertools.product(HEADS, BODIES):
            target = f"<{head}{hattrs}>{body}</{head}>"
            # A bare wrapper carries the scope on the target itself or the
            # declarations it needs would not be in scope at all.
            if wn == "bare":
                if scope == "" and ("p:" in head or "p:" in body or "q:" in body):
                    continue
                # The scope has to land on the target itself, so a head that
                # declares the same thing would be a duplicate attribute.
                if duplicate_attribute(scope + hattrs):
                    continue
                target = f"<{head}{scope}{hattrs}>{body}</{head}>"
                xml = target
            else:
                if "p:R" in wrapper and "xmlns:p=" not in scope:
                    continue
                xml = wrapper.replace("{S}", scope).replace("{T}", target)
            # Prefixes the fixture uses but the scope may not declare.
            declared = set()
            for src in (scope, wrapper, head, hattrs, body):
                for tok in src.split("xmlns:")[1:]:
                    declared.add(tok.split("=")[0])
            used = set()
            for src in (head, hattrs, body):
                for tok in src.replace("<", " ").replace('"', " ").split():
                    if ":" in tok and not tok.startswith("xmlns"):
                        pfx = tok.lstrip("/").split(":")[0]
                        if pfx and pfx != "xml":
                            used.add(pfx)
            if used - declared:
                continue
            yield f"{sn}/{wn}/{hn}/{bn}", xml


def main():
    seen = set()
    for name, xml in documents():
        if xml in seen:
            continue
        seen.add(xml)
        print(
            json.dumps(
                {"name": name, "xml": base64.b64encode(xml.encode("utf-8")).decode("ascii")}
            )
        )


if __name__ == "__main__":
    sys.exit(main())
