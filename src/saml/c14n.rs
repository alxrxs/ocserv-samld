//! Exclusive XML Canonicalization 1.0 (<https://www.w3.org/TR/xml-exc-c14n/>),
//! omit-comments variant — the only transform this daemon implements.
//!
//! Canonicalisation is the byte-exact bridge between "what the IdP signed" and
//! "what we read". The output of this module is both the digest input *and*,
//! after verification succeeds, the only source the subject is ever read from
//! (see `mod.rs`), so a bug here fails the signature rather than admitting an
//! unverified subject.
//!
//! The reader in `xml.rs` rejects comments, processing instructions and numeric
//! character references, so this only has to serialise elements and text.

use std::collections::BTreeMap;

use super::xml::{Document, Node, NodeId, NS_XML};
use crate::error::Reject;

/// Ceiling on canonical output; the caller already bounds the input well below
/// this, so hitting it means something pathological.
const MAX_OUTPUT: usize = 4 * 1024 * 1024;

/// Canonicalise the subtree rooted at `apex`.
///
/// `omit` drops one direct or indirect descendant subtree — used for the
/// enveloped-signature transform. `inclusive_prefixes` is the
/// `InclusiveNamespaces/@PrefixList` of the transform, whose entries are
/// treated as visibly utilised by every element in the subtree ("#default"
/// meaning the default namespace).
pub(super) fn canonicalize(
    doc: &Document,
    apex: NodeId,
    omit: Option<NodeId>,
    inclusive_prefixes: &[String],
) -> Result<Vec<u8>, Reject> {
    let mut scope = ancestor_scope(doc, apex)?;
    let mut out = Vec::new();
    // The `xml` prefix is implicitly bound everywhere, so seed it as already
    // rendered; likewise an empty default namespace, so `xmlns=""` is only
    // emitted where it actually undeclares an inherited default.
    let mut rendered: BTreeMap<Option<String>, String> = BTreeMap::new();
    rendered.insert(None, String::new());
    rendered.insert(Some("xml".to_owned()), NS_XML.to_owned());

    let utilized_extra = inclusive_prefixes
        .iter()
        .map(|p| {
            if p == "#default" {
                None
            } else {
                Some(p.clone())
            }
        })
        .collect::<Vec<_>>();

    write_element(
        doc,
        apex,
        omit,
        &utilized_extra,
        &mut scope,
        &rendered,
        &mut out,
    )?;
    Ok(out)
}

/// Namespace bindings in scope at `apex`'s parent, innermost last.
fn ancestor_scope(doc: &Document, apex: NodeId) -> Result<Vec<(Option<String>, String)>, Reject> {
    let mut chain = Vec::new();
    let mut cur = doc.element(apex).ok_or(Reject::Internal)?.parent;
    while let Some(id) = cur {
        chain.push(id);
        cur = doc.element(id).ok_or(Reject::Internal)?.parent;
    }
    let mut scope = Vec::new();
    for id in chain.into_iter().rev() {
        scope.extend(
            doc.element(id)
                .ok_or(Reject::Internal)?
                .ns_decls
                .iter()
                .cloned(),
        );
    }
    Ok(scope)
}

fn write_element(
    doc: &Document,
    id: NodeId,
    omit: Option<NodeId>,
    utilized_extra: &[Option<String>],
    scope: &mut Vec<(Option<String>, String)>,
    rendered: &BTreeMap<Option<String>, String>,
    out: &mut Vec<u8>,
) -> Result<(), Reject> {
    let e = doc.element(id).ok_or(Reject::Internal)?;
    let mark = scope.len();
    scope.extend(e.ns_decls.iter().cloned());

    // Visibly utilised prefixes: the element's own, its attributes', and any
    // forced by InclusiveNamespaces. Unprefixed *attributes* are in no
    // namespace and do not utilise the default declaration.
    let mut utilized: BTreeMap<Option<String>, ()> = BTreeMap::new();
    utilized.insert(e.prefix.clone(), ());
    for a in &e.attrs {
        if let Some(p) = &a.prefix {
            utilized.insert(Some(p.clone()), ());
        }
    }
    for p in utilized_extra {
        utilized.insert(p.clone(), ());
    }

    // BTreeMap ordering puts the default namespace (None) first and the rest in
    // ascending prefix order, which is exactly the canonical ordering.
    let mut to_render: Vec<(Option<String>, String)> = Vec::new();
    for prefix in utilized.keys() {
        let value = lookup(scope, prefix.as_deref()).unwrap_or_default();
        let previous = rendered.get(prefix).cloned().unwrap_or_default();
        if prefix.is_some() && value.is_empty() {
            continue; // prefix not in scope; the parser rejects real uses
        }
        if value != previous {
            to_render.push((prefix.clone(), value));
        }
    }

    let mut child_rendered = rendered.clone();
    for (p, v) in &to_render {
        child_rendered.insert(p.clone(), v.clone());
    }

    let element_name = qname(e.prefix.as_deref(), &e.local);
    out.push(b'<');
    out.extend_from_slice(element_name.as_bytes());
    for (prefix, value) in &to_render {
        match prefix {
            None => out.extend_from_slice(b" xmlns=\""),
            Some(p) => {
                out.extend_from_slice(b" xmlns:");
                out.extend_from_slice(p.as_bytes());
                out.extend_from_slice(b"=\"");
            }
        }
        escape_attr(value, out);
        out.push(b'"');
    }

    // Attributes sort by (namespace URI, local name); unnamespaced attributes
    // have the empty URI and therefore sort first.
    let mut attrs: Vec<_> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| {
        (a.ns.as_deref().unwrap_or(""), a.local.as_str())
            .cmp(&(b.ns.as_deref().unwrap_or(""), b.local.as_str()))
    });
    for a in attrs {
        out.push(b' ');
        out.extend_from_slice(qname(a.prefix.as_deref(), &a.local).as_bytes());
        out.extend_from_slice(b"=\"");
        escape_attr(&a.value, out);
        out.push(b'"');
    }
    out.push(b'>');

    for child in &e.children {
        if Some(*child) == omit {
            continue;
        }
        match doc.node(*child) {
            Some(Node::Element(_)) => write_element(
                doc,
                *child,
                omit,
                utilized_extra,
                scope,
                &child_rendered,
                out,
            )?,
            Some(Node::Text(t)) => escape_text(t, out),
            None => return Err(Reject::Internal),
        }
        if out.len() > MAX_OUTPUT {
            return Err(Reject::Malformed);
        }
    }

    out.extend_from_slice(b"</");
    out.extend_from_slice(element_name.as_bytes());
    out.push(b'>');

    scope.truncate(mark);
    Ok(())
}

fn lookup(scope: &[(Option<String>, String)], prefix: Option<&str>) -> Option<String> {
    if prefix == Some("xml") {
        return Some(NS_XML.to_owned());
    }
    scope
        .iter()
        .rev()
        .find(|(p, _)| p.as_deref() == prefix)
        .map(|(_, u)| u.clone())
}

fn qname(prefix: Option<&str>, local: &str) -> String {
    match prefix {
        Some(p) => format!("{p}:{local}"),
        None => local.to_owned(),
    }
}

fn escape_text(s: &str, out: &mut Vec<u8>) {
    for c in s.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            // Spec-mandated, and unreachable through `xml.rs`: XML end-of-line
            // normalisation folds a literal CR to LF and a numeric reference is
            // refused, so no CR survives into a text node. Kept so this stays a
            // conforming canonicaliser rather than one that happens to be right
            // given the grammar next door. Mutating it away is an equivalent
            // mutant -- no test can catch it, by construction.
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => push_char(c, out),
        }
    }
}

fn escape_attr(s: &str, out: &mut Vec<u8>) {
    for c in s.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            // The three whitespace arms are spec-mandated and unreachable
            // through `xml.rs`, for the same reason as the CR arm above:
            // `normalize_attr_value` has already folded tab, newline and CR to
            // a space, and a numeric character reference -- the only other way
            // to introduce one -- is refused. Kept so this stays a conforming
            // canonicaliser rather than one that is right only by accident of
            // the grammar next door; they are equivalent mutants under
            // `cargo mutants` and cannot be otherwise.
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => push_char(c, out),
        }
    }
}

fn push_char(c: char, out: &mut Vec<u8>) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::xml;

    fn c14n(src: &str) -> String {
        let doc = xml::parse(src.as_bytes()).unwrap();
        let root = doc.root();
        String::from_utf8(canonicalize(&doc, root, None, &[]).unwrap()).unwrap()
    }

    #[test]
    fn sorts_attributes_and_expands_empty_elements() {
        assert_eq!(c14n(r#"<r b='2' a='1'/>"#), r#"<r a="1" b="2"></r>"#);
    }

    #[test]
    fn renders_inherited_namespace_on_the_apex() {
        let doc = xml::parse(br#"<p:r xmlns:p="urn:p"><p:c/></p:r>"#).unwrap();
        let child = doc.child_named(doc.root(), "urn:p", "c").unwrap();
        let out = canonicalize(&doc, child, None, &[]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<p:c xmlns:p="urn:p"></p:c>"#
        );
    }

    #[test]
    fn drops_namespaces_that_are_not_visibly_utilized() {
        // `unused` is declared but never used by a name, so exclusive c14n
        // must not emit it. This is the whole point of the "exclusive" variant.
        assert_eq!(
            c14n(r#"<r xmlns:unused="urn:u" xmlns:p="urn:p"><p:c/></r>"#),
            r#"<r><p:c xmlns:p="urn:p"></p:c></r>"#
        );
    }

    #[test]
    fn inclusive_prefix_list_forces_a_declaration() {
        let doc = xml::parse(br#"<r xmlns:unused="urn:u"><c/></r>"#).unwrap();
        let out = canonicalize(&doc, doc.root(), None, &["unused".to_owned()]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<r xmlns:unused="urn:u"><c></c></r>"#
        );
    }

    #[test]
    fn undeclared_default_namespace_is_emitted_only_when_it_changes() {
        assert_eq!(
            c14n(r#"<r xmlns="urn:d"><c xmlns=""/></r>"#),
            r#"<r xmlns="urn:d"><c xmlns=""></c></r>"#
        );
        assert_eq!(c14n(r#"<r><c xmlns=""/></r>"#), r#"<r><c></c></r>"#);
    }

    #[test]
    fn escapes_per_spec() {
        assert_eq!(
            c14n(r#"<r a="&lt;&amp;&quot;'">&lt;&amp;&gt;'</r>"#),
            r#"<r a="&lt;&amp;&quot;'">&lt;&amp;&gt;'</r>"#
        );
    }

    #[test]
    fn omits_the_requested_subtree() {
        let doc = xml::parse(br#"<r><a/><b/></r>"#).unwrap();
        let b = doc.child_named(doc.root(), "", "b");
        // `b` is in no namespace, so look it up by scanning children instead.
        assert!(b.is_none());
        let root = doc.element(doc.root()).unwrap();
        let second = root.children[1];
        let out = canonicalize(&doc, doc.root(), Some(second), &[]).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), r#"<r><a></a></r>"#);
    }
}

/// Cases checked against `xmlsec1` (libxml2's canonicaliser — the implementation
/// the out-of-tree adversarial corpus verifies with, and the same family the
/// IdP's signer belongs to).
///
/// Each `expected` below is the literal `PreDigest` buffer `xmlsec1 --sign
/// --store-references --print-debug` produced for that input, so a divergence
/// here is a divergence from a real signer rather than from our own reading of
/// the spec. Everything the profile in `mod.rs` can reach is represented:
/// line-ending and attribute-value normalisation, `xml:*` non-inheritance,
/// default-namespace propagation and undeclaration, prefix redeclaration,
/// unused-declaration pruning, `InclusiveNamespaces/@PrefixList` including
/// `#default`, attribute ordering, entity and CDATA folding, and the
/// enveloped-signature omission.
#[cfg(test)]
mod against_a_reference_implementation {
    use super::*;
    use crate::saml::xml;

    const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";

    /// The `ds:Signature` the enveloped-signature transform removes, carrying
    /// the same `PrefixList` the reference transform is given.
    fn signature(prefixes: &[&str]) -> String {
        let inclusive = if prefixes.is_empty() {
            String::new()
        } else {
            format!(
                concat!(
                    r#"<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#""#,
                    r#" PrefixList="{}"/>"#,
                ),
                prefixes.join(" ")
            )
        };
        format!(
            concat!(
                r#"<ds:Signature xmlns:ds="{ns}"><ds:SignedInfo>"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
                r##"<ds:Reference URI="#tid"><ds:Transforms>"##,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">{inclusive}</ds:Transform>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo>"#,
                r#"<ds:SignatureValue/></ds:Signature>"#,
            ),
            ns = NS_DS,
            inclusive = inclusive,
        )
    }

    /// `target` is spliced into `wrapper` at `{T}` with that signature as its
    /// first child, and then canonicalised the way `check_signature` does it:
    /// apex at the referenced element, the signature subtree omitted.
    #[track_caller]
    fn against_xmlsec1(wrapper: &str, target: &str, prefixes: &[&str], expected: &str) {
        let after_start_tag = target.find('>').expect("start tag") + 1;
        let signed_target = format!(
            "{}{}{}",
            &target[..after_start_tag],
            signature(prefixes),
            &target[after_start_tag..]
        );
        let src = wrapper.replace("{T}", &signed_target);

        let doc = xml::parse(src.as_bytes()).expect("fixture parses");
        let apex = doc
            .element(doc.root())
            .expect("root")
            .children
            .iter()
            .copied()
            .find(|c| matches!(doc.node(*c), Some(Node::Element(_))))
            .expect("target element");
        let omit = doc
            .element(apex)
            .expect("target")
            .children
            .iter()
            .copied()
            .find(|c| doc.is_named(*c, NS_DS, "Signature"));

        let owned: Vec<String> = prefixes.iter().map(|p| (*p).to_owned()).collect();
        let got = canonicalize(&doc, apex, omit, &owned).expect("canonicalises");
        assert_eq!(String::from_utf8(got).expect("utf-8"), expected);
    }

    #[test]
    fn text_line_endings_are_normalised_to_lf() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\">a\r\nb</T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\">a\nb</T>",
        );
    }

    #[test]
    fn a_lone_cr_in_text_becomes_lf() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\">a\rb</T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\">a\nb</T>",
        );
    }

    #[test]
    fn runs_of_cr_and_crlf_collapse_to_lf() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\">a\r\r\nb\n</T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\">a\n\nb\n</T>",
        );
    }

    #[test]
    fn cr_in_an_attribute_value_normalises_to_a_space() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\" v=\"a\r\nb\"></T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\" v=\"a b\"></T>",
        );
    }

    #[test]
    fn tab_and_newline_in_an_attribute_value_normalise_to_spaces() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\" v=\"a\tb\nc\"></T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\" v=\"a b c\"></T>",
        );
    }

    #[test]
    fn an_inherited_default_namespace_reaches_an_unprefixed_apex() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\"><K/></T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\"><K></K></T>",
        );
    }

    #[test]
    fn an_inherited_default_namespace_is_dropped_at_a_prefixed_apex() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\" xmlns:p=\"urn:p\">{T}</R>",
            "<p:T ID=\"tid\"><K/><p:M/></p:T>",
            &[],
            "<p:T xmlns:p=\"urn:p\" ID=\"tid\"><K xmlns=\"urn:d\"></K><p:M></p:M></p:T>",
        );
    }

    #[test]
    fn an_undeclared_default_namespace_is_emitted_where_it_changes() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\"><K xmlns=\"\"><L/></K></T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\"><K xmlns=\"\"><L></L></K></T>",
        );
    }

    #[test]
    fn xml_attributes_on_an_ancestor_are_not_inherited() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\" xml:lang=\"en\" xml:space=\"preserve\">{T}</R>",
            "<T ID=\"tid\">x</T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\">x</T>",
        );
    }

    #[test]
    fn xml_attributes_on_the_apex_itself_are_kept() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\">{T}</R>",
            "<T ID=\"tid\" xml:lang=\"en\">x</T>",
            &[],
            "<T xmlns=\"urn:d\" ID=\"tid\" xml:lang=\"en\">x</T>",
        );
    }

    #[test]
    fn a_prefix_redeclared_to_the_same_value_is_not_reemitted() {
        against_xmlsec1(
            "<R xmlns:p=\"urn:p\">{T}</R>",
            "<p:T ID=\"tid\"><p:K xmlns:p=\"urn:p\"/></p:T>",
            &[],
            "<p:T xmlns:p=\"urn:p\" ID=\"tid\"><p:K></p:K></p:T>",
        );
    }

    #[test]
    fn a_prefix_redeclared_to_a_different_value_is_reemitted() {
        against_xmlsec1(
            "<R xmlns:p=\"urn:p\">{T}</R>",
            "<p:T ID=\"tid\"><p:K xmlns:p=\"urn:q\"><p:L/></p:K><p:M/></p:T>",
            &[],
            "<p:T xmlns:p=\"urn:p\" ID=\"tid\"><p:K xmlns:p=\"urn:q\"><p:L></p:L></p:K><p:M></p:M></p:T>",
        );
    }

    #[test]
    fn an_unused_ancestor_declaration_is_dropped() {
        against_xmlsec1(
            "<R xmlns:unused=\"urn:u\">{T}</R>",
            "<T ID=\"tid\"><K/></T>",
            &[],
            "<T ID=\"tid\"><K></K></T>",
        );
    }

    #[test]
    fn the_prefix_list_forces_an_unused_declaration() {
        against_xmlsec1(
            "<R xmlns:unused=\"urn:u\">{T}</R>",
            "<T ID=\"tid\"><K/></T>",
            &["unused"],
            "<T xmlns:unused=\"urn:u\" ID=\"tid\"><K></K></T>",
        );
    }

    #[test]
    fn a_prefix_list_entry_that_is_not_in_scope_emits_nothing() {
        against_xmlsec1(
            "<R>{T}</R>",
            "<T ID=\"tid\"><K/></T>",
            &["nothere"],
            "<T ID=\"tid\"><K></K></T>",
        );
    }

    #[test]
    fn default_in_the_prefix_list_reaches_a_prefixed_apex() {
        against_xmlsec1(
            "<R xmlns=\"urn:d\" xmlns:p=\"urn:p\">{T}</R>",
            "<p:T ID=\"tid\"><p:K/></p:T>",
            &["#default"],
            "<p:T xmlns=\"urn:d\" xmlns:p=\"urn:p\" ID=\"tid\"><p:K></p:K></p:T>",
        );
    }

    #[test]
    fn default_in_the_prefix_list_with_no_default_in_scope() {
        against_xmlsec1(
            "<R xmlns:p=\"urn:p\">{T}</R>",
            "<p:T ID=\"tid\"><p:K/></p:T>",
            &["#default"],
            "<p:T xmlns:p=\"urn:p\" ID=\"tid\"><p:K></p:K></p:T>",
        );
    }

    #[test]
    fn attributes_sort_by_namespace_then_local_name() {
        against_xmlsec1(
            "<R xmlns:b=\"urn:b\" xmlns:a=\"urn:a\">{T}</R>",
            "<T ID=\"tid\" b:z=\"1\" a:z=\"2\" z=\"3\" a:a=\"4\"></T>",
            &[],
            "<T xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" ID=\"tid\" z=\"3\" a:a=\"4\" a:z=\"2\" b:z=\"1\"></T>",
        );
    }

    #[test]
    fn line_endings_inside_cdata_are_normalised_too() {
        against_xmlsec1(
            "<R>{T}</R>",
            "<T ID=\"tid\"><![CDATA[a\r\nb\rc]]></T>",
            &[],
            "<T ID=\"tid\">a\nb\nc</T>",
        );
    }

    #[test]
    fn entity_references_and_cdata_normalise_to_the_same_text() {
        against_xmlsec1(
            "<R>{T}</R>",
            "<T ID=\"tid\">&lt;&amp;&gt;&quot;&apos;<![CDATA[<&>]]></T>",
            &[],
            "<T ID=\"tid\">&lt;&amp;&gt;\"'&lt;&amp;&gt;</T>",
        );
    }

    #[test]
    fn whitespace_between_elements_survives() {
        against_xmlsec1(
            "<R>{T}</R>",
            "<T ID=\"tid\"><K/>   <L></L>\n</T>",
            &[],
            "<T ID=\"tid\"><K></K>   <L></L>\n</T>",
        );
    }

    #[test]
    fn a_declaration_on_the_apex_that_nothing_uses_is_dropped() {
        against_xmlsec1(
            "<R>{T}</R>",
            "<T ID=\"tid\" xmlns:leak=\"urn:leak\"><K/></T>",
            &[],
            "<T ID=\"tid\"><K></K></T>",
        );
    }
}

/// Byte-for-byte differential against libxml2 over a generated corpus.
///
/// The hand-written cases above pin the constructs we already thought of. This
/// pins the ones we did not: a cartesian product of namespace scopes, apex
/// prefixes, redeclarations, `xml:*` attributes, attribute permutations, text,
/// CDATA, entity references and whitespace, canonicalised from *every* element
/// of every document. A signer and a verifier that disagree on one byte is the
/// XML signature-wrapping bug class in its purest form, so the bar is exact
/// equality on every case with no allowance.
///
/// See `tests/c14n-differential/` for the generator and the reference; the
/// reference is libxml2, which is what `xmlsec1` and the IdP's signer both use.
#[cfg(test)]
mod differential_against_libxml2 {
    use std::process::{Command, Stdio};

    use super::*;
    use crate::saml::xml;

    fn script(name: &str) -> String {
        format!(
            "{}/tests/c14n-differential/{name}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    /// base64 without pulling the decoder's error type into the test.
    fn b64(s: &str) -> Vec<u8> {
        crate::b64::decode(s).expect("harness emits valid base64")
    }

    /// One `"key": "value"` string field out of a flat JSON object. The corpus
    /// is machine-generated and every value is base64 or a name, so a full JSON
    /// parser would be a dependency bought for nothing.
    fn field<'a>(line: &'a str, key: &str) -> &'a str {
        let opening = format!("\"{key}\": \"");
        let at = line
            .find(&opening)
            .unwrap_or_else(|| panic!("no {key} in {line}"))
            + opening.len();
        let rest = &line[at..];
        &rest[..rest.find('"').expect("closing quote")]
    }

    #[test]
    fn matches_libxml2_byte_for_byte_over_the_generated_corpus() {
        let mut corpus = Command::new("python3")
            .arg(script("corpus.py"))
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 is required to run the differential");
        let stdout = corpus.stdout.take().expect("corpus stdout");
        let reference = Command::new("python3")
            .arg(script("reference.py"))
            .stdin(Stdio::from(stdout))
            .output()
            .expect("reference.py runs");
        assert!(
            corpus.wait().expect("corpus.py runs").success(),
            "corpus.py failed"
        );
        assert!(
            reference.status.success(),
            "reference.py failed: {}",
            String::from_utf8_lossy(&reference.stderr)
        );
        let cases = String::from_utf8(reference.stdout).expect("utf-8");

        let mut checked = 0usize;
        let mut divergent = Vec::new();
        for line in cases.lines().filter(|l| !l.trim().is_empty()) {
            let name = field(line, "name");
            let src = b64(field(line, "xml"));
            let expected = b64(field(line, "out"));
            let apex: usize = field(line, "apex").parse().expect("apex is a number");

            // A corpus document the daemon refuses is a divergence in what is
            // *accepted*, which matters as much as a divergence in the bytes.
            let doc = xml::parse(&src).unwrap_or_else(|e| {
                panic!(
                    "{name}: daemon rejected an in-grammar document ({e:?}): {}",
                    String::from_utf8_lossy(&src)
                )
            });
            let node = doc.elements().nth(apex).expect("apex ordinal exists");
            let got = canonicalize(&doc, node, None, &[]).expect("canonicalises");
            if got != expected {
                divergent.push(format!(
                    "{name}\n  input    {}\n  libxml2  {}\n  daemon   {}",
                    String::from_utf8_lossy(&src),
                    String::from_utf8_lossy(&expected),
                    String::from_utf8_lossy(&got),
                ));
            }
            checked += 1;
        }

        // Non-vacuity: a harness that silently produced nothing would otherwise
        // pass. The corpus is deterministic, so this floor only ever trips if
        // the generator broke.
        assert!(
            checked > 10_000,
            "corpus collapsed to {checked} cases; the generator is broken"
        );
        assert!(
            divergent.is_empty(),
            "{} of {checked} cases diverge from libxml2:\n\n{}",
            divergent.len(),
            divergent
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n\n")
        );
        eprintln!("differential: {checked} apex cases matched libxml2 exactly");
    }

    /// Canonicalisation is a fixed point, over the same corpus.
    ///
    /// This is what the "signature wrapping is unrepresentable" claim actually
    /// rests on. `verify` reads the subject by *re-parsing* the canonical octets
    /// the signature covered, so the octets have to mean the same thing on the
    /// way back in as they did on the way out. If any input existed for which
    /// `c14n(parse(c14n(x))) != c14n(x)`, the re-parse would be reading a
    /// different document from the one that was digested -- and the whole
    /// verify-before-read boundary would be reopened at its hinge.
    #[test]
    fn canonical_output_reparses_to_itself_over_the_generated_corpus() {
        let mut corpus = Command::new("python3")
            .arg(script("corpus.py"))
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 is required to run the differential");
        let listing = {
            use std::io::Read;
            let mut s = String::new();
            corpus
                .stdout
                .take()
                .expect("corpus stdout")
                .read_to_string(&mut s)
                .expect("read corpus");
            s
        };
        assert!(
            corpus.wait().expect("corpus.py runs").success(),
            "corpus.py failed"
        );

        let mut checked = 0usize;
        // Non-vacuity: a fixed-point test over inputs that are *already*
        // canonical proves nothing, so count the cases where the first pass
        // actually rewrote the bytes. Those are the ones where the second pass
        // has something to disagree about.
        let mut rewritten = 0usize;
        for line in listing.lines().filter(|l| !l.trim().is_empty()) {
            let name = field(line, "name");
            let src = b64(field(line, "xml"));
            let doc = xml::parse(&src).expect("in-grammar document");
            for apex in 0..doc.elements().count() {
                let node = doc.elements().nth(apex).expect("apex exists");
                let once = canonicalize(&doc, node, None, &[]).expect("canonicalises");
                if once != src {
                    rewritten += 1;
                }
                // The re-parse `from_signed_bytes` performs, and the one thing
                // that could still differ afterwards: the bytes themselves.
                let reparsed = xml::parse(&once).unwrap_or_else(|e| {
                    panic!(
                        "{name}#{apex}: canonical output does not re-parse ({e:?}): {}",
                        String::from_utf8_lossy(&once)
                    )
                });
                let twice = canonicalize(&reparsed, reparsed.root(), None, &[])
                    .expect("re-canonicalises");
                assert_eq!(
                    String::from_utf8_lossy(&twice),
                    String::from_utf8_lossy(&once),
                    "{name}#{apex} is not a fixed point"
                );
                checked += 1;
            }
        }
        assert!(checked > 10_000, "corpus collapsed to {checked} cases");
        assert!(
            rewritten > checked / 2,
            "only {rewritten} of {checked} inputs were rewritten by the first \
             pass; the corpus has drifted towards already-canonical documents \
             and this test would pass on no-ops"
        );
        eprintln!(
            "idempotence: {checked} apex cases are fixed points \
             ({rewritten} of them non-trivially, i.e. the first pass changed the bytes)"
        );
    }

    /// The differential's own negative control: the comparison really is
    /// byte-exact, so a deliberately wrong canonicaliser is caught.
    ///
    /// Attribute ordering is the mutation because it is the one c14n rule an
    /// implementation is most likely to get "nearly right" -- document order
    /// looks plausible and is wrong.
    #[test]
    fn the_comparison_catches_a_canonicaliser_that_is_nearly_right() {
        let doc = xml::parse(br#"<r b="2" a="1"/>"#).expect("parses");
        let ours = canonicalize(&doc, doc.root(), None, &[]).expect("canonicalises");
        let reference: &[u8] = br#"<r a="1" b="2"></r>"#;
        // What a canonicaliser that kept document order would have produced --
        // plausible, and wrong by exactly the bytes the differential compares.
        let document_order: &[u8] = br#"<r b="2" a="1"></r>"#;
        assert_eq!(ours, reference);
        assert_ne!(ours, document_order);
    }
}
