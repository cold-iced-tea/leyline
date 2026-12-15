//! Facts read from one source image with tree-sitter, for the diff checkers' own rules (never
//! the index's): Rust test regions and code includes, and Python source the interpreter would
//! read differently from the index.

use std::collections::BTreeSet;
use tree_sitter::{Node, Parser};

/// A Rust item that is test code because `test` is required to compile it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRegion {
    /// First line of the item, counting its leading attributes and comments (1-based).
    pub start_line: usize,
    pub end_line: usize,
    /// Kind, name and attribute text of every enclosing item down to this one. The region only
    /// counts when the parent image has a region with the same key: an exemption never rests on
    /// an attribute (or an enclosing item) the diff changed.
    pub key: String,
}

/// How a Rust image pulls in another file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IncludeKind {
    /// `#[path = "..."]` on a module.
    PathAttr,
    /// `include!`.
    Include,
    /// `include_str!` / `include_bytes!`.
    IncludeData,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CodeInclude {
    pub kind: IncludeKind,
    /// The literal target, or `None` when it cannot be read statically (a macro argument, an
    /// escape, a raw string, `cfg_attr`, a module nested in an inline module).
    pub target: Option<String>,
    pub line: usize,
}

#[derive(Debug, Default)]
pub struct RustFacts {
    pub regions: Vec<TestRegion>,
    pub includes: Vec<CodeInclude>,
}

const MAX_DEPTH: usize = 256;

fn parser(rust: bool) -> Option<Parser> {
    let mut p = Parser::new();
    let lang = if rust {
        tree_sitter_rust::LANGUAGE.into()
    } else {
        tree_sitter_python::LANGUAGE.into()
    };
    p.set_language(&lang).ok()?;
    Some(p)
}

fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `test`, or `all(...)` with `test` as a direct conjunct. `any(...)`, `not(...)` and every
/// other form can compile outside tests.
fn cfg_requires_test(expr: &str) -> bool {
    if expr == "test" {
        return true;
    }
    let Some(inner) = expr.strip_prefix("all(").and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, b) in inner.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if &inner[start..i] == "test" {
                    return true;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    &inner[start..] == "test"
}

/// `#[test]` or a required `cfg(test)` (outer or inner attribute), on compacted text.
pub fn is_strict_test_attr(compacted: &str) -> bool {
    let Some(inner) = compacted
        .strip_prefix("#[")
        .or_else(|| compacted.strip_prefix("#!["))
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    if inner == "test" {
        return true;
    }
    inner
        .strip_prefix("cfg(")
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(cfg_requires_test)
}

/// Item kinds that can carry attributes and enclose symbols.
fn is_item(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_signature_item"
            | "mod_item"
            | "impl_item"
            | "trait_item"
            | "struct_item"
            | "enum_item"
            | "union_item"
            | "const_item"
            | "static_item"
            | "type_item"
            | "macro_definition"
            | "macro_invocation"
            | "use_declaration"
            | "extern_crate_declaration"
            | "foreign_mod_item"
    )
}

/// Literal string argument of `include!("x")`-style token text, or a `path = "x"` value.
fn literal(text: &str) -> Option<String> {
    let t = text.trim();
    let t = t.strip_suffix(',').unwrap_or(t).trim();
    let inner = t.strip_prefix('"')?.strip_suffix('"')?;
    if inner.is_empty() || inner.contains(['"', '\\']) {
        return None;
    }
    Some(inner.to_owned())
}

/// Rust test regions and code includes of one image. `None` when the text cannot be parsed
/// at all (the index then quarantines it).
pub fn rust_facts(text: &str) -> Option<RustFacts> {
    let tree = parser(true)?.parse(text, None)?;
    let mut out = RustFacts::default();
    let root = tree.root_node();
    // Inner attributes of the file belong to the file's own chain.
    let mut file_attrs = Vec::new();
    let mut c = root.walk();
    for n in root.named_children(&mut c) {
        if n.kind() == "inner_attribute_item" {
            file_attrs.push(compact(&text[n.byte_range()]));
        }
    }
    let file_test = file_attrs.iter().any(|a| is_strict_test_attr(a));
    let file_key = format!("file[{}]", file_attrs.join(" "));
    if file_test {
        out.regions.push(TestRegion {
            start_line: 1,
            end_line: usize::MAX,
            key: file_key.clone(),
        });
    }
    walk(root, text, &file_key, file_test, false, 0, &mut out);
    Some(out)
}

fn attrs_before<'a>(n: Node<'a>) -> (Vec<Node<'a>>, Node<'a>) {
    let mut attrs = Vec::new();
    let mut first = n;
    let mut cur = n.prev_sibling();
    while let Some(p) = cur {
        match p.kind() {
            "attribute_item" => {
                attrs.push(p);
                first = p;
            }
            "line_comment" | "block_comment" => first = p,
            _ => break,
        }
        cur = p.prev_sibling();
    }
    attrs.reverse();
    (attrs, first)
}

fn walk(
    n: Node<'_>,
    text: &str,
    chain: &str,
    in_test: bool,
    in_inline_mod: bool,
    depth: usize,
    out: &mut RustFacts,
) {
    if depth > MAX_DEPTH {
        // Too deep to read with confidence: nothing found here may be trusted as test code,
        // and an include we cannot see is reported as unreadable.
        out.includes.push(CodeInclude {
            kind: IncludeKind::Include,
            target: None,
            line: n.start_position().row + 1,
        });
        return;
    }
    let mut c = n.walk();
    for child in n.named_children(&mut c) {
        let kind = child.kind();
        let line = child.start_position().row + 1;
        let mut child_chain = chain.to_owned();
        let mut child_test = in_test;
        let mut child_inline = in_inline_mod;
        if kind == "attribute_item" {
            let a = compact(&text[child.byte_range()]);
            if let Some(rest) = a.strip_prefix("#[path=") {
                let target = if in_inline_mod {
                    None
                } else {
                    rest.strip_suffix(']').and_then(literal)
                };
                out.includes.push(CodeInclude {
                    kind: IncludeKind::PathAttr,
                    target,
                    line,
                });
            } else if a.starts_with("#[cfg_attr(") && a.contains("path=") {
                out.includes.push(CodeInclude {
                    kind: IncludeKind::PathAttr,
                    target: None,
                    line,
                });
            }
            continue;
        }
        if kind == "macro_invocation" {
            let name = child
                .child_by_field_name("macro")
                .map(|m| compact(&text[m.byte_range()]))
                .unwrap_or_default();
            let leaf = name
                .strip_prefix("::")
                .unwrap_or(&name)
                .trim_start_matches("std::")
                .trim_start_matches("core::");
            let ikind = match leaf {
                "include" => Some(IncludeKind::Include),
                "include_str" | "include_bytes" => Some(IncludeKind::IncludeData),
                _ => None,
            };
            if let Some(ikind) = ikind {
                let target = child
                    .named_children(&mut child.walk())
                    .find(|t| t.kind() == "token_tree")
                    .and_then(|t| {
                        let tt = &text[t.byte_range()];
                        literal(tt.get(1..tt.len().saturating_sub(1))?)
                    });
                out.includes.push(CodeInclude {
                    kind: ikind,
                    target,
                    line,
                });
            }
        }
        if is_item(kind) {
            let (attrs, first) = attrs_before(child);
            let mut texts: Vec<String> = attrs
                .iter()
                .map(|a| compact(&text[a.byte_range()]))
                .collect();
            // Inner attributes inside an item body apply to the item.
            if let Some(body) = child.child_by_field_name("body") {
                let mut bc = body.walk();
                for b in body.named_children(&mut bc) {
                    if b.kind() == "inner_attribute_item" {
                        texts.push(compact(&text[b.byte_range()]));
                    }
                }
            }
            let name = child
                .child_by_field_name("name")
                .or_else(|| child.child_by_field_name("type"))
                .map(|x| compact(&text[x.byte_range()]))
                .unwrap_or_default();
            child_chain = format!("{chain} / {kind} {name} [{}]", texts.join(" "));
            let strict = texts.iter().any(|t| is_strict_test_attr(t));
            if strict && !in_test {
                // The outermost item that requires `test` defines the region.
                out.regions.push(TestRegion {
                    start_line: first.start_position().row + 1,
                    end_line: child.end_position().row + 1,
                    key: child_chain.clone(),
                });
            }
            child_test = in_test || strict;
            if kind == "mod_item" && child.child_by_field_name("body").is_some() {
                child_inline = true;
            }
        }
        walk(
            child,
            text,
            &child_chain,
            child_test,
            child_inline,
            depth + 1,
            out,
        );
    }
}

/// Codecs whose reading of a source file agrees with the index's UTF-8 reading of it.
const PY_CODECS: &[&str] = &["utf-8", "utf8", "ascii", "latin-1", "iso-8859-1"];

/// A PEP 263 coding cookie on line 1 or 2 (`coding[:=]\s*([-\w.]+)` in a comment), lowercased.
pub fn python_cookie(text: &str) -> Option<(usize, String)> {
    let mut lines = text.split_inclusive(['\n', '\r']);
    for no in 1..=2 {
        let line = lines.next()?;
        let line = line.trim_end_matches(['\n', '\r']);
        let t = line.trim_start_matches([' ', '\t', '\x0c']);
        let Some(comment) = t.strip_prefix('#') else {
            continue;
        };
        let mut rest = comment;
        while let Some(i) = rest.find("coding") {
            let after = &rest[i + 6..];
            if let Some(v) = after.strip_prefix([':', '=']) {
                let v = v.trim_start_matches([' ', '\t']);
                let name: String = v
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    .collect();
                if !name.is_empty() {
                    return Some((no, name.to_ascii_lowercase()));
                }
            }
            rest = after;
        }
    }
    None
}

/// Why Python would read this source differently from the index, as (rule, line).
///
/// - `python_source_encoding`: a coding cookie other than utf-8, utf8, ascii, latin-1 or
///   iso-8859-1 (Python decodes the bytes with that codec; the index reads UTF-8).
/// - `python_non_ascii_code`: a non-ASCII character outside a string's text or a comment
///   (Python NFKC-folds identifiers, so `ｗｒｉｔｅ` is `write`).
pub fn python_problem(text: &str) -> Option<(&'static str, usize)> {
    if let Some((line, codec)) = python_cookie(text) {
        let codec = codec.replace('_', "-");
        if !PY_CODECS.contains(&codec.as_str()) {
            return Some(("python_source_encoding", line));
        }
    }
    if text.is_ascii() {
        return None;
    }
    let Some(tree) = parser(false).and_then(|mut p| p.parse(text, None)) else {
        return Some(("python_non_ascii_code", 1));
    };
    // Byte ranges where non-ASCII text is data: comments and the literal text of strings
    // (not their interpolations).
    let mut allowed: Vec<(usize, usize)> = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "comment" | "string_content" | "escape_sequence" => {
                allowed.push((n.start_byte(), n.end_byte()));
                continue;
            }
            _ => {}
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    allowed.sort_unstable();
    let mut ai = 0;
    for (i, ch) in text.char_indices() {
        if ch.is_ascii() {
            continue;
        }
        while ai < allowed.len() && allowed[ai].1 <= i {
            ai += 1;
        }
        let inside = ai < allowed.len() && allowed[ai].0 <= i && i < allowed[ai].1;
        if !inside {
            let line = text[..i].bytes().filter(|&b| b == b'\n').count() + 1;
            return Some(("python_non_ascii_code", line));
        }
    }
    None
}

/// Region keys of an image, for comparing a child region with the parent's.
pub fn region_keys(f: &RustFacts) -> BTreeSet<String> {
    f.regions.iter().map(|r| r.key.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_test_must_be_required() {
        for (a, want) in [
            ("#[cfg(test)]", true),
            ("#[test]", true),
            ("#![cfg(test)]", true),
            ("#[cfg(all(test,unix))]", true),
            ("#[cfg(all(unix,test))]", true),
            ("#[cfg(any(test,unix))]", false),
            ("#[cfg(not(test))]", false),
            ("#[cfg(all(any(test,unix),unix))]", false),
            ("#[cfg(unix)]", false),
            ("#[tokio::test]", false),
            ("#[evil::test]", false),
        ] {
            assert_eq!(is_strict_test_attr(a), want, "{a}");
        }
    }

    #[test]
    fn regions_and_includes_are_read() {
        let src = "#[path = \"x.txt\"]\nmod a;\ninclude!(\"y.md\");\n\n/// doc\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\nfn f() { let _ = include_str!(concat!(\"a\", \"b\")); }\n";
        let f = rust_facts(src).unwrap();
        assert_eq!(f.regions.len(), 1);
        assert_eq!((f.regions[0].start_line, f.regions[0].end_line), (5, 9));
        let inc: Vec<_> = f
            .includes
            .iter()
            .map(|i| (i.kind, i.target.clone()))
            .collect();
        assert_eq!(
            inc,
            [
                (IncludeKind::PathAttr, Some("x.txt".to_owned())),
                (IncludeKind::Include, Some("y.md".to_owned())),
                (IncludeKind::IncludeData, None),
            ]
        );
    }

    #[test]
    fn python_reading_differences() {
        assert_eq!(
            python_problem("# -*- coding: utf-7 -*-\nx = 1\n").map(|p| p.0),
            Some("python_source_encoding")
        );
        assert_eq!(
            python_problem("#!/usr/bin/env python\n# coding=latin-1\nx = 1\n"),
            None
        );
        assert_eq!(
            python_problem("x = 1\n# coding: utf-7\n").map(|p| p.0),
            Some("python_source_encoding")
        );
        assert_eq!(python_problem("x = 1\ny = 2\n# coding: utf-7\n"), None);
        assert_eq!(python_problem("s = 'é'  # café\n"), None);
        assert_eq!(
            python_problem("def run(fh, d):\n    return fh.\u{ff57}rite(d)\n"),
            Some(("python_non_ascii_code", 2))
        );
        assert_eq!(
            python_problem("f\"{fh.\u{ff57}rite(d)}\"\n").map(|p| p.0),
            Some("python_non_ascii_code")
        );
    }
}
