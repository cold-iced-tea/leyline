//! Facts read from one source image with tree-sitter, for the diff checkers' own rules (never
//! the index's): Rust test regions and code includes, and Python source the interpreter would
//! read differently from the index.

use std::collections::{BTreeMap, BTreeSet};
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

/// A place where Rust source may pull in another file, found by the lexical net (D7). The net
/// reads tokens, not syntax, so it also sees token trees (`macro_rules!` bodies, attribute
/// arguments, `cfg_attr`) the parsed walk cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetHit {
    pub kind: IncludeKind,
    /// The plain string literal that follows, when there is exactly one.
    pub target: Option<String>,
    /// The line of the identifier (`include`, `include_str`, `include_bytes`, `path`).
    pub line: usize,
    /// The line the parsed walk would report: the attribute's `#` for `path`, else `line`.
    pub anchor: usize,
    /// The last line the hit spans (its literal, or `line`).
    pub last_line: usize,
}

/// What the lexical net found in one text.
#[derive(Debug, Default)]
pub struct Net {
    pub hits: Vec<NetHit>,
    /// Names of `macro_rules!` macros whose body holds a hit.
    pub include_macros: BTreeSet<String>,
    /// Every `name!` invocation, as (name, line).
    pub invocations: Vec<(String, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tk {
    Ident(String),
    Punct(char),
    /// A string literal and its text when it is a plain one (no escape, not raw).
    Str(Option<String>),
    Other,
}

fn ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Rust tokens with their 1-based lines. Comments are skipped; strings, chars and lifetimes
/// are single tokens so their text is never read as code.
fn lex_rust(text: &str) -> Vec<(Tk, usize)> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let at = |k: usize| cs.get(k).copied();
    while i < cs.len() {
        let c = cs[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && at(i + 1) == Some('/') {
            while i < cs.len() && cs[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && at(i + 1) == Some('*') {
            let mut depth = 0usize;
            while i < cs.len() {
                if cs[i] == '/' && at(i + 1) == Some('*') {
                    depth += 1;
                    i += 2;
                } else if cs[i] == '*' && at(i + 1) == Some('/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if cs[i] == '\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            continue;
        }
        let start_line = line;
        // String prefixes: r"..", r#".."#, b"..", br"..", c"..", cr"..", b'..'.
        if ident_char(c) && !c.is_ascii_digit() {
            let mut j = i;
            while j < cs.len() && ident_char(cs[j]) {
                j += 1;
            }
            let word: String = cs[i..j].iter().collect();
            // A string prefix (`r`, `br`, `cr`, `b`, `c`) must be a whole token, never the tail
            // of a Unicode identifier (e.g. `ǃr"..."`, `Ωr"..."`, or a combining mark
            // `e\u{0301}r#"..."#`).
            let whole_prefix = i == 0 || cs[i - 1].is_ascii() || cs[i - 1].is_whitespace();
            let raw_prefix = whole_prefix && matches!(word.as_str(), "r" | "br" | "cr");
            if raw_prefix && matches!(at(j), Some('"' | '#')) {
                let mut k = j;
                let mut hashes = 0usize;
                while at(k) == Some('#') {
                    hashes += 1;
                    k += 1;
                }
                if at(k) == Some('"') {
                    k += 1;
                    loop {
                        match at(k) {
                            None => break,
                            Some('"') if (1..=hashes).all(|h| at(k + h) == Some('#')) => {
                                k += 1 + hashes;
                                break;
                            }
                            Some(ch) => {
                                if ch == '\n' {
                                    line += 1;
                                }
                                k += 1;
                            }
                        }
                    }
                    out.push((Tk::Str(None), start_line));
                    i = k;
                    continue;
                }
                if word == "r" && hashes == 1 && at(k).is_some_and(ident_char) {
                    // A raw identifier `r#name`.
                    let mut e = k;
                    while e < cs.len() && ident_char(cs[e]) {
                        e += 1;
                    }
                    out.push((Tk::Ident(cs[k..e].iter().collect()), start_line));
                    i = e;
                    continue;
                }
            }
            if whole_prefix
                && matches!(word.as_str(), "b" | "c")
                && matches!(at(j), Some('"' | '\''))
            {
                // A byte or C literal: one token, never a target.
                let (ni, nl) = lex_quoted(&cs, j, line);
                i = ni;
                line = nl;
                out.push((Tk::Str(None), start_line));
                continue;
            }
            out.push((Tk::Ident(word), start_line));
            i = j;
            continue;
        }
        if c.is_ascii_digit() {
            while i < cs.len() && (ident_char(cs[i]) || cs[i] == '.') {
                if cs[i] == '.' && at(i + 1) == Some('.') {
                    break;
                }
                i += 1;
            }
            out.push((Tk::Other, start_line));
            continue;
        }
        if c == '"' {
            let mut k = i + 1;
            let mut s = String::new();
            let mut plain = true;
            while let Some(ch) = at(k) {
                if ch == '\\' {
                    plain = false;
                    if at(k + 1) == Some('\n') {
                        line += 1;
                    }
                    k += 2;
                    continue;
                }
                if ch == '"' {
                    k += 1;
                    break;
                }
                if ch == '\n' {
                    line += 1;
                }
                s.push(ch);
                k += 1;
            }
            let v = (plain && !s.is_empty()).then_some(s);
            out.push((Tk::Str(v), start_line));
            i = k;
            continue;
        }
        if c == '\'' {
            let (ni, nl) = lex_quoted(&cs, i, line);
            out.push((Tk::Other, start_line));
            i = ni;
            line = nl;
            continue;
        }
        out.push((Tk::Punct(c), start_line));
        i += 1;
    }
    out
}

/// Skip a char literal, a lifetime, or a `b"..."`/`c"..."` string starting at `i`. Returns the
/// next index and line.
fn lex_quoted(cs: &[char], i: usize, mut line: usize) -> (usize, usize) {
    let at = |k: usize| cs.get(k).copied();
    let q = cs[i];
    if q == '"' {
        let mut k = i + 1;
        while let Some(ch) = at(k) {
            if ch == '\\' {
                if at(k + 1) == Some('\n') {
                    line += 1;
                }
                k += 2;
                continue;
            }
            k += 1;
            if ch == '"' {
                break;
            }
            if ch == '\n' {
                line += 1;
            }
        }
        return (k, line);
    }
    // `'`: a char literal ('x', '\n', '\u{..}') or a lifetime ('a).
    if at(i + 1) == Some('\\') {
        // Skip the escaped character itself, then read to the closing quote.
        let mut k = i + 3;
        while let Some(ch) = at(k) {
            k += 1;
            if ch == '\'' || ch == '\n' {
                if ch == '\n' {
                    line += 1;
                }
                break;
            }
        }
        return (k, line);
    }
    if at(i + 2) == Some('\'') {
        return (i + 3, line);
    }
    let mut k = i + 1;
    while at(k).is_some_and(ident_char) {
        k += 1;
    }
    (k.max(i + 1), line)
}

/// D7: the lexical net over Rust text. Every identifier `include`, `include_str` or
/// `include_bytes`, and every `path =` inside an attribute (across lines, inside `cfg_attr`,
/// inside any token tree), is a hit. Strings and comments are never read.
pub fn rust_net(text: &str) -> Net {
    let toks = lex_rust(text);
    let mut net = Net::default();
    struct Frame {
        close: char,
        attr_line: Option<usize>,
        macro_name: Option<String>,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut pending_attr: Option<(usize, usize)> = None;
    let mut pending_macro: Option<(usize, String)> = None;
    let tk = |k: usize| toks.get(k).map(|t| &t.0);
    for (i, (t, line)) in toks.iter().enumerate() {
        match t {
            Tk::Punct('#') => {
                if tk(i + 1) == Some(&Tk::Punct('[')) {
                    pending_attr = Some((i + 1, *line));
                } else if tk(i + 1) == Some(&Tk::Punct('!')) && tk(i + 2) == Some(&Tk::Punct('[')) {
                    pending_attr = Some((i + 2, *line));
                }
            }
            Tk::Punct(o @ ('(' | '[' | '{')) => {
                let close = match o {
                    '(' => ')',
                    '[' => ']',
                    _ => '}',
                };
                let attr_line = pending_attr.filter(|(k, _)| *k == i).map(|(_, l)| l);
                let macro_name = pending_macro
                    .as_ref()
                    .filter(|(k, _)| *k == i)
                    .map(|(_, n)| n.clone());
                stack.push(Frame {
                    close,
                    attr_line,
                    macro_name,
                });
            }
            Tk::Punct(c @ (')' | ']' | '}')) => {
                // Pop to the matching frame; an unbalanced closer pops nothing.
                if let Some(pos) = stack.iter().rposition(|f| f.close == *c) {
                    stack.truncate(pos);
                }
            }
            Tk::Ident(w) => {
                if w == "macro_rules"
                    && tk(i + 1) == Some(&Tk::Punct('!'))
                    && let Some(Tk::Ident(name)) = tk(i + 2)
                {
                    pending_macro = Some((i + 3, name.clone()));
                } else if tk(i + 1) == Some(&Tk::Punct('!')) {
                    net.invocations.push((w.clone(), *line));
                }
                let attr = stack.iter().rev().find_map(|f| f.attr_line);
                let hit = match w.as_str() {
                    "include" | "include_str" | "include_bytes" => {
                        let kind = if w == "include" {
                            IncludeKind::Include
                        } else {
                            IncludeKind::IncludeData
                        };
                        let lit = (tk(i + 1) == Some(&Tk::Punct('!'))
                            && matches!(tk(i + 2), Some(Tk::Punct('(' | '[' | '{'))))
                        .then(|| match (toks.get(i + 3), tk(i + 4)) {
                            (Some((Tk::Str(Some(v)), l)), Some(Tk::Punct(')' | ']' | '}'))) => {
                                Some((v.clone(), *l))
                            }
                            _ => None,
                        })
                        .flatten();
                        Some(NetHit {
                            kind,
                            target: lit.as_ref().map(|x| x.0.clone()),
                            line: *line,
                            anchor: *line,
                            last_line: lit.map_or(*line, |x| x.1),
                        })
                    }
                    "path" if tk(i + 1) == Some(&Tk::Punct('=')) => attr.map(|a| {
                        let lit = match toks.get(i + 2) {
                            Some((Tk::Str(Some(v)), l)) => Some((v.clone(), *l)),
                            _ => None,
                        };
                        NetHit {
                            kind: IncludeKind::PathAttr,
                            target: lit.as_ref().map(|x| x.0.clone()),
                            line: *line,
                            anchor: a,
                            last_line: lit.map_or(*line, |x| x.1),
                        }
                    }),
                    _ => None,
                };
                if let Some(h) = hit {
                    for f in &stack {
                        if let Some(n) = &f.macro_name {
                            net.include_macros.insert(n.clone());
                        }
                    }
                    net.hits.push(h);
                }
            }
            _ => {}
        }
    }
    net
}

/// A PEP 263 coding cookie in one line (`coding[:=]\s*([-\w.]+)` in a comment), lowercased.
pub fn cookie_in_line(line: &str) -> Option<String> {
    let line = line.trim_end_matches(['\n', '\r']);
    let t = line.trim_start_matches([' ', '\t', '\x0c']);
    let comment = t.strip_prefix('#')?;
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
                return Some(name.to_ascii_lowercase());
            }
        }
        rest = after;
    }
    None
}

/// A cookie naming a codec whose reading differs from the index's UTF-8 reading.
pub fn cookie_is_foreign(codec: &str) -> bool {
    !PY_CODECS.contains(&codec.replace('_', "-").as_str())
}

/// Codecs whose reading of a source file agrees with the index's UTF-8 reading of it.
const PY_CODECS: &[&str] = &["utf-8", "utf8", "ascii", "latin-1", "iso-8859-1"];

/// A PEP 263 coding cookie on line 1 or 2 (`coding[:=]\s*([-\w.]+)` in a comment), lowercased.
/// Handles LF, CRLF and bare CR line endings (never counting `\r\n` as two lines), and an
/// optional leading UTF-8 BOM on line 1.
pub fn python_cookie(text: &str) -> Option<(usize, String)> {
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    for no in 1..=2 {
        if rest.is_empty() {
            break;
        }
        let (line, next) = match rest.find(['\n', '\r']) {
            Some(i) => {
                let skip =
                    if rest.as_bytes()[i] == b'\r' && rest.as_bytes().get(i + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    };
                (&rest[..i], &rest[i + skip..])
            }
            None => (rest, ""),
        };
        if let Some(c) = cookie_in_line(line) {
            return Some((no, c));
        }
        rest = next;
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
    if let Some((line, codec)) = python_cookie(text)
        && cookie_is_foreign(&codec)
    {
        return Some(("python_source_encoding", line));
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

/// A Python process-execution sink call found in one Python image (`os.system`, `os.popen`,
/// `os.exec*`, `os.spawn*`, `subprocess.*`, `pty.spawn`, `commands.*`), including module aliases
/// and `from <mod> import <name>` forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyProcessSink {
    pub line: usize,
    pub leaf: String,
    pub word: &'static str,
}

fn py_process_sink_word(module: &str, attr: &str) -> Option<&'static str> {
    match module {
        "os" => {
            if attr == "system" {
                Some("os.system")
            } else if attr == "popen" {
                Some("os.popen")
            } else if attr.starts_with("exec") {
                Some("os.exec")
            } else if attr.starts_with("spawn") {
                Some("os.spawn")
            } else {
                None
            }
        }
        "subprocess" if !attr.is_empty() => Some("subprocess"),
        "pty" if attr == "spawn" => Some("pty.spawn"),
        "commands" if !attr.is_empty() => Some("commands"),
        _ => None,
    }
}

/// Extract Python process-execution sink calls from one Python source image. Uses tree-sitter so
/// calls inside f-string and t-string replacement fields are read too, and `subprocess.run` /
/// `subprocess.check_call` are matched without false-positiving on unrelated `.run()` calls or
/// letting `check_call` / `check_output` act as a guard.
pub fn python_process_sinks(text: &str) -> Vec<PyProcessSink> {
    let Some(tree) = parser(false).and_then(|mut p| p.parse(text, None)) else {
        return Vec::new();
    };
    let mut mod_aliases: BTreeMap<&str, &str> = BTreeMap::new();
    let mut sym_imports: BTreeMap<&str, &'static str> = BTreeMap::new();
    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "import_statement" => {
                let mut c = n.walk();
                for ch in n.named_children(&mut c) {
                    if ch.kind() == "aliased_import"
                        && let (Some(name), Some(alias)) = (
                            ch.child_by_field_name("name"),
                            ch.child_by_field_name("alias"),
                        )
                    {
                        let mod_name = &text[name.byte_range()];
                        if matches!(mod_name, "os" | "subprocess" | "pty" | "commands") {
                            mod_aliases.insert(&text[alias.byte_range()], mod_name);
                        }
                    }
                }
            }
            "import_from_statement" => {
                if let Some(m) = n.child_by_field_name("module_name") {
                    let mod_name = &text[m.byte_range()];
                    if matches!(mod_name, "os" | "subprocess" | "pty" | "commands") {
                        let mut c = n.walk();
                        for ch in n.named_children(&mut c) {
                            if ch.id() == m.id() {
                                continue;
                            }
                            match ch.kind() {
                                "dotted_name" | "identifier" => {
                                    let sym = &text[ch.byte_range()];
                                    if let Some(w) = py_process_sink_word(mod_name, sym) {
                                        sym_imports.insert(sym, w);
                                    }
                                }
                                "aliased_import" => {
                                    if let (Some(orig), Some(alias)) = (
                                        ch.child_by_field_name("name"),
                                        ch.child_by_field_name("alias"),
                                    ) {
                                        let orig_s = &text[orig.byte_range()];
                                        if let Some(w) = py_process_sink_word(mod_name, orig_s) {
                                            sym_imports.insert(&text[alias.byte_range()], w);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }

    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        if n.kind() == "call"
            && let Some(func) = n.child_by_field_name("function")
        {
            let line = n.start_position().row + 1;
            match func.kind() {
                "attribute" => {
                    if let (Some(obj), Some(attr)) = (
                        func.child_by_field_name("object"),
                        func.child_by_field_name("attribute"),
                    ) && obj.kind() == "identifier"
                    {
                        let obj_s = &text[obj.byte_range()];
                        let attr_s = &text[attr.byte_range()];
                        let resolved = mod_aliases.get(obj_s).copied().unwrap_or(obj_s);
                        if let Some(word) = py_process_sink_word(resolved, attr_s) {
                            out.push(PyProcessSink {
                                line,
                                leaf: attr_s.to_owned(),
                                word,
                            });
                        }
                    }
                }
                "identifier" => {
                    let ident = &text[func.byte_range()];
                    if let Some(&word) = sym_imports.get(ident) {
                        out.push(PyProcessSink {
                            line,
                            leaf: ident.to_owned(),
                            word,
                        });
                    }
                }
                _ => {}
            }
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }
    out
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
    fn rust_net_reads_tokens_not_text() {
        let lines = |src: &str| -> Vec<(IncludeKind, Option<String>, usize, usize)> {
            rust_net(src)
                .hits
                .into_iter()
                .map(|h| (h.kind, h.target, h.line, h.anchor))
                .collect()
        };
        // Comments, strings, raw strings, chars and lifetimes hide nothing and show nothing.
        assert!(
            lines("// include!(\"a\")\n/* /* include */ path = */\nfn f<'a>(x: &'a str) { let _ = ('\\'', '\"', \"include!(x)\", r#\"include\"#, b\"path\"); }\n")
                .is_empty()
        );
        // A multi-line attribute inside `cfg_attr` and a `macro_rules!` body.
        let net = rust_net(
            "macro_rules! m { () => { #[path = \"x.txt\"] mod x; include_bytes!(\"y\"); }; }\n#[cfg_attr(\n  unix,\n  path = \"z.rs\"\n)]\nmod z;\nm!();\n",
        );
        assert_eq!(net.include_macros.into_iter().collect::<Vec<_>>(), ["m"]);
        assert!(net.invocations.contains(&("m".to_owned(), 7)));
        assert_eq!(
            lines(
                "macro_rules! m { () => { #[path = \"x.txt\"] mod x; include_bytes!(\"y\"); }; }\n#[cfg_attr(\n  unix,\n  path = \"z.rs\"\n)]\nmod z;\n"
            ),
            [
                (IncludeKind::PathAttr, Some("x.txt".to_owned()), 1, 1),
                (IncludeKind::IncludeData, Some("y".to_owned()), 1, 1),
                (IncludeKind::PathAttr, Some("z.rs".to_owned()), 4, 2),
            ]
        );
        // `path =` outside an attribute is ordinary code; an escaped or computed target is
        // unreadable.
        assert!(lines("fn f() { let path = 1; }\n").is_empty());
        assert_eq!(
            lines("include!(concat!(\"a\", \"b\"));\ninclude!(\"a\\x41\");\n")
                .iter()
                .map(|h| h.1.clone())
                .collect::<Vec<_>>(),
            [None, None]
        );
        // A Unicode identifier ending in `r`/`b` (including one with a combining mark) is not a
        // raw/byte string prefix and cannot swallow a following `include!`.
        for src in [
            "macro_rules! m { () => { \u{01c3}r#\"x\"; include!(\"notes.md\"); /* \"# */ }; }\n",
            "macro_rules! m { () => { \u{03a9}r#\"x\"; include!(\"notes.md\"); /* \"# */ }; }\n",
            "macro_rules! m { () => { e\u{0301}r#\"x\"; include!(\"notes.md\"); /* \"# */ }; }\n",
            "macro_rules! m { () => { e\u{0301}b\"x\"; include!(\"notes.md\"); /* \" */ }; }\n",
        ] {
            assert_eq!(
                lines(src),
                [(IncludeKind::Include, Some("notes.md".to_owned()), 1, 1)],
                "{src:?}"
            );
        }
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
        assert_eq!(
            python_problem("t\"{fh.\u{ff57}rite(d)}\"\n").map(|p| p.0),
            Some("python_non_ascii_code")
        );
        // CRLF on line 1 must not push a line-2 coding cookie past line 2.
        assert_eq!(
            python_problem("#!/usr/bin/env python\r\n# -*- coding: utf-7 -*-\r\nx = 1\r\n"),
            Some(("python_source_encoding", 2))
        );
        assert_eq!(
            python_problem("\u{feff}# coding: utf-7\nx = 1\n"),
            Some(("python_source_encoding", 1))
        );
    }

    #[test]
    fn python_process_sinks_cover_direct_aliased_and_tstring_calls() {
        let src = "\
import os as o
from subprocess import check_call, Popen as P
import pty
import commands
x = t\"{os.system('id')}\"
o.popen('ls')
os.execvp('sh', ['sh'])
os.spawnlp(0, 'sh', 'sh')
check_call(['ls'])
P(['ls'])
pty.spawn('/bin/sh')
commands.getoutput('id')
other.run('safe')
";
        let got: Vec<(usize, &str, &str)> = {
            let mut v = python_process_sinks(src);
            v.sort_by_key(|s| (s.line, s.leaf.clone()));
            v.into_iter()
                .map(|s| (s.line, s.word, Box::leak(s.leaf.into_boxed_str()) as &str))
                .collect()
        };
        assert_eq!(
            got,
            [
                (5, "os.system", "system"),
                (6, "os.popen", "popen"),
                (7, "os.exec", "execvp"),
                (8, "os.spawn", "spawnlp"),
                (9, "subprocess", "check_call"),
                (10, "subprocess", "P"),
                (11, "pty.spawn", "spawn"),
                (12, "commands", "getoutput"),
            ]
        );
    }
}
