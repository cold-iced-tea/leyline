//! Facts read from one source image with tree-sitter, for the diff checkers' own rules (never
//! the index's): Rust test regions, code includes, macro definitions/invocations, C-string
//! edition checks, parse errors, and Python source the interpreter would read differently from
//! the index.
//!
//! All Rust reading uses `tree-sitter-rust` directly; there is no hand-written Rust lexer.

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
    /// `#[path = "..."]` on a module (or inside `cfg_attr` / a macro).
    PathAttr,
    /// `include!`.
    Include,
    /// `include_str!` / `include_bytes!`.
    IncludeData,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CodeInclude {
    pub kind: IncludeKind,
    /// The plain literal target, or `None` when it cannot be read statically (a macro argument,
    /// an escape, a raw string, `cfg_attr`, a module nested in an inline module).
    pub target: Option<String>,
    /// Line of the route keyword (`include*` or `path`), 1-based.
    pub line: usize,
    /// First line of the enclosing attribute or macro invocation, 1-based.
    pub anchor: usize,
    /// Last line the route spans, 1-based.
    pub last_line: usize,
    /// Raw source snippet of the target/route (used only for conservative S9 non-code reach
    /// checks when `target` is `None`).
    pub raw_target: Option<String>,
}

/// A `macro_rules!` or proc-macro definition found by `tree-sitter-rust`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroDef {
    /// Macro name with any leading `r#` stripped.
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    /// True when the macro body contains a route (`include*`, `path =`, a fragment attribute
    /// `#[$k ...]`, or a fragment macro call `$m!(...)`).
    pub has_route: bool,
    /// True when this definition is a `#[proc_macro*]` item rather than `macro_rules!`.
    pub is_proc_macro: bool,
    /// Compacted source text of the definition (used to detect changed macro bodies vs parent).
    pub body_sig: String,
}

/// A Rust `name!(...)` macro invocation found by `tree-sitter-rust`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroCall {
    /// Normalized leaf macro name (with `::`, `std::`, `core::`, `alloc::`, `r#` stripped).
    pub name: String,
    /// Normalized path segments joined by `::` (leading `::` stripped, `r#` stripped per segment).
    pub norm_path: String,
    pub start_line: usize,
    pub end_line: usize,
    /// True when the invocation's token tree contains a route token (`include*`, attribute
    /// `path =`, fragment attribute, or fragment macro).
    pub has_route_token: bool,
    /// True when the invocation's token tree contains a hazard token (sink-word identifier,
    /// `macro_rules`, or an `ERROR`/`MISSING` node).
    pub has_hazard_token: bool,
    /// Decoded string literal arguments (including concatenated `concat!(...)` strings) for S7/S9.
    pub arg_strings: Vec<String>,
}

/// A non-builtin Rust attribute or `#[derive(...)]` entry found by `tree-sitter-rust` (S7/S9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAttr {
    /// Normalized path (e.g. `serde::Serialize`, `tokio::main`, `askama::Template`, `template`).
    pub norm_path: String,
    /// Normalized leaf name.
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    /// True for an entry inside `#[derive(...)]`; false for an attribute macro or helper attribute.
    pub is_derive: bool,
    /// True when the attribute name or any `key = ...` inside it is `path`, `file`, `folder`,
    /// `dir`, or `template` (S7 bullet 3 / S9).
    pub has_route_key: bool,
    /// True when the attribute's token tree carries a route token (`include*`, fragment attr/macro).
    pub has_route_token: bool,
    /// True when the attribute's token tree carries a hazard token (sink word, parse error).
    pub has_hazard_token: bool,
    /// Decoded string literal arguments inside the attribute (including `concat!`).
    pub arg_strings: Vec<String>,
    /// Non-builtin derive paths attached to the enclosing item (so helper attributes like
    /// `#[serde(...)]` or `#[arg(...)]` can be linked to their governing pinned derive).
    pub enclosing_derives: Vec<String>,
}

/// An `ERROR` or `MISSING` node in the tree-sitter CST (1-based inclusive line span).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseIssue {
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Default)]
pub struct RustFacts {
    pub regions: Vec<TestRegion>,
    pub includes: Vec<CodeInclude>,
    pub macro_defs: Vec<MacroDef>,
    pub macro_calls: Vec<MacroCall>,
    /// Non-builtin derives and attributes (S7 / S9).
    pub external_attrs: Vec<ExternalAttr>,
    /// Explicit non-glob `use` imports in this file: local name -> `Some(root_crate)` when
    /// unambiguously imported from an external crate path, `None` when local (`self`/`super`/`crate`)
    /// or ambiguous.
    pub explicit_imports: BTreeMap<String, Option<String>>,
    /// True when this file contains any glob `use ...::*;` or `#[macro_use]`.
    pub has_glob_or_macro_use: bool,
    /// 1-based lines where `c"..."`, `cr"..."`, or `cr#"..."#` appear (S4).
    pub c_string_lines: Vec<usize>,
    /// `ERROR` or `MISSING` nodes anywhere in the CST.
    pub parse_errors: Vec<ParseIssue>,
    /// True when tree-sitter-rust produced a `shebang` node (revised S1).
    pub has_shebang_node: bool,
    /// 1-based lines of file-level `#![cfg(...)]` or `#![cfg_attr(...)]` inner attributes (revised S1).
    pub file_level_cfg_lines: Vec<usize>,
}

const MAX_DEPTH: usize = 256;

/// S1 (revised, Rust only): A Rust post-image gives unknown `parse_error` when line 1 (after an
/// optional UTF-8 BOM) starts with `#!` but not with exactly `#![`. An exact `#![` is an inner
/// attribute read normally by tree-sitter and rustc.
pub fn rust_starts_with_shebang(text: &str) -> bool {
    let rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    rest.starts_with("#!") && !rest.starts_with("#![")
}

/// S2: A bare CR (`\r` not immediately followed by `\n`) anywhere in a code image gives unknown
/// `encoding_unverified`. Returns the 1-based line number of the first bare CR.
pub fn bare_cr_line(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut line = 1usize;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\n' => line += 1,
            b'\r' if bytes.get(i + 1) != Some(&b'\n') => return Some(line),
            _ => {}
        }
    }
    None
}

/// S5: Strip a leading `r#` raw-identifier prefix before matching Rust route keys, attribute
/// names, and macro names.
pub fn strip_raw_ident(ident: &str) -> &str {
    ident.strip_prefix("r#").unwrap_or(ident)
}

/// Standard-library macros whose expansion cannot introduce hidden file routes or hidden sink
/// calls when their token tree itself holds no hazard or route token (S6/S7). Note: `write!`
/// and `writeln!` are deliberately excluded because they can perform I/O writes.
const STDLIB_BENIGN_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "dbg",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprint",
    "eprintln",
    "file",
    "format",
    "format_args",
    "line",
    "matches",
    "module_path",
    "option_env",
    "panic",
    "pin",
    "print",
    "println",
    "stringify",
    "todo",
    "try",
    "unimplemented",
    "unreachable",
    "vec",
];

/// True when `norm_path` names a known standard-library benign macro (bare `name` or
/// `std::name` / `core::name` / `alloc::name`). Callers must still reject if a local
/// `macro_rules!` shadows the name or if the token tree holds a hazard/route token.
pub fn is_stdlib_benign_macro(norm_path: &str) -> bool {
    let bare = norm_path
        .strip_prefix("std::")
        .or_else(|| norm_path.strip_prefix("core::"))
        .or_else(|| norm_path.strip_prefix("alloc::"))
        .unwrap_or(norm_path);
    !bare.contains("::") && STDLIB_BENIGN_MACROS.contains(&bare)
}

/// Builtin Rust derive traits from `std`/`core`/`alloc` (S7).
const BUILTIN_DERIVES: &[&str] = &[
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "Eq",
    "Hash",
    "Ord",
    "PartialEq",
    "PartialOrd",
];

/// True when `norm_path` names a standard-library builtin `#[derive(...)]` trait.
pub fn is_builtin_derive(norm_path: &str) -> bool {
    if !norm_path.contains("::") {
        return BUILTIN_DERIVES.contains(&norm_path);
    }
    let mut parts = norm_path.split("::");
    let first = parts.next().unwrap_or("");
    let last = norm_path.rsplit("::").next().unwrap_or("");
    matches!(first, "std" | "core" | "alloc") && BUILTIN_DERIVES.contains(&last)
}

/// Builtin Rust compiler/tool attributes (never external proc-macro attributes).
const BUILTIN_ATTRS: &[&str] = &[
    "align",
    "alloc_error_handler",
    "allow",
    "automatically_derived",
    "bench",
    "cfg",
    "cfg_attr",
    "clippy",
    "cold",
    "collapse_debuginfo",
    "coverage",
    "crate_name",
    "crate_type",
    "debugger_visualizer",
    "deny",
    "deprecated",
    "derive",
    "diagnostic",
    "doc",
    "eh_personality",
    "expect",
    "export_name",
    "feature",
    "ffi_const",
    "ffi_pure",
    "ffi_returns_twice",
    "forbid",
    "fundamental",
    "global_allocator",
    "ignore",
    "inline",
    "instruction_set",
    "lang",
    "link",
    "link_name",
    "link_ordinal",
    "link_section",
    "macro_export",
    "macro_use",
    "marker",
    "may_dangle",
    "must_use",
    "naked",
    "no_builtins",
    "no_implicit_prelude",
    "no_link",
    "no_main",
    "no_mangle",
    "no_std",
    "non_exhaustive",
    "optimize",
    "panic_handler",
    "path",
    "prelude_import",
    "proc_macro",
    "proc_macro_attribute",
    "proc_macro_derive",
    "recursion_limit",
    "repr",
    "rustfmt",
    "sanitize",
    "should_panic",
    "stable",
    "start",
    "target_feature",
    "test",
    "thread_local",
    "track_caller",
    "type_length_limit",
    "unsafe",
    "unstable",
    "used",
    "warn",
    "windows_subsystem",
];

/// S7 bullet 3: attribute keys on an external derive/attribute that act as file/template routes.
const EXTERNAL_ROUTE_KEYS: &[&str] = &["path", "file", "folder", "dir", "template"];

fn is_builtin_attr(norm_path: &str) -> bool {
    let first = norm_path.split("::").next().unwrap_or(norm_path);
    BUILTIN_ATTRS.contains(&first)
        || (matches!(first, "std" | "core" | "alloc")
            && norm_path
                .rsplit("::")
                .next()
                .is_some_and(|leaf| BUILTIN_ATTRS.contains(&leaf)))
}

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

/// Normalize a Rust macro/attribute path node by joining its non-comment leaf tokens and
/// stripping `r#` on each segment (S5). Returns `(norm_path, leaf)`.
fn normalize_rust_path(n: Node<'_>, text: &str) -> (String, String) {
    let mut toks = Vec::new();
    collect_path_leaves(n, text, 0, &mut toks);
    let joined = toks.concat();
    let trimmed = joined.strip_prefix("::").unwrap_or(&joined);
    let segs: Vec<&str> = trimmed
        .split("::")
        .filter(|s| !s.is_empty())
        .map(strip_raw_ident)
        .collect();
    let norm = segs.join("::");
    let leaf = segs.last().copied().unwrap_or("").to_owned();
    (norm, leaf)
}

fn collect_path_leaves<'a>(n: Node<'_>, text: &'a str, depth: usize, out: &mut Vec<&'a str>) {
    if depth > MAX_DEPTH {
        return;
    }
    if matches!(n.kind(), "line_comment" | "block_comment") {
        return;
    }
    if n.child_count() == 0 {
        let s = text[n.byte_range()].trim();
        if !s.is_empty() {
            out.push(s);
        }
        return;
    }
    let mut c = n.walk();
    for ch in n.children(&mut c) {
        collect_path_leaves(ch, text, depth + 1, out);
    }
}

/// `test`, or `all(...)` with `test` as a direct conjunct. `any(...)`, `not(...)` and every
/// other form can compile outside tests. Raw `r#` prefixes are stripped first (S5).
fn cfg_requires_test(expr: &str) -> bool {
    let expr = strip_raw_ident(expr);
    if expr == "test" {
        return true;
    }
    let Some(inner) = expr
        .strip_prefix("all(")
        .or_else(|| expr.strip_prefix("r#all("))
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, b) in inner.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if strip_raw_ident(&inner[start..i]) == "test" {
                    return true;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    strip_raw_ident(&inner[start..]) == "test"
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
    let inner = strip_raw_ident(inner);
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

/// Plain (non-raw, non-escaped, non-empty) string literal value from a single literal token.
fn plain_string_literal(text: &str) -> Option<String> {
    let t = text.trim();
    let inner = t.strip_prefix('"')?.strip_suffix('"')?;
    if inner.is_empty() || inner.contains(['"', '\\']) {
        return None;
    }
    Some(inner.to_owned())
}

/// Decode a Rust string or raw string literal (including simple escapes) for S7 external macro
/// argument path-resolution checks.
fn decode_rust_string_literal(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(after_r) = t.strip_prefix('r') {
        let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
        let rest = &after_r[hashes..];
        let inner = rest.strip_prefix('"')?;
        let suffix = format!("\"{}", "#".repeat(hashes));
        return inner.strip_suffix(&suffix).map(str::to_owned);
    }
    let inner = t.strip_prefix('"')?.strip_suffix('"')?;
    if !inner.contains('\\') {
        return Some(inner.to_owned());
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'x' => {
                let h1 = chars.next()?;
                let h2 = chars.next()?;
                let hex = format!("{h1}{h2}");
                let val = u8::from_str_radix(&hex, 16).ok()?;
                out.push(val as char);
            }
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let mut hex = String::new();
                for ch in chars.by_ref() {
                    if ch == '}' {
                        break;
                    }
                    if ch != '_' {
                        hex.push(ch);
                    }
                }
                let code = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            '\n' | '\r' => {
                while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                    chars.next();
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Extract decoded string literal arguments (including concatenated `concat!(...)` literals)
/// from flat CST tokens of a macro or attribute invocation (S7 bullet 3).
fn extract_arg_strings(toks: &[CstTok<'_>]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        if toks[i].is_ident_like()
            && strip_raw_ident(toks[i].text) == "concat"
            && toks.get(i + 1).is_some_and(|t| t.text == "!")
            && let Some(open) = toks.get(i + 2)
            && matches!(open.text, "(" | "[" | "{")
        {
            let close = match open.text {
                "(" => ")",
                "[" => "]",
                _ => "}",
            };
            let mut depth = 1usize;
            let mut j = i + 3;
            let start = j;
            while j < toks.len() && depth > 0 {
                match toks[j].text {
                    "(" | "[" | "{" => depth += 1,
                    t if t == close && depth == 1 => {
                        depth = 0;
                        break;
                    }
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let slice = &toks[start..j];
                let mut joined = String::new();
                let mut saw_manifest_dir = false;
                let mut k = 0usize;
                while k < slice.len() {
                    if slice[k].is_string_like() {
                        if let Some(s) = decode_rust_string_literal(slice[k].text) {
                            joined.push_str(&s);
                        }
                        k += 1;
                    } else if slice[k].is_ident_like()
                        && strip_raw_ident(slice[k].text) == "env"
                        && slice.get(k + 1).is_some_and(|t| t.text == "!")
                        && slice
                            .get(k + 2)
                            .is_some_and(|t| matches!(t.text, "(" | "[" | "{"))
                        && slice.get(k + 3).is_some_and(|t| {
                            decode_rust_string_literal(t.text).as_deref()
                                == Some("CARGO_MANIFEST_DIR")
                        })
                    {
                        saw_manifest_dir = true;
                        k += 5;
                    } else {
                        k += 1;
                    }
                }
                if !joined.is_empty() {
                    if saw_manifest_dir {
                        let rel = joined.trim_start_matches('/');
                        if !rel.is_empty() {
                            out.push(rel.to_owned());
                        }
                    }
                    out.push(joined);
                }
            }
        }
        if toks[i].is_string_like()
            && let Some(s) = decode_rust_string_literal(toks[i].text)
            && !s.is_empty()
        {
            out.push(s);
        }
        i += 1;
    }
    out.sort();
    out.dedup();
    out
}

/// True when a string literal token uses a Rust 2021+ C-string prefix (`c"`, `cr"`, `cr#`).
fn is_c_string_text(raw: &str) -> bool {
    raw.starts_with("c\"") || raw.starts_with("cr\"") || raw.starts_with("cr#")
}

/// Flat CST token extracted from a tree-sitter-rust subtree (comments skipped, strings atomic).
#[derive(Debug, Clone)]
struct CstTok<'a> {
    kind: &'static str,
    text: &'a str,
    start_byte: usize,
    end_byte: usize,
    start_line: usize,
    end_line: usize,
}

impl<'a> CstTok<'a> {
    fn is_ident_like(&self) -> bool {
        matches!(
            self.kind,
            "identifier" | "type_identifier" | "primitive_type" | "field_identifier"
        )
    }

    fn is_string_like(&self) -> bool {
        matches!(
            self.kind,
            "string_literal"
                | "raw_string_literal"
                | "byte_string_literal"
                | "raw_byte_string_literal"
                | "c_string_literal"
                | "raw_c_string_literal"
        )
    }
}

/// Collect flat CST leaf tokens from `n` while recording any `ERROR`/`MISSING` nodes and
/// C-string literals (S4). Comments are skipped; string/char/lifetime/metavariable nodes stay
/// atomic so literal contents are never misread as code.
fn collect_cst_tokens<'a>(
    n: Node<'_>,
    text: &'a str,
    depth: usize,
    toks: &mut Vec<CstTok<'a>>,
    parse_errors: &mut Vec<ParseIssue>,
    c_string_lines: &mut Vec<usize>,
    saw_error: &mut bool,
) {
    if depth > MAX_DEPTH {
        *saw_error = true;
        parse_errors.push(ParseIssue {
            start_line: n.start_position().row + 1,
            end_line: n.end_position().row + 1,
        });
        return;
    }
    if n.is_error() || n.is_missing() {
        *saw_error = true;
        parse_errors.push(ParseIssue {
            start_line: n.start_position().row + 1,
            end_line: n.end_position().row + 1,
        });
    }
    let kind = n.kind();
    if matches!(kind, "line_comment" | "block_comment") {
        return;
    }
    if matches!(
        kind,
        "string_literal"
            | "raw_string_literal"
            | "byte_string_literal"
            | "raw_byte_string_literal"
            | "c_string_literal"
            | "raw_c_string_literal"
            | "char_literal"
            | "lifetime"
            | "metavariable"
    ) {
        let slice = &text[n.byte_range()];
        let start_line = n.start_position().row + 1;
        let end_line = n.end_position().row + 1;
        if is_c_string_text(slice) {
            c_string_lines.push(start_line);
        }
        toks.push(CstTok {
            kind,
            text: slice,
            start_byte: n.start_byte(),
            end_byte: n.end_byte(),
            start_line,
            end_line,
        });
        return;
    }
    if n.child_count() == 0 {
        let slice = &text[n.byte_range()];
        if !slice.is_empty() {
            toks.push(CstTok {
                kind,
                text: slice,
                start_byte: n.start_byte(),
                end_byte: n.end_byte(),
                start_line: n.start_position().row + 1,
                end_line: n.end_position().row + 1,
            });
        }
        return;
    }
    let mut c = n.walk();
    for ch in n.children(&mut c) {
        collect_cst_tokens(
            ch,
            text,
            depth + 1,
            toks,
            parse_errors,
            c_string_lines,
            saw_error,
        );
    }
}

/// Detect `c"` / `cr"` / `cr#` sequences even when tree-sitter-rust splits them into an
/// identifier followed immediately (zero byte gap) by a quote or `#`.
fn detect_adjacent_c_strings(toks: &[CstTok<'_>], c_string_lines: &mut Vec<usize>) {
    for w in toks.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        if a.end_byte != b.start_byte {
            continue;
        }
        if a.is_ident_like()
            && ((a.text == "c" && b.text.starts_with('"'))
                || (a.text == "cr" && (b.text.starts_with('"') || b.text.starts_with('#'))))
        {
            c_string_lines.push(a.start_line);
        }
    }
}

struct TokenTreeScan {
    has_route: bool,
    has_hazard: bool,
    includes: Vec<CodeInclude>,
    arg_strings: Vec<String>,
}

/// Scan a `macro_definition` or `macro_invocation` token tree using tree-sitter's own CST
/// leaves for S4 (C strings), S5 (`r#` raw idents), S6 (routes, fragment attributes/macros,
/// sink words, nested `macro_rules`, parse errors).
fn scan_token_tree(
    n: Node<'_>,
    text: &str,
    depth: usize,
    parse_errors: &mut Vec<ParseIssue>,
    c_string_lines: &mut Vec<usize>,
) -> TokenTreeScan {
    let mut toks = Vec::new();
    let mut saw_error = false;
    collect_cst_tokens(
        n,
        text,
        depth,
        &mut toks,
        parse_errors,
        c_string_lines,
        &mut saw_error,
    );
    detect_adjacent_c_strings(&toks, c_string_lines);

    let mut has_route = false;
    let mut has_hazard = saw_error;
    let mut includes = Vec::new();

    // Track enclosing delimiter stack to recognize `# [...]` / `#! [...]` attribute contexts
    // inside token trees (including nested `cfg_attr` and multiline attributes).
    struct Frame {
        close: &'static str,
        attr_line: Option<usize>,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut pending_attr: Option<(usize, usize)> = None;

    for (i, tok) in toks.iter().enumerate() {
        let next_text = |offset: usize| toks.get(i + offset).map(|t| t.text);
        match tok.text {
            "#" => {
                if next_text(1) == Some("[") {
                    pending_attr = Some((i + 1, tok.start_line));
                } else if next_text(1) == Some("!") && next_text(2) == Some("[") {
                    pending_attr = Some((i + 2, tok.start_line));
                }
            }
            "(" | "[" | "{" => {
                let close = match tok.text {
                    "(" => ")",
                    "[" => "]",
                    _ => "}",
                };
                let attr_line = pending_attr.filter(|(k, _)| *k == i).map(|(_, l)| l);
                stack.push(Frame { close, attr_line });
            }
            ")" | "]" | "}" => {
                if let Some(pos) = stack.iter().rposition(|f| f.close == tok.text) {
                    stack.truncate(pos);
                }
            }
            _ => {}
        }

        let in_attr = stack.iter().rev().find_map(|f| f.attr_line);

        // S6: A macro fragment inside an attribute (`#[$k = ...]`, `#[cfg_attr(..., $k = ...)]`)
        // or calling a fragment macro (`$m!(...)`) can synthesize `#[path = ...]` or `include!`.
        if tok.kind == "metavariable"
            || (tok.text == "$" && toks.get(i + 1).is_some_and(CstTok::is_ident_like))
        {
            let after_idx = if tok.kind == "metavariable" {
                i + 1
            } else {
                i + 2
            };
            if in_attr.is_some() {
                has_route = true;
            }
            if toks.get(after_idx).is_some_and(|t| t.text == "!") {
                has_route = true;
            }
            continue;
        }

        if tok.is_ident_like() {
            let norm = strip_raw_ident(tok.text);
            if norm == "macro_rules" {
                has_hazard = true;
            }
            if crate::aspect::sink_word(norm).is_some() {
                has_hazard = true;
            }
            match norm {
                "include" | "include_str" | "include_bytes" => {
                    has_route = true;
                    let kind = if norm == "include" {
                        IncludeKind::Include
                    } else {
                        IncludeKind::IncludeData
                    };
                    let (target, raw_target, last_line) = if next_text(1) == Some("!")
                        && matches!(next_text(2), Some("(" | "[" | "{"))
                    {
                        match (toks.get(i + 3), next_text(4)) {
                            (Some(arg), Some(")" | "]" | "}")) if arg.is_string_like() => (
                                plain_string_literal(arg.text),
                                Some(arg.text.to_owned()),
                                arg.end_line,
                            ),
                            (Some(arg), _) => (None, Some(arg.text.to_owned()), arg.end_line),
                            _ => (None, None, tok.end_line),
                        }
                    } else {
                        (None, None, tok.end_line)
                    };
                    includes.push(CodeInclude {
                        kind,
                        target,
                        line: tok.start_line,
                        anchor: tok.start_line,
                        last_line,
                        raw_target,
                    });
                }
                "path" if in_attr.is_some() && next_text(1) == Some("=") => {
                    has_route = true;
                    let anchor = in_attr.unwrap_or(tok.start_line);
                    let (target, raw_target, last_line) = match toks.get(i + 2) {
                        Some(arg) if arg.is_string_like() => (
                            plain_string_literal(arg.text),
                            Some(arg.text.to_owned()),
                            arg.end_line,
                        ),
                        Some(arg) => (None, Some(arg.text.to_owned()), arg.end_line),
                        None => (None, None, tok.end_line),
                    };
                    includes.push(CodeInclude {
                        kind: IncludeKind::PathAttr,
                        target,
                        line: tok.start_line,
                        anchor,
                        last_line,
                        raw_target,
                    });
                }
                _ => {}
            }
        }
    }

    let arg_strings = extract_arg_strings(&toks);
    TokenTreeScan {
        has_route,
        has_hazard,
        includes,
        arg_strings,
    }
}

/// Extract the outer attribute's leading path tokens from CST tokens of an `attribute_item` or
/// `inner_attribute_item` (skipping `#`, optional `!`, and `[`). Returns `(norm_path, leaf, body_start_idx)`.
fn parse_attr_header(toks: &[CstTok<'_>]) -> (String, String, usize) {
    let mut i = 0usize;
    if toks.get(i).is_some_and(|t| t.text == "#") {
        i += 1;
    }
    if toks.get(i).is_some_and(|t| t.text == "!") {
        i += 1;
    }
    if toks.get(i).is_some_and(|t| t.text == "[") {
        i += 1;
    }
    if toks.get(i).is_some_and(|t| t.text == "::") {
        i += 1;
    }
    let mut segs: Vec<&str> = Vec::new();
    while let Some(tok) = toks.get(i) {
        if tok.is_ident_like() {
            segs.push(strip_raw_ident(tok.text));
            i += 1;
            if toks.get(i).is_some_and(|t| t.text == "::") {
                i += 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    let norm = segs.join("::");
    let leaf = segs.last().copied().unwrap_or("").to_owned();
    (norm, leaf, i)
}

/// Parse comma-separated path entries inside `#[derive(A, B::C, ...)]`.
fn parse_derive_entries(toks: &[CstTok<'_>], start: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = start;
    if toks.get(i).is_none_or(|t| t.text != "(") {
        return out;
    }
    i += 1;
    let mut segs: Vec<&str> = Vec::new();
    let mut depth = 0usize;
    while let Some(tok) = toks.get(i) {
        match tok.text {
            "(" | "[" | "{" => depth += 1,
            ")" if depth == 0 => {
                if !segs.is_empty() {
                    let norm = segs.join("::");
                    let leaf = segs.last().copied().unwrap_or("").to_owned();
                    out.push((norm, leaf));
                }
                break;
            }
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                if !segs.is_empty() {
                    let norm = segs.join("::");
                    let leaf = segs.last().copied().unwrap_or("").to_owned();
                    out.push((norm, leaf));
                    segs.clear();
                }
            }
            "::" if depth == 0 => {}
            _ if depth == 0 && tok.is_ident_like() => {
                segs.push(strip_raw_ident(tok.text));
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Inspect an `attribute_item` or `inner_attribute_item` using its CST leaf tokens for:
/// - `#[path = ...]` and `#[cfg_attr(..., path = ...)]` (S5/S8/S9)
/// - `#[macro_use]` (S7)
/// - `#[derive(...)]` non-builtin derives (S7)
/// - non-builtin external attributes and S7 bullet 3 route keys (`path`/`file`/`folder`/`dir`/`template`)
fn scan_attribute(
    n: Node<'_>,
    text: &str,
    in_inline_mod: bool,
    enclosing_derives: &[String],
    depth: usize,
    out: &mut RustFacts,
) {
    let mut toks = Vec::new();
    let mut saw_error = false;
    collect_cst_tokens(
        n,
        text,
        depth,
        &mut toks,
        &mut out.parse_errors,
        &mut out.c_string_lines,
        &mut saw_error,
    );
    detect_adjacent_c_strings(&toks, &mut out.c_string_lines);
    let anchor = n.start_position().row + 1;
    let end_line = n.end_position().row + 1;
    let (attr_norm, attr_leaf, body_idx) = parse_attr_header(&toks);

    if attr_leaf == "macro_use" {
        out.has_glob_or_macro_use = true;
    }

    let is_rustc_path_or_cfg = matches!(attr_leaf.as_str(), "path" | "cfg_attr");
    if is_rustc_path_or_cfg {
        for (i, tok) in toks.iter().enumerate() {
            if tok.is_ident_like()
                && strip_raw_ident(tok.text) == "path"
                && toks.get(i + 1).is_some_and(|t| t.text == "=")
            {
                let (target, raw_target, last_line) = match toks.get(i + 2) {
                    Some(arg) if arg.is_string_like() => (
                        if in_inline_mod {
                            None
                        } else {
                            plain_string_literal(arg.text)
                        },
                        Some(arg.text.to_owned()),
                        arg.end_line,
                    ),
                    Some(arg) => (None, Some(arg.text.to_owned()), arg.end_line),
                    None => (None, None, tok.end_line),
                };
                out.includes.push(CodeInclude {
                    kind: IncludeKind::PathAttr,
                    target,
                    line: tok.start_line,
                    anchor,
                    last_line,
                    raw_target,
                });
            }
        }
    }

    // Check for any include* macro call inside the attribute (e.g. `#[doc = include_str!("...")]`).
    let scan = scan_token_tree(
        n,
        text,
        depth,
        &mut out.parse_errors,
        &mut out.c_string_lines,
    );
    for inc in scan.includes {
        // `path = ...` on rustc `#[path]`/`#[cfg_attr]` is recorded above; `path = ...` on
        // external attributes is recorded via `ExternalAttr.has_route_key`.
        if inc.kind != IncludeKind::PathAttr {
            out.includes.push(inc);
        }
    }

    if attr_leaf == "derive" {
        for (d_norm, d_leaf) in parse_derive_entries(&toks, body_idx) {
            if !is_builtin_derive(&d_norm) {
                out.external_attrs.push(ExternalAttr {
                    norm_path: d_norm,
                    name: d_leaf,
                    start_line: anchor,
                    end_line,
                    is_derive: true,
                    has_route_key: false,
                    has_route_token: false,
                    has_hazard_token: saw_error,
                    arg_strings: Vec::new(),
                    enclosing_derives: Vec::new(),
                });
            }
        }
        return;
    }

    if !attr_norm.is_empty() && !is_builtin_attr(&attr_norm) {
        let mut has_route_key = EXTERNAL_ROUTE_KEYS.contains(&attr_leaf.as_str());
        if !has_route_key {
            for (i, tok) in toks.iter().enumerate().skip(body_idx) {
                if tok.is_ident_like()
                    && EXTERNAL_ROUTE_KEYS.contains(&strip_raw_ident(tok.text))
                    && toks.get(i + 1).is_some_and(|t| t.text == "=")
                {
                    has_route_key = true;
                    break;
                }
            }
        }
        out.external_attrs.push(ExternalAttr {
            norm_path: attr_norm,
            name: attr_leaf,
            start_line: anchor,
            end_line,
            is_derive: false,
            has_route_key,
            has_route_token: scan.has_route,
            has_hazard_token: scan.has_hazard || saw_error,
            arg_strings: scan.arg_strings,
            enclosing_derives: enclosing_derives.to_vec(),
        });
    }
}

/// Extract non-builtin derive paths from a slice of leading `attribute_item` nodes of an item.
fn extract_item_derives(attrs: &[Node<'_>], text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for &a in attrs {
        let mut toks = Vec::new();
        let mut dummy_err = Vec::new();
        let mut dummy_cs = Vec::new();
        let mut saw_err = false;
        collect_cst_tokens(
            a,
            text,
            0,
            &mut toks,
            &mut dummy_err,
            &mut dummy_cs,
            &mut saw_err,
        );
        let (_, leaf, body_idx) = parse_attr_header(&toks);
        if leaf == "derive" {
            for (d_norm, _) in parse_derive_entries(&toks, body_idx) {
                if !is_builtin_derive(&d_norm) {
                    out.push(d_norm);
                }
            }
        }
    }
    out
}

/// Collect `#[proc_macro]`, `#[proc_macro_attribute]`, and `#[proc_macro_derive(Name, ...)]`
/// definitions on a `function_item` so workspace proc-macros win by name under S7.
fn collect_proc_macro_defs(attrs: &[Node<'_>], func: Node<'_>, text: &str, out: &mut RustFacts) {
    let fn_name = func
        .child_by_field_name("name")
        .map(|m| strip_raw_ident(&text[m.byte_range()]).to_owned())
        .unwrap_or_default();
    let start_line = func.start_position().row + 1;
    let end_line = func.end_position().row + 1;
    let sig = compact(&text[func.byte_range()]);
    for &a in attrs {
        let mut toks = Vec::new();
        let mut dummy_err = Vec::new();
        let mut dummy_cs = Vec::new();
        let mut saw_err = false;
        collect_cst_tokens(
            a,
            text,
            0,
            &mut toks,
            &mut dummy_err,
            &mut dummy_cs,
            &mut saw_err,
        );
        let (_, leaf, body_idx) = parse_attr_header(&toks);
        match leaf.as_str() {
            "proc_macro" | "proc_macro_attribute" if !fn_name.is_empty() => {
                out.macro_defs.push(MacroDef {
                    name: fn_name.clone(),
                    start_line,
                    end_line,
                    has_route: false,
                    is_proc_macro: true,
                    body_sig: sig.clone(),
                });
            }
            "proc_macro_derive" => {
                // `#[proc_macro_derive(TraitName, attributes(a, b))]`
                let mut i = body_idx;
                if toks.get(i).is_some_and(|t| t.text == "(") {
                    i += 1;
                    if let Some(tok) = toks.get(i)
                        && tok.is_ident_like()
                    {
                        out.macro_defs.push(MacroDef {
                            name: strip_raw_ident(tok.text).to_owned(),
                            start_line,
                            end_line,
                            has_route: false,
                            is_proc_macro: true,
                            body_sig: sig.clone(),
                        });
                    }
                    // Also record helper attributes named in `attributes(...)`.
                    while i < toks.len() {
                        if toks[i].is_ident_like()
                            && strip_raw_ident(toks[i].text) == "attributes"
                            && toks.get(i + 1).is_some_and(|t| t.text == "(")
                        {
                            i += 2;
                            while i < toks.len() && toks[i].text != ")" {
                                if toks[i].is_ident_like() {
                                    out.macro_defs.push(MacroDef {
                                        name: strip_raw_ident(toks[i].text).to_owned(),
                                        start_line,
                                        end_line,
                                        has_route: false,
                                        is_proc_macro: true,
                                        body_sig: sig.clone(),
                                    });
                                }
                                i += 1;
                            }
                        }
                        i += 1;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Record explicit non-glob `use` imports and detect glob `use ...::*;` (S7).
fn record_import(
    imports: &mut BTreeMap<String, Option<String>>,
    local: String,
    root_crate: Option<String>,
) {
    match imports.get_mut(&local) {
        None => {
            imports.insert(local, root_crate);
        }
        Some(existing) => {
            if *existing != root_crate {
                *existing = None;
            }
        }
    }
}

fn external_root_crate(segs: &[String]) -> Option<String> {
    let first = segs.first()?;
    if matches!(
        first.as_str(),
        "self" | "super" | "crate" | "std" | "core" | "alloc"
    ) {
        None
    } else {
        Some(first.clone())
    }
}

fn collect_use_tree(
    n: Node<'_>,
    text: &str,
    prefix: &[String],
    imports: &mut BTreeMap<String, Option<String>>,
    has_glob: &mut bool,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        return;
    }
    match n.kind() {
        "use_wildcard" => {
            *has_glob = true;
        }
        "identifier" | "crate" | "self" | "super" => {
            let seg = strip_raw_ident(text[n.byte_range()].trim()).to_owned();
            if seg == "self" {
                if let Some(last) = prefix.last() {
                    record_import(imports, last.clone(), external_root_crate(prefix));
                }
                return;
            }
            let mut full = prefix.to_vec();
            full.push(seg.clone());
            record_import(imports, seg, external_root_crate(&full));
        }
        "scoped_identifier" => {
            let (norm, leaf) = normalize_rust_path(n, text);
            if norm.is_empty() || leaf.is_empty() {
                return;
            }
            let mut full = prefix.to_vec();
            full.extend(norm.split("::").map(str::to_owned));
            record_import(imports, leaf, external_root_crate(&full));
        }
        "use_as_clause" => {
            let alias = n
                .child_by_field_name("alias")
                .map(|a| strip_raw_ident(text[a.byte_range()].trim()).to_owned())
                .unwrap_or_default();
            let path = n
                .child_by_field_name("path")
                .map(|p| normalize_rust_path(p, text).0)
                .unwrap_or_default();
            if !alias.is_empty() && alias != "_" && !path.is_empty() {
                let mut full = prefix.to_vec();
                full.extend(path.split("::").map(str::to_owned));
                record_import(imports, alias, external_root_crate(&full));
            }
        }
        "scoped_use_list" => {
            let mut full = prefix.to_vec();
            if let Some(p) = n.child_by_field_name("path") {
                let (norm, _) = normalize_rust_path(p, text);
                if !norm.is_empty() {
                    full.extend(norm.split("::").map(str::to_owned));
                }
            }
            if let Some(list) = n.child_by_field_name("list") {
                collect_use_tree(list, text, &full, imports, has_glob, depth + 1);
            }
        }
        "use_list" => {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                collect_use_tree(ch, text, prefix, imports, has_glob, depth + 1);
            }
        }
        _ => {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                collect_use_tree(ch, text, prefix, imports, has_glob, depth + 1);
            }
        }
    }
}

/// Rust test regions, code includes, macros, C-string locations, and CST parse errors of one
/// image, read wholly via `tree-sitter-rust`. `None` when the parser cannot produce a tree.
pub fn rust_facts(text: &str) -> Option<RustFacts> {
    let tree = parser(true)?.parse(text, None)?;
    let mut out = RustFacts::default();
    let root = tree.root_node();
    // Inner attributes of the file belong to the file's own chain; also detect tree-sitter
    // `shebang` nodes and file-level `#![cfg]` / `#![cfg_attr]` attributes (revised S1).
    let mut file_attrs = Vec::new();
    let mut c = root.walk();
    for n in root.named_children(&mut c) {
        if n.kind() == "shebang" {
            out.has_shebang_node = true;
        } else if n.kind() == "inner_attribute_item" {
            file_attrs.push(compact(&text[n.byte_range()]));
            let mut toks = Vec::new();
            let mut dummy_err = Vec::new();
            let mut dummy_cs = Vec::new();
            let mut saw_err = false;
            collect_cst_tokens(
                n,
                text,
                0,
                &mut toks,
                &mut dummy_err,
                &mut dummy_cs,
                &mut saw_err,
            );
            let (_, leaf, _) = parse_attr_header(&toks);
            if matches!(leaf.as_str(), "cfg" | "cfg_attr") {
                out.file_level_cfg_lines.push(n.start_position().row + 1);
            }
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
    walk(root, text, &file_key, file_test, false, &[], 0, &mut out);
    out.c_string_lines.sort_unstable();
    out.c_string_lines.dedup();
    out.parse_errors
        .sort_unstable_by_key(|p| (p.start_line, p.end_line));
    out.parse_errors.dedup();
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

#[allow(clippy::too_many_arguments)]
fn walk(
    n: Node<'_>,
    text: &str,
    chain: &str,
    in_test: bool,
    in_inline_mod: bool,
    enclosing_derives: &[String],
    depth: usize,
    out: &mut RustFacts,
) {
    if depth > MAX_DEPTH {
        let line = n.start_position().row + 1;
        out.parse_errors.push(ParseIssue {
            start_line: line,
            end_line: n.end_position().row + 1,
        });
        out.includes.push(CodeInclude {
            kind: IncludeKind::Include,
            target: None,
            line,
            anchor: line,
            last_line: line,
            raw_target: None,
        });
        return;
    }
    if n.is_error() || n.is_missing() {
        out.parse_errors.push(ParseIssue {
            start_line: n.start_position().row + 1,
            end_line: n.end_position().row + 1,
        });
    }
    let mut c = n.walk();
    let children: Vec<Node<'_>> = n.children(&mut c).collect();
    // S4: catch adjacent `c"` / `cr"` / `cr#` sibling tokens outside token trees as well.
    for w in children.windows(2) {
        let (a, b) = (w[0], w[1]);
        if a.end_byte() == b.start_byte() && a.kind() == "identifier" {
            let at = &text[a.byte_range()];
            let bt = &text[b.byte_range()];
            if (at == "c" && bt.starts_with('"'))
                || (at == "cr" && (bt.starts_with('"') || bt.starts_with('#')))
            {
                out.c_string_lines.push(a.start_position().row + 1);
            }
        }
    }

    for child in children {
        let kind = child.kind();
        if child.is_error() || child.is_missing() {
            out.parse_errors.push(ParseIssue {
                start_line: child.start_position().row + 1,
                end_line: child.end_position().row + 1,
            });
        }
        if matches!(kind, "line_comment" | "block_comment") {
            continue;
        }
        if matches!(
            kind,
            "string_literal" | "raw_string_literal" | "c_string_literal" | "raw_c_string_literal"
        ) {
            if is_c_string_text(&text[child.byte_range()]) {
                out.c_string_lines.push(child.start_position().row + 1);
            }
            continue;
        }
        if !child.is_named() {
            continue;
        }

        let start_line = child.start_position().row + 1;
        let end_line = child.end_position().row + 1;
        let mut child_chain = chain.to_owned();
        let mut child_test = in_test;
        let mut child_inline = in_inline_mod;

        if matches!(kind, "attribute_item" | "inner_attribute_item") {
            // Find derives on the item this outer attribute is attached to (or enclosing struct/enum).
            let mut item_derives = enclosing_derives.to_vec();
            if kind == "attribute_item" {
                let mut cur = child.next_sibling();
                while let Some(sib) = cur {
                    match sib.kind() {
                        "attribute_item" | "line_comment" | "block_comment" => {
                            cur = sib.next_sibling();
                        }
                        k if is_item(k) => {
                            let (sib_attrs, _) = attrs_before(sib);
                            item_derives.extend(extract_item_derives(&sib_attrs, text));
                            break;
                        }
                        _ => break,
                    }
                }
            }
            scan_attribute(child, text, in_inline_mod, &item_derives, depth + 1, out);
            continue;
        }

        if kind == "use_declaration" {
            if let Some(arg) = child.child_by_field_name("argument") {
                collect_use_tree(
                    arg,
                    text,
                    &[],
                    &mut out.explicit_imports,
                    &mut out.has_glob_or_macro_use,
                    depth + 1,
                );
            }
            continue;
        }

        if kind == "macro_definition" {
            let name = child
                .child_by_field_name("name")
                .map(|m| strip_raw_ident(&text[m.byte_range()]).to_owned())
                .unwrap_or_default();
            let scan = scan_token_tree(
                child,
                text,
                depth + 1,
                &mut out.parse_errors,
                &mut out.c_string_lines,
            );
            out.includes.extend(scan.includes);
            out.macro_defs.push(MacroDef {
                name,
                start_line,
                end_line,
                has_route: scan.has_route,
                is_proc_macro: false,
                body_sig: compact(&text[child.byte_range()]),
            });
            continue;
        }

        if kind == "macro_invocation" {
            let (norm_path, leaf) = child
                .child_by_field_name("macro")
                .map(|m| normalize_rust_path(m, text))
                .unwrap_or_default();
            let tt = child
                .named_children(&mut child.walk())
                .find(|t| t.kind() == "token_tree");
            let ikind = match leaf.as_str() {
                "include" => Some(IncludeKind::Include),
                "include_str" | "include_bytes" => Some(IncludeKind::IncludeData),
                _ => None,
            };
            if let Some(ikind) = ikind {
                let (target, raw_target) = tt
                    .map(|t| {
                        let raw = &text[t.byte_range()];
                        let inner = raw.get(1..raw.len().saturating_sub(1)).unwrap_or("");
                        let trimmed = inner
                            .trim()
                            .strip_suffix(',')
                            .unwrap_or(inner.trim())
                            .trim();
                        (plain_string_literal(trimmed), Some(raw.to_owned()))
                    })
                    .unwrap_or((None, None));
                out.includes.push(CodeInclude {
                    kind: ikind,
                    target,
                    line: start_line,
                    anchor: start_line,
                    last_line: end_line,
                    raw_target,
                });
            }
            if let Some(t) = tt {
                let scan = scan_token_tree(
                    t,
                    text,
                    depth + 1,
                    &mut out.parse_errors,
                    &mut out.c_string_lines,
                );
                out.includes.extend(scan.includes);
                if ikind.is_none() {
                    out.macro_calls.push(MacroCall {
                        name: leaf,
                        norm_path,
                        start_line,
                        end_line,
                        has_route_token: scan.has_route,
                        has_hazard_token: scan.has_hazard,
                        arg_strings: scan.arg_strings,
                    });
                }
            } else if ikind.is_none() {
                out.macro_calls.push(MacroCall {
                    name: leaf,
                    norm_path,
                    start_line,
                    end_line,
                    has_route_token: false,
                    has_hazard_token: false,
                    arg_strings: Vec::new(),
                });
            }
            continue;
        }

        let mut next_derives: Vec<String> = enclosing_derives.to_vec();
        if is_item(kind) {
            let (attrs, first) = attrs_before(child);
            if kind == "function_item" {
                collect_proc_macro_defs(&attrs, child, text, out);
            }
            if matches!(kind, "struct_item" | "enum_item" | "union_item") {
                next_derives.extend(extract_item_derives(&attrs, text));
            }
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
                    end_line,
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
            &next_derives,
            depth + 1,
            out,
        );
    }
}

/// A PEP 263 coding cookie in one line (`^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)`),
/// lowercased.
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
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if !name.is_empty() {
                return Some(name.to_ascii_lowercase());
            }
        }
        rest = after;
    }
    None
}

/// A cookie naming a codec whose reading may differ from the index's UTF-8 reading (S3).
/// Normalises the name the way CPython's tokenizer does (lower-case, `_` to `-`; `utf-8` or a
/// `utf-8-` prefix becomes `utf-8`). Accepts a name that normalises to `utf-8`, or exactly
/// `utf8` or `ascii` (any case). Anything else (`latin-1`, `iso-8859-1`, unknown codecs, etc.)
/// is foreign.
pub fn cookie_is_foreign(codec: &str) -> bool {
    let norm = codec.to_ascii_lowercase().replace('_', "-");
    !(norm == "utf-8" || norm.starts_with("utf-8-") || norm == "utf8" || norm == "ascii")
}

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
/// - `python_source_encoding`: a coding cookie other than UTF-8 aliases or ASCII (S3).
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
            ("#[r#test]", true),
            ("#[r#cfg(r#test)]", true),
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
    fn regions_includes_macros_and_raw_idents_are_read_by_tree_sitter() {
        let src = "\
#[path = \"x.txt\"]
mod a;
#[r#path = \"r.txt\"]
mod b;
#[cfg_attr(unix, r#path = \"c.txt\")]
mod c;
r#include!(\"y.md\");

/// doc
#[cfg(test)]
mod tests {
    fn t() {}
}
fn f() { let _ = include_str!(concat!(\"a\", \"b\")); }
";
        let f = rust_facts(src).unwrap();
        assert_eq!(f.regions.len(), 1);
        assert_eq!((f.regions[0].start_line, f.regions[0].end_line), (9, 13));
        let inc: Vec<_> = f
            .includes
            .iter()
            .map(|i| (i.kind, i.target.clone()))
            .collect();
        assert_eq!(
            inc,
            [
                (IncludeKind::PathAttr, Some("x.txt".to_owned())),
                (IncludeKind::PathAttr, Some("r.txt".to_owned())),
                (IncludeKind::PathAttr, Some("c.txt".to_owned())),
                (IncludeKind::Include, Some("y.md".to_owned())),
                (IncludeKind::IncludeData, None),
            ]
        );
    }

    #[test]
    fn tree_sitter_macro_and_cstring_detection() {
        // Comments and plain strings do not produce false includes.
        let clean = rust_facts(
            "// include!(\"a\")\n/* /* include */ path = */\nfn f<'a>(x: &'a str) { let _ = ('\\'', '\"', \"include!(x)\", r#\"include\"#, b\"path\"); }\n",
        )
        .unwrap();
        assert!(clean.includes.is_empty());
        assert!(clean.c_string_lines.is_empty());

        // Macro body with fragment attribute (`#[$i = ...]`) and fragment macro (`$m!(...)`).
        let frag = rust_facts(
            "macro_rules! m { ($i:ident) => { #[$i = \"notes.txt\"] pub mod notes; }; }\nm!(path);\n",
        )
        .unwrap();
        assert_eq!(frag.macro_defs.len(), 1);
        assert!(frag.macro_defs[0].has_route);
        assert_eq!(frag.macro_calls.len(), 1);
        assert_eq!(frag.macro_calls[0].name, "m");

        // C-string literals (S4).
        let cs =
            rust_facts("pub const A: &str = cr#\"x\"#;\npub const B: &str = c\"y\";\n").unwrap();
        assert_eq!(cs.c_string_lines, [1, 2]);

        // Stdlib macro with sink token vs benign stdlib macro.
        let mcall = rust_facts(
            "fn ok() { println!(\"hi\"); }\nfn bad(p: &str) { println!(\"{:?}\", std::fs::write(p, b\"x\")); }\n",
        )
        .unwrap();
        assert_eq!(mcall.macro_calls.len(), 2);
        assert!(!mcall.macro_calls[0].has_hazard_token);
        assert!(mcall.macro_calls[1].has_hazard_token);
    }

    #[test]
    fn shebang_and_bare_cr_helpers() {
        assert!(rust_starts_with_shebang("#!/usr/bin/env /*\nfn a() {}\n"));
        assert!(rust_starts_with_shebang(
            "#! [allow(dead_code)]\nfn a() {}\n"
        ));
        assert!(rust_starts_with_shebang(
            "#!/**/[allow(dead_code)]\nfn a() {}\n"
        ));
        assert!(!rust_starts_with_shebang("\u{feff}#![cfg(test)]\n"));
        assert!(!rust_starts_with_shebang("#![allow(dead_code)]\n"));
        assert!(!rust_starts_with_shebang("fn a() {}\n"));

        assert_eq!(bare_cr_line("a\r\nb\r\n"), None);
        assert_eq!(bare_cr_line("a\nb\rc\n"), Some(2));
        assert_eq!(bare_cr_line("a\r"), Some(1));
    }

    #[test]
    fn python_reading_differences() {
        assert_eq!(
            python_problem("# -*- coding: utf-7 -*-\nx = 1\n").map(|p| p.0),
            Some("python_source_encoding")
        );
        // S3: latin-1 and iso-8859-1 are now rejected; UTF-8 aliases and ASCII are accepted.
        assert_eq!(
            python_problem("#!/usr/bin/env python\n# coding=latin-1\nx = 1\n").map(|p| p.0),
            Some("python_source_encoding")
        );
        assert_eq!(
            python_problem("#!/usr/bin/env python\n# coding=iso-8859-1\nx = 1\n").map(|p| p.0),
            Some("python_source_encoding")
        );
        for ok in [
            "utf-8",
            "UTF8",
            "utf_8",
            "utf-8-sig",
            "UTF_8_SIG",
            "utf-8-foo",
            "ascii",
            "ASCII",
        ] {
            assert_eq!(
                python_problem(&format!("# coding: {ok}\nx = 1\n")),
                None,
                "{ok}"
            );
        }
        assert_eq!(
            python_problem("# coding: utf8-sig\nx = 1\n").map(|p| p.0),
            Some("python_source_encoding")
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
        // CRLF and bare CR on line 1 must not push a line-2 coding cookie past line 2.
        assert_eq!(
            python_problem("#!/usr/bin/env python\r\n# -*- coding: utf-7 -*-\r\nx = 1\r\n"),
            Some(("python_source_encoding", 2))
        );
        assert_eq!(
            python_problem("x = 1\r# coding: utf-7\nx = 2\n"),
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
