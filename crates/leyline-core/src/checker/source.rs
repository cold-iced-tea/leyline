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
    /// True when this region rests solely on a bare `#[test]` attribute (not `#[cfg(test)]`),
    /// so R5 can invalidate it when the file imports or defines an item named `test`.
    pub from_bare_test_attr: bool,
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
    /// The plain or raw literal target (R18), or `None` when it cannot be read statically (a macro
    /// argument, an escape, `concat!`, etc.).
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
    /// Enclosing inline `mod <name> { ... }` segments at the site of this route (R22/R24).
    pub inline_mod_prefix: Vec<String>,
    /// True when this route is gated by a strict literal `#[cfg(test)]` (or `all(test, ...)`)
    /// directly or via an enclosing item (R32).
    pub is_cfg_test_gated: bool,
    /// True when this `#[path]` sits on an inline `mod foo { ... }` (directory prefix, not a file,
    /// R24).
    pub is_inline_mod_dir: bool,
}

/// An out-of-line `mod <name>;` declaration without `#[path]` (R21 module-tree walk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDecl {
    pub name: String,
    /// Enclosing inline `mod <name> { ... }` segments at the site of this declaration (R24).
    pub inline_mod_prefix: Vec<String>,
    /// True when the `mod` item carries a `#[cfg(...)]` or `#[cfg_attr(...)]` attribute.
    pub is_cfg_gated: bool,
    /// True when the `mod` item is gated by a strict literal `#[cfg(test)]` (or `all(test, ...)`)
    /// directly or via an enclosing item (R32).
    pub is_cfg_test_gated: bool,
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
    /// True when the token tree contains a `macro_rules` token or a syntax `ERROR`/`MISSING` node
    /// (R3: these stay `macro_unverified`, whereas sink calls inside std/pinned macro arguments
    /// become normal rule hits).
    pub has_macro_def_or_error: bool,
    /// Sink-word call expressions `(sink_word, 1-based line)` inside the macro argument token tree
    /// (R3).
    pub sink_calls: Vec<(&'static str, usize)>,
    /// True when the invocation sits in item position (file or module scope, not inside a function
    /// body), where an unverified macro could emit item/macro definitions (R2).
    pub is_item_position: bool,
    /// True when the invocation sits inside an inline `mod { ... }` block.
    pub in_inline_mod: bool,
    /// True when the invocation's token tree has any argument that is not a plain relative literal
    /// (non-string ident/expr, escape sequence, `$VAR`, `{`, absolute `/`, `..`) (R10).
    pub has_unresolvable_arg: bool,
    /// True when written with a leading `::` path (e.g. `::std::println!`, R14).
    pub has_leading_colons: bool,
    /// Decoded string literal arguments (including concatenated `concat!(...)` strings) for S7/S9.
    pub arg_strings: Vec<String>,
}

/// A Rust glob import `use <path>::*;` (R2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobImport {
    /// Normalized path segments preceding `*` (e.g. `["super"]`, `["crate", "m"]`, `["serde_json"]`).
    pub path: Vec<String>,
    /// True when declared with `pub` visibility (`pub use ...::*;`).
    pub is_pub: bool,
    /// True when declared inside an inline `mod { ... }` block.
    pub in_inline_mod: bool,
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
    /// True when written with a leading `::` path (e.g. `::core::...`, R14).
    pub has_leading_colons: bool,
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
    /// Out-of-line `mod <name>;` declarations without `#[path]` (R21).
    pub mod_decls: Vec<ModDecl>,
    pub macro_defs: Vec<MacroDef>,
    pub macro_calls: Vec<MacroCall>,
    /// Non-builtin derives and attributes (S7 / S9).
    pub external_attrs: Vec<ExternalAttr>,
    /// Explicit non-glob `use` imports in this file: local name -> `Some(full_path_segments)`
    /// when unambiguous (e.g. `use m::evil as println;` -> `"println" -> Some(["m", "evil"])`),
    /// `None` when ambiguous (R9).
    pub explicit_imports: BTreeMap<String, Option<Vec<String>>>,
    /// Non-glob `pub use` re-exports in this file: exported local name -> normalized source path
    /// segments (R2).
    pub pub_reexports: BTreeMap<String, Vec<String>>,
    /// Glob imports (`use ...::*;`) in this file (R2).
    pub glob_imports: Vec<GlobImport>,
    /// True when this file contains any glob `use ...::*;` or `#[macro_use]`.
    pub has_glob_or_macro_use: bool,
    /// True when `#[macro_use]` is applied to a `mod` item or non-`extern crate` item (R2).
    pub has_workspace_macro_use: bool,
    /// Crate names from `#[macro_use] extern crate <name>;` (R2).
    pub macro_use_extern_crates: Vec<String>,
    /// True when this file declares a `#[cfg(...)]` or `#[cfg_attr(...)]` `mod` item (R2).
    pub has_cfg_mod: bool,
    /// True when this file imports or defines an item named `test` (R5: invalidates bare `#[test]`).
    pub shadows_test_attr: bool,
    /// True when this file declares a `mod` or `extern crate ... as` named `std`, `core`, or
    /// `alloc` (R2a: invalidates std/core item-position macro resolution).
    pub shadows_std_root: bool,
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

/// Additional standard-library/core macros (beyond `STDLIB_BENIGN_MACROS`) that may appear in
/// item position and cannot emit a `macro_rules!` definition (`R2a`). `include!` is explicitly
/// excluded; `cfg_match!`/`cfg_select!` are excluded because they can wrap arbitrary items.
const STDLIB_R2A_EXTRA_ITEM_MACROS: &[&str] = &[
    "thread_local",
    "write",
    "writeln",
    "is_x86_feature_detected",
    "is_aarch64_feature_detected",
    "is_arm_feature_detected",
    "is_riscv_feature_detected",
    "is_mips_feature_detected",
    "is_mips64_feature_detected",
    "is_powerpc_feature_detected",
    "is_powerpc64_feature_detected",
    "is_loongarch_feature_detected",
    "is_s390x_feature_detected",
];

/// True when `eff_path` (already resolved through `explicit_imports` under R9) names a std/core
/// macro other than `include!` that cannot emit a macro definition in item position (R2a).
pub fn is_stdlib_r2a_item_macro(eff_path: &str) -> bool {
    if is_stdlib_benign_macro(eff_path) {
        return true;
    }
    if matches!(eff_path, "core::arch::global_asm" | "std::arch::global_asm") {
        return true;
    }
    let bare = eff_path
        .strip_prefix("std::")
        .or_else(|| eff_path.strip_prefix("core::"))
        .or_else(|| eff_path.strip_prefix("alloc::"))
        .unwrap_or(eff_path);
    !bare.contains("::") && STDLIB_R2A_EXTRA_ITEM_MACROS.contains(&bare)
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

/// Plain (no escapes, non-empty) string or raw-string literal value from a single literal token
/// (R18: `r"x.rs"` and `r#"..."#` are exact literals).
fn plain_string_literal(text: &str) -> Option<String> {
    let t = text.trim();
    if let Some(after_r) = t.strip_prefix('r') {
        let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
        let rest = &after_r[hashes..];
        let inner = rest.strip_prefix('"')?;
        let suffix = format!("\"{}", "#".repeat(hashes));
        let val = inner.strip_suffix(&suffix)?;
        if val.is_empty() || val.contains(['\0', '\n', '\r', '\\']) {
            return None;
        }
        return Some(val.to_owned());
    }
    let inner = t.strip_prefix('"')?.strip_suffix('"')?;
    if inner.is_empty() || inner.contains(['"', '\\', '\0', '\n', '\r']) {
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
    has_macro_def_or_error: bool,
    has_unresolvable_arg: bool,
    sink_calls: Vec<(&'static str, usize)>,
    includes: Vec<CodeInclude>,
    arg_strings: Vec<String>,
}

/// R10 / R22: True when the inner tokens of a macro invocation contain any argument that is not a
/// plain literal (any non-string token other than `,`, or any string literal containing an escape
/// sequence, `$`, `{`, leading `/`, or `\`). Relative `..` segments are normalized lexically by
/// callers per R22 rather than rejected here.
fn token_tree_has_unresolvable_arg(toks: &[CstTok<'_>]) -> bool {
    let inner = if toks.len() >= 2
        && matches!(toks.first().map(|t| t.text), Some("(" | "[" | "{"))
        && matches!(toks.last().map(|t| t.text), Some(")" | "]" | "}"))
    {
        &toks[1..toks.len() - 1]
    } else {
        toks
    };
    if inner.is_empty() {
        return false;
    }
    for tok in inner {
        if tok.text == "," {
            continue;
        }
        if !tok.is_string_like() {
            return true;
        }
        let Some(val) = plain_string_literal(tok.text) else {
            return true;
        };
        if val.starts_with('/') || val.contains('$') || val.contains('{') || val.contains('\\') {
            return true;
        }
    }
    false
}

/// True when the token at `idx` is immediately followed by a call `(` or turbofish `::<...>(...)`.
fn is_followed_by_call_paren(toks: &[CstTok<'_>], idx: usize) -> bool {
    let Some(next) = toks.get(idx + 1) else {
        return false;
    };
    if next.text == "(" {
        return true;
    }
    if next.text == "::" && toks.get(idx + 2).is_some_and(|t| t.text == "<") {
        let mut depth = 1usize;
        let mut j = idx + 3;
        while j < toks.len() && depth > 0 {
            match toks[j].text {
                "<" => depth += 1,
                ">" => depth -= 1,
                ">>" => depth = depth.saturating_sub(2),
                _ => {}
            }
            j += 1;
        }
        return toks.get(j).is_some_and(|t| t.text == "(");
    }
    false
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
    let mut has_macro_def_or_error = saw_error;
    let mut sink_calls: Vec<(&'static str, usize)> = Vec::new();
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
                has_macro_def_or_error = true;
            }
            if let Some(sw) = crate::aspect::sink_word(norm) {
                has_hazard = true;
                if is_followed_by_call_paren(&toks, i) {
                    sink_calls.push((sw, tok.start_line));
                }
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
                        inline_mod_prefix: Vec::new(),
                        is_cfg_test_gated: false,
                        is_inline_mod_dir: false,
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
                        inline_mod_prefix: Vec::new(),
                        is_cfg_test_gated: false,
                        is_inline_mod_dir: false,
                    });
                }
                _ => {}
            }
        }
    }

    let arg_strings = extract_arg_strings(&toks);
    let has_unresolvable_arg = token_tree_has_unresolvable_arg(&toks);
    TokenTreeScan {
        has_route,
        has_hazard,
        has_macro_def_or_error,
        has_unresolvable_arg,
        sink_calls,
        includes,
        arg_strings,
    }
}

/// Extract the outer attribute's leading path tokens from CST tokens of an `attribute_item` or
/// `inner_attribute_item` (skipping `#`, optional `!`, and `[`).
/// Returns `(norm_path, leaf, body_start_idx, has_leading_colons)`.
fn parse_attr_header(toks: &[CstTok<'_>]) -> (String, String, usize, bool) {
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
    let has_leading_colons = if toks.get(i).is_some_and(|t| t.text == "::") {
        i += 1;
        true
    } else {
        false
    };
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
    (norm, leaf, i, has_leading_colons)
}

/// Parse comma-separated path entries inside `#[derive(A, B::C, ...)]`.
/// Returns `(norm_path, leaf, has_leading_colons)`.
fn parse_derive_entries(toks: &[CstTok<'_>], start: usize) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let mut i = start;
    if toks.get(i).is_none_or(|t| t.text != "(") {
        return out;
    }
    i += 1;
    let mut segs: Vec<&str> = Vec::new();
    let mut leading_colons = false;
    let mut depth = 0usize;
    while let Some(tok) = toks.get(i) {
        match tok.text {
            "(" | "[" | "{" => depth += 1,
            ")" if depth == 0 => {
                if !segs.is_empty() {
                    let norm = segs.join("::");
                    let leaf = segs.last().copied().unwrap_or("").to_owned();
                    out.push((norm, leaf, leading_colons));
                }
                break;
            }
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                if !segs.is_empty() {
                    let norm = segs.join("::");
                    let leaf = segs.last().copied().unwrap_or("").to_owned();
                    out.push((norm, leaf, leading_colons));
                    segs.clear();
                    leading_colons = false;
                }
            }
            "::" if depth == 0 => {
                if segs.is_empty() {
                    leading_colons = true;
                }
            }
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
    inline_mods: &[String],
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
    let (attr_norm, attr_leaf, body_idx, attr_leading_colons) = parse_attr_header(&toks);

    if attr_leaf == "macro_use" {
        out.has_glob_or_macro_use = true;
        if n.kind() == "inner_attribute_item" {
            out.has_workspace_macro_use = true;
        }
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
                        plain_string_literal(arg.text),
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
                    inline_mod_prefix: inline_mods.to_vec(),
                    is_cfg_test_gated: false,
                    is_inline_mod_dir: false,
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
        for (d_norm, d_leaf, d_leading) in parse_derive_entries(&toks, body_idx) {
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
                    has_leading_colons: d_leading,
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
            has_leading_colons: attr_leading_colons,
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
        let (_, leaf, body_idx, _) = parse_attr_header(&toks);
        if leaf == "derive" {
            for (d_norm, _, _) in parse_derive_entries(&toks, body_idx) {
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
        // Scan both direct `#[proc_macro*]` and `#[cfg_attr(..., proc_macro*)]` (R13 / Bob H7).
        for (pos, tok) in toks.iter().enumerate() {
            if !tok.is_ident_like() {
                continue;
            }
            let ident = strip_raw_ident(tok.text);
            match ident {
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
                    let mut i = pos + 1;
                    if toks.get(i).is_some_and(|t| t.text == "(") {
                        i += 1;
                        if let Some(t) = toks.get(i)
                            && t.is_ident_like()
                        {
                            out.macro_defs.push(MacroDef {
                                name: strip_raw_ident(t.text).to_owned(),
                                start_line,
                                end_line,
                                has_route: false,
                                is_proc_macro: true,
                                body_sig: sig.clone(),
                            });
                        }
                        while i < toks.len() && toks[i].text != ")" {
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
}

/// Record explicit non-glob `use` imports with full normalized path segments (R9).
fn record_import(
    imports: &mut BTreeMap<String, Option<Vec<String>>>,
    local: String,
    full_path: Vec<String>,
) {
    match imports.get_mut(&local) {
        None => {
            imports.insert(local, Some(full_path));
        }
        Some(existing) => {
            if existing.as_ref() != Some(&full_path) {
                *existing = None;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_use_tree(
    n: Node<'_>,
    text: &str,
    prefix: &[String],
    is_pub: bool,
    in_inline_mod: bool,
    out: &mut RustFacts,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        return;
    }
    match n.kind() {
        "use_wildcard" => {
            out.has_glob_or_macro_use = true;
            let mut full = prefix.to_vec();
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                let (norm, _) = normalize_rust_path(ch, text);
                if !norm.is_empty() {
                    full.extend(norm.split("::").map(str::to_owned));
                }
            }
            out.glob_imports.push(GlobImport {
                path: full,
                is_pub,
                in_inline_mod,
            });
        }
        "identifier" | "crate" | "self" | "super" => {
            let seg = strip_raw_ident(text[n.byte_range()].trim()).to_owned();
            if seg == "self" {
                if let Some(last) = prefix.last() {
                    record_import(&mut out.explicit_imports, last.clone(), prefix.to_vec());
                    if is_pub {
                        out.pub_reexports.insert(last.clone(), prefix.to_vec());
                    }
                    if last == "test" {
                        out.shadows_test_attr = true;
                    }
                }
                return;
            }
            let mut full = prefix.to_vec();
            full.push(seg.clone());
            record_import(&mut out.explicit_imports, seg.clone(), full.clone());
            if is_pub {
                out.pub_reexports.insert(seg.clone(), full);
            }
            if seg == "test" {
                out.shadows_test_attr = true;
            }
        }
        "scoped_identifier" => {
            let (norm, leaf) = normalize_rust_path(n, text);
            if norm.is_empty() || leaf.is_empty() {
                return;
            }
            let mut full = prefix.to_vec();
            full.extend(norm.split("::").map(str::to_owned));
            record_import(&mut out.explicit_imports, leaf.clone(), full.clone());
            if is_pub {
                out.pub_reexports.insert(leaf.clone(), full);
            }
            if leaf == "test" {
                out.shadows_test_attr = true;
            }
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
                record_import(&mut out.explicit_imports, alias.clone(), full.clone());
                if is_pub {
                    out.pub_reexports.insert(alias.clone(), full);
                }
                if alias == "test" {
                    out.shadows_test_attr = true;
                }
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
                collect_use_tree(list, text, &full, is_pub, in_inline_mod, out, depth + 1);
            }
        }
        "use_list" => {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                collect_use_tree(ch, text, prefix, is_pub, in_inline_mod, out, depth + 1);
            }
        }
        _ => {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                collect_use_tree(ch, text, prefix, is_pub, in_inline_mod, out, depth + 1);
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
            let (_, leaf, _, _) = parse_attr_header(&toks);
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
            from_bare_test_attr: false,
        });
    }
    walk(root, text, &file_key, file_test, &[], &[], 0, &mut out);
    // R5: if any item named `test` is imported or defined in this file, a bare `#[test]` attribute
    // is shadowed and does NOT prove test-only status.
    if out.shadows_test_attr {
        out.regions.retain(|r| !r.from_bare_test_attr);
    }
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
    inline_mods: &[String],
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
            inline_mod_prefix: inline_mods.to_vec(),
            is_cfg_test_gated: in_test,
            is_inline_mod_dir: false,
        });
        return;
    }
    let in_inline_mod = !inline_mods.is_empty();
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
        // Tightened S1: a `shebang` node anywhere in the tree gives `parse_error`.
        if kind == "shebang" {
            out.has_shebang_node = true;
            continue;
        }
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
        let mut child_inline_mods: Vec<String> = inline_mods.to_vec();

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
            scan_attribute(child, text, inline_mods, &item_derives, depth + 1, out);
            continue;
        }

        if kind == "use_declaration" {
            let is_pub = {
                let mut uc = child.walk();
                child
                    .named_children(&mut uc)
                    .any(|ch| ch.kind() == "visibility_modifier")
            };
            if let Some(arg) = child.child_by_field_name("argument") {
                collect_use_tree(arg, text, &[], is_pub, in_inline_mod, out, depth + 1);
            }
            continue;
        }

        if kind == "macro_definition" {
            let name = child
                .child_by_field_name("name")
                .map(|m| strip_raw_ident(&text[m.byte_range()]).to_owned())
                .unwrap_or_default();
            if name == "test" {
                out.shadows_test_attr = true;
            }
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
            let is_item_position = matches!(n.kind(), "source_file" | "declaration_list")
                || (n.kind() == "expression_statement"
                    && n.parent()
                        .is_some_and(|p| matches!(p.kind(), "source_file" | "declaration_list")));
            let macro_node = child.child_by_field_name("macro");
            let has_leading_colons =
                macro_node.is_some_and(|m| text[m.byte_range()].trim_start().starts_with("::"));
            let (norm_path, leaf) = macro_node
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
                    inline_mod_prefix: inline_mods.to_vec(),
                    is_cfg_test_gated: in_test,
                    is_inline_mod_dir: false,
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
                        has_macro_def_or_error: scan.has_macro_def_or_error,
                        sink_calls: scan.sink_calls,
                        is_item_position,
                        in_inline_mod,
                        has_unresolvable_arg: scan.has_unresolvable_arg,
                        has_leading_colons,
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
                    has_macro_def_or_error: false,
                    sink_calls: Vec::new(),
                    is_item_position,
                    in_inline_mod,
                    has_unresolvable_arg: false,
                    has_leading_colons,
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
            // R2: distinguish `#[macro_use]` on `extern crate` vs workspace `mod`, and detect
            // non-`#[cfg(test)]` cfg-gated `mod` items.
            for t_attr in &texts {
                let inner = t_attr
                    .strip_prefix("#[")
                    .or_else(|| t_attr.strip_prefix("#!["))
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or("");
                let head = strip_raw_ident(
                    inner
                        .split(['(', '='])
                        .next()
                        .unwrap_or("")
                        .rsplit("::")
                        .next()
                        .unwrap_or(""),
                );
                if head == "macro_use" {
                    if kind == "extern_crate_declaration" {
                        if let Some(cname) = child
                            .child_by_field_name("name")
                            .map(|m| strip_raw_ident(text[m.byte_range()].trim()).to_owned())
                            && !cname.is_empty()
                        {
                            out.macro_use_extern_crates.push(cname);
                        }
                    } else {
                        out.has_workspace_macro_use = true;
                    }
                }
                if kind == "mod_item"
                    && matches!(head, "cfg" | "cfg_attr")
                    && !is_strict_test_attr(t_attr)
                {
                    out.has_cfg_mod = true;
                }
            }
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
            if strip_raw_ident(&name) == "test" {
                out.shadows_test_attr = true;
            }
            child_chain = format!("{chain} / {kind} {name} [{}]", texts.join(" "));
            let has_cfg_test = texts.iter().any(|t| {
                let inner = t
                    .strip_prefix("#[")
                    .or_else(|| t.strip_prefix("#!["))
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or("");
                strip_raw_ident(inner)
                    .strip_prefix("cfg(")
                    .and_then(|s| s.strip_suffix(')'))
                    .is_some_and(cfg_requires_test)
            });
            let has_bare_test = texts.iter().any(|t| {
                let inner = t
                    .strip_prefix("#[")
                    .or_else(|| t.strip_prefix("#!["))
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or("");
                strip_raw_ident(inner) == "test"
            });
            let strict = has_cfg_test || has_bare_test;
            if strict && !in_test {
                // The outermost item that requires `test` defines the region.
                out.regions.push(TestRegion {
                    start_line: first.start_position().row + 1,
                    end_line,
                    key: child_chain.clone(),
                    from_bare_test_attr: has_bare_test && !has_cfg_test,
                });
            }
            child_test = in_test || strict;
            if kind == "extern_crate_declaration"
                && let Some(alias) = child
                    .child_by_field_name("alias")
                    .map(|a| strip_raw_ident(text[a.byte_range()].trim()))
                && matches!(alias, "std" | "core" | "alloc")
            {
                let orig = child
                    .child_by_field_name("name")
                    .map(|m| strip_raw_ident(text[m.byte_range()].trim()))
                    .unwrap_or("");
                if orig != alias {
                    out.shadows_std_root = true;
                }
            }
            if kind == "mod_item" {
                let mod_name = strip_raw_ident(&name).to_owned();
                if matches!(mod_name.as_str(), "std" | "core" | "alloc") {
                    out.shadows_std_root = true;
                }
                let item_cfg_test = in_test || has_cfg_test;
                let attr_start_line = first.start_position().row + 1;
                let item_start_line = child.start_position().row + 1;
                let is_inline = child.child_by_field_name("body").is_some();
                let mut inline_path_override: Option<Option<String>> = None;
                for inc in &mut out.includes {
                    if inc.kind == IncludeKind::PathAttr
                        && inc.anchor >= attr_start_line
                        && inc.anchor <= item_start_line
                    {
                        if item_cfg_test {
                            inc.is_cfg_test_gated = true;
                        }
                        if is_inline {
                            inc.is_inline_mod_dir = true;
                            inline_path_override = Some(inc.target.clone());
                        }
                    }
                }
                if is_inline {
                    match inline_path_override {
                        Some(Some(dir_override)) => {
                            child_inline_mods.push(dir_override);
                        }
                        Some(None) => {
                            // Unresolvable `#[path = ...]` on inline `mod`: already recorded as
                            // `target: None` in `out.includes`.
                            if !mod_name.is_empty() {
                                child_inline_mods.push(mod_name);
                            }
                        }
                        None => {
                            if !mod_name.is_empty() {
                                child_inline_mods.push(mod_name);
                            }
                        }
                    }
                } else if !mod_name.is_empty() {
                    // R21: out-of-line `mod foo;` declaration; record unless it carries `#[path]`
                    // (which is already tracked in `out.includes`).
                    let has_path_attr = texts.iter().any(|t_attr| {
                        let inner = t_attr
                            .strip_prefix("#[")
                            .or_else(|| t_attr.strip_prefix("#!["))
                            .and_then(|s| s.strip_suffix(']'))
                            .unwrap_or("");
                        let head = strip_raw_ident(
                            inner
                                .split(['(', '='])
                                .next()
                                .unwrap_or("")
                                .rsplit("::")
                                .next()
                                .unwrap_or(""),
                        );
                        head == "path" || (head == "cfg_attr" && inner.contains("path="))
                    });
                    let is_cfg_gated = texts.iter().any(|t_attr| {
                        let inner = t_attr
                            .strip_prefix("#[")
                            .or_else(|| t_attr.strip_prefix("#!["))
                            .and_then(|s| s.strip_suffix(']'))
                            .unwrap_or("");
                        let head = strip_raw_ident(
                            inner
                                .split(['(', '='])
                                .next()
                                .unwrap_or("")
                                .rsplit("::")
                                .next()
                                .unwrap_or(""),
                        );
                        matches!(head, "cfg" | "cfg_attr")
                    });
                    if !has_path_attr {
                        out.mod_decls.push(ModDecl {
                            name: mod_name,
                            inline_mod_prefix: inline_mods.to_vec(),
                            is_cfg_gated,
                            is_cfg_test_gated: item_cfg_test,
                        });
                    }
                }
            }
        }
        walk(
            child,
            text,
            &child_chain,
            child_test,
            &child_inline_mods,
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

/// True when `n` is a plain single Python string literal (no interpolation, no concatenation).
fn is_plain_py_string_literal(n: Node<'_>, text: &str) -> bool {
    if n.kind() != "string" {
        return false;
    }
    let raw = &text[n.byte_range()];
    let prefix = raw
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_ascii_lowercase();
    if prefix.contains('f') || prefix.contains('t') {
        return false;
    }
    let mut stack = vec![n];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "interpolation" {
            return false;
        }
        let mut c = cur.walk();
        for ch in cur.named_children(&mut c) {
            stack.push(ch);
        }
    }
    true
}

/// Return the first positional argument (or named path/module keyword argument) of a Python call.
fn py_call_target_arg<'a>(call: Node<'a>, text: &str) -> Option<Node<'a>> {
    let args = call.child_by_field_name("arguments")?;
    let mut c = args.walk();
    let mut first_pos = None;
    for ch in args.named_children(&mut c) {
        if ch.kind() == "keyword_argument" {
            if let (Some(k), Some(v)) = (
                ch.child_by_field_name("name"),
                ch.child_by_field_name("value"),
            ) && matches!(
                &text[k.byte_range()],
                "file" | "path" | "name" | "module" | "archivepath" | "source"
            ) {
                return Some(v);
            }
        } else if first_pos.is_none() {
            first_pos = Some(ch);
        }
    }
    first_pos
}

/// True when a `yaml.load(...)` / `yaml.load_all(...)` call passes an explicit safe `Loader=`
/// keyword argument (`SafeLoader`, `CSafeLoader`, `BaseLoader`, `CBaseLoader`).
fn yaml_call_has_safe_loader(call: Node<'_>, text: &str) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut c = args.walk();
    for ch in args.named_children(&mut c) {
        if ch.kind() == "keyword_argument"
            && let (Some(k), Some(v)) = (
                ch.child_by_field_name("name"),
                ch.child_by_field_name("value"),
            )
            && &text[k.byte_range()] == "Loader"
        {
            let vtext = text[v.byte_range()].trim();
            let leaf = vtext.rsplit('.').next().unwrap_or(vtext);
            return matches!(
                leaf,
                "SafeLoader" | "CSafeLoader" | "BaseLoader" | "CBaseLoader"
            );
        }
    }
    false
}

/// R29 / R31: Build-script static facts extracted from `tree-sitter-rust`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BuildScriptFacts {
    /// True when this build-script file cannot be proven to read no files (R29): parse error,
    /// `include*`, `env!`/`option_env!`, `std::fs`/`std::io` file use, `std::process::Command`,
    /// non-std macro, `macro_rules!`, or `extern crate`.
    pub reads_files_or_unproven: bool,
    /// True when this build-script file may emit a `cargo:rustc-cfg` directive (R31).
    pub emits_rustc_cfg: bool,
}

/// R29 / R31: Analyse one Rust file in a build script's module tree using `tree-sitter-rust`.
pub fn analyze_build_script(text: &str) -> BuildScriptFacts {
    let Some(tree) = parser(true).and_then(|mut p| p.parse(text, None)) else {
        return BuildScriptFacts {
            reads_files_or_unproven: true,
            emits_rustc_cfg: true,
        };
    };
    let Some(facts) = rust_facts(text) else {
        return BuildScriptFacts {
            reads_files_or_unproven: true,
            emits_rustc_cfg: true,
        };
    };

    let mut out = BuildScriptFacts::default();
    if !facts.parse_errors.is_empty() {
        return BuildScriptFacts {
            reads_files_or_unproven: true,
            emits_rustc_cfg: true,
        };
    }
    if !facts.macro_defs.is_empty() {
        out.reads_files_or_unproven = true;
        out.emits_rustc_cfg = true;
    }
    for inc in &facts.includes {
        match inc.kind {
            IncludeKind::Include | IncludeKind::IncludeData => {
                out.reads_files_or_unproven = true;
            }
            IncludeKind::PathAttr => {
                if inc.target.is_none() {
                    out.reads_files_or_unproven = true;
                }
            }
        }
    }
    for mc in &facts.macro_calls {
        if matches!(mc.name.as_str(), "env" | "option_env")
            || mc.has_route_token
            || mc.has_macro_def_or_error
            || (!is_stdlib_benign_macro(&mc.norm_path)
                && !matches!(mc.norm_path.as_str(), "thread_local" | "std::thread_local"))
        {
            out.reads_files_or_unproven = true;
        }
    }

    const FILE_OR_CMD_IDENTS: &[&str] = &[
        "File",
        "OpenOptions",
        "ReadDir",
        "DirBuilder",
        "BufReader",
        "BufWriter",
        "Command",
    ];
    const FILE_OR_CMD_MODS: &[&str] = &["fs", "io", "process"];

    let mut stack = vec![tree.root_node()];
    let mut saw_rustc = false;
    let mut saw_cfg_lit = false;
    while let Some(n) = stack.pop() {
        match n.kind() {
            "extern_crate_declaration" => {
                out.reads_files_or_unproven = true;
            }
            "use_declaration" => {
                let mut ustack = vec![n];
                while let Some(u) = ustack.pop() {
                    if u.kind() == "identifier" {
                        let id = strip_raw_ident(text[u.byte_range()].trim());
                        if FILE_OR_CMD_MODS.contains(&id) || FILE_OR_CMD_IDENTS.contains(&id) {
                            out.reads_files_or_unproven = true;
                        }
                    }
                    let mut c = u.walk();
                    for ch in u.named_children(&mut c) {
                        ustack.push(ch);
                    }
                }
            }
            "scoped_identifier" => {
                let (norm, leaf) = normalize_rust_path(n, text);
                if norm
                    .split("::")
                    .any(|seg| FILE_OR_CMD_MODS.contains(&seg) || FILE_OR_CMD_IDENTS.contains(&seg))
                    || FILE_OR_CMD_IDENTS.contains(&leaf.as_str())
                {
                    out.reads_files_or_unproven = true;
                }
            }
            "identifier" => {
                let id = strip_raw_ident(text[n.byte_range()].trim());
                if FILE_OR_CMD_IDENTS.contains(&id) {
                    out.reads_files_or_unproven = true;
                }
            }
            "string_literal" | "raw_string_literal" => {
                let lower = text[n.byte_range()].to_ascii_lowercase();
                if lower.contains("rustc-cfg") {
                    out.emits_rustc_cfg = true;
                }
                if lower.contains("rustc") {
                    saw_rustc = true;
                }
                if lower.contains("cfg") {
                    saw_cfg_lit = true;
                }
            }
            _ => {}
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }
    if saw_rustc && saw_cfg_lit && text.to_ascii_lowercase().contains("cargo:") {
        // Conservative check for split `concat!("cargo:rustc-", "cfg=test")` in a build script.
        out.emits_rustc_cfg = true;
    }
    out
}

/// R34: A literal path or module name argument to a Python code-loading sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonLiteralRoute {
    pub path: String,
    pub line: usize,
    /// True for module-name arguments (`importlib.import_module`, `__import__`, `runpy.run_module`,
    /// `pkgutil.*`), false for filesystem path arguments (`runpy.run_path`, `open(...)`,
    /// `sys.path.append`, `spec_from_file_location`, etc.).
    pub is_module_name: bool,
}

/// R16 / R23 / R34: Code-loading routes found in a Python file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PythonCodeRoutes {
    /// True when any code-loading sink takes a non-literal/computed argument or mutates `sys.path`
    /// with a non-literal expression.
    pub has_unresolved: bool,
    /// Plain string literal path or module-name arguments to code-loading sinks (R34).
    pub literal_paths: Vec<PythonLiteralRoute>,
}

/// Decode a plain single Python string literal (no interpolation, no escapes on non-raw strings).
fn py_string_literal_value(n: Node<'_>, text: &str) -> Option<String> {
    if !is_plain_py_string_literal(n, text) {
        return None;
    }
    let raw = &text[n.byte_range()];
    let prefix_len = raw.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
    let prefix = raw[..prefix_len].to_ascii_lowercase();
    let is_raw = prefix.contains('r');
    let rest = &raw[prefix_len..];
    let inner = rest
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| rest.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")))
        .or_else(|| rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| rest.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
    if inner.is_empty() || inner.contains(['\0', '\n', '\r']) || (!is_raw && inner.contains('\\')) {
        return None;
    }
    Some(inner.to_owned())
}

/// Collect any plain string literal path arguments passed to `open(...)` / `Path(...)` inside a
/// Python expression subtree (e.g. `exec(open("data/x.txt").read())`). Returns `(found_open_like,
/// all_literal)`.
fn collect_nested_py_open_paths(
    root: Node<'_>,
    text: &str,
    out: &mut Vec<PythonLiteralRoute>,
) -> (bool, bool) {
    let mut found = false;
    let mut all_literal = true;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "call"
            && let Some(func) = n.child_by_field_name("function")
        {
            let fname = match func.kind() {
                "identifier" => &text[func.byte_range()],
                "attribute" => func
                    .child_by_field_name("attribute")
                    .map(|a| &text[a.byte_range()])
                    .unwrap_or(""),
                _ => "",
            };
            if matches!(fname, "open" | "Path" | "PurePath" | "PosixPath") {
                found = true;
                if let Some(arg) = py_call_target_arg(n, text)
                    && let Some(val) = py_string_literal_value(arg, text)
                {
                    out.push(PythonLiteralRoute {
                        path: val,
                        line: n.start_position().row + 1,
                        is_module_name: false,
                    });
                } else {
                    all_literal = false;
                }
            }
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }
    (found, all_literal)
}

/// Collect positional and relevant keyword arguments from a Python call.
fn py_call_all_args<'a>(call: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut c = args.walk();
    for ch in args.named_children(&mut c) {
        if ch.kind() == "keyword_argument" {
            if let Some(v) = ch.child_by_field_name("value") {
                out.push(v);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// R16 / R23 / R34: Collect both unresolved and literal code-loading routes in a Python file.
/// Plain data reads (`open`, `pathlib`) never count on their own (R23).
pub fn python_code_routes(text: &str) -> PythonCodeRoutes {
    let Some(tree) = parser(false).and_then(|mut p| p.parse(text, None)) else {
        return PythonCodeRoutes {
            has_unresolved: true,
            literal_paths: Vec::new(),
        };
    };
    let mut out = PythonCodeRoutes::default();
    let mut mod_aliases: BTreeMap<&str, &str> = BTreeMap::new();
    let mut sys_path_aliases: BTreeSet<&str> = BTreeSet::new();
    // Map local imported function name -> (root_module, orig_name)
    let mut route_fn_aliases: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut yaml_load_aliases: BTreeSet<&str> = BTreeSet::new();
    for builtin in ["exec", "eval", "compile", "__import__"] {
        route_fn_aliases.insert(builtin, ("builtins", builtin));
    }

    let route_root = |m: &str| -> Option<&'static str> {
        let top = m.split('.').next().unwrap_or(m);
        match top {
            "sys" => Some("sys"),
            "runpy" => Some("runpy"),
            "importlib" => Some("importlib"),
            "zipimport" => Some("zipimport"),
            "pkgutil" => Some("pkgutil"),
            "builtins" => Some("builtins"),
            "pickle" | "_pickle" | "cPickle" => Some("pickle"),
            "marshal" => Some("marshal"),
            "yaml" => Some("yaml"),
            _ => None,
        }
    };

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
                        && let Some(root) = route_root(&text[name.byte_range()])
                    {
                        mod_aliases.insert(&text[alias.byte_range()], root);
                    }
                }
            }
            "import_from_statement" => {
                if let Some(m) = n.child_by_field_name("module_name")
                    && let Some(root) = route_root(&text[m.byte_range()])
                {
                    let mut c = n.walk();
                    for ch in n.named_children(&mut c) {
                        if ch.id() == m.id() {
                            continue;
                        }
                        let (orig, local) = match ch.kind() {
                            "dotted_name" | "identifier" => {
                                let s = &text[ch.byte_range()];
                                (s, s)
                            }
                            "aliased_import" => {
                                if let (Some(o), Some(a)) = (
                                    ch.child_by_field_name("name"),
                                    ch.child_by_field_name("alias"),
                                ) {
                                    (&text[o.byte_range()], &text[a.byte_range()])
                                } else {
                                    continue;
                                }
                            }
                            _ => continue,
                        };
                        if root == "sys" && orig == "path" {
                            sys_path_aliases.insert(local);
                        } else if matches!(root, "runpy" | "importlib" | "zipimport" | "pkgutil")
                            || (root == "builtins"
                                && matches!(orig, "exec" | "eval" | "compile" | "__import__"))
                            || (matches!(root, "pickle" | "marshal")
                                && matches!(orig, "load" | "loads"))
                            || (root == "yaml" && matches!(orig, "unsafe_load" | "unsafe_load_all"))
                        {
                            route_fn_aliases.insert(local, (root, orig));
                        } else if root == "yaml" && matches!(orig, "load" | "load_all") {
                            yaml_load_aliases.insert(local);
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

    let is_sys_path = |node: Node<'_>| -> bool {
        match node.kind() {
            "identifier" => sys_path_aliases.contains(&text[node.byte_range()]),
            "attribute" => {
                if let (Some(obj), Some(attr)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("attribute"),
                ) && obj.kind() == "identifier"
                {
                    let o = &text[obj.byte_range()];
                    let resolved = mod_aliases.get(o).copied().unwrap_or(o);
                    resolved == "sys" && &text[attr.byte_range()] == "path"
                } else {
                    false
                }
            }
            _ => false,
        }
    };

    let handle_route_call = |call: Node<'_>,
                             root_mod: &str,
                             fn_name: &str,
                             out: &mut PythonCodeRoutes| {
        let line = call.start_position().row + 1;
        // Sinks taking a code/data stream (`exec`, `eval`, `compile`, `pickle`, `marshal`, `yaml`).
        let is_code_or_deser = matches!(root_mod, "pickle" | "marshal" | "yaml")
            || (root_mod == "builtins" && matches!(fn_name, "exec" | "eval" | "compile"));
        if is_code_or_deser {
            let Some(arg) = py_call_target_arg(call, text) else {
                out.has_unresolved = true;
                return;
            };
            if is_plain_py_string_literal(arg, text) {
                return;
            }
            let (found_open, all_lit) =
                collect_nested_py_open_paths(arg, text, &mut out.literal_paths);
            if !found_open || !all_lit {
                out.has_unresolved = true;
            }
            return;
        }
        // Sinks where a second argument is the file path (`spec_from_file_location(name, path)`,
        // `SourceFileLoader(name, path)`, `SourcelessFileLoader`, `ExtensionFileLoader`).
        if matches!(
            fn_name,
            "spec_from_file_location"
                | "SourceFileLoader"
                | "SourcelessFileLoader"
                | "ExtensionFileLoader"
        ) {
            let args = py_call_all_args(call);
            let mut saw_path = false;
            for a in args.into_iter().skip(1) {
                if let Some(val) = py_string_literal_value(a, text) {
                    saw_path = true;
                    out.literal_paths.push(PythonLiteralRoute {
                        path: val,
                        line,
                        is_module_name: false,
                    });
                } else {
                    out.has_unresolved = true;
                }
            }
            if !saw_path {
                out.has_unresolved = true;
            }
            return;
        }
        let is_mod_name = matches!(
            fn_name,
            "run_module" | "import_module" | "__import__" | "find_spec" | "get_data" | "get_loader"
        );
        let Some(arg) = py_call_target_arg(call, text) else {
            out.has_unresolved = true;
            return;
        };
        if let Some(val) = py_string_literal_value(arg, text) {
            out.literal_paths.push(PythonLiteralRoute {
                path: val,
                line,
                is_module_name: is_mod_name,
            });
        } else {
            out.has_unresolved = true;
        }
    };

    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "assignment" | "augmented_assignment" => {
                if let Some(left) = n.child_by_field_name("left") {
                    if is_sys_path(left) {
                        out.has_unresolved = true;
                    }
                    if left.kind() == "subscript"
                        && let Some(val) = left.child_by_field_name("value")
                        && is_sys_path(val)
                    {
                        out.has_unresolved = true;
                    }
                }
            }
            "call" => {
                if let Some(func) = n.child_by_field_name("function") {
                    match func.kind() {
                        "identifier" => {
                            let fname = &text[func.byte_range()];
                            if let Some(&(rm, orig)) = route_fn_aliases.get(fname) {
                                handle_route_call(n, rm, orig, &mut out);
                            } else if yaml_load_aliases.contains(fname)
                                && !yaml_call_has_safe_loader(n, text)
                            {
                                handle_route_call(n, "yaml", "load", &mut out);
                            }
                        }
                        "attribute" => {
                            if let (Some(obj), Some(attr)) = (
                                func.child_by_field_name("object"),
                                func.child_by_field_name("attribute"),
                            ) {
                                // `sys.path.insert(0, "dir")`, `sys.path.append("dir")`, etc.
                                if is_sys_path(obj) {
                                    let line = n.start_position().row + 1;
                                    let mut found_lit = false;
                                    for a in py_call_all_args(n) {
                                        if let Some(val) = py_string_literal_value(a, text) {
                                            found_lit = true;
                                            out.literal_paths.push(PythonLiteralRoute {
                                                path: val,
                                                line,
                                                is_module_name: false,
                                            });
                                        }
                                    }
                                    // `sys.path` mutation always counts as unresolved unless
                                    // matched directly as `code_include` (R16/R34).
                                    if !found_lit {
                                        out.has_unresolved = true;
                                    }
                                    // Still keep `has_unresolved` for arbitrary sys.path mutation.
                                    out.has_unresolved = true;
                                } else {
                                    let obj_text = &text[obj.byte_range()];
                                    let first_seg = obj_text.split('.').next().unwrap_or(obj_text);
                                    let resolved =
                                        mod_aliases.get(first_seg).copied().unwrap_or(first_seg);
                                    let attr_s = &text[attr.byte_range()];
                                    let is_route_call = matches!(
                                        resolved,
                                        "runpy" | "importlib" | "zipimport" | "pkgutil"
                                    ) || (resolved == "builtins"
                                        && matches!(
                                            attr_s,
                                            "exec" | "eval" | "compile" | "__import__"
                                        ))
                                        || (matches!(
                                            resolved,
                                            "pickle" | "_pickle" | "cPickle" | "marshal"
                                        ) && matches!(attr_s, "load" | "loads"))
                                        || (resolved == "yaml"
                                            && (matches!(
                                                attr_s,
                                                "unsafe_load" | "unsafe_load_all"
                                            ) || (matches!(attr_s, "load" | "load_all")
                                                && !yaml_call_has_safe_loader(n, text))));
                                    if is_route_call {
                                        handle_route_call(n, resolved, attr_s, &mut out);
                                    }
                                }
                            }
                        }
                        _ => {}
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
    out
}

/// R16 / R23: True when a Python file passes any non-literal argument to a code-loading sink
/// (`exec`, `eval`, `compile`, `runpy.*`, `importlib.*`, `__import__`, `zipimport.*`, `pkgutil.*`,
/// `pickle.load`/`loads`, `marshal.load`/`loads`, `yaml.load`/`unsafe_load` without a safe
/// loader), or mutates `sys.path`. Plain data reads (`open`, `pathlib`) never count (R23).
pub fn python_has_computed_route(text: &str) -> bool {
    python_code_routes(text).has_unresolved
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
