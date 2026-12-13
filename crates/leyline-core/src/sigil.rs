use super::*;
use blake3::{Hash, Hasher};
use std::borrow::Cow;
use tree_sitter::{Node, TreeCursor};
pub fn text<'a>(n: Node, s: &'a str) -> &'a str {
    &s[n.byte_range()]
}
pub fn doc(n: Node, s: &str) -> bool {
    match n.kind() {
        "attribute_item" | "inner_attribute_item" => {
            text(n, s)
                .trim_start_matches(|c: char| matches!(c, '#' | '!' | '[') || c.is_whitespace())
                .split(|c: char| c.is_whitespace() || matches!(c, '=' | '(' | ']'))
                .next()
                == Some("doc")
        }
        "line_comment" | "block_comment" => {
            let t = text(n, s);
            t.starts_with("//!")
                || t.starts_with("/*!")
                || t.starts_with("///") && !t.starts_with("////")
                || t.starts_with("/**") && !t.starts_with("/***") && t != "/**/"
        }
        "expression_statement" => {
            is_python_doc_statement(n, s)
                && n.parent().is_some_and(|p| {
                    p.kind() == "module"
                        || p.kind() == "block"
                            && p.parent().is_some_and(|o| {
                                matches!(o.kind(), "function_definition" | "class_definition")
                            })
                })
                && std::iter::successors(n.prev_named_sibling(), |p| p.prev_named_sibling())
                    .all(|p| p.is_extra())
        }
        _ => false,
    }
}

fn is_python_doc_statement(n: Node, s: &str) -> bool {
    let mut cur = n.walk();
    let mut expr = None;
    for ch in n.named_children(&mut cur) {
        if ch.is_extra() {
            continue;
        }
        if expr.is_some() {
            return false;
        }
        expr = Some(ch);
    }
    expr.is_some_and(|c| is_python_doc_expr(c, s))
}

fn is_python_doc_expr(mut n: Node, s: &str) -> bool {
    while n.kind() == "parenthesized_expression" {
        let mut cur = n.walk();
        let mut inner = None;
        for ch in n.named_children(&mut cur) {
            if ch.is_extra() {
                continue;
            }
            if inner.is_some() {
                return false;
            }
            inner = Some(ch);
        }
        let Some(next) = inner else {
            return false;
        };
        n = next;
    }
    match n.kind() {
        "string" => is_python_doc_string(text(n, s)),
        "concatenated_string" => {
            let mut cur = n.walk();
            let mut saw_string = false;
            for ch in n.named_children(&mut cur) {
                if ch.is_extra() {
                    continue;
                }
                if ch.kind() != "string" || !is_python_doc_string(text(ch, s)) {
                    return false;
                }
                saw_string = true;
            }
            saw_string
        }
        _ => false,
    }
}

fn is_python_doc_string(raw: &str) -> bool {
    let Some(quote_pos) = raw.find(['\'', '"']) else {
        return false;
    };
    matches!(&raw[..quote_pos], "" | "r" | "R" | "u" | "U")
}
#[derive(Default)]
pub struct Sigil<'a> {
    pub names: Vec<&'a str>,
    locals: HashMap<&'a str, usize>,
    scope_log: Vec<(&'a str, Option<usize>)>,
    hash_scratch: Vec<(u16, Hash)>,
}
fn literal<'a>(k: &str, t: &'a str) -> Cow<'a, str> {
    if matches!(k, "float" | "float_literal" | "integer" | "integer_literal") {
        if !t.contains('_') && !(t.contains('.') && !t.contains(['e', 'E'])) {
            return Cow::Borrowed(t);
        }
        let v = t.replace('_', "");
        if let Some((int_part, frac_raw)) = v.split_once('.')
            && !v.contains(['e', 'E'])
        {
            let (frac_part, suffix) = if let Some(f) = frac_raw.strip_suffix("f32") {
                (f, "f32")
            } else if let Some(f) = frac_raw.strip_suffix("f64") {
                (f, "f64")
            } else if let Some(f) = frac_raw.strip_suffix('j') {
                (f, "j")
            } else if let Some(f) = frac_raw.strip_suffix('J') {
                (f, "J")
            } else {
                (frac_raw, "")
            };
            let int_norm = if int_part.is_empty() { "0" } else { int_part };
            let frac_trimmed = frac_part.trim_end_matches('0');
            let frac_norm = if frac_trimmed.is_empty() {
                "0"
            } else {
                frac_trimmed
            };
            return Cow::Owned(format!("{int_norm}.{frac_norm}{suffix}"));
        }
        return Cow::Owned(v);
    }
    if matches!(k, "string_start" | "string_end") {
        if !t.contains('\'') {
            return Cow::Borrowed(t);
        }
        return Cow::Owned(t.replace('\'', "\""));
    }
    Cow::Borrowed(t)
}

#[inline]
fn hash_doc_token(docs: &mut Hasher, raw: &str) {
    let trimmed = raw.trim().as_bytes();
    docs.update(&(trimmed.len() as u64).to_le_bytes());
    docs.update(trimmed);
}
const MAX_SIGIL_DEPTH: usize = 128;

fn is_non_local_identifier(n: Node, field: &str) -> bool {
    if field == "attribute" {
        return true;
    }
    let Some(pk) = n.parent().map(|p| p.kind()) else {
        return false;
    };
    match pk {
        // Rust path/callee segments, use-tree names, shorthand struct fields
        "scoped_identifier"
        | "scoped_type_identifier"
        | "scoped_use_list"
        | "use_as_clause"
        | "use_list"
        | "shorthand_field_initializer"
        | "shorthand_field_identifier"
        // Python import module/symbol/alias names
        | "dotted_name"
        | "aliased_import" => true,
        // Rust macro invocation name (`foo!(x)` -> `foo` is macro, `x` may be local)
        "macro_invocation" => field == "macro",
        // Python keyword argument name (`verify(allow=val)` -> `allow` is key, `val` may be local)
        "keyword_argument" => field == "name",
        // Nested item/function/class declaration names
        "function_item"
        | "struct_item"
        | "enum_item"
        | "trait_item"
        | "mod_item"
        | "const_item"
        | "static_item"
        | "type_item"
        | "function_definition"
        | "class_definition" => field == "name",
        _ => false,
    }
}

fn collect_pattern_bindings<'a>(
    node: Node,
    s: &'a str,
    rust: bool,
    rust_match_like: bool,
    out: &mut Vec<&'a str>,
) {
    collect_pattern_bindings_inner(node, s, rust, rust_match_like, 0, out);
}

fn collect_pattern_bindings_inner<'a>(
    node: Node,
    s: &'a str,
    rust: bool,
    rust_match_like: bool,
    depth: usize,
    out: &mut Vec<&'a str>,
) {
    if depth >= MAX_SIGIL_DEPTH {
        return;
    }
    let k = node.kind();
    let push_unique = |name: &'a str, out: &mut Vec<&'a str>| {
        if name != "_" && !out.contains(&name) {
            out.push(name);
        }
    };
    if rust {
        match k {
            "identifier" => {
                let name = text(node, s);
                if !(rust_match_like
                    && name.starts_with(|c: char| c.is_ascii_uppercase())
                    && !node
                        .parent()
                        .is_some_and(|p| matches!(p.kind(), "mut_pattern" | "ref_pattern")))
                {
                    push_unique(name, out);
                }
            }
            "shorthand_field_identifier" => {
                push_unique(text(node, s), out);
            }
            "parameter" => {
                if let Some(pat) = node.child_by_field_name("pattern") {
                    collect_pattern_bindings_inner(pat, s, true, false, depth + 1, out);
                }
            }
            "captured_pattern" => {
                if let Some(name_node) = node.child_by_field_name("name")
                    && name_node.kind() == "identifier"
                {
                    push_unique(text(name_node, s), out);
                }
                if let Some(pat) = node.child_by_field_name("pattern") {
                    collect_pattern_bindings_inner(pat, s, true, rust_match_like, depth + 1, out);
                }
            }
            "field_pattern" => {
                if let Some(pat) = node.child_by_field_name("pattern") {
                    collect_pattern_bindings_inner(pat, s, true, rust_match_like, depth + 1, out);
                } else if let Some(name_node) = node.child_by_field_name("name") {
                    push_unique(text(name_node, s), out);
                } else {
                    let mut cur = node.walk();
                    for ch in node.named_children(&mut cur) {
                        if matches!(ch.kind(), "shorthand_field_identifier" | "identifier") {
                            push_unique(text(ch, s), out);
                        }
                    }
                }
            }
            "tuple_struct_pattern" | "struct_pattern" => {
                let type_node = node.child_by_field_name("type");
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    if Some(ch) == type_node {
                        continue;
                    }
                    collect_pattern_bindings_inner(ch, s, true, rust_match_like, depth + 1, out);
                }
            }
            "match_pattern" => {
                let cond = node.child_by_field_name("condition");
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    if Some(ch) == cond {
                        continue;
                    }
                    collect_pattern_bindings_inner(ch, s, true, true, depth + 1, out);
                }
            }
            "mut_pattern"
            | "ref_pattern"
            | "reference_pattern"
            | "tuple_pattern"
            | "slice_pattern"
            | "or_pattern"
            | "closure_parameters"
            | "parameters"
            | "parenthesized_pattern" => {
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    collect_pattern_bindings_inner(ch, s, true, rust_match_like, depth + 1, out);
                }
            }
            _ => {}
        }
    } else {
        match k {
            "identifier" => {
                push_unique(text(node, s), out);
            }
            "default_parameter" | "typed_default_parameter" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    collect_pattern_bindings_inner(name_node, s, false, false, depth + 1, out);
                }
            }
            "typed_parameter" => {
                let type_node = node.child_by_field_name("type");
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    if Some(ch) == type_node {
                        continue;
                    }
                    collect_pattern_bindings_inner(ch, s, false, false, depth + 1, out);
                }
            }
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "as_pattern_target"
            | "lambda_parameters"
            | "parameters" => {
                let mut cur = node.walk();
                for ch in node.named_children(&mut cur) {
                    collect_pattern_bindings_inner(ch, s, false, false, depth + 1, out);
                }
            }
            _ => {}
        }
    }
}

#[inline]
fn finalize_leaf_hash(kind_id: u16, field: &str, payload: &[u8], depth_cap: bool) -> Hash {
    let cap_bytes: &[u8] = if depth_cap { b"__depth_cap__" } else { b"" };
    let total = 2 + field.len() + 1 + cap_bytes.len() + payload.len();
    if total <= 256 {
        let mut buf = [0u8; 256];
        buf[0..2].copy_from_slice(&kind_id.to_le_bytes());
        let mut pos = 2;
        buf[pos..pos + field.len()].copy_from_slice(field.as_bytes());
        pos += field.len();
        buf[pos] = 0;
        pos += 1;
        if !cap_bytes.is_empty() {
            buf[pos..pos + cap_bytes.len()].copy_from_slice(cap_bytes);
            pos += cap_bytes.len();
        }
        buf[pos..pos + payload.len()].copy_from_slice(payload);
        return blake3::hash(&buf[..total]);
    }
    let mut h = Hasher::new();
    h.update(&kind_id.to_le_bytes())
        .update(field.as_bytes())
        .update(&[0]);
    if depth_cap {
        h.update(b"__depth_cap__");
    }
    h.update(payload);
    h.finalize()
}

#[inline]
fn finalize_local_slot_hash(kind_id: u16, field: &str, mut slot: usize) -> Hash {
    let mut num = [0u8; 20];
    let mut i = num.len();
    loop {
        i -= 1;
        num[i] = b'0' + (slot % 10) as u8;
        slot /= 10;
        if slot == 0 {
            break;
        }
    }
    let digits = &num[i..];
    let mut payload = [0u8; 26];
    payload[..6].copy_from_slice(b"local:");
    payload[6..6 + digits.len()].copy_from_slice(digits);
    finalize_leaf_hash(kind_id, field, &payload[..6 + digits.len()], false)
}

#[inline]
fn finalize_branch_hash(kind_id: u16, field: &str, hashes: &[(u16, Hash)]) -> Hash {
    let total = 2 + field.len() + 1 + hashes.len() * 32;
    if total <= 256 {
        let mut buf = [0u8; 256];
        buf[0..2].copy_from_slice(&kind_id.to_le_bytes());
        let mut pos = 2;
        buf[pos..pos + field.len()].copy_from_slice(field.as_bytes());
        pos += field.len();
        buf[pos] = 0;
        pos += 1;
        for (_, d) in hashes {
            buf[pos..pos + 32].copy_from_slice(d.as_bytes());
            pos += 32;
        }
        return blake3::hash(&buf[..total]);
    }
    let mut h = Hasher::new();
    h.update(&kind_id.to_le_bytes())
        .update(field.as_bytes())
        .update(&[0]);
    for (_, d) in hashes {
        h.update(d.as_bytes());
    }
    h.finalize()
}

impl<'a> Sigil<'a> {
    pub fn reset(&mut self) {
        self.names.clear();
        self.locals.clear();
        self.scope_log.clear();
        self.hash_scratch.clear();
    }
    fn set_local(&mut self, name: &'a str, slot: usize) {
        let old = self.locals.insert(name, slot);
        self.scope_log.push((name, old));
    }
    fn bind(&mut self, name: &'a str) {
        let slot = self.names.len();
        self.names.push(name);
        self.set_local(name, slot);
    }
    #[allow(clippy::too_many_arguments)]
    fn hash(
        &mut self,
        cursor: &mut TreeCursor,
        s: &'a str,
        field: &str,
        body: bool,
        skip: Option<Node>,
        depth: usize,
        rust: bool,
    ) -> Hash {
        let n = cursor.node();
        let k = n.kind();
        if n.child_count() == 0 || depth >= MAX_SIGIL_DEPTH {
            let t = text(n, s);
            if depth >= MAX_SIGIL_DEPTH {
                return finalize_leaf_hash(n.kind_id(), field, t.as_bytes(), true);
            } else if body
                && k == "identifier"
                && !is_non_local_identifier(n, field)
                && let Some(&slot) = self.locals.get(t)
            {
                return finalize_local_slot_hash(n.kind_id(), field, slot);
            } else {
                let lit = literal(k, t);
                return finalize_leaf_hash(n.kind_id(), field, lit.as_bytes(), false);
            }
        }
        let scoped = body
            && ((rust
                && matches!(
                    k,
                    "block"
                        | "closure_expression"
                        | "for_expression"
                        | "if_expression"
                        | "while_expression"
                        | "match_arm"
                ))
                || (!rust
                    && matches!(
                        k,
                        "function_definition"
                            | "lambda"
                            | "list_comprehension"
                            | "dictionary_comprehension"
                            | "set_comprehension"
                            | "generator_expression"
                            | "class_definition"
                    )));
        let scope_mark = self.scope_log.len();
        // (pattern_node, always_new_slot, defer_shadow, rust_match_like)
        let binding = if body {
            match k {
                "let_declaration" if rust => n
                    .child_by_field_name("pattern")
                    .map(|pat| (pat, true, true, false)),
                "let_condition" if rust => n
                    .child_by_field_name("pattern")
                    .map(|pat| (pat, true, true, true)),
                "for_expression" if rust => n
                    .child_by_field_name("pattern")
                    .map(|pat| (pat, true, true, false)),
                "match_arm" if rust => n
                    .child_by_field_name("pattern")
                    .map(|pat| (pat, true, false, true)),
                "closure_expression" if rust => n
                    .child_by_field_name("parameters")
                    .map(|pat| (pat, true, false, false)),
                "assignment" if !rust => n
                    .child_by_field_name("left")
                    .map(|pat| (pat, false, false, false)),
                "named_expression" if !rust => n
                    .child_by_field_name("name")
                    .map(|pat| (pat, false, false, false)),
                "for_statement" | "for_in_clause" if !rust => n
                    .child_by_field_name("left")
                    .map(|pat| (pat, false, false, false)),
                "as_pattern" if !rust => n
                    .child_by_field_name("alias")
                    .map(|pat| (pat, false, false, false)),
                "except_clause" if !rust => n
                    .child_by_field_name("name")
                    .map(|pat| (pat, false, false, false)),
                "lambda" | "function_definition" if !rust => n
                    .child_by_field_name("parameters")
                    .map(|pat| (pat, true, false, false)),
                _ => None,
            }
        } else {
            None
        };
        let hash_base = self.hash_scratch.len();
        let mut deferred_slots: Vec<(&'a str, usize)> = Vec::new();
        if cursor.goto_first_child() {
            loop {
                let c = cursor.node();
                if !(Some(c) == skip
                    || c.is_extra()
                    || doc(c, s)
                    || (!c.is_named()
                        && k != "token_tree"
                        && matches!(c.kind(), "," | "{" | "}" | "(" | ")" | "[" | "]")))
                {
                    let f = cursor.field_name().unwrap_or("");
                    let d = if let Some((pat_node, always_new_slot, defer_shadow, rust_match_like)) =
                        binding
                        && c == pat_node
                    {
                        let mut bound_names = Vec::new();
                        collect_pattern_bindings(
                            pat_node,
                            s,
                            rust,
                            rust_match_like,
                            &mut bound_names,
                        );
                        let mut saved_old = Vec::new();
                        for name in bound_names {
                            let old = self.locals.get(name).copied();
                            if always_new_slot || old.is_none() {
                                self.bind(name);
                            }
                            if defer_shadow {
                                let new_slot = self.locals.get(name).copied();
                                saved_old.push((name, old, new_slot));
                            }
                        }
                        let d = self.hash(cursor, s, f, body, None, depth + 1, rust);
                        // A shadowing initializer/iterable still sees the previous binding.
                        if defer_shadow {
                            for (name, old, new_slot) in saved_old {
                                if let Some(slot) = new_slot {
                                    deferred_slots.push((name, slot));
                                }
                                match old {
                                    Some(slot) => {
                                        self.locals.insert(name, slot);
                                    }
                                    None => {
                                        self.locals.remove(name);
                                    }
                                }
                            }
                        }
                        d
                    } else {
                        self.hash(cursor, s, f, body, None, depth + 1, rust)
                    };
                    self.hash_scratch.push((c.kind_id(), d));
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }
        for (name, slot) in deferred_slots {
            self.locals.insert(name, slot);
        }
        if k == "trait_bounds" {
            self.hash_scratch[hash_base..].sort_by_key(|(id, d)| (*id, *d.as_bytes()));
        }
        let out = finalize_branch_hash(n.kind_id(), field, &self.hash_scratch[hash_base..]);
        self.hash_scratch.truncate(hash_base);
        if scoped {
            for (name, old) in self.scope_log.drain(scope_mark..).rev() {
                match old {
                    Some(slot) => {
                        self.locals.insert(name, slot);
                    }
                    None => {
                        self.locals.remove(name);
                    }
                }
            }
        }
        out
    }
    pub fn compute(
        &mut self,
        id: &str,
        n: Node,
        body: Option<Node>,
        attrs: &[Node],
        s: &'a str,
        rust: bool,
    ) -> [String; 3] {
        let mut sig = Hasher::new();
        sig.update(id.as_bytes());
        let mut docs = Hasher::new();
        let mut extra = vec![];
        for &a in attrs {
            if doc(a, s) {
                hash_doc_token(&mut docs, text(a, s));
            } else {
                let mut acur = a.walk();
                extra.push(self.hash(&mut acur, s, "", false, None, 0, rust));
            }
        }
        if n.kind().ends_with("_item") {
            extra.sort_by_key(|h| *h.as_bytes())
        }
        for d in extra {
            sig.update(d.as_bytes());
        }
        if body != Some(n) {
            let mut ncur = n.walk();
            sig.update(self.hash(&mut ncur, s, "", false, body, 0, rust).as_bytes());
        }
        let mut implementation = Hasher::new();
        if let Some(b) = body {
            let mut cursor = b.walk();
            for c in b.children(&mut cursor) {
                if doc(c, s)
                    && (c.kind() == "expression_statement"
                        || c.kind() == "inner_attribute_item"
                        || text(c, s).starts_with("//!")
                        || text(c, s).starts_with("/*!")
                        || text(c, s).starts_with("#!"))
                {
                    hash_doc_token(&mut docs, text(c, s));
                }
            }
            cursor.reset(b);
            implementation.update(
                self.hash(&mut cursor, s, "", true, None, 0, rust)
                    .as_bytes(),
            );
        }
        [sig, implementation, docs].map(|h| h.finalize().to_hex().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_bb_r17_0001_doc_framing_empty_block_python_scope_and_literals() {
        // 1. Unframed Rust doc comment collision (`/// a/// b` vs `/// a\n/// b`)
        //    and empty `/**/` misclassified as doc comment.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "/// a/// b\npub fn f1() -> u32 { 1 }\n\
             /// a\n/// b\npub fn f2() -> u32 { 1 }\n\
             /**/\npub fn f3() -> u32 { 1 }\n\
             pub fn f4() -> u32 { 1 }\n",
        )
        .unwrap();
        // 2. Python nested-scope local assignment must not leak into outer global reference.
        fs::write(
            dir.path().join("src/mod.py"),
            "def outer1(g):\n    def inner():\n        x = 1\n    return x\n\n\
             def outer2(g):\n    def inner():\n        y = 1\n    return y\n\n\
             def lit_single():\n    return 'a'\n\n\
             def lit_triple():\n    return '''a'''\n\n\
             def lit_zero():\n    return 0.0\n",
        )
        .unwrap();

        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({})).unwrap();

        let f1 = engine
            .run("read", &json!({"symbol_id": "src/lib.rs:f1"}))
            .unwrap();
        let f2 = engine
            .run("read", &json!({"symbol_id": "src/lib.rs:f2"}))
            .unwrap();
        assert!(f1["doc_hash"].is_string() && f2["doc_hash"].is_string());
        assert_ne!(
            f1["doc_hash"], f2["doc_hash"],
            "distinct doc comment splits must not collide"
        );

        let f3 = engine
            .run("read", &json!({"symbol_id": "src/lib.rs:f3"}))
            .unwrap();
        let f4 = engine
            .run("read", &json!({"symbol_id": "src/lib.rs:f4"}))
            .unwrap();
        assert!(f3["doc_hash"].is_string() && f4["doc_hash"].is_string());
        assert_eq!(
            f3["doc_hash"], f4["doc_hash"],
            "empty block comment /**/ must not be classified as a doc comment"
        );

        let o1 = engine
            .run("read", &json!({"symbol_id": "src/mod.py:outer1"}))
            .unwrap();
        let o2 = engine
            .run("read", &json!({"symbol_id": "src/mod.py:outer2"}))
            .unwrap();
        assert!(o1["body_hash"].is_string() && o2["body_hash"].is_string());
        assert_ne!(
            o1["body_hash"], o2["body_hash"],
            "Python nested-scope locals must not leak into outer globals"
        );

        // 3. Literal normalization preserves triple-quoted delimiters and non-empty 0.0.
        assert_eq!(literal("string_start", "'''"), "\"\"\"");
        assert_eq!(literal("string_start", "'"), "\"");
        assert_ne!(
            literal("string_start", "'''"),
            literal("string_start", "\""),
            "triple-quoted string delimiter must remain distinct from single-quoted"
        );
        assert_eq!(literal("float", "0.0"), "0.0");
        assert_eq!(literal("float", ".0"), "0.0");
        assert_eq!(literal("float", "1_000.50"), "1000.5");
    }

    #[test]
    fn whet_r32_python_doc_requires_plain_string_not_expr_or_fstring() {
        // Kills foil-leyline-ba8733d9 (`c.kind() == "string" && !text(c, s).starts_with(...)` -> `||`).
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();

        let mut first_stmt = |src: &str| {
            let tree = parser.parse(src, None).unwrap();
            let root = tree.root_node();
            let func = root.named_child(0).unwrap();
            let block = func.child_by_field_name("body").unwrap();
            let stmt = block.named_child(0).unwrap();
            assert_eq!(stmt.kind(), "expression_statement");
            doc(stmt, src)
        };

        assert!(
            !first_stmt("def g():\n    x = 1\n    return x\n"),
            "non-string assignment expression_statement must not be classified as a Python docstring"
        );
        assert!(
            !first_stmt("def h():\n    f\"interp\"\n    return 1\n"),
            "f-string expression_statement must not be classified as a Python docstring"
        );
        assert!(
            first_stmt("def k():\n    \"real doc\"\n    return 1\n"),
            "plain string expression_statement must be classified as a Python docstring"
        );
    }

    #[test]
    fn regression_bb_r23_0013_python_raw_fstring_bytes_imports_and_pattern_bindings() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();

        // 1. Executable Python raw f-strings (rf/fr/RF/FR) and bytes literals (rb/br/RB/BR/b/B)
        //    must NEVER be classified as docstrings and MUST change body_hash + invalidate impl claims.
        fs::write(
            dir.path().join("src/auth.py"),
            "def verify(token):\n    return token == \"ok\"\n",
        )
        .unwrap();
        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({})).unwrap();
        let base = engine
            .run("read", &json!({"symbol_id": "src/auth.py:verify"}))
            .unwrap();
        let base_sig = base["signature_hash"].as_str().unwrap().to_string();
        let base_body = base["body_hash"].as_str().unwrap().to_string();

        engine
            .run(
                "claim-check",
                &json!({
                    "task_id": "t1",
                    "action": "anchor",
                    "claims": [{
                        "claim_id": "c-impl",
                        "symbol_id": "src/auth.py:verify",
                        "tier": "impl",
                        "expected_sig_hash": base_sig,
                        "expected_body_hash": base_body,
                        "status": "TRUE"
                    }]
                }),
            )
            .unwrap();

        for prefix in [
            "rf", "fr", "RF", "FR", "rb", "br", "RB", "BR", "b", "B", "f", "F",
        ] {
            let injected = format!(
                "def verify(token):\n    {prefix}\"payload\"\n    return token == \"ok\"\n"
            );
            fs::write(dir.path().join("src/auth.py"), injected).unwrap();
            engine.run("index", &json!({})).unwrap();
            let after = engine
                .run("read", &json!({"symbol_id": "src/auth.py:verify"}))
                .unwrap();
            assert_ne!(
                after["body_hash"].as_str().unwrap(),
                base_body,
                "prefix {prefix} must not be excluded as a docstring"
            );
            let verify = engine
                .run(
                    "claim-check",
                    &json!({
                        "task_id": "t1",
                        "action": "verify",
                        "claims": [{"claim_id": "c-impl"}]
                    }),
                )
                .unwrap();
            assert_eq!(
                verify["status"], "stale_detected",
                "impl claim must be invalidated when {prefix}-string is injected"
            );
        }

        // Plain and raw strings remain valid docstrings (body_hash unchanged).
        for prefix in ["", "r", "R", "u", "U"] {
            let with_doc = format!(
                "def verify(token):\n    {prefix}\"harmless doc\"\n    return token == \"ok\"\n"
            );
            fs::write(dir.path().join("src/auth.py"), with_doc).unwrap();
            engine.run("index", &json!({})).unwrap();
            let after = engine
                .run("read", &json!({"symbol_id": "src/auth.py:verify"}))
                .unwrap();
            assert_eq!(
                after["body_hash"].as_str().unwrap(),
                base_body,
                "prefix {prefix} should remain a valid Python docstring"
            );
        }

        // 2. Python local-shadowed imports must NOT collide (`from m import x` vs `from m import y`).
        fs::write(
            dir.path().join("src/imports.py"),
            "def f1():\n    x = 1\n    from m import x\n    return x\n\n\
             def f2():\n    y = 1\n    from m import y\n    return y\n\n\
             def g1():\n    x = 1\n    import pkg as x\n    return x\n\n\
             def g2():\n    y = 1\n    import pkg as y\n    return y\n",
        )
        .unwrap();
        engine.run("index", &json!({})).unwrap();
        let f1 = engine
            .run("read", &json!({"symbol_id": "src/imports.py:f1"}))
            .unwrap();
        let f2 = engine
            .run("read", &json!({"symbol_id": "src/imports.py:f2"}))
            .unwrap();
        assert_ne!(
            f1["body_hash"], f2["body_hash"],
            "Python dotted_name import must not be alpha-renamed to local slot"
        );
        let g1 = engine
            .run("read", &json!({"symbol_id": "src/imports.py:g1"}))
            .unwrap();
        let g2 = engine
            .run("read", &json!({"symbol_id": "src/imports.py:g2"}))
            .unwrap();
        assert_ne!(
            g1["body_hash"], g2["body_hash"],
            "Python aliased_import must not be alpha-renamed to local slot"
        );

        // 3. Pattern bindings in Rust and Python must populate identifier_scope_register.
        fs::write(
            dir.path().join("src/pats.rs"),
            "pub fn rust_pats(xs: &[Option<i32>]) -> i32 {\n\
                 let (pa, pb) = (1, 2);\n\
                 let mut acc = pa + pb;\n\
                 for item in xs {\n\
                     if let Some(iv) = item {\n\
                         acc += *iv;\n\
                     }\n\
                     match item {\n\
                         Some(mv) => acc += *mv,\n\
                         None => {}\n\
                     }\n\
                 }\n\
                 let cl = |cx: i32, (cy, _): (i32, i32)| cx + cy;\n\
                 acc + cl(1, (2, 3))\n\
             }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/pats.py"),
            concat!(
                "def py_pats(xs, ctx):\n",
                "    a, b = 1, 2\n",
                "    for lp in xs:\n",
                "        a += lp\n",
                "    with ctx() as wf:\n",
                "        a += wf\n",
                "    try:\n",
                "        a += 1\n",
                "    except Exception as ex:\n",
                "        a += len(str(ex))\n",
                "    fn = lambda lx, ly=1: lx + ly\n",
                "    return a + b + fn(1)\n",
            ),
        )
        .unwrap();
        engine.run("index", &json!({})).unwrap();

        let conn = rusqlite::Connection::open(&db).unwrap();
        let has_ident = |sym: &str, ident: &str| -> bool {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM identifier_scope_register WHERE symbol_id=? AND ident_name=?)",
                rusqlite::params![sym, ident],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
                != 0
        };
        for ident in ["pa", "pb", "acc", "item", "iv", "mv", "cl", "cx", "cy"] {
            assert!(
                has_ident("src/pats.rs:rust_pats", ident),
                "Rust pattern binding `{ident}` must be recorded in identifier_scope_register"
            );
        }
        assert!(
            !has_ident("src/pats.rs:rust_pats", "None"),
            "Rust unit variant `None` in match arm must not be bound as a local"
        );
        for ident in ["a", "b", "lp", "wf", "ex", "fn", "lx", "ly"] {
            assert!(
                has_ident("src/pats.py:py_pats", ident),
                "Python pattern binding `{ident}` must be recorded in identifier_scope_register"
            );
        }
    }

    #[test]
    fn whet_r34_python_module_docstring_vs_if_block_string() {
        // Kills foil-leyline-181f47cb (`p.kind() == "module"` -> `p.kind() != "module"`).
        let src = "\"\"\"module doc\"\"\"\ndef f():\n    if True:\n        \"not a doc\"\n        return 1\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let root = tree.root_node();

        let mod_stmt = root.named_child(0).unwrap();
        assert_eq!(mod_stmt.kind(), "expression_statement");
        assert!(
            doc(mod_stmt, src),
            "module-level leading string expression must be recognized as docstring"
        );

        let fn_node = root.named_child(1).unwrap();
        let fn_body = fn_node.child_by_field_name("body").unwrap();
        let if_node = fn_body.named_child(0).unwrap();
        let if_body = if_node.child_by_field_name("consequence").unwrap();
        let if_stmt = if_body.named_child(0).unwrap();
        assert_eq!(if_stmt.kind(), "expression_statement");
        assert!(
            !doc(if_stmt, src),
            "string expression inside if-block must not be classified as docstring"
        );
    }

    #[test]
    fn regression_bb_r25_0014_rust_whitespace_doc_attrs_and_python_concat_docstrings() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        let rs_file = dir.path().join("src/a.rs");
        let py_file = dir.path().join("src/a.py");

        // 1. Rust outer #[doc\t= "..."], #[\n doc = "..."], and inner #![doc\n= "..."] attributes
        //    must update doc_hash and leave signature_hash / body_hash invariant.
        fs::write(
            &rs_file,
            "#[doc\t= \"secret doc A\"]\n\
             #[\n doc = \"outer line A\"]\n\
             pub fn check() -> bool {\n\
                 #![doc\n= \"inner doc A\"]\n\
                 true\n\
             }\n",
        )
        .unwrap();
        fs::write(
            &py_file,
            concat!(
                "def py_check(x):\n",
                "    \"part 1A\" \"part 2A\"\n",
                "    return x + 1\n",
                "\n",
                "def py_paren(x):\n",
                "    (\"paren 1A\"\n",
                "     \"paren 2A\")\n",
                "    return x + 1\n",
                "\n",
                "def py_fstring_concat(x):\n",
                "    \"part 1\" f\"{x}\"\n",
                "    return x + 1\n",
            ),
        )
        .unwrap();

        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();
        engine.run("index", &json!({})).unwrap();

        let rs_a = engine
            .run("read", &json!({"symbol_id": "src/a.rs:check"}))
            .unwrap();
        let py_a = engine
            .run("read", &json!({"symbol_id": "src/a.py:py_check"}))
            .unwrap();
        let py_pa = engine
            .run("read", &json!({"symbol_id": "src/a.py:py_paren"}))
            .unwrap();
        let py_fa = engine
            .run("read", &json!({"symbol_id": "src/a.py:py_fstring_concat"}))
            .unwrap();

        // Rewrite docs only (same code/signatures).
        fs::write(
            &rs_file,
            "#[doc\t= \"secret doc B\"]\n\
             #[\n doc = \"outer line B\"]\n\
             pub fn check() -> bool {\n\
                 #![doc\n= \"inner doc B\"]\n\
                 true\n\
             }\n",
        )
        .unwrap();
        fs::write(
            &py_file,
            concat!(
                "def py_check(x):\n",
                "    \"part 1B\" \"part 2B\"\n",
                "    return x + 1\n",
                "\n",
                "def py_paren(x):\n",
                "    (\"paren 1B\"\n",
                "     \"paren 2B\")\n",
                "    return x + 1\n",
                "\n",
                "def py_fstring_concat(x):\n",
                "    \"part 1\" f\"{x + 0}\"\n",
                "    return x + 1\n",
            ),
        )
        .unwrap();
        engine.run("index", &json!({})).unwrap();

        let rs_b = engine
            .run("read", &json!({"symbol_id": "src/a.rs:check"}))
            .unwrap();
        assert_eq!(
            rs_a["signature_hash"], rs_b["signature_hash"],
            "tab/newline-spaced #[doc] edit must keep signature_hash invariant"
        );
        assert_eq!(
            rs_a["body_hash"], rs_b["body_hash"],
            "newline-spaced #![doc] edit must keep body_hash invariant"
        );
        assert_ne!(
            rs_a["doc_hash"], rs_b["doc_hash"],
            "tab/newline-spaced #[doc]/#![doc] edit must update doc_hash"
        );

        let py_b = engine
            .run("read", &json!({"symbol_id": "src/a.py:py_check"}))
            .unwrap();
        assert_eq!(
            py_a["body_hash"], py_b["body_hash"],
            "Python concatenated docstring edit must keep body_hash invariant"
        );
        assert_ne!(
            py_a["doc_hash"], py_b["doc_hash"],
            "Python concatenated docstring edit must update doc_hash"
        );

        let py_pb = engine
            .run("read", &json!({"symbol_id": "src/a.py:py_paren"}))
            .unwrap();
        assert_eq!(
            py_pa["body_hash"], py_pb["body_hash"],
            "Python parenthesized concatenated docstring edit must keep body_hash invariant"
        );
        assert_ne!(
            py_pa["doc_hash"], py_pb["doc_hash"],
            "Python parenthesized concatenated docstring edit must update doc_hash"
        );

        // Executable concatenated f-string must NOT be treated as a docstring.
        let py_fb = engine
            .run("read", &json!({"symbol_id": "src/a.py:py_fstring_concat"}))
            .unwrap();
        assert_ne!(
            py_fa["body_hash"], py_fb["body_hash"],
            "Python concatenated f-string is executable and must mutate body_hash"
        );
    }
}
