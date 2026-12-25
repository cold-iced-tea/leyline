use super::*;
use crate::sigil::*;
use tree_sitter::{Node, Parser, TreeCursor};

pub struct ExtractedNode {
    pub id: String,
    pub kind: &'static str,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub preview: String,
    pub sig_hash: String,
    pub body_hash: String,
    pub doc_hash: String,
    pub dirty: bool,
    pub callable_test: bool,
    pub start_byte: usize,
    pub end_byte: usize,
    pub body_text: Option<String>,
    pub scope_names: Vec<String>,
}

pub struct ExtractedRef {
    pub src: String,
    pub target: String,
    pub kind: &'static str,
    pub line: usize,
}

pub struct ExtractedFile {
    pub has_error: bool,
    pub nodes: Vec<ExtractedNode>,
    pub refs: Vec<ExtractedRef>,
}

struct Extract<'a> {
    path: &'a str,
    s: &'a str,
    seen: HashSet<String>,
    rust: bool,
    sigil: Sigil<'a>,
    nodes: Vec<ExtractedNode>,
    refs: Vec<ExtractedRef>,
    depth_exceeded: bool,
    has_unnamed_error: bool,
}
pub struct Parsers {
    rust: Option<Parser>,
    python: Option<Parser>,
}

impl Parsers {
    pub fn new() -> Self {
        Self {
            rust: None,
            python: None,
        }
    }

    fn get(&mut self, rust: bool) -> Result<&mut Parser> {
        let slot = if rust {
            &mut self.rust
        } else {
            &mut self.python
        };
        if slot.is_none() {
            let mut p = Parser::new();
            p.set_language(&if rust {
                tree_sitter_rust::LANGUAGE.into()
            } else {
                tree_sitter_python::LANGUAGE.into()
            })?;
            *slot = Some(p);
        }
        Ok(slot.as_mut().expect("parser initialized"))
    }
}

const MAX_VISIT_DEPTH: usize = 128;

pub fn extract_file(
    parsers: &mut Parsers,
    path: &str,
    s: &str,
    rust: bool,
) -> Result<ExtractedFile> {
    let parser = parsers.get(rust)?;
    let tree = parser.parse(s, None).context("parse cancelled")?;
    let root = tree.root_node();
    let has_error = root.has_error();
    let mut ex = Extract {
        path,
        s,
        seen: HashSet::new(),
        rust,
        sigil: Sigil::default(),
        nodes: Vec::new(),
        refs: Vec::new(),
        depth_exceeded: false,
        has_unnamed_error: false,
    };
    let mut root_cursor = root.walk();
    ex.visit(&mut root_cursor, path, "", false, 0);
    if ex.depth_exceeded {
        for node in &mut ex.nodes {
            node.dirty = true;
        }
    }
    Ok(ExtractedFile {
        has_error: has_error || ex.depth_exceeded || ex.has_unnamed_error,
        nodes: ex.nodes,
        refs: ex.refs,
    })
}

pub fn apply_extracted(
    db: &Connection,
    path: &str,
    extracted: &ExtractedFile,
    has_existing: bool,
) -> Result<()> {
    if extracted.has_error {
        if has_existing {
            // Purge all stale derived tables for the syntax-errored file (BB-R15-0001).
            db.prepare_cached(
                "DELETE FROM refs WHERE src IN (SELECT id FROM nodes WHERE file_path=?)",
            )?
            .execute([path])?;
            db.prepare_cached(
                "DELETE FROM node_bodies WHERE node_id IN (SELECT id FROM nodes WHERE file_path=?)",
            )?
            .execute([path])?;
            db.prepare_cached(
                "DELETE FROM identifier_scope_register WHERE symbol_id IN (SELECT id FROM nodes WHERE file_path=?)",
            )?
            .execute([path])?;
            db.prepare_cached("DELETE FROM edges WHERE src_file=?")?
                .execute([path])?;

            let recovered_any_symbol = extracted.nodes.iter().any(|n| n.kind != "file");
            if recovered_any_symbol {
                let extracted_ids: HashSet<&str> =
                    extracted.nodes.iter().map(|n| n.id.as_str()).collect();
                let existing_ids: Vec<String> = db
                    .prepare_cached("SELECT id FROM nodes WHERE file_path=?")?
                    .query_map([path], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut del_node = db.prepare_cached("DELETE FROM nodes WHERE id=?")?;
                for id in existing_ids {
                    if !extracted_ids.contains(id.as_str()) {
                        del_node.execute([&id])?;
                    }
                }
            }
            db.prepare_cached("UPDATE nodes SET quarantined=1 WHERE file_path=?")?
                .execute([path])?;
        }
        // Refresh recovered nodes cleanly (delete + insert keeps nodes_fts in sync
        // and updates spans, signatures, hashes, and byte offsets with quarantined=1).
        let mut del_node = db.prepare_cached("DELETE FROM nodes WHERE id=?")?;
        let mut ins_node =
            db.prepare_cached("INSERT OR IGNORE INTO nodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(extracted.nodes.len());
        for node in &extracted.nodes {
            if !seen_ids.insert(node.id.as_str()) {
                continue;
            }
            if has_existing {
                del_node.execute([&node.id])?;
            }
            ins_node.execute(params![
                node.id,
                node.kind,
                node.name,
                path,
                i64::try_from(node.start_line)?,
                i64::try_from(node.end_line)?,
                node.preview,
                node.sig_hash,
                node.body_hash,
                node.doc_hash,
                true,
                node.callable_test,
                i64::try_from(node.start_byte)?,
                i64::try_from(node.end_byte)?
            ])?;
        }
        return Ok(());
    }

    if has_existing {
        db.prepare_cached("DELETE FROM nodes WHERE file_path=?")?
            .execute([path])?;
    }

    let mut ins_node =
        db.prepare_cached("INSERT OR IGNORE INTO nodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let mut ins_node_batch = db.prepare_cached(
        "INSERT OR IGNORE INTO nodes VALUES\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?),\
         (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )?;
    let mut ins_body = db.prepare_cached(
        "INSERT INTO node_bodies(node_id,body) VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET body=excluded.body",
    )?;
    let mut ins_body_batch = db.prepare_cached(
        "INSERT INTO node_bodies(node_id,body) VALUES(?,?),(?,?),(?,?),(?,?),(?,?),(?,?),(?,?),(?,?) ON CONFLICT(node_id) DO UPDATE SET body=excluded.body",
    )?;
    let mut ins_scope = db.prepare_cached("INSERT INTO identifier_scope_register VALUES(?,?,?)")?;
    let mut ins_scope_batch = db.prepare_cached(
        "INSERT INTO identifier_scope_register VALUES(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?),(?,?,?)",
    )?;
    let mut ins_ref = db.prepare_cached("INSERT INTO refs VALUES(?,?,?,?)")?;
    let mut ins_ref_batch = db.prepare_cached(
        "INSERT INTO refs VALUES(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?),(?,?,?,?)",
    )?;

    let nodes = &extracted.nodes;
    let mut ni = 0usize;
    while ni + 8 <= nodes.len() {
        let (n0, n1, n2, n3, n4, n5, n6, n7) = (
            &nodes[ni],
            &nodes[ni + 1],
            &nodes[ni + 2],
            &nodes[ni + 3],
            &nodes[ni + 4],
            &nodes[ni + 5],
            &nodes[ni + 6],
            &nodes[ni + 7],
        );
        ins_node_batch.execute(params![
            n0.id,
            n0.kind,
            n0.name,
            path,
            i64::try_from(n0.start_line)?,
            i64::try_from(n0.end_line)?,
            n0.preview,
            n0.sig_hash,
            n0.body_hash,
            n0.doc_hash,
            n0.dirty,
            n0.callable_test,
            i64::try_from(n0.start_byte)?,
            i64::try_from(n0.end_byte)?,
            n1.id,
            n1.kind,
            n1.name,
            path,
            i64::try_from(n1.start_line)?,
            i64::try_from(n1.end_line)?,
            n1.preview,
            n1.sig_hash,
            n1.body_hash,
            n1.doc_hash,
            n1.dirty,
            n1.callable_test,
            i64::try_from(n1.start_byte)?,
            i64::try_from(n1.end_byte)?,
            n2.id,
            n2.kind,
            n2.name,
            path,
            i64::try_from(n2.start_line)?,
            i64::try_from(n2.end_line)?,
            n2.preview,
            n2.sig_hash,
            n2.body_hash,
            n2.doc_hash,
            n2.dirty,
            n2.callable_test,
            i64::try_from(n2.start_byte)?,
            i64::try_from(n2.end_byte)?,
            n3.id,
            n3.kind,
            n3.name,
            path,
            i64::try_from(n3.start_line)?,
            i64::try_from(n3.end_line)?,
            n3.preview,
            n3.sig_hash,
            n3.body_hash,
            n3.doc_hash,
            n3.dirty,
            n3.callable_test,
            i64::try_from(n3.start_byte)?,
            i64::try_from(n3.end_byte)?,
            n4.id,
            n4.kind,
            n4.name,
            path,
            i64::try_from(n4.start_line)?,
            i64::try_from(n4.end_line)?,
            n4.preview,
            n4.sig_hash,
            n4.body_hash,
            n4.doc_hash,
            n4.dirty,
            n4.callable_test,
            i64::try_from(n4.start_byte)?,
            i64::try_from(n4.end_byte)?,
            n5.id,
            n5.kind,
            n5.name,
            path,
            i64::try_from(n5.start_line)?,
            i64::try_from(n5.end_line)?,
            n5.preview,
            n5.sig_hash,
            n5.body_hash,
            n5.doc_hash,
            n5.dirty,
            n5.callable_test,
            i64::try_from(n5.start_byte)?,
            i64::try_from(n5.end_byte)?,
            n6.id,
            n6.kind,
            n6.name,
            path,
            i64::try_from(n6.start_line)?,
            i64::try_from(n6.end_line)?,
            n6.preview,
            n6.sig_hash,
            n6.body_hash,
            n6.doc_hash,
            n6.dirty,
            n6.callable_test,
            i64::try_from(n6.start_byte)?,
            i64::try_from(n6.end_byte)?,
            n7.id,
            n7.kind,
            n7.name,
            path,
            i64::try_from(n7.start_line)?,
            i64::try_from(n7.end_line)?,
            n7.preview,
            n7.sig_hash,
            n7.body_hash,
            n7.doc_hash,
            n7.dirty,
            n7.callable_test,
            i64::try_from(n7.start_byte)?,
            i64::try_from(n7.end_byte)?,
        ])?;
        ni += 8;
    }
    for node in &nodes[ni..] {
        ins_node.execute(params![
            node.id,
            node.kind,
            node.name,
            path,
            i64::try_from(node.start_line)?,
            i64::try_from(node.end_line)?,
            node.preview,
            node.sig_hash,
            node.body_hash,
            node.doc_hash,
            node.dirty,
            node.callable_test,
            i64::try_from(node.start_byte)?,
            i64::try_from(node.end_byte)?
        ])?;
    }

    let mut body_buf: Vec<(&str, &str)> = Vec::with_capacity(8);
    let mut slot_bufs: Vec<String> = Vec::new();
    for node in nodes {
        if let Some(body_text) = &node.body_text {
            body_buf.push((node.id.as_str(), body_text.as_str()));
            if body_buf.len() == 8 {
                ins_body_batch.execute(params![
                    body_buf[0].0,
                    body_buf[0].1,
                    body_buf[1].0,
                    body_buf[1].1,
                    body_buf[2].0,
                    body_buf[2].1,
                    body_buf[3].0,
                    body_buf[3].1,
                    body_buf[4].0,
                    body_buf[4].1,
                    body_buf[5].0,
                    body_buf[5].1,
                    body_buf[6].0,
                    body_buf[6].1,
                    body_buf[7].0,
                    body_buf[7].1,
                ])?;
                body_buf.clear();
            }
        }
        let n_scopes = node.scope_names.len();
        if n_scopes > slot_bufs.len() {
            for i in slot_bufs.len()..n_scopes {
                slot_bufs.push(format!("var_{i}"));
            }
        }
        let mut idx = 0usize;
        while idx + 16 <= n_scopes {
            ins_scope_batch.execute(params![
                node.id,
                slot_bufs[idx],
                node.scope_names[idx],
                node.id,
                slot_bufs[idx + 1],
                node.scope_names[idx + 1],
                node.id,
                slot_bufs[idx + 2],
                node.scope_names[idx + 2],
                node.id,
                slot_bufs[idx + 3],
                node.scope_names[idx + 3],
                node.id,
                slot_bufs[idx + 4],
                node.scope_names[idx + 4],
                node.id,
                slot_bufs[idx + 5],
                node.scope_names[idx + 5],
                node.id,
                slot_bufs[idx + 6],
                node.scope_names[idx + 6],
                node.id,
                slot_bufs[idx + 7],
                node.scope_names[idx + 7],
                node.id,
                slot_bufs[idx + 8],
                node.scope_names[idx + 8],
                node.id,
                slot_bufs[idx + 9],
                node.scope_names[idx + 9],
                node.id,
                slot_bufs[idx + 10],
                node.scope_names[idx + 10],
                node.id,
                slot_bufs[idx + 11],
                node.scope_names[idx + 11],
                node.id,
                slot_bufs[idx + 12],
                node.scope_names[idx + 12],
                node.id,
                slot_bufs[idx + 13],
                node.scope_names[idx + 13],
                node.id,
                slot_bufs[idx + 14],
                node.scope_names[idx + 14],
                node.id,
                slot_bufs[idx + 15],
                node.scope_names[idx + 15],
            ])?;
            idx += 16;
        }
        while idx < n_scopes {
            ins_scope.execute(params![node.id, slot_bufs[idx], node.scope_names[idx]])?;
            idx += 1;
        }
    }
    for (nid, body_text) in body_buf {
        ins_body.execute(params![nid, body_text])?;
    }
    let refs = &extracted.refs;
    let mut r_idx = 0usize;
    while r_idx + 16 <= refs.len() {
        let r = &refs[r_idx..r_idx + 16];
        ins_ref_batch.execute(params![
            r[0].src,
            r[0].target,
            r[0].kind,
            i64::try_from(r[0].line)?,
            r[1].src,
            r[1].target,
            r[1].kind,
            i64::try_from(r[1].line)?,
            r[2].src,
            r[2].target,
            r[2].kind,
            i64::try_from(r[2].line)?,
            r[3].src,
            r[3].target,
            r[3].kind,
            i64::try_from(r[3].line)?,
            r[4].src,
            r[4].target,
            r[4].kind,
            i64::try_from(r[4].line)?,
            r[5].src,
            r[5].target,
            r[5].kind,
            i64::try_from(r[5].line)?,
            r[6].src,
            r[6].target,
            r[6].kind,
            i64::try_from(r[6].line)?,
            r[7].src,
            r[7].target,
            r[7].kind,
            i64::try_from(r[7].line)?,
            r[8].src,
            r[8].target,
            r[8].kind,
            i64::try_from(r[8].line)?,
            r[9].src,
            r[9].target,
            r[9].kind,
            i64::try_from(r[9].line)?,
            r[10].src,
            r[10].target,
            r[10].kind,
            i64::try_from(r[10].line)?,
            r[11].src,
            r[11].target,
            r[11].kind,
            i64::try_from(r[11].line)?,
            r[12].src,
            r[12].target,
            r[12].kind,
            i64::try_from(r[12].line)?,
            r[13].src,
            r[13].target,
            r[13].kind,
            i64::try_from(r[13].line)?,
            r[14].src,
            r[14].target,
            r[14].kind,
            i64::try_from(r[14].line)?,
            r[15].src,
            r[15].target,
            r[15].kind,
            i64::try_from(r[15].line)?,
        ])?;
        r_idx += 16;
    }
    for r in &refs[r_idx..] {
        ins_ref.execute(params![r.src, r.target, r.kind, i64::try_from(r.line)?])?;
    }
    Ok(())
}

impl Extract<'_> {
    fn reference(&mut self, src: &str, target: &str, kind: &'static str, n: Node) {
        self.refs.push(ExtractedRef {
            src: src.to_owned(),
            target: target.to_owned(),
            kind,
            line: n.start_position().row + 1,
        });
    }
    fn visit(
        &mut self,
        cursor: &mut TreeCursor,
        parent: &str,
        prefix: &str,
        test: bool,
        depth: usize,
    ) {
        if depth >= MAX_VISIT_DEPTH {
            self.depth_exceeded = true;
            return;
        }
        let n = cursor.node();
        let s = self.s;
        let read = |c: Node| text(c, s);
        let field = |key: &str| n.child_by_field_name(key).map(read).unwrap_or("");
        let k = n.kind();
        let mut kind = match k {
            "source_file" | "module" => "file",
            "mod_item" => "module",
            "class_definition" => "class",
            "struct_item" | "union_item" => "struct",
            "trait_item" => "trait",
            "enum_item" | "type_item" | "type_alias_statement" => "type",
            "function_item" | "function_signature_item" | "function_definition" => {
                if !prefix.is_empty() && n.ancestors_are_methods() {
                    "method"
                } else {
                    "function"
                }
            }
            _ => "",
        };
        let mut owner = std::borrow::Cow::Borrowed(parent);
        let mut scope = std::borrow::Cow::Borrowed(prefix);
        let mut tests = test;
        if self.rust {
            let mut icur = n.walk();
            for ch in n.children(&mut icur) {
                if ch.kind() == "inner_attribute_item" && is_rust_test_attr(read(ch)) {
                    tests = true;
                    break;
                }
            }
        }
        if k == "impl_item" {
            if self.rust {
                for a in std::iter::successors(n.prev_named_sibling(), |p| p.prev_named_sibling()) {
                    if a.kind() == "attribute_item" {
                        if is_rust_test_attr(read(a)) {
                            tests = true;
                        }
                    } else if doc(a, s) || a.is_extra() {
                        continue;
                    } else {
                        break;
                    }
                }
            }
            let ty = normalize_impl_target(field("type"));
            let s_buf = scope.to_mut();
            s_buf.push_str(&ty);
            let tr = normalize_impl_target(field("trait"));
            if !tr.is_empty() {
                s_buf.push_str(" as ");
                s_buf.push_str(&tr);
                if let Some(tr_node) = n.child_by_field_name("trait") {
                    let tr_target = extract_rust_trait_target(tr_node, s);
                    if !tr_target.is_empty() {
                        self.reference(parent, &tr_target, "INHERITS_OR_IMPLEMENTS", tr_node);
                    }
                }
            }
            s_buf.push_str("::");
        }
        if !kind.is_empty() {
            let file = kind == "file";
            let mut attrs = vec![];
            if n.parent()
                .is_some_and(|p| p.kind() == "decorated_definition")
            {
                let p = n.parent().unwrap();
                let mut pcur = p.walk();
                for a in p.children(&mut pcur) {
                    if a.kind() == "decorator" {
                        attrs.push(a);
                    }
                }
            } else if self.rust {
                for a in std::iter::successors(n.prev_named_sibling(), |p| p.prev_named_sibling()) {
                    if a.kind() == "attribute_item" || doc(a, s) {
                        attrs.push(a)
                    } else if !a.is_extra() {
                        break;
                    }
                }
                attrs.reverse();
            }
            let raw_name = if file {
                self.path.rsplit('/').next().unwrap()
            } else {
                field("name")
            };
            let unnamed = raw_name.is_empty();
            let name_owned;
            let name = if unnamed {
                self.has_unnamed_error = true;
                name_owned = format!(
                    "<unnamed@{}:{}>",
                    n.start_position().row + 1,
                    n.start_position().column + 1
                );
                name_owned.as_str()
            } else {
                raw_name
            };
            let attr_test = attrs.iter().any(|a| is_rust_test_attr(read(*a)));
            tests |= attr_test;
            let callable_test = matches!(kind, "function" | "method")
                && (tests || !self.rust && name.starts_with("test_"));
            if callable_test {
                kind = "test";
            }
            if !file {
                let s_buf = scope.to_mut();
                s_buf.push_str(name);
                owner = std::borrow::Cow::Owned(format!("{}:{s_buf}", self.path));
                s_buf.push_str("::");
            }
            if !self.seen.insert(owner.as_ref().to_owned()) {
                let base = owner.into_owned();
                let mut i = 2usize;
                loop {
                    let cand = format!("{base}#{i}");
                    if self.seen.insert(cand.clone()) {
                        owner = std::borrow::Cow::Owned(cand);
                        break;
                    }
                    i += 1;
                }
            }
            let body = if file {
                Some(n)
            } else if matches!(k, "struct_item" | "union_item" | "enum_item") {
                // Fields and variants are part of the type contract.
                None
            } else {
                n.child_by_field_name("body")
            };
            let start = attrs.first().copied().unwrap_or(n);
            let dirty = unnamed || n.has_error() || attrs.iter().any(|a| a.has_error());
            self.sigil.reset();
            let [sig, imp, docs] = if dirty {
                Default::default()
            } else {
                self.sigil.compute(&owner, n, body, &attrs, s, self.rust)
            };
            let raw_preview = &s[start.start_byte()..body.map_or(n.end_byte(), |b| b.start_byte())];
            let mut preview = String::with_capacity(raw_preview.len());
            for (idx, tok) in raw_preview.split_whitespace().enumerate() {
                if idx > 0 {
                    preview.push(' ');
                }
                preview.push_str(tok);
            }
            let body_text = if !dirty
                && !file
                && let Some(b) = body
            {
                let bt = read(b);
                if !bt.is_empty() {
                    Some(bt.to_owned())
                } else {
                    None
                }
            } else {
                None
            };
            let scope_names = self.sigil.names.iter().map(|&n| n.to_owned()).collect();
            self.nodes.push(ExtractedNode {
                id: owner.as_ref().to_owned(),
                kind,
                name: name.to_owned(),
                start_line: start.start_position().row + 1,
                end_line: n.end_position().row
                    + usize::from(n.end_position().column > 0 || n.end_position().row == 0),
                preview,
                sig_hash: sig,
                body_hash: imp,
                doc_hash: docs,
                dirty,
                callable_test,
                start_byte: start.start_byte(),
                end_byte: n.end_byte(),
                body_text,
                scope_names,
            });
            if !file {
                self.reference(parent, &owner, "CONTAINS", n);
            }
            if self.rust && k == "trait_item" {
                let mut tcur = n.walk();
                for ch in n.children(&mut tcur) {
                    if ch.kind() == "trait_bounds" {
                        let mut bcur = ch.walk();
                        for b in ch.children(&mut bcur) {
                            let bound_target = extract_rust_trait_target(b, s);
                            if !bound_target.is_empty() {
                                self.reference(&owner, &bound_target, "INHERITS_OR_IMPLEMENTS", b);
                            }
                        }
                    }
                }
            }
            if let Some(bases) = n.child_by_field_name("superclasses") {
                let mut bcur = bases.walk();
                for b in bases.children(&mut bcur) {
                    let base_node = if b.kind() == "subscript" {
                        b.child_by_field_name("value").unwrap_or(b)
                    } else {
                        b
                    };
                    if base_node.kind() == "identifier" {
                        self.reference(&owner, read(base_node), "INHERITS_OR_IMPLEMENTS", b);
                    } else if base_node.kind() == "attribute"
                        && let Some(attr) = base_node.child_by_field_name("attribute")
                    {
                        self.reference(&owner, read(attr), "INHERITS_OR_IMPLEMENTS", b);
                    }
                }
            }
        }
        match k {
            "use_declaration" | "import_statement" | "import_from_statement" => {
                self.reference(parent, read(n), "IMPORTS", n)
            }
            "call" | "call_expression" => {
                if let Some(mut f) = n.child_by_field_name("function") {
                    if f.kind() == "generic_function" {
                        f = f.child_by_field_name("function").unwrap_or(f)
                    }
                    let target = match f.kind() {
                        "identifier" | "scoped_identifier" => Some(read(f)),
                        "field_expression" => f.child_by_field_name("field").map(read),
                        "attribute" => f.child_by_field_name("attribute").map(read),
                        _ => None,
                    };
                    if let Some(target) = target {
                        let is_rust_prelude_variant = self.rust
                            && matches!(
                                target,
                                "Ok" | "Err"
                                    | "Some"
                                    | "Result::Ok"
                                    | "Result::Err"
                                    | "Option::Some"
                                    | "std::result::Result::Ok"
                                    | "std::result::Result::Err"
                                    | "std::option::Option::Some"
                                    | "core::result::Result::Ok"
                                    | "core::result::Result::Err"
                                    | "core::option::Option::Some"
                            );
                        if !is_rust_prelude_variant {
                            self.reference(parent, target, "CALLS", n);
                        }
                    }
                }
            }
            "type_identifier"
                if !n
                    .parent()
                    .is_some_and(|p| p.child_by_field_name("name") == Some(n)) =>
            {
                self.reference(parent, read(n), "USES_TYPE", n)
            }

            "identifier" if !self.rust && n.parent().is_some_and(|p| p.kind() == "type") => {
                self.reference(parent, read(n), "USES_TYPE", n)
            }
            _ => (),
        }
        if cursor.goto_first_child() {
            loop {
                let c = cursor.node();
                if c.is_named() && !c.is_extra() {
                    self.visit(cursor, &owner, &scope, tests, depth + 1);
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }
    }
}
fn extract_rust_trait_target(node: Node<'_>, s: &str) -> String {
    match node.kind() {
        "type_identifier" | "scoped_type_identifier" => {
            normalize_impl_target(&s[node.byte_range()])
        }
        "generic_type" | "higher_ranked_trait_bound" => node
            .child_by_field_name("type")
            .map(|t| extract_rust_trait_target(t, s))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn cfg_expr_is_test(expr: &str) -> bool {
    if expr == "test" {
        return true;
    }
    if expr.starts_with("not(") && expr.ends_with(')') {
        return false;
    }
    if let Some(inner) = expr
        .strip_prefix("all(")
        .or_else(|| expr.strip_prefix("any("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut depth = 0usize;
        let mut start = 0usize;
        for (i, b) in inner.bytes().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    if cfg_expr_is_test(&inner[start..i]) {
                        return true;
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        return cfg_expr_is_test(&inner[start..]);
    }
    false
}

fn is_rust_test_attr(raw: &str) -> bool {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let Some(inner) = compact
        .strip_prefix("#[")
        .or_else(|| compact.strip_prefix("#!["))
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    let head = inner.split('(').next().unwrap_or(inner);
    if head == "test" || head.ends_with("::test") {
        return true;
    }
    if let Some(cfg_args) = inner.strip_prefix("cfg(").and_then(|s| s.strip_suffix(')')) {
        return cfg_expr_is_test(cfg_args);
    }
    false
}

fn normalize_impl_target(raw: &str) -> String {
    // Strip balanced `<...>` generic/lifetime parameter lists (or everything after
    // an unmatched `<`), collapse embedded whitespace/newlines to single ASCII
    // spaces, and tighten spaces around `::` from multiline paths.
    let mut stripped = String::with_capacity(raw.len());
    let mut depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => stripped.push(ch),
            _ => {}
        }
    }
    let mut out = String::with_capacity(stripped.len());
    for (idx, tok) in stripped.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(tok);
    }
    if out.contains(":: ") || out.contains(" ::") {
        out = out.replace(" ::", "::").replace(":: ", "::");
    }
    out
}

trait MethodContext {
    fn ancestors_are_methods(self) -> bool;
}
impl MethodContext for Node<'_> {
    fn ancestors_are_methods(self) -> bool {
        std::iter::successors(self.parent(), |p| p.parent())
            .find(|p| {
                matches!(
                    p.kind(),
                    "impl_item"
                        | "trait_item"
                        | "class_definition"
                        | "mod_item"
                        | "function_definition"
                        | "function_item"
                )
            })
            .is_some_and(|p| {
                !matches!(
                    p.kind(),
                    "mod_item" | "function_definition" | "function_item"
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whet_r35_scope_register_batch16_preserves_slot_and_name_at_idx_plus_1() {
        // Kills foil-leyline-5fc3d5ca (`slot_bufs[idx + 1]` -> `slot_bufs[idx + 0]`)
        // and foil-leyline-23caa0c7 (`node.scope_names[idx + 1]` -> `node.scope_names[idx + 0]`).
        let dir = tempfile::tempdir().unwrap();
        let mut src = String::from("pub fn many_locals() -> i32 {\n");
        for i in 0..16 {
            src.push_str(&format!("    let v{i} = {i};\n"));
        }
        src.push_str("    v0 + v1 + v15\n}\n");
        fs::write(dir.path().join("many.rs"), &src).unwrap();

        let mut engine = Engine::open(dir.path(), &dir.path().join("idx.db")).unwrap();
        engine.run("index", &json!({})).unwrap();

        let mut stmt = engine
            .db
            .prepare(
                "SELECT debruijn_slot, ident_name FROM identifier_scope_register
                 WHERE symbol_id = 'many.rs:many_locals'
                 ORDER BY debruijn_slot ASC, ident_name ASC",
            )
            .unwrap();
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows.len(), 16, "all 16 local bindings must be registered");
        // Verifies all 16 batch slots (kills foil-leyline-5fc3d5ca, 23caa0c7,
        // 41acc2fa, f1a2d14a, f7ed6639, a14dfe80).
        for i in 0..16 {
            assert!(
                rows.contains(&(format!("var_{i}"), format!("v{i}"))),
                "var_{i} -> v{i} missing: {rows:?}"
            );
        }
    }
}
