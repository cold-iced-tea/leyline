use super::*;
use blake3::{Hash, Hasher};
use tree_sitter::Node;
pub fn text<'a>(n: Node, s: &'a str) -> &'a str {
    &s[n.byte_range()]
}
pub fn children(n: Node) -> Vec<Node> {
    n.children(&mut n.walk()).collect()
}
pub fn doc(n: Node, s: &str) -> bool {
    let t = text(n, s);
    match n.kind() {
        "attribute_item" | "inner_attribute_item" => {
            t.trim_start_matches(['#', '!', '[', ' '])
                .split([' ', '=', '('])
                .next()
                == Some("doc")
        }
        "line_comment" | "block_comment" => {
            t.starts_with("//!")
                || t.starts_with("/*!")
                || t.starts_with("///") && !t.starts_with("////")
                || t.starts_with("/**") && !t.starts_with("/***")
        }
        "expression_statement" => {
            n.named_child_count() == 1
                && n.named_child(0).is_some_and(|c| {
                    c.kind() == "string" && !text(c, s).starts_with(['f', 'F', 'b', 'B'])
                })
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
#[derive(Default)]
pub struct Sigil {
    pub names: Vec<String>,
    locals: HashMap<String, usize>,
}
fn literal(k: &str, t: &str) -> String {
    if matches!(k, "float" | "float_literal" | "integer" | "integer_literal") {
        let v = t.replace('_', "");
        if v.contains('.') && !v.contains(['e', 'E']) && v.ends_with('0') {
            return v.trim_end_matches('0').trim_end_matches('.').into();
        }
        return v;
    }
    if matches!(k, "string_start" | "string_end") {
        return t.replace('\'', "\"").replace("\"\"\"", "\"");
    }
    t.into()
}
impl Sigil {
    fn bind(&mut self, name: &str) {
        self.locals.insert(name.into(), self.names.len());
        self.names.push(name.into());
    }
    fn hash(&mut self, n: Node, s: &str, field: &str, body: bool, skip: Option<Node>) -> Hash {
        let mut h = Hasher::new();
        h.update(&n.kind_id().to_le_bytes())
            .update(field.as_bytes())
            .update(&[0]);
        let k = n.kind();
        if n.child_count() == 0 {
            let t = text(n, s);
            if body
                && k == "identifier"
                && field != "attribute"
                && let Some(slot) = self.locals.get(t)
            {
                h.update(format!("local:{slot}").as_bytes());
            } else {
                h.update(literal(k, t).as_bytes());
            }
        } else {
            let scope = (body
                && matches!(k, "block" | "closure_expression")
                && n.language().name() == Some("rust"))
            .then(|| self.locals.clone());
            let binding = if body {
                match k {
                    "let_declaration" => n.child_by_field_name("pattern"),
                    "assignment" => n.child_by_field_name("left"),
                    _ => None,
                }
                .filter(|x| x.kind() == "identifier")
            } else {
                None
            };
            let mut hashes = vec![];
            let mut declared_slot = None;
            for (i, c) in children(n).into_iter().enumerate() {
                if Some(c) == skip
                    || c.is_extra()
                    || doc(c, s)
                    || (!c.is_named()
                        && k != "token_tree"
                        && matches!(c.kind(), "," | "{" | "}" | "(" | ")" | "[" | "]"))
                {
                    continue;
                }
                let f = n.field_name_for_child(i as u32).unwrap_or("");
                let d = if Some(c) == binding {
                    let name = text(c, s);
                    let old = self.locals.get(name).copied();
                    if k == "let_declaration" || old.is_none() {
                        self.bind(name)
                    }
                    let d = self.hash(c, s, f, body, None);
                    // A shadowing initializer still sees the previous binding.
                    if k == "let_declaration" {
                        declared_slot = self.locals.remove(name);
                        if let Some(slot) = old {
                            self.locals.insert(name.into(), slot);
                        }
                    }
                    d
                } else {
                    self.hash(c, s, f, body, None)
                };
                hashes.push((c.kind_id(), d));
            }
            if let (Some(b), Some(slot)) = (binding, declared_slot) {
                self.locals.insert(text(b, s).into(), slot);
            }
            if k == "trait_bounds" {
                hashes.sort_by_key(|(id, d)| (*id, *d.as_bytes()));
            }
            for (_, d) in hashes {
                h.update(d.as_bytes());
            }
            if let Some(prev) = scope {
                self.locals = prev;
            }
        }
        h.finalize()
    }
    pub fn compute(
        &mut self,
        id: &str,
        n: Node,
        body: Option<Node>,
        attrs: &[Node],
        s: &str,
    ) -> [String; 3] {
        let mut sig = Hasher::new();
        sig.update(id.as_bytes());
        let mut docs = Hasher::new();
        let mut extra = vec![];
        for &a in attrs {
            if doc(a, s) {
                docs.update(text(a, s).trim().as_bytes());
            } else {
                extra.push(self.hash(a, s, "", false, None));
            }
        }
        if n.kind().ends_with("_item") {
            extra.sort_by_key(|h| *h.as_bytes())
        }
        for d in extra {
            sig.update(d.as_bytes());
        }
        if body != Some(n) {
            sig.update(self.hash(n, s, "", false, body).as_bytes());
        }
        let mut implementation = Hasher::new();
        if let Some(b) = body {
            for c in children(b) {
                if doc(c, s)
                    && (c.kind() == "expression_statement"
                        || text(c, s).starts_with("//!")
                        || text(c, s).starts_with("#!"))
                {
                    docs.update(text(c, s).trim().as_bytes());
                }
            }
            implementation.update(self.hash(b, s, "", true, None).as_bytes());
        }
        [sig, implementation, docs].map(|h| h.finalize().to_hex().to_string())
    }
}
