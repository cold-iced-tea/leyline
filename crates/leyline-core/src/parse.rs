use super::*;
use crate::sigil::*;
use tree_sitter::{Node, Parser};
struct Extract<'a> {
    db: &'a Connection,
    path: &'a str,
    s: &'a str,
    seen: HashSet<String>,
    rust: bool,
}
pub fn index(db: &Connection, path: &str, s: &str, rust: bool) -> Result<()> {
    let mut parser = Parser::new();
    parser.set_language(&if rust {
        tree_sitter_rust::LANGUAGE.into()
    } else {
        tree_sitter_python::LANGUAGE.into()
    })?;
    let tree = parser.parse(s, None).context("parse cancelled")?;
    let root = tree.root_node();
    if root.has_error() {
        db.execute(
            "DELETE FROM refs WHERE src IN (SELECT id FROM nodes WHERE file_path=?)",
            [path],
        )?;
        db.execute("UPDATE nodes SET quarantined=1 WHERE file_path=?", [path])?;
    } else {
        db.execute("DELETE FROM nodes WHERE file_path=?", [path])?;
    }
    Extract {
        db,
        path,
        s,
        seen: HashSet::new(),
        rust,
    }
    .visit(root, path, "", false)
}
impl Extract<'_> {
    fn reference(&self, src: &str, target: &str, kind: &str, n: Node) -> Result<()> {
        self.db
            .prepare_cached("INSERT INTO refs VALUES(?,?,?,?)")?
            .execute(params![src, target, kind, n.start_position().row + 1])?;
        Ok(())
    }
    fn visit(&mut self, n: Node, parent: &str, prefix: &str, test: bool) -> Result<()> {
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
        let mut owner = parent.to_string();
        let mut scope = prefix.to_string();
        let mut tests = test;
        if k == "impl_item" {
            let ty = field("type").split('<').next().unwrap_or("");
            scope.push_str(ty);
            if !field("trait").is_empty() {
                scope.push_str(" as ");
                scope.push_str(field("trait"));
            }
            scope.push_str("::");
        }
        if !kind.is_empty() {
            let file = kind == "file";
            let mut attrs = vec![];
            if n.parent()
                .is_some_and(|p| p.kind() == "decorated_definition")
            {
                attrs.extend(
                    children(n.parent().unwrap())
                        .into_iter()
                        .filter(|a| a.kind() == "decorator"),
                );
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
            let name = if file {
                self.path.rsplit('/').next().unwrap()
            } else {
                field("name")
            };
            if name.is_empty() {
                return Ok(());
            }
            let attr_test = attrs.iter().any(|a| {
                let t = read(*a).replace(' ', "");
                t == "#[test]" || t.ends_with("::test]") || t == "#[cfg(test)]"
            });
            tests |= attr_test;
            let callable_test = matches!(kind, "function" | "method")
                && (tests || !self.rust && name.starts_with("test_"));
            if callable_test {
                kind = "test";
            }
            if !file {
                scope.push_str(name);
                owner = format!("{}:{scope}", self.path);
                scope.push_str("::");
            }
            let base = owner.clone();
            let mut i = 1;
            while !self.seen.insert(owner.clone()) {
                i += 1;
                owner = format!("{base}#{i}");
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
            let dirty = n.has_error() || attrs.iter().any(|a| a.has_error());
            let mut sigil = Sigil::default();
            let [sig, imp, docs] = if dirty {
                Default::default()
            } else {
                sigil.compute(&owner, n, body, &attrs, s)
            };
            let preview = s[start.start_byte()..body.map_or(n.end_byte(), |b| b.start_byte())]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !dirty {
                self.db
                    .prepare_cached("DELETE FROM nodes WHERE id=?")?
                    .execute([&owner])?;
            }
            self.db
                .prepare_cached("INSERT OR IGNORE INTO nodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?
                .execute(params![
                    owner,
                    kind,
                    name,
                    self.path,
                    start.start_position().row + 1,
                    n.end_position().row
                        + usize::from(n.end_position().column > 0 || n.end_position().row == 0),
                    preview,
                    sig,
                    imp,
                    docs,
                    dirty,
                    callable_test,
                    start.start_byte(),
                    n.end_byte()
                ])?;
            if !dirty
                && !file
                && let Some(b) = body
            {
                let body_text = read(b);
                if !body_text.is_empty() {
                    self.db
                        .prepare_cached("INSERT INTO node_bodies(node_id,body) VALUES(?,?)")?
                        .execute(params![owner, body_text])?;
                }
            }

            for (i, name) in sigil.names.iter().enumerate() {
                self.db
                    .prepare_cached("INSERT INTO identifier_scope_register VALUES(?,?,?)")?
                    .execute(params![owner, format!("var_{i}"), name])?;
            }
            if !file {
                self.reference(parent, &owner, "CONTAINS", n)?;
            }
            if let Some(bases) = n.child_by_field_name("superclasses") {
                for b in children(bases)
                    .into_iter()
                    .filter(|b| b.kind() == "identifier")
                {
                    self.reference(&owner, read(b), "INHERITS_OR_IMPLEMENTS", b)?;
                }
            }
        }
        match k {
            "use_declaration" | "import_statement" | "import_from_statement" => {
                self.reference(parent, read(n), "IMPORTS", n)?
            }
            "call" | "call_expression" => {
                if let Some(mut f) = n.child_by_field_name("function") {
                    if f.kind() == "generic_function" {
                        f = f.child_by_field_name("function").unwrap_or(f)
                    }
                    if matches!(f.kind(), "identifier" | "scoped_identifier") {
                        let target = read(f);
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
                            self.reference(parent, target, "CALLS", n)?;
                        }
                    }
                }
            }
            "type_identifier"
                if !n
                    .parent()
                    .is_some_and(|p| p.child_by_field_name("name") == Some(n)) =>
            {
                self.reference(parent, read(n), "USES_TYPE", n)?
            }

            "identifier" if !self.rust && n.parent().is_some_and(|p| p.kind() == "type") => {
                self.reference(parent, read(n), "USES_TYPE", n)?
            }
            _ => (),
        }
        for c in children(n) {
            if c.is_named() && !c.is_extra() {
                self.visit(c, &owner, &scope, tests)?;
            }
        }
        Ok(())
    }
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
