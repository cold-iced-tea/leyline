//! Text projection of read queries. Keep the structured result for MCP consumers.
use super::*;
use std::fmt::Write;

impl Engine {
    pub fn run_marain(&mut self, tool: &str, args: &V) -> Result<(V, String)> {
        ensure!(
            matches!(tool, "find" | "read" | "deps"),
            "Marain requires a read tool"
        );
        // A JSON fold drops kind and hashes. Fetch them in the same query, then
        // restore the normal folded shape for structuredContent.
        let fold = tool == "find" && args["detail"] == "fold";
        let mut result = if fold {
            let mut preview = args.clone();
            preview["detail"] = json!("preview");
            self.run(tool, &preview)?
        } else {
            self.run(tool, args)?
        };
        let text = render(tool, args, &result);
        if fold && let Some(rows) = result["matches"].as_array_mut() {
            for row in rows {
                if let Some(fields) = row.as_object_mut() {
                    fields.retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "symbol_id" | "start_line" | "end_line" | "match_kind"
                        )
                    });
                }
            }
        }
        Ok((result, text))
    }
}

// Keep untrusted identifiers on one line. Source and imports are verbatim.
fn atom(v: &V) -> String {
    match v.as_str() {
        Some(s)
            if !s.is_empty()
                && !s.contains(|c: char| {
                    c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\')
                }) =>
        {
            s.to_owned()
        }
        _ => v.to_string(),
    }
}

fn short(v: &V) -> &str {
    v.as_str().and_then(|s| s.get(..8)).unwrap_or("-")
}

fn symbol(row: &V, read: bool, detail: &str) -> String {
    let id = atom(&row["symbol_id"]);
    let sig = short(&row["signature_hash"]);
    let body = short(&row["body_hash"]);
    if row["quarantined"] == true || row["status"] == "quarantined" {
        return format!("@quarantined sym={id} sig={sig} body={body}");
    }
    let prefix = if read { "@sym " } else { "" };
    let mut out = format!(
        "{prefix}{id} [{} L{}-{}] sig={sig} body={body}",
        atom(&row["kind"]),
        row["start_line"],
        row["end_line"]
    );
    if !read
        && let Some(kind) = row["match_kind"].as_str()
    {
        match kind {
            "body" => out.push_str(" match=body"),
            "relaxed" => out.push_str(" match=relaxed"),
            _ => {}
        }
    }
    if read {
        write!(out, " doc={}", short(&row["doc_hash"])).unwrap();
        if let Some(imports) = row["imports"].as_array() {
            out.push_str("\n@imports");
            for import in imports.iter().filter_map(V::as_str) {
                out.push('\n');
                out.push_str(import);
            }
        }
        out.push_str("\n@src\n");
        out.push_str(row["source"].as_str().unwrap_or_default());
    } else {
        if detail != "fold"
            && let Some(signature) = row["signature"].as_str().filter(|s| !s.is_empty())
        {
            out.push_str(" :: ");
            out.push_str(signature);
        }
        if detail == "full"
            && let Some(source) = row["source"].as_str()
        {
            for line in source.lines() {
                out.push_str("\n  ");
                out.push_str(line);
            }
        }
    }
    out
}

fn render(tool: &str, args: &V, result: &V) -> String {
    let meta = &result["_meta"];
    let signal = &meta["loop_signal"];
    let mut out = format!(
        "@ok task={} updated={} inv={} loop={}({})\n",
        atom(&meta["task_id"]),
        meta["indexed_files_updated"],
        meta["invalidated_claims"],
        atom(&signal["action"]),
        signal["hit_count"]
    );
    let id = &args["symbol_id"];
    if result["status"] == "not_found" {
        let query = args.get("query").unwrap_or(id);
        write!(out, "@not_found do_not_infer=true query={query}").unwrap();
    } else if tool == "find" {
        let detail = args["detail"].as_str().unwrap_or("preview");
        for (i, row) in result["matches"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&symbol(row, false, detail));
        }
    } else if tool == "deps" {
        out.push_str(&atom(id));
        for edge in result["edges"].as_array().into_iter().flatten() {
            let label = format!("{} {}", atom(&edge["kind"]), atom(&edge["confidence"]));
            if edge["src_id"] == *id && args["direction"] != "in" {
                write!(out, "\n  --[{label}]--> {}", atom(&edge["dst_id"])).unwrap();
            } else {
                write!(out, "\n  <--[{label}] {}", atom(&edge["src_id"])).unwrap();
            }
        }
    } else {
        out.push_str(&symbol(result, true, "full"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> V {
        json!({"status":"ok","_meta":{"task_id":"r7","indexed_files_updated":1,
            "invalidated_claims":["c1","c2"],"loop_signal":{"action":"warn","hit_count":2}},
            "symbol_id":"a.py:f","kind":"function","start_line":3,"end_line":4,
            "signature_hash":"abcdef012345","body_hash":"123456789abc","doc_hash":"feedface7",
            "signature":"def f():","source":"def f():\n    pass"})
    }

    #[test]
    fn read_and_find_shapes() {
        let mut row = fixture();
        let header = "@ok task=r7 updated=1 inv=[\"c1\",\"c2\"] loop=warn(2)\n";
        let span = "a.py:f [function L3-4] sig=abcdef01 body=12345678";
        row["imports"] = json!(["import os"]);
        assert_eq!(
            render("read", &json!({}), &row),
            format!(
                "{header}@sym {span} doc=feedface\n@imports\nimport os\n@src\ndef f():\n    pass"
            )
        );
        let hits = json!({"matches":[row],"_meta":row["_meta"]});
        for (detail, suffix) in [
            ("fold", ""),
            ("preview", " :: def f():"),
            ("full", " :: def f():\n  def f():\n      pass"),
        ] {
            assert_eq!(
                render("find", &json!({"detail":detail}), &hits),
                format!("{header}{span}{suffix}")
            );
        }
        for (match_kind, tag) in [("body", " match=body"), ("relaxed", " match=relaxed")] {
            let mut tagged = fixture();
            tagged["match_kind"] = json!(match_kind);
            let tagged_hits = json!({"matches":[tagged],"_meta":tagged["_meta"]});
            for (detail, suffix) in [
                ("fold", tag.to_owned()),
                ("preview", format!("{tag} :: def f():")),
                ("full", format!("{tag} :: def f():\n  def f():\n      pass")),
            ] {
                assert_eq!(
                    render("find", &json!({"detail":detail}), &tagged_hits),
                    format!("{header}{span}{suffix}")
                );
            }
        }
    }

    #[test]
    fn directed_edges() {
        let mut v = fixture();
        v["edges"] = json!([
            {"src_id":"tests.py:t","dst_id":"a.py:f","kind":"TESTS","confidence":"static_heuristic"},
            {"src_id":"a.py:f","dst_id":"b.py:g","kind":"CALLS","confidence":"static_exact"}]);
        let text = render("deps", &json!({"symbol_id":"a.py:f"}), &v);
        assert!(text.ends_with(
            "\na.py:f\n  <--[TESTS static_heuristic] tests.py:t\n  --[CALLS static_exact]--> b.py:g"
        ));
    }

    #[test]
    fn miss_and_frozen_symbol() {
        let mut v = fixture();
        v["status"] = json!("not_found");
        let text = render("find", &json!({"query":"x\"\n@src"}), &v);
        assert!(text.ends_with(r#"@not_found do_not_infer=true query="x\"\n@src""#));
        v["status"] = json!("quarantined");
        let text = render("read", &json!({}), &v);
        assert!(text.ends_with("@quarantined sym=a.py:f sig=abcdef01 body=12345678"));
        assert!(!text.contains("@src"));
    }
}
