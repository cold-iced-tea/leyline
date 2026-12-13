use super::*;
fn miss() -> V {
    json!({"status":"not_found","do_not_infer":true,"note":"Try an exact symbol ID (path:scope::name) or repository-relative file path."})
}
const COLUMNS: &str = "n.id,n.start_line,n.end_line,n.kind,n.signature,n.signature_hash,n.body_hash,n.doc_hash,n.quarantined,n.file_path,n.start_byte,n.end_byte";
fn node(r: &rusqlite::Row, fold: bool) -> rusqlite::Result<V> {
    let t = |i: usize| r.get::<_, String>(i);
    let i = |j: usize| r.get::<_, usize>(j);
    let mut v = json!({"symbol_id":t(0)?,"start_line":i(1)?,"end_line":i(2)?});
    if !fold {
        v.as_object_mut().unwrap().extend(json!({"kind":t(3)?,"signature":t(4)?,"signature_hash":t(5)?,"body_hash":t(6)?,"doc_hash":t(7)?,"quarantined":i(8)?!=0,"file_path":t(9)?}).as_object().unwrap().clone());
    }
    Ok(v)
}
pub fn read(db: &Connection, root: &Path, id: &str, imports: bool) -> Result<V> {
    let Some((mut v, start, end, hash)) = db
        .query_row(
            &format!(
                "SELECT {COLUMNS},sha256 FROM nodes n JOIN files USING(file_path) WHERE n.id=?"
            ),
            [id],
            |r| {
                Ok((
                    node(r, false)?,
                    r.get::<_, usize>(10)?,
                    r.get::<_, usize>(11)?,
                    r.get::<_, String>(12)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(miss());
    };
    if v["quarantined"] == true {
        v["status"] = json!("quarantined");
        return Ok(v);
    }
    let path = required(&v, "file_path")?;
    let source = fs::read_to_string(root.join(path))?;
    ensure!(
        db::sha(&source) == hash,
        "source changed during query, retry"
    );
    let header = if imports {
        Some(
            db.prepare("SELECT dst_id FROM edges WHERE src_file=? AND kind='IMPORTS' ORDER BY id")?
                .query_map([path], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        )
    } else {
        None
    };
    v["source"] = json!(source.get(start..end).context("invalid span")?);
    v["status"] = json!("ok");
    if let Some(h) = header {
        v["imports"] = json!(h)
    }
    Ok(v)
}
fn query_tokens(q: &str, keep_colon: bool) -> Vec<&str> {
    q.split(|c: char| !c.is_alphanumeric() && c != '_' && (!keep_colon || c != ':'))
        .filter(|s| !s.is_empty())
        .filter(|s| {
            !q.contains(' ')
                || !matches!(
                    s.to_lowercase().as_str(),
                    "find" | "show" | "me" | "the" | "please" | "function" | "where" | "is"
                )
        })
        .collect()
}
fn fts_terms(tokens: &[&str], prefix: bool, op: &str) -> String {
    tokens
        .iter()
        .map(|s| {
            if prefix {
                format!("\"{s}\"*")
            } else {
                format!("\"{s}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(op)
}
fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "the"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "of"
            | "with"
            | "by"
            | "from"
            | "into"
            | "onto"
            | "when"
            | "where"
            | "which"
            | "that"
            | "this"
            | "these"
            | "those"
            | "and"
            | "or"
            | "not"
            | "no"
            | "if"
            | "can"
            | "may"
            | "will"
            | "does"
            | "do"
            | "did"
            | "has"
            | "have"
            | "had"
            | "it"
            | "its"
            | "as"
            | "via"
            | "over"
            | "under"
            | "after"
            | "before"
            | "during"
            | "without"
            | "within"
            | "than"
            | "then"
            | "also"
            | "only"
            | "more"
            | "most"
            | "some"
            | "any"
            | "all"
            | "each"
            | "every"
            | "both"
            | "either"
            | "neither"
            | "but"
            | "so"
            | "yet"
            | "because"
            | "while"
            | "until"
            | "unless"
    )
}
fn relaxed_tokens(q: &str) -> Vec<&str> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for tok in q.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if tok.len() < 3 {
            continue;
        }
        let lower = tok.to_lowercase();
        if is_stopword(&lower) || !seen.insert(lower) {
            continue;
        }
        out.push(tok);
    }
    out
}
pub fn find(db: &Connection, root: &Path, a: &V) -> Result<V> {
    let q = required(a, "query")?.trim();
    let detail = a["detail"].as_str().unwrap_or("preview");
    ensure!(
        matches!(detail, "full" | "preview" | "fold"),
        "invalid detail"
    );
    let limit = a["limit"]
        .as_u64()
        .unwrap_or(10)
        .min(if detail == "full" { 3 } else { 100 });
    let terms = fts_terms(&query_tokens(q, true), true, " AND ");
    if terms.is_empty() {
        return Ok(miss());
    }
    let sql=format!("WITH hits AS MATERIALIZED (SELECT rowid,rank FROM nodes_fts WHERE nodes_fts MATCH ?1)
SELECT {COLUMNS} FROM nodes n LEFT JOIN hits h ON h.rowid=n.rowid
WHERE (?2 IS NULL OR n.kind=?2) AND (n.id=?3 OR n.name=?3 OR h.rowid IS NOT NULL OR instr(n.file_path,?3)>0)
ORDER BY n.id=?3 DESC,n.name=?3 DESC,h.rank IS NULL,h.rank,n.id LIMIT ?4");
    let mut matches = db
        .prepare(&sql)?
        .query_map(params![terms, a["kind"].as_str(), q, limit], |r| {
            node(r, detail == "fold")
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if matches.len() < limit as usize && !q.contains("::") {
        let body_tokens = query_tokens(q, false);
        if body_tokens.iter().any(|t| t.len() >= 3) {
            let body_terms = fts_terms(&body_tokens, false, " AND ");
            let seen: HashSet<String> = matches
                .iter()
                .filter_map(|v| v["symbol_id"].as_str().map(str::to_owned))
                .collect();
            let body_sql = format!(
                "WITH body_hits AS MATERIALIZED (SELECT nb.node_id,f.rank FROM nodes_body_fts f JOIN node_bodies nb ON nb.rowid=f.rowid WHERE nodes_body_fts MATCH ?1)
SELECT {COLUMNS} FROM nodes n JOIN body_hits b ON b.node_id=n.id
WHERE n.quarantined=0 AND (?2 IS NULL OR n.kind=?2)
ORDER BY (n.kind IN ('module','class','trait')),b.rank,n.id LIMIT ?3"
            );
            let body_matches = db
                .prepare(&body_sql)?
                .query_map(params![body_terms, a["kind"].as_str(), limit], |r| {
                    node(r, detail == "fold")
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for mut row in body_matches {
                if row["symbol_id"]
                    .as_str()
                    .is_some_and(|id| seen.contains(id))
                {
                    continue;
                }
                row["match_kind"] = json!("body");
                matches.push(row);
                if matches.len() >= limit as usize {
                    break;
                }
            }
        }
    }
    if matches.is_empty() && q.contains(char::is_whitespace) {
        let tokens = relaxed_tokens(q);
        if tokens.len() >= 2 {
            let or_terms = fts_terms(&tokens, false, " OR ");
            let mut seen = HashSet::new();
            let header_sql = format!(
                "WITH relaxed_header AS MATERIALIZED (SELECT rowid,bm25(nodes_fts) AS rank FROM nodes_fts WHERE nodes_fts MATCH ?1)
SELECT {COLUMNS} FROM nodes n JOIN relaxed_header h ON h.rowid=n.rowid
WHERE n.quarantined=0 AND n.kind!='file' AND (?2 IS NULL OR n.kind=?2)
ORDER BY h.rank,n.id LIMIT ?3"
            );
            let header_matches = db
                .prepare(&header_sql)?
                .query_map(params![or_terms, a["kind"].as_str(), limit], |r| {
                    node(r, detail == "fold")
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for mut row in header_matches {
                if let Some(id) = row["symbol_id"].as_str() {
                    seen.insert(id.to_owned());
                }
                row["match_kind"] = json!("relaxed");
                matches.push(row);
                if matches.len() >= limit as usize {
                    break;
                }
            }
            if matches.len() < limit as usize {
                let body_sql = format!(
                    "WITH relaxed_body AS MATERIALIZED (SELECT nb.node_id,bm25(nodes_body_fts) AS rank FROM nodes_body_fts f JOIN node_bodies nb ON nb.rowid=f.rowid WHERE nodes_body_fts MATCH ?1)
SELECT {COLUMNS} FROM nodes n JOIN relaxed_body b ON b.node_id=n.id
WHERE n.quarantined=0 AND n.kind!='file' AND (?2 IS NULL OR n.kind=?2)
ORDER BY (n.kind IN ('module','class','trait')),b.rank,n.id LIMIT ?3"
                );
                let body_matches = db
                    .prepare(&body_sql)?
                    .query_map(params![or_terms, a["kind"].as_str(), limit], |r| {
                        node(r, detail == "fold")
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for mut row in body_matches {
                    if row["symbol_id"]
                        .as_str()
                        .is_some_and(|id| seen.contains(id))
                    {
                        continue;
                    }
                    row["match_kind"] = json!("relaxed");
                    matches.push(row);
                    if matches.len() >= limit as usize {
                        break;
                    }
                }
            }
        }
    }
    if matches.is_empty() {
        return Ok(miss());
    }
    if detail == "full" {
        for v in &mut matches {
            let match_kind = v.get("match_kind").cloned();
            *v = read(db, root, required(v, "symbol_id")?, false)?;
            if let Some(mk) = match_kind {
                v["match_kind"] = mk;
            }
        }
    }
    Ok(json!({"status":"ok","matches":matches}))
}
pub fn deps(db: &Connection, a: &V) -> Result<V> {
    let id = required(a, "symbol_id")?;
    let dir = a["direction"].as_str().unwrap_or("both");
    ensure!(
        matches!(dir, "in" | "out" | "both") && a["hops"].as_u64().unwrap_or(1) == 1,
        "expected one hop and in/out/both"
    );
    let exists: bool =
        db.query_row("SELECT EXISTS(SELECT 1 FROM nodes WHERE id=?)", [id], |r| {
            r.get(0)
        })?;
    if !exists {
        return Ok(miss());
    }
    let mut edges = vec![];
    let mut tree = id.to_string();
    let mut stmt=db.prepare("SELECT src_id,dst_id,kind,confidence,metadata_json FROM edges WHERE src_id=? OR dst_id=? ORDER BY kind,src_id,dst_id,id")?;
    let mut rows = stmt.query([id, id])?;
    while let Some(r) = rows.next()? {
        let (src, dst, k): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        if dir == "in" && dst != id
            || dir == "out" && src != id
            || a["edge_kinds"]
                .as_array()
                .is_some_and(|kinds| !kinds.contains(&json!(k)))
        {
            continue;
        }
        let (arrow, other) = if src == id {
            ("->", &dst)
        } else {
            ("<-", &src)
        };
        tree.push_str(&format!("\n  {arrow} {k} {other}"));
        edges.push(json!({"src_id":src,"dst_id":dst,"kind":k,"confidence":r.get::<_,String>(3)?,"metadata":serde_json::from_str::<V>(&r.get::<_,String>(4)?)?}));
    }
    Ok(json!({"status":"ok","tree":tree,"edges":edges}))
}
pub fn sweep(db: &Connection, finalize: bool) -> Result<Vec<String>> {
    let mut stmt=db.prepare("SELECT claim_id,status,CASE
WHEN n.id IS NULL THEN 'UNKNOWN'
WHEN n.quarantined THEN CASE WHEN ? THEN 'UNKNOWN' ELSE 'DIRTY_SUSPENDED' END
WHEN tier!='doc' AND anchored_sig_hash!=signature_hash THEN 'UNKNOWN'
WHEN tier='impl' AND anchored_body_hash!=body_hash THEN 'UNKNOWN'
WHEN tier='doc' AND anchored_doc_hash!=doc_hash THEN 'UNKNOWN'
WHEN tier='ident' AND NOT EXISTS(SELECT 1 FROM identifier_scope_register WHERE symbol_id=n.id AND ident_name=c.bound_ident) THEN 'UNKNOWN'
ELSE verdict END FROM claim_anchors c LEFT JOIN nodes n ON c.symbol_id=n.id WHERE status!='UNKNOWN' ORDER BY claim_id")?;
    let mut invalid = vec![];
    let changes = stmt
        .query_map([finalize], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, old, new) in changes {
        if old != new {
            db.execute(
                "UPDATE claim_anchors SET status=?,updated_at=? WHERE claim_id=?",
                params![new, now(), id],
            )?;
            if new == "UNKNOWN" {
                invalid.push(id)
            }
        }
    }
    Ok(invalid)
}
fn anchor(db: &Connection, task: &str, item: &V) -> Result<String> {
    let claim = required(item, "claim_id")?;
    let id = required(item, "symbol_id")?;
    let tier = required(item, "tier")?;
    let verdict = item["status"].as_str().unwrap_or("TRUE");
    let sig = required(item, "expected_sig_hash")?;
    let body = required(item, "expected_body_hash")?;
    let ident = if tier == "ident" {
        Some(required(item, "bound_ident")?)
    } else {
        None
    };
    ensure!(matches!(verdict, "TRUE" | "FALSE"), "invalid verdict");
    ensure!(
        matches!(tier, "interface" | "impl" | "ident" | "doc"),
        "invalid tier"
    );
    let live = db
        .query_row(
            "SELECT signature_hash,body_hash,doc_hash,quarantined FROM nodes WHERE id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((s, b, d, q)) = live else {
        return Ok("UNKNOWN".into());
    };
    if q {
        return Ok("DIRTY_SUSPENDED".into());
    }
    if tier != "doc" && sig != s
        || tier == "impl" && body != b
        || tier == "doc" && item["expected_doc_hash"].as_str().is_some_and(|h| h != d)
    {
        return Ok("UNKNOWN".into());
    }
    if let Some(bound) = ident {
        let present:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM identifier_scope_register WHERE symbol_id=? AND ident_name=?)",
            params![id,bound],|r|r.get(0))?;
        if !present {
            return Ok("UNKNOWN".into());
        }
    }
    // A retry may repeat the same assertion, but never retarget a held petition's claim.
    db.execute(
        "INSERT INTO claim_anchors VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(claim_id) DO NOTHING",
        params![
            claim,
            task,
            id,
            tier,
            ident,
            s,
            b,
            d,
            verdict,
            now(),
            verdict
        ],
    )?;
    let matches: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM claim_anchors WHERE claim_id=? AND run_id=? AND symbol_id=?
          AND tier=? AND bound_ident IS ? AND status=? AND anchored_sig_hash=?
          AND anchored_body_hash=? AND anchored_doc_hash=?)",
        params![claim, task, id, tier, ident, verdict, s, b, d],
        |r| r.get(0),
    )?;
    Ok(if matches { verdict } else { "UNKNOWN" }.into())
}
fn verify(db: &Connection, item: &V, symbol: &mut String) -> Result<String> {
    let claim = required(item, "claim_id")?;
    let row=db.query_row(
        "SELECT symbol_id,tier,bound_ident,anchored_sig_hash,anchored_body_hash,anchored_doc_hash,status
         FROM claim_anchors WHERE claim_id=?",[claim],|r|{
            let t=|i:usize|r.get::<_,String>(i);
            Ok((t(0)?,t(1)?,r.get::<_,Option<String>>(2)?,t(3)?,t(4)?,t(5)?,t(6)?))
         }).optional()?;
    let Some((id, tier, bound, s, b, d, state)) = row else {
        return Ok("UNKNOWN".into());
    };
    let differs = |key: &str, expected: &str| item.get(key).is_some_and(|v| v != expected);
    if differs("symbol_id", &id)
        || differs("tier", &tier)
        || tier == "ident" && differs("bound_ident", bound.as_deref().unwrap_or(""))
        || tier != "doc" && differs("expected_sig_hash", &s)
        || tier == "impl" && differs("expected_body_hash", &b)
        || tier == "doc" && differs("expected_doc_hash", &d)
    {
        return Ok("UNKNOWN".into());
    }
    *symbol = id;
    Ok(state)
}
pub fn claims(db: &Connection, a: &V, task: &str) -> Result<V> {
    let action = required(a, "action")?;
    ensure!(matches!(action, "anchor" | "verify"), "invalid action");
    let items = a["claims"].as_array().context("missing claims")?;
    ensure!(!items.is_empty(), "empty claims");
    let mut nodes = vec![];
    let mut seen = HashSet::new();
    let mut stale = false;
    let mut dirty = false;
    for item in items {
        let claim = required(item, "claim_id")?;
        ensure!(seen.insert(claim), "duplicate claim");
        let mut symbol = item["symbol_id"].as_str().unwrap_or("").to_owned();
        let status = if action == "anchor" {
            anchor(db, task, item)?
        } else {
            verify(db, item, &mut symbol)?
        };
        dirty |= status == "DIRTY_SUSPENDED";
        stale |= status == "UNKNOWN";
        nodes.push(json!({"id":claim,"label":symbol,"status":status,"meta":{"truth":if status=="DIRTY_SUSPENDED"{"unknown".into()}else{status.to_lowercase()}}}));
    }
    Ok(
        json!({"format":"scry-trace/1","nodes":nodes,"links":[],"status":if stale{"stale_detected"}else if dirty{"quarantined"}else{"ok"}}),
    )
}
pub fn frontier(db: &Connection, task: &str, tool: &str, a: &V, result: &V) -> Result<V> {
    let raw = a["query"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| a.to_string());
    let words = |s: &str| {
        s.split(|c: char| !c.is_alphanumeric())
            .map(str::to_lowercase)
            .filter(|w| {
                !matches!(
                    w.as_str(),
                    "" | "find" | "show" | "me" | "the" | "please" | "function" | "where" | "is"
                )
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let tokens = words(&raw);
    let norm = tokens.iter().cloned().collect::<Vec<_>>().join(" ");
    let key = a["symbol_id"]
        .as_str()
        .or_else(|| result["matches"][0]["symbol_id"].as_str())
        .or_else(|| result["nodes"][0]["label"].as_str())
        .unwrap_or(&norm);
    // Reset the streak only when this task actually reaches new graph nodes.
    let mut expanded = false;
    let mut visit = db.prepare_cached("INSERT OR IGNORE INTO visited VALUES(?,?)")?;
    let mut mark = |id: &V| -> Result<()> {
        if let Some(name) = id.as_str().filter(|s| !s.is_empty()) {
            expanded |= visit.execute([task, name])? > 0;
        }
        Ok(())
    };
    mark(&result["symbol_id"])?;
    for hit in result["matches"].as_array().into_iter().flatten() {
        mark(&hit["symbol_id"])?;
    }
    for edge in result["edges"].as_array().into_iter().flatten() {
        mark(&edge["src_id"])?;
        mark(&edge["dst_id"])?;
    }
    for node in result["nodes"].as_array().into_iter().flatten() {
        mark(&node["label"])?;
    }
    if expanded {
        db.execute("DELETE FROM query_frontier WHERE task_id=?", [task])?;
    }
    let mut hits = 1;
    let mut repeated = false;
    let mut score = 0.0_f64;
    let mut previous=db.prepare("SELECT query_norm,raw,hit_count FROM query_frontier WHERE task_id=? AND symbol_id=? AND query_type=?")?;
    let mut rows = previous.query(params![task, key, tool])?;
    while let Some(r) = rows.next()? {
        let prev = r.get::<_, String>(0)?;
        let set = words(&prev);
        let similarity = if prev == norm {
            1.0
        } else {
            tokens.intersection(&set).count() as f64 / tokens.union(&set).count().max(1) as f64
        };
        score = score.max(similarity);
        hits += r.get::<_, i64>(2)?;
        repeated |= r.get::<_, String>(1)? == raw;
    }
    db.execute("INSERT INTO query_frontier(task_id,symbol_id,query_type,query_norm,last_queried_at,raw) VALUES(?,?,?,?,?,?) ON CONFLICT(task_id,symbol_id,query_type,query_norm) DO UPDATE SET hit_count=hit_count+1,last_queried_at=excluded.last_queried_at,raw=excluded.raw",params![task,key,tool,norm,now(),raw])?;
    Ok(
        json!({"action":if hits>=3{"halt"}else if hits>=2||score>0.8{"warn"}else{"ok"},"repeated_exact":repeated,"near_duplicate_score":score,"hit_count":hits}),
    )
}
