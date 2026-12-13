use super::*;
use rusqlite::TransactionBehavior::Immediate;
use sha2::{Digest, Sha256};
pub struct Engine {
    db: Connection,
    root: PathBuf,
}
pub(crate) fn sha(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
impl Engine {
    pub fn open(root: &Path, path: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        ensure!(root.is_dir(), "invalid root");
        let mut db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(30))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let tx = db.transaction_with_behavior(Immediate)?;
        if tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 0 {
            tx.execute_batch(include_str!("schema.sql"))?;
            tx.execute("CREATE TABLE project(root TEXT PRIMARY KEY)", [])?;
            tx.execute(
                "INSERT INTO project VALUES(?)",
                [root.to_str().context("non UTF-8 root")?],
            )?;
        }
        ensure!(
            Path::new(&tx.query_row("SELECT root FROM project", [], |r| r.get::<_, String>(0))?)
                == root,
            "database belongs to another project"
        );
        let version = tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
        ensure!(version <= 3, "unsupported schema version");
        if version == 1 {
            tx.execute_batch(include_str!("v2.sql"))?;
        }
        if version < 3 {
            tx.execute_batch(include_str!("v3.sql"))?;
        }
        tx.commit()?;
        Ok(Self { db, root })
    }
    pub fn run(&mut self, tool: &str, args: &V) -> Result<V> {
        let tx = self.db.transaction_with_behavior(Immediate)?;
        let task = args["task_id"].as_str().unwrap_or("cli");
        let changed = refresh(&tx, &self.root)?;
        let updated = changed.files.len();
        if tool == "ingest-scry" {
            ingest(&tx, args)?;
        }
        if updated > 0 || tool == "ingest-scry" {
            link(&tx, &changed)?;
        }
        let invalid = query::sweep(&tx, args["finalize"].as_bool() == Some(true))?;
        let dirty = tx
            .prepare("SELECT id FROM nodes WHERE quarantined ORDER BY id")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut result = match tool {
            "index" | "ingest-scry" => {
                let count = |table: &str| {
                    tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                        r.get::<_, i64>(0)
                    })
                };
                json!({"status":"ok","files":count("files")?,"nodes":count("nodes")?,"edges":count("edges")?})
            }
            "find" => query::find(&tx, &self.root, args)?,
            "read" => query::read(
                &tx,
                &self.root,
                required(args, "symbol_id")?,
                args["include_imports"] == true,
            )?,
            "deps" => query::deps(&tx, args)?,
            "claim-check" => query::claims(&tx, args, task)?,
            _ => anyhow::bail!("unknown tool"),
        };
        let signal = if matches!(tool, "index" | "ingest-scry") {
            json!({"action":"ok","hit_count":0,"repeated_exact":false,"near_duplicate_score":0.0})
        } else {
            query::frontier(&tx, task, tool, args, &result)?
        };
        result["_meta"] = json!({"task_id":task,"indexed_files_updated":updated,"invalidated_claims":invalid,"quarantined_symbols":dirty,"loop_signal":signal});
        tx.commit()?;
        Ok(result)
    }
}
#[derive(Default)]
struct Changed {
    files: HashSet<String>,
    names: HashSet<String>,
}
impl Changed {
    fn definitions(&mut self, db: &Connection, path: &str) -> Result<()> {
        self.files.insert(path.into());
        let mut stmt =
            db.prepare_cached("SELECT name FROM nodes WHERE file_path=? AND kind!='file'")?;
        for name in stmt.query_map([path], |r| r.get::<_, String>(0))? {
            self.names.insert(name?);
        }
        Ok(())
    }
}
fn refresh(db: &Connection, root: &Path) -> Result<Changed> {
    let mut old = db
        .prepare("SELECT file_path,mtime_ns,sha256,ctime_ns FROM files")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ),
            ))
        })?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
    let mut changed = Changed::default();
    for entry in ignore::WalkBuilder::new(root)
        .require_git(false)
        .filter_entry(|e| {
            !e.file_type().is_some_and(|t| t.is_dir())
                || !matches!(
                    e.file_name().to_str(),
                    Some("target" | "node_modules" | "__pycache__" | "venv")
                )
        })
        .build()
    {
        let entry = entry?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let p = entry.path();
        let rust = match p.extension().and_then(|e| e.to_str()) {
            Some("rs") => true,
            Some("py") => false,
            _ => continue,
        };
        let path = p.strip_prefix(root)?.to_str().context("non UTF-8 path")?;
        let metadata = entry.metadata()?;
        #[cfg(unix)]
        let ctime = {
            use std::os::unix::fs::MetadataExt;
            metadata.ctime() * 1_000_000_000 + metadata.ctime_nsec()
        };
        #[cfg(not(unix))]
        let ctime = 0;
        let time = metadata.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as i64;
        let prev = old.remove(path);
        if prev
            .as_ref()
            .is_some_and(|(m, _, c)| *m == time && *c == Some(ctime))
        {
            continue;
        }
        let s = fs::read_to_string(p).with_context(|| path.to_owned())?;
        let hash = sha(&s);
        if prev.is_some_and(|(_, h, c)| c.is_some() && h == hash) {
            db.execute(
                "UPDATE files SET mtime_ns=?,ctime_ns=? WHERE file_path=?",
                params![time, ctime, path],
            )?;
            continue;
        }
        db.execute("INSERT INTO files VALUES(?,?,?,?,?,?,?) ON CONFLICT(file_path) DO UPDATE SET mtime_ns=excluded.mtime_ns,sha256=excluded.sha256,line_count=excluded.line_count,last_indexed_at=excluded.last_indexed_at,ctime_ns=excluded.ctime_ns",params![path,if rust{"rust"}else{"python"},time,hash,s.lines().count(),now(),ctime])?;
        changed.definitions(db, path)?;
        parse::index(db, path, &s, rust).with_context(|| path.to_owned())?;
        changed.definitions(db, path)?;
    }
    for path in old.keys() {
        changed.definitions(db, path)?;
        db.execute("DELETE FROM files WHERE file_path=?", [path])?;
    }
    Ok(changed)
}
fn ingest(db: &Connection, v: &V) -> Result<()> {
    let d = v.get("data").unwrap_or(v);
    let arches = d["co_change_ghost_arches"]
        .as_array()
        .or_else(|| d["file_co_changes"].as_array())
        .context("expected Scry repo digest")?;
    db.execute("DELETE FROM arches", [])?;
    for a in arches.iter().chain(
        d["focused"]["file_co_changes"]
            .as_array()
            .into_iter()
            .flatten(),
    ) {
        db.execute(
            "INSERT OR REPLACE INTO arches VALUES(?,?,?)",
            params![
                required(a, "a")?,
                required(a, "b")?,
                a["co_commits"].as_u64().context("missing co_commits")?
            ],
        )?;
    }
    Ok(())
}
// Keep unresolved references so adding a new candidate also fixes unchanged callers.
fn link(db: &Connection, changed: &Changed) -> Result<()> {
    db.execute("DELETE FROM edges WHERE kind='CO_CHANGES_WITH'", [])?;
    for path in &changed.files {
        db.execute("DELETE FROM edges WHERE src_file=?", [path])?;
    }
    // Resolve all references from a caller if any candidate for one of its names changed.
    let mut relink = HashSet::new();
    let mut stmt =
        db.prepare("SELECT src,target FROM refs WHERE kind NOT IN ('IMPORTS','CONTAINS')")?;
    let mut pending = stmt.query([])?;
    while let Some(row) = pending.next()? {
        let target: String = row.get(1)?;
        if changed.names.contains(target.rsplit("::").next().unwrap()) {
            relink.insert(row.get::<_, String>(0)?);
        }
    }
    let mut delete = db.prepare("DELETE FROM edges WHERE src_id=?")?;
    for src in &relink {
        delete.execute([src])?;
    }

    let mut names: HashMap<String, Vec<String>> = HashMap::new();
    let mut modules = HashMap::new();
    let mut files = HashSet::new();
    let mut nodes =
        db.prepare("SELECT id,name,kind FROM nodes WHERE NOT quarantined ORDER BY id")?;
    let mut rows = nodes.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let name: String = r.get(1)?;
        if r.get::<_, String>(2)? == "file" {
            files.insert(id.clone());
            let parts = id.split('/').collect::<Vec<_>>();
            let module = match parts.as_slice() {
                ["crates" | "panels", _, ..] | ["src", _, _, ..] => parts[..2].join("/"),
                [top, _, ..] => top.to_string(),
                _ => "(root)".to_owned(),
            };
            if id == format!("{module}/src/lib.rs")
                || id == format!("{module}/mod.rs")
                || id == format!("{module}/main.rs")
            {
                modules.insert(module, id.clone());
            } else {
                modules.entry(module).or_insert(id.clone());
            }
            if let Some(dir) = id
                .strip_suffix("/src/lib.rs")
                .or_else(|| id.strip_suffix("/src/main.rs"))
            {
                modules
                    .entry(dir.rsplit('/').next().unwrap().to_owned())
                    .or_insert(id.clone());
            }
            modules
                .entry(name.split('.').next().unwrap().to_owned())
                .or_insert(id);
        } else {
            names.entry(name).or_default().push(id);
        }
    }
    let mut insert=db.prepare("INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?)")?;
    let mut refs = db.prepare(
        "SELECT src,target,refs.kind,line,file_path,is_test FROM refs JOIN nodes ON src=nodes.id",
    )?;
    let mut rows = refs.query([])?;
    while let Some(r) = rows.next()? {
        let (src, target, k, path, test): (String, String, String, String, bool) =
            (r.get(0)?, r.get(1)?, r.get(2)?, r.get(4)?, r.get(5)?);
        if !changed.files.contains(&path) && !relink.contains(&src) {
            continue;
        }
        let mut dst = &target;
        let mut confidence = "static_exact";
        if !matches!(k.as_str(), "IMPORTS" | "CONTAINS") {
            let simple = target.rsplit("::").next().unwrap();
            let Some(opts) = names.get(simple) else {
                continue;
            };
            let mut candidates = opts
                .iter()
                .filter(|id| {
                    !target.contains("::")
                        || id.ends_with(&format!(":{target}"))
                        || id.ends_with(&format!("::{target}"))
                        || target.rsplit_once("::").is_some_and(|(m, _)| {
                            id.ends_with(&format!("{}.rs:{simple}", m.rsplit("::").next().unwrap()))
                        })
                })
                .collect::<Vec<_>>();
            if candidates.len() > 1 {
                candidates.retain(|id| id.split_once(':').is_some_and(|(p, _)| p == path));
            }
            if candidates.len() != 1 {
                continue;
            }
            dst = candidates[0];
            confidence = "static_heuristic";
        }
        let meta = format!("{{\"line\":{}}}", r.get::<_, i64>(3)?);
        insert.execute(params![src, dst, k, path, confidence, meta])?;
        if test && k == "CALLS" {
            insert.execute(params![src, dst, "TESTS", path, confidence, meta])?;
        }
    }
    let resolve = |p: String| {
        if files.contains(&p) {
            Some(p)
        } else {
            modules.get(&p).cloned()
        }
    };
    let mut arches = db.prepare("SELECT a,b,weight FROM arches")?;
    let mut rows = arches.query([])?;
    while let Some(r) = rows.next()? {
        if let (Some(a), Some(b)) = (resolve(r.get(0)?), resolve(r.get(1)?)) {
            let meta = json!({"co_commits":r.get::<_,i64>(2)?}).to_string();
            for (x, y) in [(&a, &b), (&b, &a)] {
                insert.execute(params![x, y, "CO_CHANGES_WITH", x, "git_cochange", meta])?;
            }
        }
    }
    Ok(())
}
