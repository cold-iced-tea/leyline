use super::super::*;
use super::index::{Changed, ProcessedFile};
use crate::graph::strip_rust_comments;

fn rust_crate_src_dir(path: &str) -> Option<&str> {
    if path.starts_with("src/") {
        return Some("src");
    }
    if let Some(pos) = path.rfind("/src/") {
        return Some(&path[..pos + 4]);
    }
    None
}

fn rust_super_module_dir(path: &str, hops: usize) -> Option<String> {
    if hops == 0 {
        return None;
    }
    let mut dir = path.rsplit_once('/').map(|(d, _)| d)?;
    let extra_pops = if path.ends_with("/mod.rs") {
        hops
    } else {
        hops - 1
    };
    for _ in 0..extra_pops {
        dir = dir.rsplit_once('/').map(|(d, _)| d)?;
    }
    Some(dir.to_owned())
}

fn candidate_file_matches_dir_module(cand_file: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return cand_file == "lib.rs" || cand_file == "main.rs";
    }
    let matches_mod_or_file = cand_file
        .strip_prefix(dir)
        .is_some_and(|rest| rest == "/mod.rs" || rest == ".rs");
    if matches_mod_or_file {
        return true;
    }
    if dir == "src" || dir.ends_with("/src") {
        return cand_file
            .strip_prefix(dir)
            .is_some_and(|rest| rest == "/lib.rs" || rest == "/main.rs");
    }
    false
}

fn rust_enclosing_self_owners(src: &str) -> Option<(&str, &str)> {
    let (_, sym) = src.split_once(':')?;
    let (owner, _) = sym.rsplit_once("::")?;
    let base_path = owner.split_once(" as ").map_or(owner, |(ty, _)| ty);
    let type_name = base_path.rsplit("::").next().unwrap_or(base_path);
    if type_name.is_empty() {
        return None;
    }
    Some((owner, type_name))
}

fn candidate_matches_self_type(id: &str, owner: &str, type_name: &str, simple: &str) -> bool {
    let Some((_, cand_sym)) = id.split_once(':') else {
        return false;
    };
    let Some((cand_owner, cand_member)) = cand_sym.rsplit_once("::") else {
        return false;
    };
    if cand_member != simple {
        return false;
    }
    cand_owner == owner
        || cand_owner == type_name
        || cand_owner
            .strip_suffix(type_name)
            .is_some_and(|prefix| prefix.ends_with("::"))
}

pub(super) struct RustReexport {
    reexport_file: String,
    reexport_dir: String,
    mod_name: String,
    target_stem: String,
    orig_name: String,
}

pub(super) struct PyRelImport {
    target_stem: String,
    orig_name: String,
}

fn rust_anchored_path<'a>(path: &str, target: &'a str) -> Option<(String, &'a str)> {
    if let Some(rest) = target.strip_prefix("crate::") {
        if rest.is_empty() {
            return None;
        }
        let base = rust_crate_src_dir(path)?;
        return Some((base.to_owned(), rest));
    }
    if target.starts_with("super::") {
        let mut rest = target;
        let mut hops = 0usize;
        while let Some(next) = rest.strip_prefix("super::") {
            hops += 1;
            rest = next;
        }
        if rest.is_empty() {
            return None;
        }
        let base = rust_super_module_dir(path, hops)?;
        return Some((base, rest));
    }
    None
}

fn candidate_matches_anchored_rust_path(id: &str, base_dir: &str, rest: &str) -> bool {
    let Some((cand_file, cand_sym)) = id.split_once(':') else {
        return false;
    };
    if cand_sym == rest && candidate_file_matches_dir_module(cand_file, base_dir) {
        return true;
    }
    if let Some(prefix_with_sep) = rest.strip_suffix(cand_sym)
        && let Some(mod_prefix) = prefix_with_sep.strip_suffix("::")
        && !mod_prefix.is_empty()
    {
        let mod_path = mod_prefix.replace("::", "/");
        let full_dir = if base_dir.is_empty() {
            mod_path
        } else {
            format!("{base_dir}/{mod_path}")
        };
        return candidate_file_matches_dir_module(cand_file, &full_dir);
    }
    false
}

fn rust_reexport_matches_qualifier(
    re: &RustReexport,
    path: &str,
    has_sep: bool,
    mod_tail: Option<&str>,
    anchored: Option<&(String, &str)>,
    simple: &str,
) -> bool {
    if let Some((base_dir, rest)) = anchored {
        let qual_dir = if *rest == simple {
            base_dir.clone()
        } else if let Some((mod_prefix, _)) = rest.rsplit_once("::") {
            let mod_path = mod_prefix.replace("::", "/");
            if base_dir.is_empty() {
                mod_path
            } else {
                format!("{base_dir}/{mod_path}")
            }
        } else {
            return false;
        };
        return re.reexport_dir == qual_dir;
    }
    if has_sep {
        return mod_tail == Some(re.mod_name.as_str());
    }
    re.reexport_file == path
}

fn parse_alias_item(raw_item: &str) -> Option<(&str, &str)> {
    let item = raw_item.trim();
    if item.is_empty() || item == "*" || item == "self" {
        return None;
    }
    let mut parts = item.split_whitespace();
    let first = parts.next()?;
    match parts.next() {
        None => Some((first, first)),
        Some("as") => {
            let alias = parts.next()?;
            if parts.next().is_none() && !first.is_empty() && !alias.is_empty() {
                Some((first, alias))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_rust_pub_use_reexports(
    file_path: &str,
    stmt: &str,
    out: &mut HashMap<String, Vec<RustReexport>>,
) {
    if !file_path.ends_with(".rs") {
        return;
    }
    let cleaned_stmt = strip_rust_comments(stmt);
    let Some(rest) = cleaned_stmt.trim().strip_prefix("pub use ") else {
        return;
    };
    let rest = rest.trim().trim_end_matches(';').trim();

    let (reexport_dir, mod_name) = if let Some(dir) = file_path.strip_suffix("/mod.rs") {
        (
            dir.to_owned(),
            dir.rsplit('/').next().unwrap_or(dir).to_owned(),
        )
    } else if file_path.ends_with("/lib.rs")
        || file_path.ends_with("/main.rs")
        || file_path == "lib.rs"
        || file_path == "main.rs"
    {
        let dir = file_path.rsplit_once('/').map_or("", |(d, _)| d);
        (dir.to_owned(), "crate".to_owned())
    } else if let Some(stem) = file_path.strip_suffix(".rs") {
        (
            stem.to_owned(),
            stem.rsplit('/').next().unwrap_or(stem).to_owned(),
        )
    } else {
        return;
    };

    let resolve_prefix = |raw_prefix: &str| -> Option<String> {
        let p = raw_prefix.trim();
        let (base, sub) = if let Some(after) = p.strip_prefix("self::") {
            (reexport_dir.clone(), after)
        } else if p == "self" {
            (reexport_dir.clone(), "")
        } else if let Some(after) = p.strip_prefix("crate::") {
            let csrc = rust_crate_src_dir(file_path).unwrap_or("");
            (csrc.to_owned(), after)
        } else if p == "crate" {
            let csrc = rust_crate_src_dir(file_path).unwrap_or("");
            (csrc.to_owned(), "")
        } else if p.starts_with("super::") || p == "super" {
            let mut r = p;
            let mut hops = 0usize;
            while let Some(next) = r.strip_prefix("super::") {
                hops += 1;
                r = next;
            }
            if r == "super" {
                hops += 1;
                r = "";
            }
            let sdir = rust_super_module_dir(file_path, hops)?;
            (sdir, r)
        } else {
            (reexport_dir.clone(), p)
        };
        let sub_path = sub.trim().replace("::", "/");
        if base.is_empty() && sub_path.is_empty() {
            return None;
        }
        Some(if base.is_empty() {
            sub_path
        } else if sub_path.is_empty() {
            base
        } else {
            format!("{base}/{sub_path}")
        })
    };

    let mut push_item = |target_stem: &str, raw_item: &str| {
        let Some((orig, alias)) = parse_alias_item(raw_item) else {
            return;
        };
        out.entry(alias.to_owned()).or_default().push(RustReexport {
            reexport_file: file_path.to_owned(),
            reexport_dir: reexport_dir.clone(),
            mod_name: mod_name.clone(),
            target_stem: target_stem.to_owned(),
            orig_name: orig.to_owned(),
        });
    };

    if let Some((prefix, group)) = rest.split_once("::{") {
        let Some(inner) = group.strip_suffix('}') else {
            return;
        };
        let Some(target_stem) = resolve_prefix(prefix) else {
            return;
        };
        for raw_item in inner.split(',') {
            push_item(&target_stem, raw_item);
        }
    } else if let Some((prefix, last)) = rest.rsplit_once("::") {
        let Some(target_stem) = resolve_prefix(prefix) else {
            return;
        };
        push_item(&target_stem, last);
    }
}

fn parse_py_relative_import(
    caller_path: &str,
    stmt: &str,
    out: &mut HashMap<String, HashMap<String, Vec<PyRelImport>>>,
) {
    let trimmed = stmt.trim();
    let Some(after_from) = trimmed.strip_prefix("from ") else {
        return;
    };
    let Some((mod_spec, import_list)) = after_from.split_once(" import ") else {
        return;
    };
    let mod_spec = mod_spec.trim();
    let dots = mod_spec.bytes().take_while(|&b| b == b'.').count();
    if dots == 0 {
        return;
    }
    let mut base_dir = caller_path.rsplit_once('/').map_or("", |(d, _)| d);
    for _ in 1..dots {
        let Some((parent, _)) = base_dir.rsplit_once('/') else {
            base_dir = "";
            break;
        };
        base_dir = parent;
    }
    let rel_mod = &mod_spec[dots..];
    let target_stem = if rel_mod.is_empty() {
        base_dir.to_owned()
    } else {
        let rel_path = rel_mod.replace('.', "/");
        if base_dir.is_empty() {
            rel_path
        } else {
            format!("{base_dir}/{rel_path}")
        }
    };
    if target_stem.is_empty() {
        return;
    }
    let mut uncommented = String::with_capacity(import_list.len());
    for line in import_list.lines() {
        let code = line.split_once('#').map_or(line, |(before, _)| before);
        uncommented.push_str(code);
        uncommented.push('\n');
    }
    let cleaned = uncommented
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')');
    let file_map = out.entry(caller_path.to_owned()).or_default();
    for raw_item in cleaned.split(',') {
        let Some((orig, alias)) = parse_alias_item(raw_item) else {
            continue;
        };
        file_map
            .entry(alias.to_owned())
            .or_default()
            .push(PyRelImport {
                target_stem: target_stem.clone(),
                orig_name: orig.to_owned(),
            });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_ref_target<'a, S, K, F>(
    src: &str,
    path: &str,
    target: &str,
    k: &str,
    rust_reexports: &HashMap<String, Vec<RustReexport>>,
    py_file_imports: Option<&HashMap<String, Vec<PyRelImport>>>,
    lookup_name: F,
    candidates: &mut Vec<&'a str>,
) -> Option<&'a str>
where
    S: AsRef<str> + 'a,
    K: AsRef<str> + 'a,
    F: Fn(&str) -> Option<&'a [(S, K)]>,
{
    let simple = target.rsplit("::").next().unwrap();
    let mod_tail = target
        .rsplit_once("::")
        .map(|(m, _)| m.rsplit("::").next().unwrap());
    let has_sep = mod_tail.is_some();
    let is_rust_path = path.ends_with(".rs");
    let is_py_path = path.ends_with(".py");
    let anchored_rust = if is_rust_path && has_sep {
        rust_anchored_path(path, target)
    } else {
        None
    };
    let is_self_local =
        is_rust_path && mod_tail == Some("self") && target.strip_prefix("self::") == Some(simple);
    let self_type_owners = if is_rust_path
        && mod_tail == Some("Self")
        && target.strip_prefix("Self::") == Some(simple)
    {
        rust_enclosing_self_owners(src)
    } else {
        None
    };

    candidates.clear();
    if let Some(opts) = lookup_name(simple) {
        for (id_ref, node_kind_ref) in opts {
            let id = id_ref.as_ref();
            let node_kind = node_kind_ref.as_ref();
            if k == "CALLS" && node_kind == "type" {
                continue;
            }
            if has_sep {
                let matches_colon = id.len() > target.len()
                    && id.ends_with(target)
                    && id.as_bytes()[id.len() - target.len() - 1] == b':';
                let cand_file = id.split_once(':').map(|(f, _)| f);
                let matches_relative_anchor = !matches_colon
                    && (if is_self_local {
                        cand_file == Some(path)
                    } else if let Some((owner, type_name)) = self_type_owners {
                        candidate_matches_self_type(id, owner, type_name, simple)
                    } else if let Some((ref base_dir, rest)) = anchored_rust {
                        candidate_matches_anchored_rust_path(id, base_dir, rest)
                    } else {
                        false
                    });
                let matches_mod = !matches_colon
                    && !matches_relative_anchor
                    && anchored_rust.is_none()
                    && mod_tail.is_some_and(|m_last| {
                        id.strip_suffix(simple)
                            .and_then(|p| {
                                p.strip_suffix("/mod.rs:")
                                    .or_else(|| p.strip_suffix(".rs:"))
                                    .or_else(|| p.strip_suffix("/__init__.py:"))
                                    .or_else(|| p.strip_suffix(".py:"))
                            })
                            .is_some_and(|p| {
                                p == m_last
                                    || p.strip_suffix(m_last)
                                        .is_some_and(|rest| rest.ends_with('/'))
                            })
                    });
                if !matches_colon && !matches_relative_anchor && !matches_mod {
                    continue;
                }
            }
            candidates.push(id);
        }
    }

    if is_rust_path && let Some(entries) = rust_reexports.get(simple) {
        for re in entries {
            if !rust_reexport_matches_qualifier(
                re,
                path,
                has_sep,
                mod_tail,
                anchored_rust.as_ref(),
                simple,
            ) {
                continue;
            }
            if let Some(orig_opts) = lookup_name(re.orig_name.as_str()) {
                for (id_ref, node_kind_ref) in orig_opts {
                    let id = id_ref.as_ref();
                    let node_kind = node_kind_ref.as_ref();
                    if k == "CALLS" && node_kind == "type" {
                        continue;
                    }
                    if let Some((cand_file, cand_sym)) = id.split_once(':')
                        && cand_sym == re.orig_name
                        && candidate_file_matches_dir_module(cand_file, &re.target_stem)
                        && !candidates.contains(&id)
                    {
                        candidates.push(id);
                    }
                }
            }
        }
    }

    if is_py_path
        && !has_sep
        && let Some(imports) = py_file_imports.and_then(|m| m.get(simple))
    {
        let mut narrowed: Vec<&'a str> = Vec::new();
        for imp in imports {
            if let Some(orig_opts) = lookup_name(imp.orig_name.as_str()) {
                for (id_ref, node_kind_ref) in orig_opts {
                    let id = id_ref.as_ref();
                    let node_kind = node_kind_ref.as_ref();
                    if k == "CALLS" && node_kind == "type" {
                        continue;
                    }
                    if id
                        .strip_suffix(imp.orig_name.as_str())
                        .and_then(|p| {
                            p.strip_suffix("/__init__.py:")
                                .or_else(|| p.strip_suffix(".py:"))
                        })
                        .is_some_and(|stem| stem == imp.target_stem)
                        && !narrowed.contains(&id)
                    {
                        narrowed.push(id);
                    }
                }
            }
        }
        if narrowed.len() == 1 {
            *candidates = narrowed;
        }
    }

    if candidates.len() > 1 {
        candidates.retain(|id| id.split_once(':').is_some_and(|(p, _)| p == path));
    }
    if candidates.len() == 1 {
        Some(candidates[0])
    } else {
        None
    }
}

fn register_file_module(
    id: &str,
    name: &str,
    files: &mut HashSet<String>,
    modules: &mut HashMap<String, String>,
) {
    files.insert(id.to_owned());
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
        modules.insert(module, id.to_owned());
    } else {
        modules.entry(module).or_insert_with(|| id.to_owned());
    }
    if let Some(dir) = id
        .strip_suffix("/src/lib.rs")
        .or_else(|| id.strip_suffix("/src/main.rs"))
    {
        modules
            .entry(dir.rsplit('/').next().unwrap().to_owned())
            .or_insert_with(|| id.to_owned());
    }
    modules
        .entry(name.split('.').next().unwrap().to_owned())
        .or_insert_with(|| id.to_owned());
}

fn link_arches(
    db: &Connection,
    files: &HashSet<String>,
    modules: &HashMap<String, String>,
    insert: &mut rusqlite::CachedStatement<'_>,
) -> Result<()> {
    let resolve = |p: String| {
        if files.contains(&p) {
            Some(p)
        } else {
            modules.get(&p).cloned()
        }
    };
    let mut arches = db.prepare_cached("SELECT a,b,weight FROM arches")?;
    let mut rows = arches.query([])?;
    let mut emitted: HashSet<(String, String)> = HashSet::new();
    while let Some(r) = rows.next()? {
        let weight = r.get::<_, i64>(2)?;
        if weight < 1 {
            continue;
        }
        if let (Some(a), Some(b)) = (resolve(r.get(0)?), resolve(r.get(1)?)) {
            if a == b {
                continue;
            }
            let pair = if a <= b {
                (a.clone(), b.clone())
            } else {
                (b.clone(), a.clone())
            };
            if !emitted.insert(pair) {
                continue;
            }
            let meta = json!({"co_commits":weight}).to_string();
            for (x, y) in [(&a, &b), (&b, &a)] {
                insert.execute(params![x, y, "CO_CHANGES_WITH", x, "git_cochange", meta])?;
            }
        }
    }
    Ok(())
}

pub(super) fn link_cold(db: &Connection, processed: &[ProcessedFile]) -> Result<()> {
    let mut names: HashMap<&str, Vec<(&str, &str)>> = HashMap::with_capacity(4096);
    let mut node_is_test: HashMap<&str, bool> = HashMap::with_capacity(8192);
    let mut file_nodes: Vec<(&str, &str)> = Vec::new();
    let mut rust_reexports: HashMap<String, Vec<RustReexport>> = HashMap::new();
    let mut py_rel_imports: HashMap<String, HashMap<String, Vec<PyRelImport>>> = HashMap::new();

    for item in processed {
        let ProcessedFile::Parsed {
            rel_path,
            extracted,
            ..
        } = item
        else {
            continue;
        };
        if extracted.has_error {
            continue;
        }
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(extracted.nodes.len());
        for node in &extracted.nodes {
            if !seen_ids.insert(node.id.as_str()) {
                continue;
            }
            node_is_test.insert(node.id.as_str(), node.callable_test);
            if node.dirty {
                continue;
            }
            if node.kind == "file" {
                file_nodes.push((node.id.as_str(), node.name.as_str()));
            } else {
                names
                    .entry(node.name.as_str())
                    .or_default()
                    .push((node.id.as_str(), node.kind));
            }
        }
        let is_rs = rel_path.ends_with(".rs");
        let is_py = rel_path.ends_with(".py");
        if is_rs || is_py {
            for r in &extracted.refs {
                if r.kind == "IMPORTS" {
                    if is_rs && r.target.trim_start().starts_with("pub use ") {
                        parse_rust_pub_use_reexports(rel_path, &r.target, &mut rust_reexports);
                    } else if is_py && r.target.trim_start().starts_with("from .") {
                        parse_py_relative_import(rel_path, &r.target, &mut py_rel_imports);
                    }
                }
            }
        }
    }

    let mut insert = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?)",
    )?;
    let mut insert_batch = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?)",
    )?;
    let mut meta_pool: [String; 16] = std::array::from_fn(|_| String::with_capacity(24));
    let mut edge_buf: Vec<(&str, &str, &str, &str, &'static str)> = Vec::with_capacity(16);
    let mut candidates: Vec<&str> = Vec::with_capacity(8);

    macro_rules! push_edge {
        ($src:expr, $dst:expr, $k:expr, $path:expr, $conf:expr, $line:expr) => {{
            use std::fmt::Write;
            let idx = edge_buf.len();
            meta_pool[idx].clear();
            let _ = write!(meta_pool[idx], "{{\"line\":{}}}", $line);
            edge_buf.push(($src, $dst, $k, $path, $conf));
            if edge_buf.len() == 16 {
                insert_batch.execute(params![
                    edge_buf[0].0,
                    edge_buf[0].1,
                    edge_buf[0].2,
                    edge_buf[0].3,
                    edge_buf[0].4,
                    meta_pool[0],
                    edge_buf[1].0,
                    edge_buf[1].1,
                    edge_buf[1].2,
                    edge_buf[1].3,
                    edge_buf[1].4,
                    meta_pool[1],
                    edge_buf[2].0,
                    edge_buf[2].1,
                    edge_buf[2].2,
                    edge_buf[2].3,
                    edge_buf[2].4,
                    meta_pool[2],
                    edge_buf[3].0,
                    edge_buf[3].1,
                    edge_buf[3].2,
                    edge_buf[3].3,
                    edge_buf[3].4,
                    meta_pool[3],
                    edge_buf[4].0,
                    edge_buf[4].1,
                    edge_buf[4].2,
                    edge_buf[4].3,
                    edge_buf[4].4,
                    meta_pool[4],
                    edge_buf[5].0,
                    edge_buf[5].1,
                    edge_buf[5].2,
                    edge_buf[5].3,
                    edge_buf[5].4,
                    meta_pool[5],
                    edge_buf[6].0,
                    edge_buf[6].1,
                    edge_buf[6].2,
                    edge_buf[6].3,
                    edge_buf[6].4,
                    meta_pool[6],
                    edge_buf[7].0,
                    edge_buf[7].1,
                    edge_buf[7].2,
                    edge_buf[7].3,
                    edge_buf[7].4,
                    meta_pool[7],
                    edge_buf[8].0,
                    edge_buf[8].1,
                    edge_buf[8].2,
                    edge_buf[8].3,
                    edge_buf[8].4,
                    meta_pool[8],
                    edge_buf[9].0,
                    edge_buf[9].1,
                    edge_buf[9].2,
                    edge_buf[9].3,
                    edge_buf[9].4,
                    meta_pool[9],
                    edge_buf[10].0,
                    edge_buf[10].1,
                    edge_buf[10].2,
                    edge_buf[10].3,
                    edge_buf[10].4,
                    meta_pool[10],
                    edge_buf[11].0,
                    edge_buf[11].1,
                    edge_buf[11].2,
                    edge_buf[11].3,
                    edge_buf[11].4,
                    meta_pool[11],
                    edge_buf[12].0,
                    edge_buf[12].1,
                    edge_buf[12].2,
                    edge_buf[12].3,
                    edge_buf[12].4,
                    meta_pool[12],
                    edge_buf[13].0,
                    edge_buf[13].1,
                    edge_buf[13].2,
                    edge_buf[13].3,
                    edge_buf[13].4,
                    meta_pool[13],
                    edge_buf[14].0,
                    edge_buf[14].1,
                    edge_buf[14].2,
                    edge_buf[14].3,
                    edge_buf[14].4,
                    meta_pool[14],
                    edge_buf[15].0,
                    edge_buf[15].1,
                    edge_buf[15].2,
                    edge_buf[15].3,
                    edge_buf[15].4,
                    meta_pool[15],
                ])?;
                edge_buf.clear();
            }
        }};
    }

    type ColdEdge<'a> = (&'a str, &'a str, &'static str, &'a str, &'static str, usize);
    fn resolve_cold_item<'a>(
        item: &'a ProcessedFile,
        names: &'a HashMap<&'a str, Vec<(&'a str, &'a str)>>,
        node_is_test: &HashMap<&'a str, bool>,
        rust_reexports: &HashMap<String, Vec<RustReexport>>,
        py_rel_imports: &HashMap<String, HashMap<String, Vec<PyRelImport>>>,
        candidates: &mut Vec<&'a str>,
        out: &mut Vec<ColdEdge<'a>>,
    ) {
        let ProcessedFile::Parsed {
            rel_path,
            extracted,
            ..
        } = item
        else {
            return;
        };
        if extracted.has_error {
            return;
        }
        let path = rel_path.as_str();
        let py_file_imports = if path.ends_with(".py") {
            py_rel_imports.get(path)
        } else {
            None
        };
        for r in &extracted.refs {
            let src = r.src.as_str();
            let Some(&test) = node_is_test.get(src) else {
                continue;
            };
            let target = r.target.as_str();
            let k = r.kind;
            let mut dst = target;
            let mut confidence = "static_exact";
            if !matches!(k, "IMPORTS" | "CONTAINS") {
                let Some(resolved) = resolve_ref_target(
                    src,
                    path,
                    target,
                    k,
                    rust_reexports,
                    py_file_imports,
                    |name| names.get(name).map(Vec::as_slice),
                    candidates,
                ) else {
                    continue;
                };
                dst = resolved;
                confidence = "static_heuristic";
            }
            out.push((src, dst, k, path, confidence, r.line));
            if test && k == "CALLS" {
                out.push((src, dst, "TESTS", path, confidence, r.line));
            }
        }
    }

    if processed.len() >= 16 {
        let workers = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8)
            .min(processed.len());
        let chunk_size = processed.len().div_ceil(workers);
        let names_ref = &names;
        let test_ref = &node_is_test;
        let reexp_ref = &rust_reexports;
        let py_ref = &py_rel_imports;
        let chunks: Vec<Vec<ColdEdge<'_>>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for slice in processed.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut cands = Vec::with_capacity(8);
                    let mut local = Vec::new();
                    for item in slice {
                        resolve_cold_item(
                            item, names_ref, test_ref, reexp_ref, py_ref, &mut cands, &mut local,
                        );
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("link_cold worker panicked"))
                .collect()
        });
        for chunk in chunks {
            for (src, dst, k, path, confidence, line) in chunk {
                push_edge!(src, dst, k, path, confidence, line);
            }
        }
    } else {
        let mut local = Vec::new();
        for item in processed {
            local.clear();
            resolve_cold_item(
                item,
                &names,
                &node_is_test,
                &rust_reexports,
                &py_rel_imports,
                &mut candidates,
                &mut local,
            );
            for &(src, dst, k, path, confidence, line) in &local {
                push_edge!(src, dst, k, path, confidence, line);
            }
        }
    }
    for (idx, e) in edge_buf.iter().enumerate() {
        insert.execute(params![e.0, e.1, e.2, e.3, e.4, meta_pool[idx]])?;
    }
    file_nodes.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut files: HashSet<String> = HashSet::with_capacity(file_nodes.len());
    let mut modules: HashMap<String, String> = HashMap::new();
    for (id, name) in file_nodes {
        register_file_module(id, name, &mut files, &mut modules);
    }
    link_arches(db, &files, &modules, &mut insert)?;
    Ok(())
}

// Keep unresolved references so adding a new candidate also fixes unchanged callers.
pub(super) fn link(db: &Connection, changed: &Changed, is_cold: bool) -> Result<()> {
    let mut rust_reexports: HashMap<String, Vec<RustReexport>> = HashMap::new();
    let mut py_rel_imports: HashMap<String, HashMap<String, Vec<PyRelImport>>> = HashMap::new();
    {
        let mut imp_stmt = db.prepare_cached("SELECT src,target FROM refs WHERE kind='IMPORTS'")?;
        let mut imp_rows = imp_stmt.query([])?;
        while let Some(r) = imp_rows.next()? {
            let src = r.get_ref(0)?.as_str()?;
            let target = r.get_ref(1)?.as_str()?;
            let file_path = src.split_once(':').map_or(src, |(f, _)| f);
            if file_path.ends_with(".rs") && target.trim_start().starts_with("pub use ") {
                parse_rust_pub_use_reexports(file_path, target, &mut rust_reexports);
            } else if file_path.ends_with(".py") && target.trim_start().starts_with("from .") {
                parse_py_relative_import(file_path, target, &mut py_rel_imports);
            }
        }
    }
    let mut relink = HashSet::new();
    if !is_cold {
        db.execute("DELETE FROM edges WHERE kind='CO_CHANGES_WITH'", [])?;
        let mut del_file = db.prepare_cached("DELETE FROM edges WHERE src_file=?")?;
        for path in &changed.files {
            del_file.execute([path])?;
        }
        let mut changed_rust_mods: HashSet<String> = HashSet::new();
        for f in &changed.files {
            if let Some(dir) = f.strip_suffix("/mod.rs") {
                changed_rust_mods.insert(dir.rsplit('/').next().unwrap_or(dir).to_owned());
            } else if f.ends_with("/lib.rs")
                || f.ends_with("/main.rs")
                || f == "lib.rs"
                || f == "main.rs"
            {
                changed_rust_mods.insert("crate".to_owned());
                changed_rust_mods.insert("super".to_owned());
            } else if let Some(stem) = f.strip_suffix(".rs") {
                changed_rust_mods.insert(stem.rsplit('/').next().unwrap_or(stem).to_owned());
            }
        }
        // Resolve all references from a caller if any candidate for one of its names
        // (or an aliased re-export / relative import target) changed.
        let mut stmt = db.prepare_cached(
            "SELECT src,target FROM refs WHERE kind NOT IN ('IMPORTS','CONTAINS')",
        )?;
        let mut pending = stmt.query([])?;
        while let Some(row) = pending.next()? {
            let src: String = row.get(0)?;
            let target: String = row.get(1)?;
            let simple = target.rsplit("::").next().unwrap();
            let src_file = src.split_once(':').map_or(src.as_str(), |(f, _)| f);
            let direct_hit = changed.names.contains(simple);
            let reexport_hit = rust_reexports.get(simple).is_some_and(|entries| {
                entries.iter().any(|re| {
                    changed.names.contains(&re.orig_name)
                        || changed.files.contains(&re.reexport_file)
                })
            });
            let py_import_hit = py_rel_imports
                .get(src_file)
                .and_then(|m| m.get(simple))
                .is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|imp| changed.names.contains(&imp.orig_name))
                });
            let mod_hit = !changed_rust_mods.is_empty()
                && target.rsplit_once("::").is_some_and(|(m, _)| {
                    let mt = m.rsplit("::").next().unwrap();
                    changed_rust_mods.contains(mt) || mt == "super" || mt == "crate"
                });
            if direct_hit || reexport_hit || py_import_hit || mod_hit {
                relink.insert(src);
            }
        }
        let mut delete = db.prepare_cached("DELETE FROM edges WHERE src_id=?")?;
        for src in &relink {
            delete.execute([src])?;
        }
    }

    let mut names: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut modules = HashMap::new();
    let mut files = HashSet::new();
    let mut node_meta: HashMap<String, (String, bool)> = HashMap::new();
    let mut nodes = db.prepare_cached(
        "SELECT id,name,kind,file_path,is_test,quarantined FROM nodes ORDER BY id",
    )?;
    let mut rows = nodes.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let name: String = r.get(1)?;
        let node_kind: String = r.get(2)?;
        let file_path: String = r.get(3)?;
        let is_test: bool = r.get(4)?;
        let quarantined: bool = r.get(5)?;
        node_meta.insert(id.clone(), (file_path, is_test));
        if quarantined {
            continue;
        }
        if node_kind == "file" {
            register_file_module(&id, &name, &mut files, &mut modules);
        } else {
            names.entry(name).or_default().push((id, node_kind));
        }
    }
    let mut insert = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?)",
    )?;
    let mut insert_batch = db.prepare_cached(
        "INSERT INTO edges(src_id,dst_id,kind,src_file,confidence,metadata_json) VALUES(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?),(?,?,?,?,?,?)",
    )?;
    let mut edge_buf: Vec<(String, String, String, String, &'static str, String)> =
        Vec::with_capacity(16);
    let flush_edges = |buf: &mut Vec<(String, String, String, String, &'static str, String)>,
                       batch_stmt: &mut rusqlite::CachedStatement<'_>,
                       single_stmt: &mut rusqlite::CachedStatement<'_>|
     -> Result<()> {
        if buf.len() == 16 {
            batch_stmt.execute(params![
                buf[0].0, buf[0].1, buf[0].2, buf[0].3, buf[0].4, buf[0].5, buf[1].0, buf[1].1,
                buf[1].2, buf[1].3, buf[1].4, buf[1].5, buf[2].0, buf[2].1, buf[2].2, buf[2].3,
                buf[2].4, buf[2].5, buf[3].0, buf[3].1, buf[3].2, buf[3].3, buf[3].4, buf[3].5,
                buf[4].0, buf[4].1, buf[4].2, buf[4].3, buf[4].4, buf[4].5, buf[5].0, buf[5].1,
                buf[5].2, buf[5].3, buf[5].4, buf[5].5, buf[6].0, buf[6].1, buf[6].2, buf[6].3,
                buf[6].4, buf[6].5, buf[7].0, buf[7].1, buf[7].2, buf[7].3, buf[7].4, buf[7].5,
                buf[8].0, buf[8].1, buf[8].2, buf[8].3, buf[8].4, buf[8].5, buf[9].0, buf[9].1,
                buf[9].2, buf[9].3, buf[9].4, buf[9].5, buf[10].0, buf[10].1, buf[10].2, buf[10].3,
                buf[10].4, buf[10].5, buf[11].0, buf[11].1, buf[11].2, buf[11].3, buf[11].4,
                buf[11].5, buf[12].0, buf[12].1, buf[12].2, buf[12].3, buf[12].4, buf[12].5,
                buf[13].0, buf[13].1, buf[13].2, buf[13].3, buf[13].4, buf[13].5, buf[14].0,
                buf[14].1, buf[14].2, buf[14].3, buf[14].4, buf[14].5, buf[15].0, buf[15].1,
                buf[15].2, buf[15].3, buf[15].4, buf[15].5,
            ])?;
        } else {
            for e in buf.iter() {
                single_stmt.execute(params![e.0, e.1, e.2, e.3, e.4, e.5])?;
            }
        }
        buf.clear();
        Ok(())
    };
    let mut refs = db.prepare_cached("SELECT src,target,kind,line FROM refs")?;
    let mut rows = refs.query([])?;
    let mut candidates: Vec<&str> = Vec::with_capacity(8);
    while let Some(r) = rows.next()? {
        let src = r.get_ref(0)?.as_str()?;
        let target = r.get_ref(1)?.as_str()?;
        let k = r.get_ref(2)?.as_str()?;
        let Some((path_str, test)) = node_meta.get(src) else {
            continue;
        };
        let path = path_str.as_str();
        let test = *test;
        if !is_cold && !changed.files.contains(path) && !relink.contains(src) {
            continue;
        }
        let mut dst = target;
        let mut confidence = "static_exact";
        if !matches!(k, "IMPORTS" | "CONTAINS") {
            let py_file_imports = if path.ends_with(".py") {
                py_rel_imports.get(path)
            } else {
                None
            };
            let Some(resolved) = resolve_ref_target(
                src,
                path,
                target,
                k,
                &rust_reexports,
                py_file_imports,
                |name| names.get(name).map(Vec::as_slice),
                &mut candidates,
            ) else {
                continue;
            };
            dst = resolved;
            confidence = "static_heuristic";
        }
        let line: i64 = r.get(3)?;
        let meta = format!("{{\"line\":{line}}}");
        edge_buf.push((
            src.to_owned(),
            dst.to_owned(),
            k.to_owned(),
            path.to_owned(),
            confidence,
            meta.clone(),
        ));
        if edge_buf.len() == 16 {
            flush_edges(&mut edge_buf, &mut insert_batch, &mut insert)?;
        }
        if test && k == "CALLS" {
            edge_buf.push((
                src.to_owned(),
                dst.to_owned(),
                "TESTS".to_owned(),
                path.to_owned(),
                confidence,
                meta,
            ));
            if edge_buf.len() == 16 {
                flush_edges(&mut edge_buf, &mut insert_batch, &mut insert)?;
            }
        }
    }
    if !edge_buf.is_empty() {
        flush_edges(&mut edge_buf, &mut insert_batch, &mut insert)?;
    }
    link_arches(db, &files, &modules, &mut insert)?;
    Ok(())
}
