//! Polyglot Rust + Python module-level IMPORTS graph resolution and cycle detection.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use tree_sitter::{Node, Parser};

const MAX_USE_TREE_DEPTH: usize = 64;
/// Hard cap on `Cargo.toml` manifest bytes read during graph crate discovery (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

pub fn check(db: &Connection, root: &Path, args: &V) -> Result<V> {
    let check_cycles = args["cycles"].as_bool().unwrap_or(true);
    ensure!(check_cycles, "specify at least one check (e.g. --cycles)");

    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut stmt = db.prepare("SELECT file_path, language FROM files ORDER BY file_path")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        files.insert(r.get::<_, String>(0)?, r.get::<_, String>(1)?);
    }

    let mut quarantined_files: Vec<String> = Vec::new();
    let mut qstmt = db.prepare(
        "SELECT DISTINCT file_path FROM nodes WHERE quarantined != 0 ORDER BY file_path",
    )?;
    let mut qrows = qstmt.query([])?;
    while let Some(r) = qrows.next()? {
        quarantined_files.push(r.get::<_, String>(0)?);
    }

    let symlinked_files = find_symlinked_source_files(root)?;

    let py_files: HashSet<&str> = files
        .iter()
        .filter(|(_, lang)| lang.as_str() == "python")
        .map(|(p, _)| p.as_str())
        .collect();
    let rs_files: HashSet<&str> = files
        .iter()
        .filter(|(_, lang)| lang.as_str() == "rust")
        .map(|(p, _)| p.as_str())
        .collect();
    let mut errors: Vec<String> = Vec::new();
    let rs_crates = discover_rust_crates(root, &rs_files, &mut errors);
    let has_manifest_errors = !errors.is_empty();

    let mut py_parser = Parser::new();
    py_parser.set_language(&tree_sitter_python::LANGUAGE.into())?;

    let mut mod_nodes: HashSet<String> = HashSet::new();
    let mut mstmt = db.prepare("SELECT id FROM nodes WHERE kind='module'")?;
    let mut mrows = mstmt.query([])?;
    while let Some(r) = mrows.next()? {
        mod_nodes.insert(r.get::<_, String>(0)?);
    }

    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut estmt = db.prepare(
        "SELECT src_id, dst_id, src_file FROM edges WHERE kind='IMPORTS' ORDER BY src_file, id",
    )?;
    let mut erows = estmt.query([])?;
    while let Some(r) = erows.next()? {
        let src_id: String = r.get(0)?;
        let raw_import: String = r.get(1)?;
        let src_file: String = r.get(2)?;
        let Some(lang) = files.get(&src_file).map(String::as_str) else {
            continue;
        };
        let targets = match lang {
            "python" => resolve_python_import(&mut py_parser, &src_file, &raw_import, &py_files),
            "rust" => {
                let inline_depth = inline_mod_depth(&src_id, &src_file, &mod_nodes);
                match resolve_rust_import(
                    &src_file,
                    &raw_import,
                    inline_depth,
                    &rs_files,
                    &rs_crates,
                ) {
                    Ok(t) => t,
                    Err(e) => {
                        errors.push(format!("{src_file}: {e}"));
                        Vec::new()
                    }
                }
            }
            _ => Vec::new(),
        };
        for dst in targets {
            if dst != src_file {
                adj.entry(src_file.clone()).or_default().insert(dst);
            }
        }
    }

    let resolved_import_edges: usize = adj.values().map(BTreeSet::len).sum();
    let raw_cycles = find_cycles(&adj);
    let cycles: Vec<V> = raw_cycles
        .into_iter()
        .map(|nodes| {
            let mut langs: BTreeSet<&str> = BTreeSet::new();
            for n in &nodes {
                if let Some(l) = files.get(n) {
                    langs.insert(l.as_str());
                }
            }
            let language = if langs.len() == 1 {
                langs.into_iter().next().unwrap().to_owned()
            } else {
                "polyglot".to_owned()
            };
            let path = nodes.join(" -> ");
            json!({
                "language": language,
                "nodes": nodes,
                "path": path,
            })
        })
        .collect();

    let ok = cycles.is_empty()
        && quarantined_files.is_empty()
        && symlinked_files.is_empty()
        && errors.is_empty();
    let status = if ok {
        "ok"
    } else if !cycles.is_empty() {
        "cycles_detected"
    } else if !quarantined_files.is_empty() {
        "quarantined_files"
    } else if !symlinked_files.is_empty() {
        "symlinked_files"
    } else if has_manifest_errors {
        "manifest_error"
    } else {
        "parse_limit_exceeded"
    };
    Ok(json!({
        "status": status,
        "ok": ok,
        "cycles": cycles,
        "quarantined_files": quarantined_files,
        "symlinked_files": symlinked_files,
        "errors": errors,
        "checked_files": files.len(),
        "resolved_import_edges": resolved_import_edges,
    }))
}

fn find_symlinked_source_files(root: &Path) -> Result<Vec<String>> {
    let mut symlinks = BTreeSet::new();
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
        if !entry.file_type().is_some_and(|t| t.is_symlink()) {
            continue;
        }
        let p = entry.path();
        if matches!(p.extension().and_then(|e| e.to_str()), Some("rs" | "py")) {
            let rel = p
                .strip_prefix(root)?
                .to_str()
                .context("non UTF-8 symlink path")?;
            symlinks.insert(rel.to_owned());
        }
    }
    Ok(symlinks.into_iter().collect())
}

fn find_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut color: HashMap<&str, u8> = HashMap::new();
    let mut path: Vec<&str> = Vec::new();
    let mut frames: Vec<(&str, Option<std::collections::btree_set::Iter<'_, String>>)> = Vec::new();
    let mut unique: BTreeSet<Vec<String>> = BTreeSet::new();

    for node in adj.keys() {
        let start = node.as_str();
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        color.insert(start, 1);
        path.push(start);
        frames.push((start, adj.get(start).map(BTreeSet::iter)));

        while let Some((_, iter_opt)) = frames.last_mut() {
            if let Some(next_node) = iter_opt.as_mut().and_then(Iterator::next) {
                let v = next_node.as_str();
                match color.get(v).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = path.iter().position(|&x| x == v) {
                            let cycle: Vec<String> =
                                path[pos..].iter().map(|&s| s.to_owned()).collect();
                            unique.insert(canonical_cycle(cycle));
                        }
                    }
                    0 => {
                        color.insert(v, 1);
                        path.push(v);
                        frames.push((v, adj.get(v).map(BTreeSet::iter)));
                    }
                    _ => {}
                }
            } else {
                let (u, _) = frames.pop().unwrap();
                path.pop();
                color.insert(u, 2);
            }
        }
    }

    unique.into_iter().collect()
}

fn canonical_cycle(mut cycle: Vec<String>) -> Vec<String> {
    if cycle.is_empty() {
        return cycle;
    }
    let min_idx = cycle
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| a.cmp(b))
        .map(|(i, _)| i)
        .unwrap_or(0);
    cycle.rotate_left(min_idx);
    cycle.push(cycle[0].clone());
    cycle
}

// ---------- Python IMPORTS resolution ----------

fn node_text<'a>(n: Node<'_>, src: &'a str) -> &'a str {
    &src[n.byte_range()]
}

fn extract_dotted_parts<'a>(n: Node<'_>, src: &'a str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut cursor = n.walk();
    for child in n.named_children(&mut cursor) {
        if child.kind() == "identifier" {
            let t = node_text(child, src).trim();
            if !t.is_empty() {
                parts.push(t);
            }
        }
    }
    if parts.is_empty() {
        for seg in node_text(n, src).split('.') {
            let t = seg.trim();
            if !t.is_empty() {
                parts.push(t);
            }
        }
    }
    parts
}

fn resolve_python_parts_with_ancestors(
    base: &[&str],
    parts: &[&str],
    py_files: &HashSet<&str>,
) -> Vec<String> {
    let mut full: Vec<&str> = Vec::with_capacity(base.len() + parts.len());
    full.extend_from_slice(base);
    full.extend_from_slice(parts);
    if full.is_empty() {
        return py_files
            .get("__init__.py")
            .map(|&s| vec![s.to_owned()])
            .unwrap_or_default();
    }
    let joined = full.join("/");
    let file_cand = format!("{joined}.py");
    let init_cand = format!("{joined}/__init__.py");
    let target = if py_files.contains(file_cand.as_str()) {
        Some(file_cand)
    } else if py_files.contains(init_cand.as_str()) {
        Some(init_cand)
    } else {
        None
    };

    let Some(target) = target else {
        return Vec::new();
    };

    let mut out = Vec::new();
    // Emit ancestor package __init__.py files for dotted Python imports.
    for k in 1..parts.len() {
        let mut prefix: Vec<&str> = Vec::with_capacity(base.len() + k);
        prefix.extend_from_slice(base);
        prefix.extend_from_slice(&parts[..k]);
        let ancestor_init = format!("{}/__init__.py", prefix.join("/"));
        if py_files.contains(ancestor_init.as_str()) {
            out.push(ancestor_init);
        }
    }
    out.push(target);
    out
}

fn python_ancestor_roots(src_file: &str) -> Vec<Vec<&str>> {
    let mut dir: Vec<&str> = src_file.split('/').collect();
    dir.pop(); // drop filename
    let mut roots = Vec::with_capacity(dir.len() + 1);
    loop {
        roots.push(dir.clone());
        if dir.is_empty() {
            break;
        }
        dir.pop();
    }
    roots
}

fn resolve_python_absolute(
    src_file: &str,
    parts: &[&str],
    py_files: &HashSet<&str>,
) -> Vec<String> {
    if parts.is_empty() {
        return Vec::new();
    }
    for root in python_ancestor_roots(src_file) {
        let found = resolve_python_parts_with_ancestors(&root, parts, py_files);
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

fn resolve_python_import(
    parser: &mut Parser,
    src_file: &str,
    raw: &str,
    py_files: &HashSet<&str>,
) -> Vec<String> {
    let Some(tree) = parser.parse(raw, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let mut out = Vec::new();
    let mut cursor = root.walk();

    for stmt in root.named_children(&mut cursor) {
        match stmt.kind() {
            "import_statement" => {
                let mut sc = stmt.walk();
                for child in stmt.named_children(&mut sc) {
                    let target_node = match child.kind() {
                        "dotted_name" => Some(child),
                        "aliased_import" => child.child_by_field_name("name"),
                        _ => None,
                    };
                    if let Some(dn) = target_node {
                        let parts = extract_dotted_parts(dn, raw);
                        out.extend(resolve_python_absolute(src_file, &parts, py_files));
                    }
                }
            }
            "import_from_statement" => {
                let Some(mod_node) = stmt.child_by_field_name("module_name") else {
                    continue;
                };
                let mut dots = 0usize;
                let mut base_mod: Vec<&str> = Vec::new();
                match mod_node.kind() {
                    "dotted_name" => {
                        base_mod = extract_dotted_parts(mod_node, raw);
                    }
                    "relative_import" => {
                        let mut rc = mod_node.walk();
                        for child in mod_node.named_children(&mut rc) {
                            match child.kind() {
                                "import_prefix" => {
                                    dots = node_text(child, raw)
                                        .bytes()
                                        .filter(|&b| b == b'.')
                                        .count();
                                }
                                "dotted_name" => {
                                    base_mod = extract_dotted_parts(child, raw);
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => continue,
                }
                if dots == 0 && base_mod.as_slice() == ["__future__"] {
                    continue;
                }

                let mut items: Vec<Vec<&str>> = Vec::new();
                let mut sc = stmt.walk();
                for child in stmt.named_children(&mut sc) {
                    if child.id() == mod_node.id() {
                        continue;
                    }
                    match child.kind() {
                        "dotted_name" => {
                            let p = extract_dotted_parts(child, raw);
                            if !p.is_empty() {
                                items.push(p);
                            }
                        }
                        "aliased_import" => {
                            if let Some(name_node) = child.child_by_field_name("name") {
                                let p = extract_dotted_parts(name_node, raw);
                                if !p.is_empty() {
                                    items.push(p);
                                }
                            }
                        }
                        "wildcard_import" => {}
                        _ => {}
                    }
                }

                if dots > 0 {
                    let mut dir: Vec<&str> = src_file.split('/').collect();
                    dir.pop(); // drop filename
                    let pops = dots - 1;
                    if pops > dir.len() {
                        continue;
                    }
                    dir.truncate(dir.len() - pops);
                    if items.is_empty() {
                        out.extend(resolve_python_parts_with_ancestors(
                            &dir, &base_mod, py_files,
                        ));
                    } else {
                        for item in items {
                            let mut sub = base_mod.clone();
                            sub.extend(item);
                            let found = resolve_python_parts_with_ancestors(&dir, &sub, py_files);
                            if !found.is_empty() {
                                out.extend(found);
                            } else {
                                out.extend(resolve_python_parts_with_ancestors(
                                    &dir, &base_mod, py_files,
                                ));
                            }
                        }
                    }
                } else if items.is_empty() {
                    out.extend(resolve_python_absolute(src_file, &base_mod, py_files));
                } else {
                    for item in items {
                        let mut sub = base_mod.clone();
                        sub.extend(item);
                        let found = resolve_python_absolute(src_file, &sub, py_files);
                        if !found.is_empty() {
                            out.extend(found);
                        } else {
                            out.extend(resolve_python_absolute(src_file, &base_mod, py_files));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    out
}

// ---------- Rust IMPORTS resolution ----------

fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

fn validate_literal_rel_manifest_path(rel_toml: &str) -> Result<&str> {
    ensure!(
        !rel_toml.is_empty() && !rel_toml.bytes().any(|b| b == 0),
        "refusing invalid manifest path `{rel_toml}`"
    );
    let path = Path::new(rel_toml);
    ensure!(
        !path.is_absolute(),
        "refusing absolute manifest path `{rel_toml}`"
    );
    let mut has_component = false;
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(_) => has_component = true,
            _ => anyhow::bail!("refusing invalid manifest path `{rel_toml}`"),
        }
    }
    ensure!(has_component, "refusing empty manifest path `{rel_toml}`");
    Ok(rel_toml)
}

fn read_confined_manifest(root: &Path, rel_toml: &str) -> Result<Option<String>> {
    let rel = validate_literal_rel_manifest_path(rel_toml)?;
    let file = match query::open_confined_regular_file(root, rel) {
        Ok(file) => file,
        Err(err) if is_not_found(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading manifest `{rel}`"))?;
    ensure!(
        buf.len() <= MAX_MANIFEST_BYTES,
        "refusing oversized manifest `{rel}` exceeding {MAX_MANIFEST_BYTES} bytes"
    );
    let text =
        String::from_utf8(buf).with_context(|| format!("invalid UTF-8 in manifest `{rel}`"))?;
    Ok(Some(text))
}

fn parse_cargo_toml_crate_name(root: &Path, rel_toml: &str) -> Result<Option<String>> {
    let Some(text) = read_confined_manifest(root, rel_toml)? else {
        return Ok(None);
    };
    let mut section = String::new();
    let mut pkg_name: Option<String> = None;
    let mut lib_name: Option<String> = None;

    for raw_line in text.lines() {
        // Strip comments outside double-quoted strings.
        let mut line = String::with_capacity(raw_line.len());
        let mut in_str = false;
        let mut escaped = false;
        for ch in raw_line.chars() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
                line.push(ch);
            } else if ch == '"' {
                in_str = true;
                line.push(ch);
            } else if ch == '#' {
                break;
            } else {
                line.push(ch);
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some(end) = rest.find(']')
        {
            section = rest[..end].trim().to_owned();
            continue;
        }
        if matches!(section.as_str(), "package" | "lib")
            && let Some((key, val)) = trimmed.split_once('=')
            && key.trim() == "name"
        {
            let val = val.trim();
            if let Some(inner) = val.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
                && !inner.is_empty()
            {
                if section == "lib" {
                    lib_name = Some(inner.replace('-', "_"));
                } else {
                    pkg_name = Some(inner.replace('-', "_"));
                }
            }
        }
    }
    Ok(lib_name.or(pkg_name))
}

/// Map normalized Rust crate name (hyphens replaced by underscores) -> crate `src` prefix
/// (e.g. `"leyline_core" -> "crates/leyline-core/src"`, or root `"my_crate" -> "src"`).
fn discover_rust_crates(
    root: &Path,
    rs_files: &HashSet<&str>,
    errors: &mut Vec<String>,
) -> HashMap<String, String> {
    let mut crates = HashMap::new();
    let mut sorted_rs: Vec<&str> = rs_files.iter().copied().collect();
    sorted_rs.sort_unstable();
    for path in sorted_rs {
        if path == "src/lib.rs" {
            match parse_cargo_toml_crate_name(root, "Cargo.toml") {
                Ok(Some(name)) => {
                    crates.insert(name, "src".to_owned());
                }
                Ok(None) => {}
                Err(e) => errors.push(format!("Cargo.toml: {e}")),
            }
        } else if let Some(prefix) = path.strip_suffix("/src/lib.rs") {
            let rel_toml = format!("{prefix}/Cargo.toml");
            match parse_cargo_toml_crate_name(root, &rel_toml) {
                Ok(toml_name) => {
                    let crate_name = toml_name.or_else(|| {
                        prefix
                            .rsplit('/')
                            .next()
                            .map(|dir_name| dir_name.replace('-', "_"))
                    });
                    if let Some(name) = crate_name {
                        crates.insert(name, format!("{prefix}/src"));
                    }
                }
                Err(e) => errors.push(format!("{rel_toml}: {e}")),
            }
        }
    }
    crates
}

fn rust_crate_src_and_mod_path(src_file: &str) -> (String, Vec<String>) {
    let (crate_src, rel) = if let Some(idx) = src_file.find("/src/") {
        (&src_file[..idx + 4], &src_file[idx + 5..])
    } else if let Some(rest) = src_file.strip_prefix("src/") {
        ("src", rest)
    } else {
        ("", src_file)
    };
    let rel_no_ext = rel.strip_suffix(".rs").unwrap_or(rel);
    let mut parts: Vec<String> = rel_no_ext
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if matches!(
        parts.last().map(String::as_str),
        Some("lib" | "main" | "mod")
    ) {
        parts.pop();
    }
    (crate_src.to_owned(), parts)
}

fn inline_mod_depth(src_id: &str, src_file: &str, mod_nodes: &HashSet<String>) -> usize {
    let Some(rest) = src_id
        .strip_prefix(src_file)
        .and_then(|s| s.strip_prefix(':'))
    else {
        return 0;
    };
    let mut depth = 0;
    let mut acc = String::new();
    for seg in rest.split("::") {
        if !acc.is_empty() {
            acc.push_str("::");
        }
        acc.push_str(seg);
        let cand = format!("{src_file}:{acc}");
        if mod_nodes.contains(&cand) {
            depth += 1;
        }
    }
    depth
}

pub(crate) fn strip_rust_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut block_depth: usize = 0;

    while let Some(ch) = chars.next() {
        if block_depth > 0 {
            if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                block_depth += 1;
            } else if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                block_depth -= 1;
                if block_depth == 0 {
                    out.push(' ');
                }
            }
        } else if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for c in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            block_depth = 1;
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_rust_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    match rest.chars().next() {
        None => Some(rest),
        Some(c) if c.is_whitespace() || c == '(' => Some(rest),
        _ => None,
    }
}

fn parse_rust_use_declaration(raw: &str) -> Result<(bool, Vec<Vec<String>>)> {
    let cleaned = strip_rust_comments(raw);
    let mut s = cleaned.trim();
    let mut is_pub = false;
    if let Some(after_pub) = strip_rust_keyword(s, "pub") {
        is_pub = true;
        s = after_pub.trim_start();
        if s.starts_with('(')
            && let Some(end) = s.find(')')
        {
            s = s[end + 1..].trim_start();
        }
    }
    let Some(rest) = strip_rust_keyword(s, "use") else {
        return Ok((is_pub, Vec::new()));
    };
    let rest = rest.trim().trim_end_matches(';').trim();
    let mut paths = Vec::new();
    expand_use_tree(rest, &mut paths)?;
    Ok((is_pub, paths))
}

fn clean_rust_segment(seg: &str) -> &str {
    seg.strip_prefix("r#").unwrap_or(seg)
}

fn strip_rust_alias(leaf: &str) -> String {
    let mut out = String::with_capacity(leaf.len());
    for tok in leaf.split_whitespace() {
        if tok == "as" {
            break;
        }
        out.push_str(tok);
    }
    out
}

fn expand_use_tree(root_tree: &str, out: &mut Vec<Vec<String>>) -> Result<()> {
    let mut work: Vec<(&str, Vec<String>, usize)> = vec![(root_tree, Vec::new(), 0)];

    while let Some((tree, prefix, depth)) = work.pop() {
        ensure!(
            depth <= MAX_USE_TREE_DEPTH,
            "Rust use tree nesting depth exceeds limit ({MAX_USE_TREE_DEPTH})"
        );
        let tree = tree.trim();
        if tree.is_empty() {
            continue;
        }
        if let Some(brace_start) = tree.find('{') {
            let head = tree[..brace_start].trim().trim_end_matches("::").trim();
            let mut next_prefix = prefix;
            if !head.is_empty() {
                for seg in head.split("::").map(str::trim).filter(|s| !s.is_empty()) {
                    let seg = clean_rust_segment(seg);
                    if !seg.is_empty() {
                        next_prefix.push(seg.to_owned());
                    }
                }
            }
            if let Some(brace_end) = tree.rfind('}') {
                let inner = &tree[brace_start + 1..brace_end];
                let items = split_top_level_commas(inner);
                for item in items.into_iter().rev() {
                    work.push((item, next_prefix.clone(), depth + 1));
                }
            }
            continue;
        }
        let no_alias = strip_rust_alias(tree);
        let mut full = prefix;
        for seg in no_alias
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if seg == "*" {
                continue;
            }
            if seg == "self" && !full.is_empty() {
                continue;
            }
            let seg = clean_rust_segment(seg);
            if !seg.is_empty() {
                full.push(seg.to_owned());
            }
        }
        if !full.is_empty() {
            out.push(full);
        }
    }
    Ok(())
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn resolve_rust_mod_path(
    crate_src: &str,
    mod_segments: &[String],
    rs_files: &HashSet<&str>,
    preferred_roots: &[&str],
) -> Option<String> {
    let join_prefix = |rel: &str| -> String {
        if crate_src.is_empty() {
            rel.to_owned()
        } else {
            format!("{crate_src}/{rel}")
        }
    };

    // Try longest prefix first (so `crate::a::b::Item` resolves to `a/b.rs` before `a.rs`).
    for len in (1..=mod_segments.len()).rev() {
        let joined = mod_segments[..len].join("/");
        let file_cand = join_prefix(&format!("{joined}.rs"));
        if rs_files.contains(file_cand.as_str()) {
            return Some(file_cand);
        }
        let mod_cand = join_prefix(&format!("{joined}/mod.rs"));
        if rs_files.contains(mod_cand.as_str()) {
            return Some(mod_cand);
        }
    }

    // Fall back to crate root (preserving main.rs vs lib.rs ownership).
    for &root_file in preferred_roots {
        let cand = join_prefix(root_file);
        if rs_files.contains(cand.as_str()) {
            return Some(cand);
        }
    }
    None
}

fn is_facade_file(src_file: &str) -> bool {
    src_file == "lib.rs"
        || src_file.ends_with("/lib.rs")
        || src_file == "mod.rs"
        || src_file.ends_with("/mod.rs")
}

fn is_direct_child_module(src_crate: &str, src_mod: &[String], dst_file: &str) -> bool {
    let (dst_crate, dst_mod) = rust_crate_src_and_mod_path(dst_file);
    src_crate == dst_crate && dst_mod.len() == src_mod.len() + 1 && dst_mod.starts_with(src_mod)
}

fn same_crate_roots(src_file: &str) -> &'static [&'static str] {
    if src_file == "main.rs" || src_file.ends_with("/main.rs") {
        &["main.rs"]
    } else if src_file == "lib.rs" || src_file.ends_with("/lib.rs") {
        &["lib.rs"]
    } else {
        &["lib.rs", "main.rs"]
    }
}

fn resolve_rust_import(
    src_file: &str,
    raw: &str,
    inline_depth: usize,
    rs_files: &HashSet<&str>,
    rs_crates: &HashMap<String, String>,
) -> Result<Vec<String>> {
    let (is_pub, paths) = parse_rust_use_declaration(raw)?;
    let (crate_src, mod_path) = rust_crate_src_and_mod_path(src_file);
    let own_roots = same_crate_roots(src_file);
    let mut out = Vec::new();

    for segments in paths {
        if segments.is_empty() {
            continue;
        }
        let resolved = match segments[0].as_str() {
            "crate" => resolve_rust_mod_path(&crate_src, &segments[1..], rs_files, own_roots),
            "self" => {
                let mut combined = mod_path.clone();
                combined.extend_from_slice(&segments[1..]);
                resolve_rust_mod_path(&crate_src, &combined, rs_files, own_roots)
            }
            "super" => {
                let super_count = segments
                    .iter()
                    .take_while(|s| s.as_str() == "super")
                    .count();
                let rest = &segments[super_count..];
                if super_count <= inline_depth {
                    // `super` stays inside the same file (e.g. `#[cfg(test)] mod tests { use super::*; }`).
                    if rest.is_empty() {
                        continue;
                    }
                    let mut combined = mod_path.clone();
                    combined.extend_from_slice(rest);
                    resolve_rust_mod_path(&crate_src, &combined, rs_files, own_roots)
                } else {
                    let file_pops = super_count - inline_depth;
                    if file_pops > mod_path.len() {
                        continue;
                    }
                    let mut base = mod_path[..mod_path.len() - file_pops].to_vec();
                    base.extend_from_slice(rest);
                    resolve_rust_mod_path(&crate_src, &base, rs_files, own_roots)
                }
            }
            first => {
                // First check if `first` is a child module of `src_file` (e.g. `pub use db::Engine;` in `lib.rs`).
                let mut child_path = mod_path.clone();
                child_path.extend_from_slice(&segments);
                let child_first = {
                    let mut p = mod_path.clone();
                    p.push(first.to_owned());
                    p
                };
                let first_exists_as_child = {
                    let join_prefix = |rel: &str| -> String {
                        if crate_src.is_empty() {
                            rel.to_owned()
                        } else {
                            format!("{crate_src}/{rel}")
                        }
                    };
                    let j = child_first.join("/");
                    rs_files.contains(join_prefix(&format!("{j}.rs")).as_str())
                        || rs_files.contains(join_prefix(&format!("{j}/mod.rs")).as_str())
                };
                if first_exists_as_child {
                    resolve_rust_mod_path(&crate_src, &child_path, rs_files, own_roots)
                } else if let Some(other_crate_src) = rs_crates.get(first) {
                    resolve_rust_mod_path(other_crate_src, &segments[1..], rs_files, &["lib.rs"])
                } else {
                    None
                }
            }
        };

        if let Some(dst) = resolved {
            if dst == src_file {
                continue;
            }
            // Idiomatic Rust facade re-export (`pub use child::Item;` in `lib.rs`/`mod.rs`)
            // is direct parent-to-child visibility wiring, not a circular module dependency.
            if is_pub
                && is_facade_file(src_file)
                && is_direct_child_module(&crate_src, &mod_path, &dst)
            {
                continue;
            }
            out.push(dst);
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_comment_stripping_handles_nested_blocks_and_unicode() {
        let raw =
            "use /* outer /* nested */ still comment */ crate::café::Item; // trailing café\n";
        let stripped = strip_rust_comments(raw);
        assert!(stripped.contains("crate::café::Item;"), "{stripped}");
        assert!(!stripped.contains("nested"), "{stripped}");
        assert!(!stripped.contains("still comment"), "{stripped}");
    }

    #[test]
    fn rust_use_parser_handles_tabs_raw_idents_and_depth_limit() {
        let (is_pub, paths) =
            parse_rust_use_declaration("pub\tuse\tcrate::r#match::r#type\tas\tAlias;").unwrap();
        assert!(is_pub);
        assert_eq!(paths, vec![vec!["crate", "match", "type"]]);

        // Deeply nested use tree fails closed.
        let mut deep = String::from("use a::");
        for _ in 0..(MAX_USE_TREE_DEPTH + 5) {
            deep.push_str("{b::");
        }
        deep.push('c');
        for _ in 0..(MAX_USE_TREE_DEPTH + 5) {
            deep.push('}');
        }
        deep.push(';');
        assert!(parse_rust_use_declaration(&deep).is_err());
    }

    #[test]
    fn iterative_find_cycles_handles_deep_chain_without_stack_overflow() {
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let n = 5000usize;
        for i in 0..n {
            let from = format!("m_{i:05}.rs");
            let to = format!("m_{:05}.rs", (i + 1) % n);
            adj.entry(from).or_default().insert(to);
        }
        let cycles = find_cycles(&adj);
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].len(), n + 1);
        assert_eq!(cycles[0][0], "m_00000.rs");
        assert_eq!(cycles[0][n], "m_00000.rs");
    }
}
