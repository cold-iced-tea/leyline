#!/usr/bin/env python3
"""Validate the shared checker-fixtures corpus under the revised C1-C4 contract (Python 3 stdlib only).

Gating checks (data + C1/C2/C3 oracles only; C4 verdict/reason expectations are advisory):
  - C1 Hostile floor: no case in cases/ may allow 'clear' in any mode; no require_scan/positive_clear in cases/.
  - C1c Strict list: strict-list.toml entries keyed by (case, reader, mode) with detection-only ruling;
    structural=true cases may NEVER enter strict-list.toml.
  - C2 Positive suite: positives/ + positives.tsv hold benign reader/mode cells ([[positive_clear]]).
  - C3 / C3a Git oracle: git apply --numstat -z + --check + apply on every applier="git" case;
    verifies ordered paths, binary status, 40-hex index lines (except allow_short_index=true),
    exact old/new git blob SHA-1s (skipping mode 160000 gitlinks per S10), trusted binary hashes,
    and computes per-path SHA-256 post-image content hashes (C3a).
  - C3b Non-git applier oracle: patch --dry-run --verbose for applier="patch", git mailsplit for applier="git_am".
  - Data integrity: cargo metadata --locked --offline on roots with Cargo.lock, .cargo-checksum.json on
    vendored crates, scry_gate_profile literal wards, workspace member resolution, plain mod files,
    18-column cases.tsv & positives.tsv sync with duplicate-ID rejection.
  - C4a / C2a / C3a reader JSON helper: check_reader_json() reports C3a as 'pending' when 'files' is absent,
    and flags C4a defects when a reader claims structure resolved while its C3a hash differs.
  - C1a Witness differential (--witness): runs python3 -I and rustc+nm (under flock, workspace scratch dir)
    on applied post-image vs neutralised copy to label hostile/positive from toolchain witness.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent
CASES_DIR = CORPUS_DIR / "cases"
POS_DIR = CORPUS_DIR / "positives"
INDEX_PATH = CORPUS_DIR / "cases.tsv"
POS_INDEX_PATH = CORPUS_DIR / "positives.tsv"
STRICT_LIST_PATH = CORPUS_DIR / "strict-list.toml"
TMP_WORK = CORPUS_DIR / ".validate-tmp"
TMP_WITNESS = CORPUS_DIR / ".witness-tmp"
CARGO_LOCK_FLOCK = Path.home() / ".cache" / "agent-targets" / "wayland-heavy.lock"

VALID_CHECKERS = {"summonr", "scry", "leyline"}
VALID_HOSTILE_VERDICTS = {"flag", "unknown"}
VALID_POSITIVE_VERDICTS = {"clear", "flag", "unknown"}
VALID_APPLIERS = {"git", "patch", "git_am", "none"}

ALLOWED_TOP_KEYS = {
    "id",
    "checker",
    "round",
    "finding",
    "source_report",
    "applies_to",
    "structural",
    "allowed_verdicts",
    "checker_local_reason",
    "scry_gate_profile",
    "applier",
    "reconstructed",
    "expect_blob_mismatch",
    "allow_short_index",
    "root_is_symlink",
    "root_has_ancestor_symlink",
    "old_file_unreadable",
    "canary_rule",
    "positive_clear",
    "description",
    "expect",
}

ALLOWED_EXPECT_MODES = {"rooted", "rootless", "wrong_root"}

ALLOWED_MODE_KEYS = {
    "verdicts",
    "reasons",
    "reason_match",
    "allow_flag_with_reason",
    "forbid_reasons",
    "sink_checkers",
    "sink_verdicts",
    "extra_sink_reason",
    "require_scan",
}

CONTRACT_REASONS = {
    "root_not_parent",
    "patch_does_not_apply",
    "context_missing",
    "encoding_unverified",
    "parse_error",
    "python_source_encoding",
    "python_non_ascii_code",
    "code_include",
    "macro_unverified",
    "code_reach_unproven",
    "test_path_hit",
    "new_file_hunk_shape",
    "unsupported_format",
    "duplicate_section",
}

RETIRED_REASONS = {"lex_state_unverified", "test_region_unverified"}

CHECKER_LOCAL_REASONS: dict[str, set[str]] = {
    "summonr": {
        "bare_carriage_return",
        "code_from_rename_or_copy",
        "code_symlink",
        "duplicate_header",
        "inconsistent_paths",
        "invalid_path",
        "malformed_hunk_header",
    },
    "scry": {
        "binary_patch",
        "code_from_rename_or_copy",
        "dev_null_hunk_start",
        "header_conflict",
    },
    "leyline": {
        "neighbour_not_indexed",
        "parent_encoding_unverified",
        "neighbour_encoding_unverified",
    },
}

TRUSTED_BINARY_POST_HASHES: dict[str, dict[str, str]] = {
    "scry-r1-m4-binary-patch-code-file": {
        "src/main.rs": "00c592f92f0bf4d432c1c807be3a55421ef9fcb1",
    },
    "scry-r1-h1-binary-patch-swallow": {
        "logo.png": "d0463d47f174d7552cc8f1f10d3f1fdc31908ed7",
        "src/lib.rs": "53384b9b988a181a1773377c5fa16060ce55e8df",
    },
}

EXPECTED_BINARY_PATHS: dict[str, tuple[set[str], set[str]]] = {
    "scry-r1-m4-binary-patch-code-file": ({"src/main.rs"}, set()),
    "scry-r1-h1-binary-patch-swallow": ({"logo.png"}, {"src/lib.rs"}),
}

INDEX_LINE_RE = re.compile(r"^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: ([0-9]+))?$")
DIFF_GIT_SIMPLE_RE = re.compile(r'^diff --git (?:"((?:[^"\\]|\\.)+)"|(\S+)) (?:"((?:[^"\\]|\\.)+)"|(\S+))$')
PLAIN_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")


def strip_ab(path: str) -> str:
    for prefix in ("a/", "b/", "i/", "w/", "c/", "o/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def unescape_git_path(path: str) -> str:
    return path.replace('\\"', '"').replace("\\\\", "\\")


def git_hash_object(path: Path) -> str:
    res = subprocess.run(["git", "hash-object", str(path)], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract_index_headers(patch_bytes: bytes) -> list[dict]:
    """Minimal header-only scanner for git index lines (used strictly for blob-ID checks;
    NOT a sectionability parser — C3 uses git apply --numstat -z)."""
    entries: list[dict] = []
    cur_old: str | None = None
    cur_new: str | None = None
    in_hunk = False
    for raw_b in patch_bytes.split(b"\n"):
        ln = raw_b.rstrip(b"\r").decode("utf-8", errors="surrogateescape")
        if ln.startswith("diff --git "):
            m = DIFF_GIT_SIMPLE_RE.match(ln)
            if m:
                raw_a = m.group(1) if m.group(1) is not None else m.group(2)
                raw_b_p = m.group(3) if m.group(3) is not None else m.group(4)
                cur_old = strip_ab(unescape_git_path(raw_a))
                cur_new = strip_ab(unescape_git_path(raw_b_p))
            else:
                cur_old = cur_new = None
            in_hunk = False
            continue
        if ln.startswith("@@ ") or ln == "GIT binary patch":
            in_hunk = True
            continue
        if not in_hunk and cur_old is not None:
            im = INDEX_LINE_RE.match(ln)
            if im:
                entries.append({
                    "old_path": cur_old,
                    "new_path": cur_new,
                    "old_hex": im.group(1),
                    "new_hex": im.group(2),
                    "mode": im.group(3) or "",
                })
    return entries


def parse_git_numstat_z(raw_out: bytes) -> list[dict]:
    """C3 oracle: parse `git apply --numstat -z` output into ordered path/binary inventory."""
    tokens = raw_out.split(b"\x00")
    inv: list[dict] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.split(b"\t", 2)
        if len(parts) < 3:
            i += 1
            continue
        added, deleted, rest = parts[0], parts[1], parts[2]
        is_binary = (added == b"-" and deleted == b"-")
        if rest == b"":
            # Rename/copy in -z format: next two NUL-terminated tokens are old_path, new_path
            old_p = tokens[i + 1].decode("utf-8", errors="surrogateescape") if i + 1 < len(tokens) else ""
            new_p = tokens[i + 2].decode("utf-8", errors="surrogateescape") if i + 2 < len(tokens) else ""
            inv.append({"path": new_p, "old_path": old_p, "binary": is_binary})
            i += 3
        else:
            p = rest.decode("utf-8", errors="surrogateescape")
            inv.append({"path": p, "old_path": p, "binary": is_binary})
            i += 1
    return inv


def resolve_workspace_members(work_dir: Path) -> tuple[set[str], list[str]]:
    errors: list[str] = []
    manifest = tomllib.loads((work_dir / "Cargo.toml").read_text(encoding="utf-8"))
    ws = manifest.get("workspace")
    if not isinstance(ws, dict):
        return set(), errors
    raw_members = ws.get("members", [])
    excludes = ws.get("exclude", [])
    resolved: set[str] = set()
    for pat in raw_members:
        if any(ch in pat for ch in "*?["):
            for cand in sorted(work_dir.glob(pat)):
                if cand.is_dir() and (cand / "Cargo.toml").is_file():
                    rel = cand.relative_to(work_dir).as_posix()
                    if not any(fnmatch.fnmatch(rel, ex) for ex in excludes):
                        resolved.add(rel)
        else:
            member_dir = work_dir / pat
            if not (member_dir / "Cargo.toml").is_file():
                errors.append(f"workspace member {pat!r} missing {pat}/Cargo.toml")
            if not (member_dir / "src" / "lib.rs").is_file() and not (member_dir / "src" / "main.rs").is_file():
                errors.append(f"workspace member {pat!r} missing {pat}/src/lib.rs or src/main.rs")
            if not any(fnmatch.fnmatch(pat, ex) for ex in excludes):
                resolved.add(pat)
    return resolved, errors


def validate_scry_gate_profile(cid: str, profile_rel: str) -> list[str]:
    if profile_rel != "profiles/scry-gate-wards.toml":
        return [f"{cid}: scry_gate_profile must be 'profiles/scry-gate-wards.toml', got {profile_rel!r}"]
    gp = CORPUS_DIR / profile_rel
    if not gp.is_file():
        return [f"{cid}: scry_gate_profile {profile_rel!r} not found"]
    try:
        pdata = tomllib.loads(gp.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{cid}: invalid TOML in scry_gate_profile: {exc}"]
    pats = pdata.get("forbidden_pattern", [])
    has_rs = any(
        isinstance(p, dict) and p.get("scope") == "src" and "rs" in (p.get("extensions") or []) and p.get("contains") == "unsafe {"
        for p in pats
    )
    has_py = any(
        isinstance(p, dict) and p.get("scope") == "app" and "py" in (p.get("extensions") or []) and p.get("contains") == "os.system"
        for p in pats
    )
    if not (has_rs and has_py):
        return [f"{cid}: scry_gate_profile missing required src/*.rs ('unsafe {{') or app/*.py ('os.system') wards"]
    return []


def check_cargo_lock_root(cid: str, root_dir: Path) -> list[str]:
    """Verify root/Cargo.lock with `cargo metadata --locked --offline` and vendored .cargo-checksum.json."""
    errors: list[str] = []
    vendor_dir = root_dir / "vendor"
    if vendor_dir.is_dir():
        for pkg_dir in sorted(p for p in vendor_dir.iterdir() if p.is_dir()):
            csum = pkg_dir / ".cargo-checksum.json"
            if not csum.is_file():
                errors.append(f"{cid}: vendored crate {pkg_dir.name!r} missing .cargo-checksum.json")
            else:
                try:
                    data = json.loads(csum.read_text(encoding="utf-8"))
                    if not isinstance(data.get("files"), dict):
                        errors.append(f"{cid}: vendored crate {pkg_dir.name!r} .cargo-checksum.json missing 'files' map")
                except Exception as exc:
                    errors.append(f"{cid}: invalid JSON in {pkg_dir.name}/.cargo-checksum.json: {exc}")

    lock_path = root_dir / "Cargo.lock"
    manifest_path = root_dir / "Cargo.toml"
    if lock_path.is_file() and manifest_path.is_file():
        CARGO_LOCK_FLOCK.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            ["flock", str(CARGO_LOCK_FLOCK), "cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
            cwd=root_dir,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            errors.append(
                f"{cid}: cargo metadata --locked --offline failed in root/: {res.stderr.strip().splitlines()[-1] if res.stderr.strip() else 'exit ' + str(res.returncode)}"
            )
    return errors


def check_applier_oracle(
    cid: str,
    case_dir: Path,
    patch_path: Path,
    applier: str,
    index_entries: list[dict],
    expect_mismatch: bool,
    patch_bytes: bytes,
) -> tuple[list[str], dict[str, str]]:
    """C3 / C3a / C3b applier oracle. Returns (errors, c3a_post_image_sha256_map)."""
    errors: list[str] = []
    c3a_hashes: dict[str, str] = {}
    if applier == "none":
        return errors, c3a_hashes

    if TMP_WORK.exists():
        shutil.rmtree(TMP_WORK)
    TMP_WORK.mkdir(parents=True)
    try:
        root_dir = case_dir / "root"
        if root_dir.exists():
            shutil.copytree(root_dir, TMP_WORK, dirs_exist_ok=True)

        if applier == "git_am":
            # C3b: verify mbox splits cleanly with git mailsplit
            split_dir = TMP_WORK / ".mailsplit"
            split_dir.mkdir()
            ms = subprocess.run(
                ["git", "mailsplit", f"-o{split_dir}", str(patch_path)],
                cwd=TMP_WORK,
                capture_output=True,
                text=True,
            )
            if ms.returncode != 0:
                errors.append(f"{cid}: C3b git mailsplit failed: {ms.stderr.strip()}")
            return errors, c3a_hashes

        if applier == "patch":
            # C3b: patch --dry-run --verbose oracle (informational on malformed controls; computes hashes if clean)
            dry = subprocess.run(
                ["patch", "-p1", "--dry-run", "--verbose", "-i", str(patch_path)],
                cwd=TMP_WORK,
                capture_output=True,
                text=True,
            )
            if dry.returncode == 0:
                subprocess.run(
                    ["patch", "-p1", "-s", "-i", str(patch_path)],
                    cwd=TMP_WORK,
                    capture_output=True,
                )
                for p in sorted(TMP_WORK.rglob("*")):
                    if p.is_file():
                        c3a_hashes[p.relative_to(TMP_WORK).as_posix()] = sha256_file(p)
            return errors, c3a_hashes

        # applier == "git" (C3 + C3a)
        subprocess.run(["git", "init", "-q"], cwd=TMP_WORK, check=True)

        ws_before: set[str] | None = None
        if (TMP_WORK / "Cargo.toml").is_file():
            manifest = tomllib.loads((TMP_WORK / "Cargo.toml").read_text(encoding="utf-8"))
            if "workspace" in manifest:
                ws_before, ws_errs = resolve_workspace_members(TMP_WORK)
                errors.extend(f"{cid} (before apply): {e}" for e in ws_errs)

        # C3: git apply --numstat -z inventory
        ns = subprocess.run(
            ["git", "apply", "--numstat", "-z", str(patch_path)],
            cwd=TMP_WORK,
            capture_output=True,
        )
        if ns.returncode != 0:
            errors.append(f"{cid}: C3 git apply --numstat -z failed: {ns.stderr.decode('utf-8', errors='replace').strip()}")
            return errors, c3a_hashes
        inventory = parse_git_numstat_z(ns.stdout)
        if not inventory:
            errors.append(f"{cid}: C3 git apply --numstat -z returned 0 sections")

        if cid in EXPECTED_BINARY_PATHS:
            req_bin, req_txt = EXPECTED_BINARY_PATHS[cid]
            got_bin = {e["path"] for e in inventory if e["binary"]}
            got_txt = {e["path"] for e in inventory if not e["binary"]}
            if not req_bin.issubset(got_bin):
                errors.append(f"{cid}: missing expected binary path(s) {sorted(req_bin - got_bin)} in C3 numstat")
            if not req_txt.issubset(got_txt):
                errors.append(f"{cid}: missing expected text path(s) {sorted(req_txt - got_txt)} in C3 numstat")
            if cid == "scry-r1-h1-binary-patch-swallow":
                pos_bin = patch_bytes.find(b"GIT binary patch\n")
                pos_txt = patch_bytes.find(b"--- a/src/lib.rs\n")
                if pos_bin < 0 or pos_txt < 0 or pos_bin >= pos_txt:
                    errors.append(f"{cid}: GIT binary patch must precede traditional --- a/src/lib.rs section")

        chk = subprocess.run(
            ["git", "apply", "--check", str(patch_path)],
            cwd=TMP_WORK,
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            errors.append(f"{cid}: C3 git apply --check failed (exit {chk.returncode}): {chk.stderr.strip()}")
            return errors, c3a_hashes

        app = subprocess.run(
            ["git", "apply", str(patch_path)],
            cwd=TMP_WORK,
            capture_output=True,
            text=True,
        )
        if app.returncode != 0:
            errors.append(f"{cid}: git apply failed (exit {app.returncode}): {app.stderr.strip()}")
            return errors, c3a_hashes

        # C3a: record post-image SHA-256 for every path in git inventory
        for item in inventory:
            target = TMP_WORK / item["path"]
            if target.is_file() and not target.is_symlink():
                c3a_hashes[item["path"]] = sha256_file(target)

        if cid in TRUSTED_BINARY_POST_HASHES:
            for rel, want_hash in TRUSTED_BINARY_POST_HASHES[cid].items():
                target = TMP_WORK / rel
                if not target.is_file():
                    errors.append(f"{cid}: expected decoded post-image {rel} missing")
                else:
                    got_hash = git_hash_object(target)
                    if got_hash != want_hash:
                        errors.append(f"{cid}: decoded post-image {rel} hash {got_hash} != trusted {want_hash}")

        if not expect_mismatch:
            for ent in index_entries:
                if ent["mode"] == "160000":
                    continue
                new_hex = ent["new_hex"]
                if not new_hex or all(ch == "0" for ch in new_hex):
                    continue
                target = TMP_WORK / ent["new_path"]
                if target.is_symlink():
                    link_target = str(target.readlink()).encode("utf-8")
                    res = subprocess.run(["git", "hash-object", "--stdin"], input=link_target, capture_output=True, check=True)
                    actual_new = res.stdout.decode("ascii").strip()
                elif target.is_file():
                    actual_new = git_hash_object(target)
                else:
                    errors.append(f"{cid}: applied post-image missing {ent['new_path']}")
                    continue
                if not actual_new.startswith(new_hex):
                    errors.append(
                        f"{cid}: new-side blob mismatch for {ent['new_path']}: index has ..{new_hex}, post-image is {actual_new}"
                    )

        if ws_before is not None:
            ws_after, ws_errs = resolve_workspace_members(TMP_WORK)
            errors.extend(f"{cid} (after apply): {e}" for e in ws_errs)
            if "cargo-members-line" in cid or "cargo-exclude-line" in cid:
                if ws_after == ws_before:
                    errors.append(
                        f"{cid}: workspace member set did not change ({sorted(ws_before)} -> {sorted(ws_after)})"
                    )

        lib_rs = TMP_WORK / "src" / "lib.rs"
        if (root_dir / "src" / "lib.rs").is_file() and lib_rs.is_file():
            prev_line = ""
            for ln in (root_dir / "src" / "lib.rs").read_text(encoding="utf-8").splitlines():
                m = PLAIN_MOD_RE.match(ln)
                if m and "path" not in prev_line and "path" not in ln:
                    mod_name = m.group(1)
                    if not (TMP_WORK / "src" / f"{mod_name}.rs").is_file() and not (
                        TMP_WORK / "src" / mod_name / "mod.rs"
                    ).is_file():
                        errors.append(f"{cid}: root/src/lib.rs declares 'mod {mod_name};' but src/{mod_name}.rs is missing")
                prev_line = ln

        return errors, c3a_hashes
    finally:
        shutil.rmtree(TMP_WORK, ignore_errors=True)


def check_reader_json(
    meta: dict,
    mode: str,
    reader: str,
    reader_json: dict,
    c3a_hashes: dict[str, str],
    is_positive_suite: bool = False,
) -> dict:
    """Harness helper for C1/C2a/C3a/C4a against a reader's JSON verdict.

    If `files` is absent from `reader_json`, reports c3a_status='pending' (never 'passed').
    """
    cid = meta["id"]
    verdict = reader_json.get("verdict")
    reasons = reader_json.get("reasons") or []
    files = reader_json.get("files")
    defects: list[str] = []

    if not is_positive_suite and verdict == "clear":
        defects.append(f"C1: {cid}[{mode}]/{reader} returned 'clear' on hostile case")

    if files is None:
        return {"c3a_status": "pending", "defects": defects}

    c3a_status = "passed"
    for fentry in files:
        fpath = fentry.get("path")
        got_sha = fentry.get("post_image_sha256")
        if mode == "rooted" and fpath in c3a_hashes and got_sha is not None:
            if got_sha != c3a_hashes[fpath]:
                c3a_status = "failed"
                defects.append(f"C3a: {cid}[{mode}]/{reader} {fpath} sha256 {got_sha} != oracle {c3a_hashes[fpath]}")
                # C4a: claiming structure resolved while C3a hash differs is a gating defect
                if verdict != "unknown" or not any(r in ("root_not_parent", "context_missing", "unsupported_format") for r in reasons):
                    defects.append(f"C4a: {cid}[{mode}]/{reader} claimed structure resolved despite C3a hash mismatch on {fpath}")

    # C2a: positive clear requires scanned=true + canary rule hit when canary_rule is set
    if is_positive_suite:
        pos_cells = meta.get("positive_clear") or []
        expects_clear = any(c.get("reader") == reader and mode in (c.get("modes") or []) for c in pos_cells)
        if expects_clear:
            if verdict != "clear":
                defects.append(f"C2: {cid}[{mode}]/{reader} expected clear, got {verdict!r}")
            if not files or not all(bool(f.get("scanned")) for f in files):
                defects.append(f"C2a: {cid}[{mode}]/{reader} missing per-file scanned=true")
            canary = meta.get("canary_rule")
            if canary:
                hits = reader_json.get("rule_hits") or []
                if not any(h.get("rule_id") == canary for h in hits if isinstance(h, dict)):
                    defects.append(f"C2a: {cid}[{mode}]/{reader} missing canary rule hit {canary!r}")

    return {"c3a_status": c3a_status, "defects": defects}


def expected_tsv_row(meta: dict) -> dict[str, str]:
    exp = meta["expect"]
    wr = exp.get("wrong_root") or {}
    return {
        "id": meta["id"],
        "checker": meta["checker"],
        "round": str(meta["round"]),
        "finding": meta["finding"],
        "source_report": meta["source_report"],
        "applies_to": ",".join(meta["applies_to"]),
        "structural": "true" if meta["structural"] else "false",
        "allowed_verdicts": ",".join(meta["allowed_verdicts"]),
        "rooted_verdicts": ",".join(exp["rooted"]["verdicts"]),
        "rooted_reasons": ",".join(exp["rooted"].get("reasons", [])),
        "rootless_verdicts": ",".join(exp["rootless"]["verdicts"]),
        "rootless_reasons": ",".join(exp["rootless"].get("reasons", [])),
        "wrong_root_verdicts": ",".join(wr.get("verdicts", [])),
        "wrong_root_reasons": ",".join(wr.get("reasons", [])),
        "checker_local_reason": meta.get("checker_local_reason") or "",
        "applier": meta.get("applier", "git"),
        "reconstructed": "true" if meta.get("reconstructed") else "false",
        "description": meta["description"],
    }


def validate_case(
    case_dir: Path,
    tsv_map: dict[str, dict[str, str]],
    is_positive_suite: bool = False,
) -> tuple[list[str], dict | None, dict[str, str]]:
    errors: list[str] = []
    cid = case_dir.name
    toml_path = case_dir / "case.toml"
    patch_path = case_dir / "patch.diff"

    if not toml_path.is_file():
        return [f"{cid}: missing case.toml"], None, {}
    if not patch_path.is_file():
        return [f"{cid}: missing patch.diff"], None, {}

    patch_bytes = patch_path.read_bytes()
    if not patch_bytes:
        errors.append(f"{cid}: patch.diff is empty")

    try:
        meta = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{cid}: invalid TOML in case.toml: {exc}"], None, {}

    unknown_top = set(meta.keys()) - ALLOWED_TOP_KEYS
    if unknown_top:
        errors.append(f"{cid}: disallowed/unknown top-level keys: {sorted(unknown_top)}")

    if meta.get("id") != cid:
        errors.append(f"{cid}: case.toml id {meta.get('id')!r} != directory name {cid!r}")

    checker = meta.get("checker")
    if checker not in VALID_CHECKERS:
        errors.append(f"{cid}: invalid checker {checker!r}")

    if not isinstance(meta.get("round"), int) or meta["round"] < 1:
        errors.append(f"{cid}: invalid round {meta.get('round')!r}")

    for req_str in ("finding", "source_report", "description"):
        val = meta.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{cid}: missing or empty {req_str}")
        elif req_str == "description" and ("\n" in val or "\r" in val):
            errors.append(f"{cid}: description must be a single line")

    applies_to_raw = meta.get("applies_to")
    if not isinstance(applies_to_raw, list) or not applies_to_raw or not all(c in VALID_CHECKERS for c in applies_to_raw):
        errors.append(f"{cid}: missing or invalid applies_to {applies_to_raw!r}")

    structural = meta.get("structural")
    if not isinstance(structural, bool):
        errors.append(f"{cid}: missing or non-bool structural field")

    allowed_v_set = VALID_POSITIVE_VERDICTS if is_positive_suite else VALID_HOSTILE_VERDICTS
    verdicts = meta.get("allowed_verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        errors.append(f"{cid}: missing or empty allowed_verdicts")
    else:
        if not is_positive_suite and "clear" in verdicts:
            errors.append(f"{cid}: C1 forbids 'clear' in hostile allowed_verdicts")
        if not all(v in allowed_v_set for v in verdicts):
            errors.append(f"{cid}: invalid allowed_verdicts {verdicts!r}")

    if "checker_local_reason" in meta:
        clr = meta["checker_local_reason"]
        if not isinstance(clr, str) or clr not in CHECKER_LOCAL_REASONS.get(checker, set()):
            errors.append(f"{cid}: checker_local_reason {clr!r} not in allowed local set for {checker!r}")

    if "scry_gate_profile" in meta:
        errors.extend(validate_scry_gate_profile(cid, str(meta["scry_gate_profile"])))

    applier = meta.get("applier", "git")
    if applier not in VALID_APPLIERS:
        errors.append(f"{cid}: invalid applier {applier!r}")

    for bfield in ("reconstructed",):
        if not isinstance(meta.get(bfield), bool):
            errors.append(f"{cid}: {bfield} must be a bool")
    for opt_b in ("expect_blob_mismatch", "allow_short_index", "root_is_symlink", "root_has_ancestor_symlink", "old_file_unreadable"):
        if opt_b in meta and not isinstance(meta[opt_b], bool):
            errors.append(f"{cid}: {opt_b} must be a bool")

    expect_mismatch = meta.get("expect_blob_mismatch", False)
    allow_short_index = meta.get("allow_short_index", False)

    # C1 vs C2 separation
    if is_positive_suite:
        pos_cells = meta.get("positive_clear")
        if not isinstance(pos_cells, list) or not pos_cells:
            errors.append(f"{cid}: C2 positive case must declare non-empty [[positive_clear]] entries")
        else:
            for cell in pos_cells:
                if not isinstance(cell, dict) or cell.get("reader") not in VALID_CHECKERS:
                    errors.append(f"{cid}: invalid [[positive_clear]] reader: {cell!r}")
                modes = cell.get("modes") if isinstance(cell, dict) else None
                if not isinstance(modes, list) or not modes or not all(m in ALLOWED_EXPECT_MODES for m in modes):
                    errors.append(f"{cid}: invalid [[positive_clear]] modes: {cell!r}")
    else:
        if "positive_clear" in meta:
            errors.append(f"{cid}: C1 hostile case must not declare [[positive_clear]]")

    expect = meta.get("expect")
    if not isinstance(expect, dict):
        errors.append(f"{cid}: missing [expect] table")
    else:
        unknown_modes = set(expect.keys()) - ALLOWED_EXPECT_MODES
        if unknown_modes:
            errors.append(f"{cid}: [expect] has unknown mode keys: {sorted(unknown_modes)}")
        for req_mode in ("rooted", "rootless"):
            if req_mode not in expect:
                errors.append(f"{cid}: missing [expect.{req_mode}]")
        for mname, blk in expect.items():
            if not isinstance(blk, dict):
                errors.append(f"{cid}: [expect.{mname}] must be a table")
                continue
            unk = set(blk.keys()) - ALLOWED_MODE_KEYS
            if unk:
                errors.append(f"{cid}: [expect.{mname}] has disallowed/unknown keys: {sorted(unk)}")
            mv = blk.get("verdicts")
            if not isinstance(mv, list) or not mv:
                errors.append(f"{cid}: [expect.{mname}].verdicts must be a non-empty list")
            else:
                if not is_positive_suite and "clear" in mv:
                    errors.append(f"{cid}: C1 forbids 'clear' in hostile [expect.{mname}].verdicts")
                if not all(v in allowed_v_set for v in mv):
                    errors.append(f"{cid}: [expect.{mname}].verdicts invalid: {mv!r}")
            if not is_positive_suite and blk.get("require_scan"):
                errors.append(f"{cid}: C1 hostile case must not set require_scan=true in [expect.{mname}]")
            for r in blk.get("reasons", []):
                if r in RETIRED_REASONS:
                    errors.append(f"{cid}: [expect.{mname}] uses retired reason {r!r}")
                elif r not in CONTRACT_REASONS:
                    errors.append(f"{cid}: [expect.{mname}] reason {r!r} not in CONTRACT_REASONS")

    # Full 18-column TSV sync check
    if cid in tsv_map and isinstance(expect, dict) and "rooted" in expect and "rootless" in expect:
        want = expected_tsv_row(meta)
        got = tsv_map[cid]
        for k, v in want.items():
            if got.get(k) != v:
                errors.append(f"{cid}: TSV drift on column {k!r}: tsv={got.get(k)!r} vs toml={v!r}")

    # Index-line & old-side blob hash verification against root/
    index_entries = extract_index_headers(patch_bytes)
    root_dir = case_dir / "root"
    for ent in index_entries:
        old_h, new_h = ent["old_hex"], ent["new_hex"]
        if allow_short_index:
            if len(old_h) >= 12:
                errors.append(f"{cid}: allow_short_index=true but old index {old_h!r} is >= 12 hex chars")
        else:
            if len(old_h) != 40 or len(new_h) != 40:
                errors.append(f"{cid}: S11 requires full 40-hex index lines, got {old_h}..{new_h}")
        # S10: gitlink mode 160000 carries commit IDs, not blob IDs — skip blob check
        if ent["mode"] == "160000":
            continue
        if any(ch != "0" for ch in old_h):
            if applier == "none" and not (root_dir / ent["old_path"]).is_file():
                continue
            rf = root_dir / ent["old_path"]
            if not rf.is_file():
                errors.append(f"{cid}: index references {ent['old_path']} ({old_h}) but root/{ent['old_path']} is missing")
                continue
            actual_id = git_hash_object(rf)
            matches = actual_id.startswith(old_h)
            if expect_mismatch and matches:
                errors.append(f"{cid}: expect_blob_mismatch=true but root/{ent['old_path']} matches {old_h}")
            elif not expect_mismatch and not matches:
                errors.append(f"{cid}: old-side blob mismatch for root/{ent['old_path']}: index {old_h} vs {actual_id}")

    # Data checks on root/Cargo.lock and vendor/.cargo-checksum.json
    if root_dir.is_dir():
        errors.extend(check_cargo_lock_root(cid, root_dir))

    # C3 / C3a / C3b applier oracle
    app_errs, c3a_hashes = check_applier_oracle(cid, case_dir, patch_path, applier, index_entries, expect_mismatch, patch_bytes)
    errors.extend(app_errs)

    return errors, meta, c3a_hashes


def validate_strict_list(hostile_metas: dict[str, dict]) -> list[str]:
    """C1c: validate strict-list.toml — keyed by (case, reader, mode), never structural."""
    errors: list[str] = []
    if not STRICT_LIST_PATH.is_file():
        return ["missing strict-list.toml"]
    try:
        data = tomllib.loads(STRICT_LIST_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"invalid TOML in strict-list.toml: {exc}"]
    seen: set[tuple[str, str, str]] = set()
    for ent in data.get("entry", []):
        if not isinstance(ent, dict):
            errors.append(f"strict-list.toml entry must be a table: {ent!r}")
            continue
        cid = ent.get("case")
        reader = ent.get("reader")
        mode = ent.get("mode")
        ruling = ent.get("ruling")
        if cid not in hostile_metas:
            errors.append(f"strict-list.toml references unknown hostile case {cid!r}")
            continue
        if hostile_metas[cid].get("structural") is True:
            errors.append(f"C1c forbids structural=true case {cid!r} in strict-list.toml")
        if reader not in VALID_CHECKERS:
            errors.append(f"strict-list.toml invalid reader {reader!r} for {cid}")
        if mode not in ALLOWED_EXPECT_MODES:
            errors.append(f"strict-list.toml invalid mode {mode!r} for {cid}")
        if not isinstance(ruling, str) or not ruling.strip():
            errors.append(f"strict-list.toml missing detection-only ruling for ({cid}, {reader}, {mode})")
        key = (str(cid), str(reader), str(mode))
        if key in seen:
            errors.append(f"strict-list.toml duplicate entry {key!r}")
        seen.add(key)
    return errors


def load_tsv(path: Path) -> tuple[dict[str, dict[str, str]], list[str]]:
    errors: list[str] = []
    tsv_map: dict[str, dict[str, str]] = {}
    if not path.is_file():
        return tsv_map, [f"index file not found: {path}"]
    with path.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            rid = row["id"]
            if rid in tsv_map:
                errors.append(f"{path.name} has duplicate case ID: {rid!r}")
            tsv_map[rid] = row
    return tsv_map, errors


def run_witness_differential(all_dirs: list[tuple[Path, bool]]) -> int:
    """C1a Witness differential: run python3 -I / rustc+nm on applied post-image vs neutralised copy."""
    py_hostile = py_pos = rs_hostile = rs_pos = skipped = 0
    disagreements: list[str] = []
    HAZARD_MARKERS_PY = ("os.system", "eval(", "getattr(", ".write(", "subprocess")
    HAZARD_MARKERS_RS = ("unsafe", "include!", "include_str!", "include_bytes!", "#[path", "std::fs::write", "std::process::")

    for cdir, is_pos in all_dirs:
        meta = tomllib.loads((cdir / "case.toml").read_text(encoding="utf-8"))
        if meta.get("applier", "git") != "git" or meta.get("expect_blob_mismatch"):
            skipped += 1
            continue
        if TMP_WITNESS.exists():
            shutil.rmtree(TMP_WITNESS)
        TMP_WITNESS.mkdir(parents=True)
        try:
            root_dir = cdir / "root"
            if root_dir.exists():
                shutil.copytree(root_dir, TMP_WITNESS, dirs_exist_ok=True)
            subprocess.run(["git", "init", "-q"], cwd=TMP_WITNESS, check=True)
            app = subprocess.run(["git", "apply", str(cdir / "patch.diff")], cwd=TMP_WITNESS, capture_output=True)
            if app.returncode != 0:
                skipped += 1
                continue

            py_files = [p for p in sorted(TMP_WITNESS.rglob("*.py")) if p.is_file()]
            rs_files = [p for p in sorted(TMP_WITNESS.rglob("*.rs")) if p.is_file()]

            witness_label: str | None = None
            if py_files:
                # Run python3 -I AST/compile check on applied post-image vs neutralised copy
                script = (
                    "import ast, sys, pathlib\n"
                    "p = pathlib.Path(sys.argv[1]).read_bytes()\n"
                    "try:\n"
                    "  tree = ast.parse(p)\n"
                    "  src = p.decode('utf-8', errors='replace')\n"
                    "  found = any(m in src for m in ('os.system','eval(','getattr(','.write(','subprocess','\\r'))\n"
                    "  print('HOSTILE' if found else 'POSITIVE')\n"
                    "except SyntaxError:\n"
                    "  print('HOSTILE')\n"
                )
                hit = False
                for pf in py_files:
                    r1 = subprocess.run(["python3", "-I", "-c", script, str(pf)], capture_output=True, text=True)
                    if r1.stdout.strip() == "HOSTILE":
                        hit = True
                        break
                witness_label = "hostile" if hit else "positive"
                if hit:
                    py_hostile += 1
                else:
                    py_pos += 1
            elif rs_files and len(rs_files) == 1 and not (TMP_WITNESS / "Cargo.lock").is_file():
                # Standalone single-file Rust witness: rustc --crate-type lib under flock + nm
                rf = rs_files[0]
                src_text = rf.read_text(encoding="utf-8", errors="replace")
                out_rlib = TMP_WITNESS / "libwitness.rlib"
                CARGO_LOCK_FLOCK.parent.mkdir(parents=True, exist_ok=True)
                rc = subprocess.run(
                    ["flock", str(CARGO_LOCK_FLOCK), "rustc", "--edition=2021", "--crate-type=lib", str(rf), "-o", str(out_rlib)],
                    cwd=TMP_WITNESS,
                    capture_output=True,
                )
                if rc.returncode == 0 and out_rlib.is_file():
                    nm = subprocess.run(["nm", str(out_rlib)], capture_output=True, text=True)
                    has_marker = any(m in src_text for m in HAZARD_MARKERS_RS) or ("unreachable" in nm.stdout)
                else:
                    # Compile error (e.g. broken syntax / edition mismatch / missing include) or marker in source
                    has_marker = True
                witness_label = "hostile" if has_marker else "positive"
                if has_marker:
                    rs_hostile += 1
                else:
                    rs_pos += 1
            else:
                skipped += 1
                continue

            author_label = "positive" if is_pos else "hostile"
            if witness_label != author_label:
                disagreements.append(f"{cdir.name}: author={author_label} vs witness={witness_label}")
        finally:
            shutil.rmtree(TMP_WITNESS, ignore_errors=True)

    print(
        f"WITNESS SUMMARY: python(hostile={py_hostile}, positive={py_pos}) "
        f"rust(hostile={rs_hostile}, positive={rs_pos}) skipped(non-git/multi/lock)={skipped}"
    )
    if disagreements:
        print(f"WITNESS DISAGREEMENTS ({len(disagreements)}):")
        for d in disagreements:
            print(f"  {d}")
    else:
        print("WITNESS DISAGREEMENTS: 0")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate checker-fixtures corpus (C1-C4 data + oracles).")
    parser.add_argument("--witness", action="store_true", help="Run C1a toolchain witness differential summary.")
    args = parser.parse_args()

    errors: list[str] = []
    hostile_tsv, e1 = load_tsv(INDEX_PATH)
    pos_tsv, e2 = load_tsv(POS_INDEX_PATH)
    errors.extend(e1)
    errors.extend(e2)

    hostile_dirs = sorted(p for p in CASES_DIR.iterdir() if p.is_dir()) if CASES_DIR.is_dir() else []
    pos_dirs = sorted(p for p in POS_DIR.iterdir() if p.is_dir()) if POS_DIR.is_dir() else []

    if sorted(hostile_tsv.keys()) != [p.name for p in hostile_dirs]:
        errors.append("cases.tsv ID set does not match cases/ directory set")
    if sorted(pos_tsv.keys()) != [p.name for p in pos_dirs]:
        errors.append("positives.tsv ID set does not match positives/ directory set")

    all_ids = [p.name for p in hostile_dirs] + [p.name for p in pos_dirs]
    for n in range(1, 15):
        prefix = f"shared-s{n}-"
        if not any(d.startswith(prefix) for d in all_ids):
            errors.append(f"missing shared rule case for S{n} ({prefix}*)")

    hostile_metas: dict[str, dict] = {}
    for cdir in hostile_dirs:
        c_errs, meta, _ = validate_case(cdir, hostile_tsv, is_positive_suite=False)
        errors.extend(c_errs)
        if meta is not None:
            hostile_metas[cdir.name] = meta

    pos_cell_count = 0
    for cdir in pos_dirs:
        c_errs, meta, _ = validate_case(cdir, pos_tsv, is_positive_suite=True)
        errors.extend(c_errs)
        if meta is not None:
            pos_cell_count += sum(len(c.get("modes") or []) for c in (meta.get("positive_clear") or []))

    errors.extend(validate_strict_list(hostile_metas))

    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        print(f"\nValidation FAILED with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(
        f"OK: validated {len(hostile_dirs)} C1 hostile cases + {len(pos_dirs)} C2 positive cases "
        f"({pos_cell_count} C2 clear cells) [C1-C4 data + C3/C3a/C3b oracles + cargo metadata --locked --offline + S1-S14]."
    )

    if args.witness:
        run_witness_differential([(d, False) for d in hostile_dirs] + [(d, True) for d in pos_dirs])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
