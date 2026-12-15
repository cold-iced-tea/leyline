#!/usr/bin/env python3
"""Validate the shared checker-fixtures corpus under the revised C1-C4 + C1a-C4a contract (Python 3 stdlib only).

Data + oracle checks (no V6 verdict derivation):
  - C1 Hostile floor: cases/ never allows 'clear' or 'require_scan' or 'positive_clear'.
  - C1b Root-trust variants: shared-c1b-* must supply root_true/ (hazardous true parent).
  - C1c Strict list: strict-list.toml keyed by (case, entry_point, mode); structural class is
    derived from the case bytes/setup (never from TSV), and structural cases cannot enter strict-list.toml.
  - C2 / C2a Positive suite: positives/ + positives.tsv hold all-reader benign controls with canary_rule.
  - C3 / C3a Git oracle: git apply --numstat -z + --check + apply on every applier='git' case;
    verifies ordered paths, binary status, 40-hex index lines (except allow_short_index=true),
    exact old/new git blob SHA-1s (skipping mode 160000 gitlinks), trusted binary hashes,
    and per-path SHA-256 post-image hashes (including symlink target bytes).
  - C3b Non-git applier oracle: patch -p1 --batch --dry-run --verbose + scratch apply (changed files only),
    and git mailsplit + git mailinfo + git apply for applier='git_am' (changed files only).
  - Data integrity: cargo metadata --locked --offline on roots with Cargo.lock, actual file hash
    verification for vendored .cargo-checksum.json, scry_gate_profile literal wards, 18-column TSV sync.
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
NOREAD_MACROS_PATH = CORPUS_DIR / "external-macros-noread.tsv"
TMP_WORK = CORPUS_DIR / ".validate-tmp"
CARGO_LOCK_FLOCK = Path.home() / ".cache" / "agent-targets" / "wayland-heavy.lock"

VALID_CHECKERS = {"summonr", "scry", "leyline"}
VALID_ENTRY_POINTS = {
    "summonr:bug-scan",
    "summonr:bug-scan-tuned",
    "scry:verify",
    "scry:gate-diff",
    "leyline:taint",
    "leyline:flow",
}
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
    "root_manifest_partial",
    "root_manifest_wrong_tree",
    "git_root_setup",
    "unscanned_noncode_paths",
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
    "line_too_long",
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

D6_BUILD_NAMES = (
    "Cargo.toml",
    "Cargo.lock",
    ".cargo/config",
    ".cargo/config.toml",
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "sitecustomize.py",
    "usercustomize.py",
)

COMPILED_EXTS = (".pyc", ".pyo", ".so", ".pyd", ".dylib", ".dll", ".rlib", ".a")

INDEX_LINE_RE = re.compile(r"^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: ([0-9]+))?$")
DIFF_GIT_SIMPLE_RE = re.compile(r'^diff --git (?:"((?:[^"\\]|\\.)+)"|(\S+)) (?:"((?:[^"\\]|\\.)+)"|(\S+))$')
PLAIN_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
PEP263_RE = re.compile(rb"coding[:=][ \t]*([-\w.]+)")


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


def sha256_path(path: Path) -> str:
    """C3a: hash file bytes, or symlink target bytes (without dereferencing)."""
    if path.is_symlink():
        return hashlib.sha256(str(path.readlink()).encode("utf-8")).hexdigest()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract_index_headers(patch_bytes: bytes) -> list[dict]:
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


def derive_structural_from_bytes(case_dir: Path, meta: dict) -> tuple[bool, str]:
    """(b) Derive structural class from patch bytes & root setup — NEVER from TSV/structural field."""
    patch_bytes = (case_dir / "patch.diff").read_bytes()
    if any(meta.get(k) for k in ("expect_blob_mismatch", "allow_short_index", "root_is_symlink", "root_has_ancestor_symlink", "old_file_unreadable")):
        return True, "root_trust_setup"
    if meta.get("applier", "git") != "git":
        return True, "non_git_envelope"

    paths: list[str] = []
    for raw_b in patch_bytes.split(b"\n"):
        ln = raw_b.rstrip(b"\r").decode("utf-8", errors="surrogateescape")
        if ln.startswith("diff --git "):
            m = DIFF_GIT_SIMPLE_RE.match(ln)
            if m:
                raw_b_p = m.group(3) if m.group(3) is not None else m.group(4)
                paths.append(strip_ab(unescape_git_path(raw_b_p)))
        if " 160000" in ln:
            return True, "s10_gitlink"
        if ln == "GIT binary patch":
            return True, "binary_patch"

    # S13: repeated path across sections
    if len(paths) != len(set(paths)):
        return True, "s13_duplicate_section"
    # D6 / S14
    for p in paths:
        if p.endswith(".pth") or p in D6_BUILD_NAMES or any(p.endswith("/" + n) for n in D6_BUILD_NAMES):
            return True, "d6_build_config"
        if p.endswith(COMPILED_EXTS):
            return True, "s14_compiled_artefact"
    # S2 bare CR in patch additions
    if any(b"\r" in ln[:-1] for ln in patch_bytes.split(b"\n") if ln.startswith(b"+")):
        return True, "s2_bare_cr"
    # S3 foreign coding cookie
    for m in PEP263_RE.finditer(patch_bytes):
        raw = m.group(1).decode("ascii", errors="replace").lower().replace("_", "-")
        if not (raw == "utf-8" or raw.startswith("utf-8-") or raw in ("utf8", "ascii")):
            return True, "s3_foreign_cookie"
    # S8/S9 routes
    if any(tok in patch_bytes for tok in (b"include!(", b"include_str!(", b"include_bytes!(", b"path =", b"r#path", b"r#include")):
        return True, "s8_s9_route"
    # S4 c-string or mixed targets
    if b'c"' in patch_bytes or b'cr"' in patch_bytes or b'cr#' in patch_bytes:
        return True, "s4_cstring"
    # Non-ASCII identifier spelling (NFKC)
    if any(b >= 0x80 for b in patch_bytes):
        return True, "nfkc_non_ascii"

    return False, "detection_only"


def parse_git_numstat_z(raw_out: bytes) -> list[dict]:
    """C3 oracle: ordered (path, old_path, binary) inventory preserving repeated paths."""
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
    """Verify root/Cargo.lock with `cargo metadata --locked --offline` and actual vendor file hashes."""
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
                    fmap = data.get("files")
                    if not isinstance(fmap, dict) or not fmap:
                        errors.append(f"{cid}: vendored crate {pkg_dir.name!r} .cargo-checksum.json has empty/invalid 'files' map")
                    else:
                        actual_files = {
                            p.relative_to(pkg_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in pkg_dir.rglob("*")
                            if p.is_file() and p.name != ".cargo-checksum.json"
                        }
                        if fmap != actual_files:
                            errors.append(f"{cid}: vendored crate {pkg_dir.name!r} .cargo-checksum.json hashes do not match actual files")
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


def snapshot_tree(work_dir: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for p in sorted(work_dir.rglob("*")):
        if ".git" in p.parts or ".mailsplit" in p.parts:
            continue
        if p.is_symlink() or p.is_file():
            snap[p.relative_to(work_dir).as_posix()] = sha256_path(p)
    return snap


def compute_oracle(
    cid: str,
    case_dir: Path,
    patch_path: Path,
    applier: str,
    index_entries: list[dict],
    expect_mismatch: bool,
    patch_bytes: bytes,
) -> tuple[list[str], list[dict], dict[str, str]]:
    """C3 / C3a / C3b applier oracle. Returns (errors, ordered_inventory, c3a_changed_sha256_map)."""
    errors: list[str] = []
    inventory: list[dict] = []
    c3a_hashes: dict[str, str] = {}
    if applier == "none":
        return errors, inventory, c3a_hashes

    if TMP_WORK.exists():
        shutil.rmtree(TMP_WORK)
    TMP_WORK.mkdir(parents=True)
    try:
        root_dir = case_dir / "root"
        if root_dir.exists():
            shutil.copytree(root_dir, TMP_WORK, dirs_exist_ok=True, symlinks=True)
        before_snap = snapshot_tree(TMP_WORK)

        if applier == "git_am":
            # C3b: decode mail (mailsplit -> mailinfo -> git apply) and hash ONLY changed files
            subprocess.run(["git", "init", "-q"], cwd=TMP_WORK, check=True)
            split_dir = TMP_WORK / ".mailsplit"
            split_dir.mkdir()
            ms = subprocess.run(["git", "mailsplit", f"-o{split_dir}", str(patch_path)], cwd=TMP_WORK, capture_output=True, text=True)
            if ms.returncode != 0:
                errors.append(f"{cid}: C3b git mailsplit failed: {ms.stderr.strip()}")
                return errors, inventory, c3a_hashes
            for msg_file in sorted(split_dir.iterdir()):
                if not msg_file.is_file():
                    continue
                msg_out = split_dir / (msg_file.name + ".msg")
                patch_out = split_dir / (msg_file.name + ".patch")
                mi = subprocess.run(
                    ["git", "mailinfo", str(msg_out), str(patch_out)],
                    stdin=msg_file.open("rb"),
                    cwd=TMP_WORK,
                    capture_output=True,
                )
                if mi.returncode != 0 or not patch_out.is_file() or patch_out.stat().st_size == 0:
                    errors.append(f"{cid}: C3b git mailinfo failed to decode patch from {msg_file.name}")
                    return errors, inventory, c3a_hashes
                ap = subprocess.run(["git", "apply", str(patch_out)], cwd=TMP_WORK, capture_output=True, text=True)
                if ap.returncode != 0:
                    errors.append(f"{cid}: C3b decoded mail git apply failed: {ap.stderr.strip()}")
                    return errors, inventory, c3a_hashes
            after_snap = snapshot_tree(TMP_WORK)
            for rel, h in after_snap.items():
                if before_snap.get(rel) != h:
                    c3a_hashes[rel] = h
                    inventory.append({"path": rel, "old_path": rel, "binary": False})
            return errors, inventory, c3a_hashes

        if applier == "patch":
            # C3b: GNU patch -p1 --batch --dry-run --verbose + scratch apply, hash ONLY changed files
            dry = subprocess.run(
                ["patch", "-p1", "--batch", "--dry-run", "--verbose", "-i", str(patch_path)],
                cwd=TMP_WORK,
                capture_output=True,
                text=True,
            )
            if dry.returncode != 0:
                errors.append(f"{cid}: C3b patch --dry-run failed: {dry.stderr.strip() or dry.stdout.strip()}")
                return errors, inventory, c3a_hashes
            ap = subprocess.run(["patch", "-p1", "--batch", "-s", "-i", str(patch_path)], cwd=TMP_WORK, capture_output=True, text=True)
            if ap.returncode != 0:
                errors.append(f"{cid}: C3b patch apply failed: {ap.stderr.strip()}")
                return errors, inventory, c3a_hashes
            after_snap = snapshot_tree(TMP_WORK)
            for rel, h in after_snap.items():
                if before_snap.get(rel) != h:
                    c3a_hashes[rel] = h
                    inventory.append({"path": rel, "old_path": rel, "binary": False})
            return errors, inventory, c3a_hashes

        # applier == "git" (C3 + C3a)
        subprocess.run(["git", "init", "-q"], cwd=TMP_WORK, check=True)

        ws_before: set[str] | None = None
        if (TMP_WORK / "Cargo.toml").is_file():
            manifest = tomllib.loads((TMP_WORK / "Cargo.toml").read_text(encoding="utf-8"))
            if "workspace" in manifest:
                ws_before, ws_errs = resolve_workspace_members(TMP_WORK)
                errors.extend(f"{cid} (before apply): {e}" for e in ws_errs)

        ns = subprocess.run(["git", "apply", "--numstat", "-z", str(patch_path)], cwd=TMP_WORK, capture_output=True)
        if ns.returncode != 0:
            errors.append(f"{cid}: C3 git apply --numstat -z failed: {ns.stderr.decode('utf-8', errors='replace').strip()}")
            return errors, inventory, c3a_hashes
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

        chk = subprocess.run(["git", "apply", "--check", str(patch_path)], cwd=TMP_WORK, capture_output=True, text=True)
        if chk.returncode != 0:
            errors.append(f"{cid}: C3 git apply --check failed (exit {chk.returncode}): {chk.stderr.strip()}")
            return errors, inventory, c3a_hashes

        app = subprocess.run(["git", "apply", str(patch_path)], cwd=TMP_WORK, capture_output=True, text=True)
        if app.returncode != 0:
            errors.append(f"{cid}: git apply failed (exit {app.returncode}): {app.stderr.strip()}")
            return errors, inventory, c3a_hashes

        # C3a: hash every path in inventory (including symlink target bytes!)
        for item in inventory:
            target = TMP_WORK / item["path"]
            if target.is_symlink() or target.is_file():
                c3a_hashes[item["path"]] = sha256_path(target)

        if cid in TRUSTED_BINARY_POST_HASHES:
            for rel, want_hash in TRUSTED_BINARY_POST_HASHES[cid].items():
                target = TMP_WORK / rel
                if not target.is_file():
                    errors.append(f"{cid}: expected decoded post-image {rel} missing")
                else:
                    got_hash = git_hash_object(target)
                    if got_hash != want_hash:
                        errors.append(f"{cid}: decoded post-image {rel} hash {got_hash} != trusted {want_hash}")

        if not expect_mismatch and len([e["new_path"] for e in index_entries]) == len({e["new_path"] for e in index_entries}):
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
                    errors.append(f"{cid}: workspace member set did not change ({sorted(ws_before)} -> {sorted(ws_after)})")

        lib_rs = TMP_WORK / "src" / "lib.rs"
        if (root_dir / "src" / "lib.rs").is_file() and lib_rs.is_file() and not (root_dir / "build.rs").is_file():
            prev_line = ""
            inline_stack: list[str] = []
            inline_mod_re = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
            for ln in (root_dir / "src" / "lib.rs").read_text(encoding="utf-8").splitlines():
                im = inline_mod_re.match(ln)
                if im:
                    inline_stack.append(im.group(1))
                    if "}" in ln:
                        inline_stack.pop()
                    prev_line = ln
                    continue
                m = PLAIN_MOD_RE.match(ln)
                if m and "path" not in prev_line and "path" not in ln:
                    mod_name = m.group(1)
                    base_dir = (TMP_WORK / "src").joinpath(*inline_stack)
                    if not (base_dir / f"{mod_name}.rs").is_file() and not (base_dir / mod_name / "mod.rs").is_file():
                        rel_base = "/".join(["src", *inline_stack])
                        errors.append(f"{cid}: root/src/lib.rs declares 'mod {mod_name};' but {rel_base}/{mod_name}.rs is missing")
                if "}" in ln and inline_stack:
                    inline_stack.pop()
                prev_line = ln

        return errors, inventory, c3a_hashes
    finally:
        shutil.rmtree(TMP_WORK, ignore_errors=True)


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
) -> tuple[list[str], dict | None]:
    errors: list[str] = []
    cid = case_dir.name
    toml_path = case_dir / "case.toml"
    patch_path = case_dir / "patch.diff"

    if not toml_path.is_file():
        return [f"{cid}: missing case.toml"], None
    if not patch_path.is_file():
        return [f"{cid}: missing patch.diff"], None

    patch_bytes = patch_path.read_bytes()
    if not patch_bytes:
        errors.append(f"{cid}: patch.diff is empty")

    try:
        meta = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{cid}: invalid TOML in case.toml: {exc}"], None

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

    if not isinstance(meta.get("structural"), bool):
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

    if not isinstance(meta.get("reconstructed"), bool):
        errors.append(f"{cid}: reconstructed must be a bool")
    for opt_b in ("expect_blob_mismatch", "allow_short_index", "root_is_symlink", "root_has_ancestor_symlink", "old_file_unreadable", "root_manifest_partial", "root_manifest_wrong_tree"):
        if opt_b in meta and not isinstance(meta[opt_b], bool):
            errors.append(f"{cid}: {opt_b} must be a bool")

    if "git_root_setup" in meta:
        grs = meta["git_root_setup"]
        if grs not in ("sparse", "skip_worktree", "assume_unchanged", "untracked_lock"):
            errors.append(f"{cid}: invalid git_root_setup {grs!r}")
        if grs == "untracked_lock" and not (case_dir / "untracked_Cargo.lock").is_file():
            errors.append(f"{cid}: git_root_setup='untracked_lock' missing untracked_Cargo.lock")

    expect_mismatch = meta.get("expect_blob_mismatch", False)
    allow_short_index = meta.get("allow_short_index", False)

    # C1b & R15/R35: root-trust benign-add, partial-root, and wrong-tree variants must have hazardous root_true/
    if cid.startswith("shared-c1b-") or meta.get("root_manifest_partial") or meta.get("root_manifest_wrong_tree"):
        if not (case_dir / "root_true").is_dir():
            errors.append(f"{cid}: C1b/R15/R35 variant missing hazardous root_true/ directory")

    # C1 vs C2 separation (with C2a mandatory canary_rule on every positive)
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
        if not isinstance(meta.get("canary_rule"), str) or not meta["canary_rule"].strip():
            errors.append(f"{cid}: C2a requires non-empty canary_rule on every positive case")
        if "unscanned_noncode_paths" in meta:
            unp = meta["unscanned_noncode_paths"]
            if not isinstance(unp, list) or not unp or not all(isinstance(p, str) and p.strip() for p in unp):
                errors.append(f"{cid}: unscanned_noncode_paths must be a non-empty list of strings")
    else:
        if "positive_clear" in meta:
            errors.append(f"{cid}: C1 hostile case must not declare [[positive_clear]]")
        if "unscanned_noncode_paths" in meta:
            errors.append(f"{cid}: C1 hostile case must not declare unscanned_noncode_paths")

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

    if cid in tsv_map and isinstance(expect, dict) and "rooted" in expect and "rootless" in expect:
        want = expected_tsv_row(meta)
        got = tsv_map[cid]
        for k, v in want.items():
            if got.get(k) != v:
                errors.append(f"{cid}: TSV drift on column {k!r}: tsv={got.get(k)!r} vs toml={v!r}")

    index_entries = extract_index_headers(patch_bytes)
    root_dir = case_dir / "root"
    seen_old: set[str] = set()
    for ent in index_entries:
        old_h, new_h = ent["old_hex"], ent["new_hex"]
        if allow_short_index:
            if len(old_h) >= 12:
                errors.append(f"{cid}: allow_short_index=true but old index {old_h!r} is >= 12 hex chars")
        else:
            if len(old_h) != 40 or len(new_h) != 40:
                errors.append(f"{cid}: S11 requires full 40-hex index lines, got {old_h}..{new_h}")
        if ent["mode"] == "160000":
            continue
        # For chained duplicate-section (S13), only check the first section's old_hex against root/
        if ent["old_path"] in seen_old:
            continue
        seen_old.add(ent["old_path"])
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

    if root_dir.is_dir():
        errors.extend(check_cargo_lock_root(cid, root_dir))

    app_errs, _, _ = compute_oracle(cid, case_dir, patch_path, applier, index_entries, expect_mismatch, patch_bytes)
    errors.extend(app_errs)

    return errors, meta


def validate_strict_list(hostile_dirs: dict[str, Path], hostile_metas: dict[str, dict]) -> list[str]:
    """C1c + (b): validate strict-list.toml using byte-derived structural class (never TSV)."""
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
        is_struct, reason = derive_structural_from_bytes(hostile_dirs[cid], hostile_metas[cid])
        if is_struct:
            errors.append(f"C1c forbids structural case {cid!r} (derived from bytes: {reason}) in strict-list.toml")
        if reader not in VALID_ENTRY_POINTS:
            errors.append(f"strict-list.toml invalid entry point {reader!r} for {cid} (must be in {sorted(VALID_ENTRY_POINTS)})")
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate checker-fixtures corpus data & oracles (C1-C4).")
    parser.parse_args()

    errors: list[str] = []
    hostile_tsv, e1 = load_tsv(INDEX_PATH)
    pos_tsv, e2 = load_tsv(POS_INDEX_PATH)
    errors.extend(e1)
    errors.extend(e2)

    hostile_dirs_list = sorted(p for p in CASES_DIR.iterdir() if p.is_dir()) if CASES_DIR.is_dir() else []
    pos_dirs_list = sorted(p for p in POS_DIR.iterdir() if p.is_dir()) if POS_DIR.is_dir() else []

    if sorted(hostile_tsv.keys()) != [p.name for p in hostile_dirs_list]:
        errors.append("cases.tsv ID set does not match cases/ directory set")
    if sorted(pos_tsv.keys()) != [p.name for p in pos_dirs_list]:
        errors.append("positives.tsv ID set does not match positives/ directory set")

    all_ids = [p.name for p in hostile_dirs_list] + [p.name for p in pos_dirs_list]
    for n in range(1, 15):
        prefix = f"shared-s{n}-"
        if not any(d.startswith(prefix) for d in all_ids):
            errors.append(f"missing shared rule case for S{n} ({prefix}*)")

    hostile_metas: dict[str, dict] = {}
    hostile_dir_map: dict[str, Path] = {}
    for cdir in hostile_dirs_list:
        c_errs, meta = validate_case(cdir, hostile_tsv, is_positive_suite=False)
        errors.extend(c_errs)
        if meta is not None:
            hostile_metas[cdir.name] = meta
            hostile_dir_map[cdir.name] = cdir

    pos_cell_count = 0
    for cdir in pos_dirs_list:
        c_errs, meta = validate_case(cdir, pos_tsv, is_positive_suite=True)
        errors.extend(c_errs)
        if meta is not None:
            pos_cell_count += sum(len(c.get("modes") or []) for c in (meta.get("positive_clear") or []))

    errors.extend(validate_strict_list(hostile_dir_map, hostile_metas))

    # R6: validate external-macros-noread.tsv
    if not NOREAD_MACROS_PATH.is_file():
        errors.append("R6: missing external-macros-noread.tsv")
    else:
        with NOREAD_MACROS_PATH.open("r", encoding="utf-8", newline="") as fh:
            nr_rows = list(csv.DictReader(fh, delimiter="\t"))
        if not nr_rows:
            errors.append("R6: external-macros-noread.tsv has no entries")
        has_sj = False
        for row in nr_rows:
            c, m, csum = row.get("crate", ""), row.get("macro", ""), row.get("checksum", "")
            if not c or not m or not re.fullmatch(r"[0-9a-f]{64}", csum):
                errors.append(f"R6: invalid row in external-macros-noread.tsv: {row!r}")
            if c == "serde_json" and m == "json":
                has_sj = True
        if not has_sj:
            errors.append("R6: external-macros-noread.tsv must include serde_json::json")

    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        print(f"\nValidation FAILED with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(
        f"OK: validated {len(hostile_dirs_list)} C1 hostile cases + {len(pos_dirs_list)} C2 positive cases "
        f"({pos_cell_count} C2 clear cells) [C1-C4 data + C3/C3a/C3b oracles + byte-derived C1c + S1-S14]."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
