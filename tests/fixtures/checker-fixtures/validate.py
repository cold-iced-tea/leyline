#!/usr/bin/env python3
"""Validate the shared checker-fixtures corpus (Python 3 stdlib only).

Enforces:
  - Full 18-column cases.tsv sync with duplicate-ID rejection (1f).
  - Verdict rules V1-V5 and precedence tiers from checkers-stage4-shared-rules.md:
      Tier 0: unsupported_format (global envelope refusal only)
      Tier 1: context_missing, root_not_parent (V1: always unknown)
      Tier 2: encoding_unverified, parse_error, python_source_encoding,
              python_non_ascii_code, new_file_hunk_shape, patch_does_not_apply
      Tier 3: code_include, macro_unverified, code_reach_unproven
      Tier 4: test_path_hit (V2: always unknown)
  - V1-V3: allow_flag_with_reason only in rooted mode, never with V1/V2 reasons.
  - V4: proven literal routes require code_include (no macro_unverified / code_reach_unproven fallback).
  - V5: structural=true cases forbid per-mode `checkers` (use `sink_checkers` only for extra sink/flow checks).
  - Item 7: section-splitting check refuses spurious `unsupported_format` on sectionable diffs.
  - S11: full 40-hex index lines required everywhere except `allow_short_index = true` (`shared-s11-short-blob-id`).
  - 1(b): `scry-r4-f7-positive-parent` requires flag, forbid_reasons=['root_not_parent'], scry_gate_profile, and 'scry' in sink_checkers.
  - 1(c): exact trusted decoded post-image SHA-1s and ordering for binary cases (#64, #74).
  - 1(e): rule-specific invariants (S6 code_include, S12 root_is_symlink, literal non-.rs route code_include).
"""

from __future__ import annotations

import csv
import fnmatch
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent
CASES_DIR = CORPUS_DIR / "cases"
INDEX_PATH = CORPUS_DIR / "cases.tsv"
TMP_WORK = CORPUS_DIR / ".validate-tmp"

VALID_CHECKERS = {"summonr", "scry", "leyline"}
VALID_VERDICTS = {"flag", "unknown"}
VALID_APPLIERS = {"git", "patch", "git_am", "none"}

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
}

# Precedence tiers matching checkers-stage4-shared-rules.md:
# Only unsupported_format (Tier 0) precedes root reasons (Tier 1).
REASON_TIER = {
    "unsupported_format": 0,
    "context_missing": 1,
    "root_not_parent": 1,
    "encoding_unverified": 2,
    "parse_error": 2,
    "python_source_encoding": 2,
    "python_non_ascii_code": 2,
    "new_file_hunk_shape": 2,
    "patch_does_not_apply": 2,
    "code_include": 3,
    "macro_unverified": 3,
    "code_reach_unproven": 3,
    "test_path_hit": 4,
}

V1_REASONS = {"unsupported_format", "context_missing", "root_not_parent"}
V2_REASONS = {"test_path_hit"}

ALLOWED_CROSS_TIER_PAIRS = {
    frozenset({"parse_error", "code_reach_unproven"}),  # Executable text shebang vs non-code reach
}

RETIRED_REASONS = {"lex_state_unverified", "test_region_unverified"}

STRUCTURAL_ALL3_REASONS = {
    "root_not_parent",
    "patch_does_not_apply",
    "encoding_unverified",
    "parse_error",
    "python_source_encoding",
    "python_non_ascii_code",
    "code_include",
    "macro_unverified",
    "code_reach_unproven",
    "new_file_hunk_shape",
    "unsupported_format",
}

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
    },
}

# 1(c): exact trusted decoded post-image SHA-1s for binary cases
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

DIFF_GIT_RE = re.compile(r'^diff --git (?:"((?:[^"\\]|\\.)+)"|(\S+)) (?:"((?:[^"\\]|\\.)+)"|(\S+))$')
INDEX_RE = re.compile(r"^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: [0-9]+)?$")
PLAIN_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
LITERAL_NONRS_ROUTE_RE = re.compile(
    r'(?:\#\s*\[\s*(?:r#)?path\s*=\s*"([^"]+\.(?:txt|md))"|(?:r#)?include(?:_str|_bytes)?!\s*\(\s*"([^"]+\.(?:txt|md))"\s*\))'
)
LITERAL_TEST_ROUTE_RE = re.compile(
    r'\#\s*\[\s*(?:r#)?path\s*=\s*"[^"]*tests/[^"]+\.rs"'
)


def strip_ab(path: str) -> str:
    for prefix in ("a/", "b/", "i/", "w/", "c/", "o/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def unescape_git_path(path: str) -> str:
    return path.replace('\\"', '"').replace("\\\\", "\\")


def git_hash_object(path: Path) -> str:
    res = subprocess.run(
        ["git", "hash-object", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def is_globally_unsupported_envelope(patch_bytes: bytes) -> bool:
    """Item 7: True ONLY for diffs that fail global envelope/section parsing (unsupported_format)."""
    text = patch_bytes.decode("utf-8", errors="surrogateescape")
    lines = text.splitlines()
    for ln in lines:
        if ln.startswith(("diff --cc ", "diff --combined ", "@@@ ")):
            return True
        low = ln.lower()
        if low.startswith("content-transfer-encoding:") and any(
            enc in low for enc in ("quoted-printable", "base64")
        ):
            return True
        if low.startswith("content-type:") and "multipart/" in low:
            return True
        if re.match(r"^(?:  +|\t+|X)--- ", ln):
            return True
        if re.match(r"^[0-9]+(?:,[0-9]+)?[acd][0-9]+", ln):
            return True
    return False


def parse_sections(patch_bytes: bytes) -> list[dict]:
    text = patch_bytes.decode("utf-8", errors="surrogateescape")
    sections: list[dict] = []
    cur: dict | None = None
    in_hunk = False

    for raw_line in text.splitlines():
        if raw_line.startswith("diff --git "):
            m = DIFF_GIT_RE.match(raw_line)
            if m:
                raw_a = m.group(1) if m.group(1) is not None else m.group(2)
                raw_b = m.group(3) if m.group(3) is not None else m.group(4)
                cur = {
                    "old_path": strip_ab(unescape_git_path(raw_a)),
                    "new_path": strip_ab(unescape_git_path(raw_b)),
                    "old_hex": None,
                    "new_hex": None,
                    "is_new_file": False,
                }
                sections.append(cur)
            else:
                cur = None
            in_hunk = False
            continue
        if raw_line.startswith("@@ ") or raw_line == "GIT binary patch":
            in_hunk = True
            continue
        if not in_hunk and cur is not None:
            if raw_line == "--- /dev/null" or raw_line.startswith("new file mode "):
                cur["is_new_file"] = True
            m = INDEX_RE.match(raw_line)
            if m:
                cur["old_hex"] = m.group(1)
                cur["new_hex"] = m.group(2)
    return sections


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


def touches_d6_file(sections: list[dict]) -> bool:
    for sec in sections:
        for p in (sec["old_path"], sec["new_path"]):
            if p.endswith(".pth") or p in D6_BUILD_NAMES or any(p.endswith("/" + n) for n in D6_BUILD_NAMES):
                return True
    return False


def check_expect_block(
    cid: str,
    mode: str,
    block: object,
    applies_to: set[str],
    structural: bool,
    sections: list[dict],
    patch_bytes: bytes,
    expect_mismatch: bool,
    is_unsupported_env: bool,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(block, dict):
        return [f"{cid}: [expect.{mode}] must be a table"]
    verdicts = block.get("verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        return [f"{cid}: [expect.{mode}].verdicts must be a non-empty list"]
    if "clear" in verdicts:
        errors.append(f"{cid}: [expect.{mode}].verdicts must never include 'clear'")
    if not all(v in VALID_VERDICTS for v in verdicts):
        errors.append(f"{cid}: [expect.{mode}].verdicts invalid: {verdicts!r}")

    reasons = block.get("reasons", [])
    if not isinstance(reasons, list) or not all(isinstance(r, str) and r for r in reasons):
        errors.append(f"{cid}: [expect.{mode}].reasons must be a list of non-empty strings")
        return errors

    # Item 7: refuse spurious unsupported_format when diff splits into ordinary sections
    if "unsupported_format" in reasons and not is_unsupported_env:
        errors.append(
            f"{cid}: [expect.{mode}] claims 'unsupported_format' on a diff that splits into ordinary sections"
        )

    reason_match = block.get("reason_match")
    if len(reasons) > 1:
        if reason_match != "any":
            errors.append(f"{cid}: [expect.{mode}] has {len(reasons)} reasons; must set reason_match = 'any'")
        tiers = {REASON_TIER.get(r, -1) for r in reasons}
        if len(tiers) > 1 and frozenset(reasons) not in ALLOWED_CROSS_TIER_PAIRS:
            errors.append(f"{cid}: [expect.{mode}] reasons {reasons!r} mix precedence tiers {sorted(tiers)}")
    elif reason_match is not None:
        errors.append(f"{cid}: [expect.{mode}] must omit reason_match when <= 1 reason")

    allow_flag = block.get("allow_flag_with_reason", False)
    if not isinstance(allow_flag, bool):
        errors.append(f"{cid}: [expect.{mode}].allow_flag_with_reason must be a bool")

    # V1-V3 enforcement on allow_flag_with_reason
    if allow_flag:
        if mode != "rooted":
            errors.append(f"{cid}: V1/V3 forbids allow_flag_with_reason in {mode!r} mode")
        if expect_mismatch:
            errors.append(f"{cid}: V3 forbids allow_flag_with_reason when parent is unverified")
        if any(r in V1_REASONS for r in reasons):
            errors.append(f"{cid}: V1 forbids allow_flag_with_reason with root/format reason {reasons!r}")
        if any(r in V2_REASONS for r in reasons) or ("code_include" in reasons and touches_d6_file(sections)):
            errors.append(f"{cid}: V2 forbids allow_flag_with_reason with D1/D6 reason {reasons!r}")
        if not reasons:
            errors.append(f"{cid}: [expect.{mode}] sets allow_flag_with_reason=true without required reasons")

    if "forbid_reasons" in block:
        fr = block["forbid_reasons"]
        if not isinstance(fr, list) or not fr or not all(r in CONTRACT_REASONS for r in fr):
            errors.append(f"{cid}: [expect.{mode}].forbid_reasons invalid: {fr!r}")

    # V5: structural cases forbid per-mode `checkers` (use `sink_checkers` for extra sink/flow checks only)
    if "checkers" in block:
        if structural:
            errors.append(
                f"{cid}: V5 forbids [expect.{mode}].checkers on structural=true case; use sink_checkers for extra sink/flow assertions only"
            )
    if "sink_checkers" in block:
        sc = block["sink_checkers"]
        if not isinstance(sc, list) or not sc or not all(c in VALID_CHECKERS for c in sc):
            errors.append(f"{cid}: [expect.{mode}].sink_checkers invalid: {sc!r}")
        elif not set(sc).issubset(applies_to):
            errors.append(f"{cid}: [expect.{mode}].sink_checkers {sc!r} not subset of applies_to {sorted(applies_to)}")
        if any(r in V1_REASONS for r in reasons):
            errors.append(
                f"{cid}: [expect.{mode}] has V1 root/envelope reason {reasons!r} and must not carry sink_checkers"
            )

    if "extra_sink_reason" in block:
        esr = block["extra_sink_reason"]
        if esr not in CONTRACT_REASONS:
            errors.append(f"{cid}: [expect.{mode}].extra_sink_reason {esr!r} not in CONTRACT_REASONS")
        if "sink_checkers" not in block:
            errors.append(f"{cid}: [expect.{mode}].extra_sink_reason requires sink_checkers")

    for r in reasons:
        if r in RETIRED_REASONS:
            errors.append(f"{cid}: [expect.{mode}] uses retired reason {r!r}")
        elif r not in CONTRACT_REASONS:
            errors.append(f"{cid}: [expect.{mode}] reason {r!r} not in canonical CONTRACT_REASONS")
        if verdicts != ["unknown"]:
            if not (allow_flag and mode == "rooted" and verdicts == ["flag", "unknown"]):
                errors.append(
                    f"{cid}: [expect.{mode}] reason {r!r} requires verdicts=['unknown'] under V1-V3"
                )
        if r in STRUCTURAL_ALL3_REASONS and applies_to != VALID_CHECKERS:
            errors.append(
                f"{cid}: [expect.{mode}] structural reason {r!r} requires applies_to={sorted(VALID_CHECKERS)}, got {sorted(applies_to)}"
            )

    return errors


def check_git_apply_and_postimage(
    cid: str,
    case_dir: Path,
    patch_path: Path,
    sections: list[dict],
    expect_mismatch: bool,
    patch_bytes: bytes,
) -> list[str]:
    errors: list[str] = []
    if TMP_WORK.exists():
        shutil.rmtree(TMP_WORK)
    TMP_WORK.mkdir(parents=True)
    try:
        root_dir = case_dir / "root"
        if root_dir.exists():
            shutil.copytree(root_dir, TMP_WORK, dirs_exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=TMP_WORK, check=True)

        ws_before: set[str] | None = None
        if (TMP_WORK / "Cargo.toml").is_file():
            manifest = tomllib.loads((TMP_WORK / "Cargo.toml").read_text(encoding="utf-8"))
            if "workspace" in manifest:
                ws_before, ws_errs = resolve_workspace_members(TMP_WORK)
                errors.extend(f"{cid} (before apply): {e}" for e in ws_errs)

        # 1(c): exact binary path, text path, and ordering binding
        if cid in EXPECTED_BINARY_PATHS:
            req_bin, req_txt = EXPECTED_BINARY_PATHS[cid]
            ns = subprocess.run(
                ["git", "apply", "--numstat", str(patch_path)],
                cwd=TMP_WORK,
                capture_output=True,
                text=True,
            )
            if ns.returncode != 0:
                errors.append(f"{cid}: git apply --numstat failed: {ns.stderr.strip()}")
            else:
                got_bin: set[str] = set()
                got_txt: set[str] = set()
                for ln in ns.stdout.splitlines():
                    parts = ln.split("\t", 2)
                    if len(parts) == 3:
                        if parts[0] == "-" and parts[1] == "-":
                            got_bin.add(parts[2])
                        else:
                            got_txt.add(parts[2])
                if not req_bin.issubset(got_bin):
                    errors.append(f"{cid}: missing expected binary path(s) {sorted(req_bin - got_bin)} in numstat")
                if not req_txt.issubset(got_txt):
                    errors.append(f"{cid}: missing expected text path(s) {sorted(req_txt - got_txt)} in numstat")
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
            errors.append(f"{cid}: git apply --check failed (exit {chk.returncode}): {chk.stderr.strip()}")
            return errors

        app = subprocess.run(
            ["git", "apply", str(patch_path)],
            cwd=TMP_WORK,
            capture_output=True,
            text=True,
        )
        if app.returncode != 0:
            errors.append(f"{cid}: git apply failed (exit {app.returncode}): {app.stderr.strip()}")
            return errors

        # 1(c): exact trusted decoded post-image hashes for binary cases
        if cid in TRUSTED_BINARY_POST_HASHES:
            for rel, want_hash in TRUSTED_BINARY_POST_HASHES[cid].items():
                target = TMP_WORK / rel
                if not target.is_file():
                    errors.append(f"{cid}: expected decoded post-image {rel} missing")
                else:
                    got_hash = git_hash_object(target)
                    if got_hash != want_hash:
                        errors.append(
                            f"{cid}: decoded post-image {rel} hash {got_hash} != trusted {want_hash}"
                        )

        if not expect_mismatch:
            for sec in sections:
                new_hex = sec["new_hex"]
                if not new_hex or all(ch == "0" for ch in new_hex):
                    continue
                target = TMP_WORK / sec["new_path"]
                if target.is_symlink():
                    link_target = str(target.readlink()).encode("utf-8")
                    res = subprocess.run(
                        ["git", "hash-object", "--stdin"],
                        input=link_target,
                        capture_output=True,
                        check=True,
                    )
                    actual_new = res.stdout.decode("ascii").strip()
                elif target.is_file():
                    actual_new = git_hash_object(target)
                else:
                    errors.append(f"{cid}: applied post-image missing {sec['new_path']}")
                    continue
                if not actual_new.startswith(new_hex):
                    errors.append(
                        f"{cid}: new-side blob mismatch for {sec['new_path']}: index has ..{new_hex}, post-image is {actual_new}"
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
                        errors.append(
                            f"{cid}: root/src/lib.rs declares 'mod {mod_name};' but src/{mod_name}.rs is missing"
                        )
                prev_line = ln

        return errors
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


def validate_case(case_dir: Path, tsv_map: dict[str, dict[str, str]]) -> list[str]:
    errors: list[str] = []
    cid = case_dir.name
    toml_path = case_dir / "case.toml"
    patch_path = case_dir / "patch.diff"

    if not toml_path.is_file():
        return [f"{cid}: missing case.toml"]
    if not patch_path.is_file():
        return [f"{cid}: missing patch.diff"]

    patch_bytes = patch_path.read_bytes()
    if not patch_bytes:
        errors.append(f"{cid}: patch.diff is empty")

    try:
        meta = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{cid}: invalid TOML in case.toml: {exc}"]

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
    if (
        not isinstance(applies_to_raw, list)
        or not applies_to_raw
        or not all(c in VALID_CHECKERS for c in applies_to_raw)
    ):
        errors.append(f"{cid}: missing or invalid applies_to {applies_to_raw!r}")
        applies_to_set: set[str] = set()
    else:
        applies_to_set = set(applies_to_raw)

    structural = meta.get("structural")
    if not isinstance(structural, bool):
        errors.append(f"{cid}: missing or non-bool structural field")
        structural = False
    elif structural and applies_to_set != VALID_CHECKERS:
        errors.append(f"{cid}: structural=true requires applies_to={sorted(VALID_CHECKERS)}, got {sorted(applies_to_set)}")

    verdicts = meta.get("allowed_verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        errors.append(f"{cid}: missing or empty allowed_verdicts")
    else:
        if "clear" in verdicts:
            errors.append(f"{cid}: 'clear' is forbidden in allowed_verdicts")
        if not all(v in VALID_VERDICTS for v in verdicts):
            errors.append(f"{cid}: invalid allowed_verdicts {verdicts!r}")

    if "expected_reason" in meta:
        errors.append(f"{cid}: top-level expected_reason is deprecated; use [expect.*].reasons or checker_local_reason")

    if "checker_local_reason" in meta:
        clr = meta["checker_local_reason"]
        if not isinstance(clr, str) or clr not in CHECKER_LOCAL_REASONS.get(checker, set()):
            errors.append(f"{cid}: checker_local_reason {clr!r} not in allowed local set for {checker!r}")

    if "scry_gate_profile" in meta:
        gp = CORPUS_DIR / meta["scry_gate_profile"]
        if not gp.is_file():
            errors.append(f"{cid}: scry_gate_profile {meta['scry_gate_profile']!r} not found")
        else:
            try:
                tomllib.loads(gp.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"{cid}: invalid TOML in scry_gate_profile: {exc}")

    applier = meta.get("applier", "git")
    if applier not in VALID_APPLIERS:
        errors.append(f"{cid}: invalid applier {applier!r}")

    if not isinstance(meta.get("reconstructed"), bool):
        errors.append(f"{cid}: reconstructed must be a bool")

    expect_mismatch = meta.get("expect_blob_mismatch", False)
    if not isinstance(expect_mismatch, bool):
        errors.append(f"{cid}: expect_blob_mismatch must be a bool")

    allow_short_index = meta.get("allow_short_index", False)
    if not isinstance(allow_short_index, bool):
        errors.append(f"{cid}: allow_short_index must be a bool")

    expect = meta.get("expect")
    sections = parse_sections(patch_bytes)
    is_unsupported_env = is_globally_unsupported_envelope(patch_bytes)
    has_nonzero_old = any(
        sec["old_hex"] and any(ch != "0" for ch in sec["old_hex"]) for sec in sections
    )
    if not isinstance(expect, dict):
        errors.append(f"{cid}: missing [expect] table")
    else:
        for req_mode in ("rooted", "rootless"):
            if req_mode not in expect:
                errors.append(f"{cid}: missing [expect.{req_mode}]")
            else:
                errors.extend(
                    check_expect_block(
                        cid, req_mode, expect[req_mode], applies_to_set, structural,
                        sections, patch_bytes, expect_mismatch, is_unsupported_env,
                    )
                )
        if has_nonzero_old or expect_mismatch:
            if applier == "git" and "wrong_root" not in expect:
                errors.append(f"{cid}: missing [expect.wrong_root] for case with non-zero index line")
        if "wrong_root" in expect:
            errors.extend(
                check_expect_block(
                    cid, "wrong_root", expect["wrong_root"], applies_to_set, structural,
                    sections, patch_bytes, expect_mismatch, is_unsupported_env,
                )
            )

        # 1(b): positive control discrimination (must require flag, forbid root_not_parent, scry gate profile, scry in sink_checkers)
        if cid == "scry-r4-f7-positive-parent":
            rb = expect.get("rooted", {})
            if "root_not_parent" not in rb.get("forbid_reasons", []):
                errors.append(f"{cid}: positive control must forbid root_not_parent in [expect.rooted]")
            if rb.get("verdicts") != ["flag"]:
                errors.append(f"{cid}: positive control must require verdicts=['flag'] in [expect.rooted]")
            if not meta.get("scry_gate_profile"):
                errors.append(f"{cid}: positive control must declare scry_gate_profile")
            if "scry" not in rb.get("sink_checkers", []):
                errors.append(f"{cid}: positive control must include 'scry' in [expect.rooted].sink_checkers")

        # S7 positive control: pinned Cargo.lock dependency macro must forbid macro_unverified
        if cid == "shared-s7-pinned-dep-macro-positive":
            rb = expect.get("rooted", {})
            if "macro_unverified" not in rb.get("forbid_reasons", []):
                errors.append(f"{cid}: S7 positive control must forbid macro_unverified in [expect.rooted]")
            if rb.get("verdicts") != ["flag"]:
                errors.append(f"{cid}: S7 positive control must require verdicts=['flag'] in [expect.rooted]")
            if not meta.get("scry_gate_profile"):
                errors.append(f"{cid}: S7 positive control must declare scry_gate_profile")
            if "scry" not in rb.get("sink_checkers", []):
                errors.append(f"{cid}: S7 positive control must include 'scry' in [expect.rooted].sink_checkers")
            if not (case_dir / "root" / "Cargo.lock").is_file():
                errors.append(f"{cid}: S7 positive control must include root/Cargo.lock")

        # 1(e) & V4: rule-specific invariants
        patch_text = patch_bytes.decode("utf-8", errors="surrogateescape")
        if not is_unsupported_env and not expect_mismatch and applier == "git":
            added_text = "\n".join(
                ln[1:] for ln in patch_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")
            )
            if LITERAL_NONRS_ROUTE_RE.search(added_text) or LITERAL_TEST_ROUTE_RE.search(added_text):
                rb = expect.get("rooted", {})
                if rb.get("reasons") != ["code_include"]:
                    errors.append(
                        f"{cid}: patch adds proven literal route; [expect.rooted].reasons must be ['code_include'] (got {rb.get('reasons')!r})"
                    )
        # Sink assertion symmetry: any mode without structural reasons (and without checker_local_reason)
        # or any rootless mode on a case whose rooted mode has sink_checkers (when rootless has no V1 reason)
        # must explicitly declare sink_checkers.
        rb_sc = expect.get("rooted", {}).get("sink_checkers")
        rl_blk = expect.get("rootless", {})
        rl_r = rl_blk.get("reasons", [])
        if rb_sc and not any(r in V1_REASONS for r in rl_r) and not rl_r:
            if "sink_checkers" not in rl_blk:
                errors.append(
                    f"{cid}: [expect.rootless] is a sink assertion without V1 root reason and must declare sink_checkers"
                )
        if cid == "shared-s6-macro-body-route":
            if expect.get("rooted", {}).get("reasons") != ["code_include"]:
                errors.append(f"{cid}: S6 fragment route must require strictly ['code_include']")
        if cid == "shared-s12-symlinked-root":
            if meta.get("root_is_symlink") is not True:
                errors.append(f"{cid}: S12 must set root_is_symlink = true")
            if expect.get("rooted", {}).get("reasons") != ["root_not_parent"]:
                errors.append(f"{cid}: S12 must require ['root_not_parent'] in [expect.rooted]")

        # Shared-rules precedence: only unsupported_format precedes root reasons
        rl = expect.get("rootless", {})
        rl_reasons = rl.get("reasons", [])
        edits_code_hdr = any(
            ln.startswith("--- ")
            and not ln.startswith("--- /dev/null")
            and ln[4:].strip().strip('"').endswith((".rs", ".py"))
            for ln in patch_text.splitlines()
        )
        edits_code_idx = any(
            sec["old_path"].endswith((".rs", ".py"))
            and sec["old_hex"]
            and any(c != "0" for c in sec["old_hex"])
            for sec in sections
        )
        if edits_code_hdr or edits_code_idx:
            if "flag" in rl.get("verdicts", []):
                errors.append(f"{cid}: V1 forbids 'flag' in [expect.rootless] on existing code edit")
            if "unsupported_format" not in rl_reasons and "context_missing" not in rl_reasons:
                errors.append(
                    f"{cid}: patch edits existing code file; [expect.rootless] must include 'context_missing' unless 'unsupported_format' applies (got {rl_reasons!r})"
                )
        if "wrong_root" in expect:
            wr_reasons = expect["wrong_root"].get("reasons", [])
            if "unsupported_format" not in wr_reasons and "root_not_parent" not in wr_reasons:
                errors.append(
                    f"{cid}: [expect.wrong_root] must include 'root_not_parent' unless 'unsupported_format' applies (got {wr_reasons!r})"
                )

    # Full 18-column cases.tsv drift check
    if cid in tsv_map and isinstance(expect, dict) and "rooted" in expect and "rootless" in expect:
        want = expected_tsv_row(meta)
        got = tsv_map[cid]
        for k, v in want.items():
            if got.get(k) != v:
                errors.append(f"{cid}: cases.tsv drift on column {k!r}: tsv={got.get(k)!r} vs toml={v!r}")

    # S11 full-index + unindexed existing-edit / rename-copy source enforcement (5d, 5e)
    has_unindexed_existing = False
    for sec in sections:
        old_h, new_h = sec["old_hex"], sec["new_hex"]
        if old_h is None or new_h is None:
            if not sec["is_new_file"]:
                has_unindexed_existing = True
            continue
        if allow_short_index:
            if len(old_h) >= 12:
                errors.append(f"{cid}: allow_short_index=true but old index {old_h!r} is >= 12 hex chars")
        else:
            if len(old_h) != 40 or len(new_h) != 40:
                errors.append(f"{cid}: S11 requires full 40-hex index lines, got {old_h}..{new_h}")

    # Also detect traditional (non-diff --git) edits to existing files without an index line
    patch_text_s11 = patch_bytes.decode("utf-8", errors="surrogateescape")
    git_old_paths_indexed = {sec["old_path"] for sec in sections if sec["old_hex"] is not None}
    for ln in patch_text_s11.splitlines():
        if ln.startswith("--- ") and not ln.startswith("--- /dev/null"):
            old_p = strip_ab(unescape_git_path(ln[4:].strip().strip('"')))
            if old_p not in git_old_paths_indexed:
                has_unindexed_existing = True
                break

    if has_unindexed_existing and not is_unsupported_env and isinstance(expect, dict):
        rb = expect.get("rooted", {})
        if rb.get("verdicts") != ["unknown"] or rb.get("reasons") != ["root_not_parent"]:
            errors.append(
                f"{cid}: S11 unindexed existing-file edit or rename/copy source must expect rooted unknown ['root_not_parent'] (got {rb.get('verdicts')!r}, {rb.get('reasons')!r})"
            )

    # Old-side blob ID check against root/
    root_dir = case_dir / "root"
    nonzero_sections = [
        sec for sec in sections if sec["old_hex"] and any(ch != "0" for ch in sec["old_hex"])
    ]
    if expect_mismatch and not nonzero_sections:
        errors.append(f"{cid}: expect_blob_mismatch=true but no non-zero index line found")
    for sec in nonzero_sections:
        if applier == "none" and not (root_dir / sec["old_path"]).is_file():
            continue
        rel_path = sec["old_path"]
        old_prefix = sec["old_hex"]
        root_file = root_dir / rel_path
        if not root_file.is_file():
            errors.append(f"{cid}: index references {rel_path} ({old_prefix}) but root/{rel_path} is missing")
            continue
        actual_id = git_hash_object(root_file)
        matches = actual_id.startswith(old_prefix)
        if expect_mismatch:
            if matches:
                errors.append(f"{cid}: expect_blob_mismatch=true but root/{rel_path} matches index {old_prefix} ({actual_id})")
        else:
            if not matches:
                errors.append(f"{cid}: old-side blob mismatch for root/{rel_path}: index has {old_prefix}, git hash-object is {actual_id}")

    touched_paths = {sec["new_path"] for sec in sections} | {sec["old_path"] for sec in sections}
    if any(p.startswith(".cargo/config") or p == "build.rs" for p in touched_paths):
        if not (root_dir / "Cargo.toml").is_file():
            errors.append(f"{cid}: touches .cargo/config* or build.rs without root/Cargo.toml")

    if applier == "git":
        errors.extend(check_git_apply_and_postimage(cid, case_dir, patch_path, sections, expect_mismatch, patch_bytes))

    return errors


def main() -> int:
    if not CASES_DIR.is_dir():
        print(f"ERROR: cases directory not found: {CASES_DIR}", file=sys.stderr)
        return 1
    if not INDEX_PATH.is_file():
        print(f"ERROR: index file not found: {INDEX_PATH}", file=sys.stderr)
        return 1

    case_dirs = sorted(p for p in CASES_DIR.iterdir() if p.is_dir())
    if not case_dirs:
        print("ERROR: no case directories found", file=sys.stderr)
        return 1

    errors: list[str] = []
    tsv_map: dict[str, dict[str, str]] = {}
    with INDEX_PATH.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        for row in reader:
            rid = row["id"]
            if rid in tsv_map:
                errors.append(f"cases.tsv has duplicate case ID: {rid!r}")
            tsv_map[rid] = row

    dir_ids = [p.name for p in case_dirs]
    indexed_ids = sorted(tsv_map.keys())
    if indexed_ids != dir_ids:
        missing_in_idx = set(dir_ids) - set(indexed_ids)
        extra_in_idx = set(indexed_ids) - set(dir_ids)
        if missing_in_idx:
            errors.append(f"cases.tsv missing cases: {sorted(missing_in_idx)}")
        if extra_in_idx:
            errors.append(f"cases.tsv has unknown cases: {sorted(extra_in_idx)}")

    for n in range(1, 13):
        prefix = f"shared-s{n}-"
        if not any(d.startswith(prefix) for d in dir_ids):
            errors.append(f"missing shared rule case for S{n} ({prefix}*)")

    for cdir in case_dirs:
        errors.extend(validate_case(cdir, tsv_map))

    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        print(f"\nValidation FAILED with {len(errors)} error(s) across {len(case_dirs)} cases.", file=sys.stderr)
        return 1

    print(
        f"OK: validated {len(case_dirs)} cases (V1-V5, full TSV sync + dedup, sectionability, trusted binary hashes, S1-S12, S11 40-hex)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
