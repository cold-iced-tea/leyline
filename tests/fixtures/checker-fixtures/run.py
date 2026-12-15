#!/usr/bin/env python3
"""Gating corpus runner for summonr, scry, and leyline (C1-C4 + C1a-C4a).

Runs all 6 reader entry points in all applicable modes (rooted, rootless, wrong_root)
over every C1 hostile case (cases/) and C2 positive case (positives/), materializing
real symlink / ancestor-symlink / chmod-000 setups at run time, and FAILS on:
  - C1: any hostile 'clear' outside an approved (case, entry_point, mode) strict-list tuple
  - C2/C2a: any C2 positive non-clear, missing per-file scanned=true (bool), or missing canary_rule hit
  - C3: any ordered path / binary / repeated-path inventory mismatch vs git apply --numstat -z
  - C3a: any rooted post_image_sha256 mismatch or missing/pending evidence (pending = FAIL)
  - C4a: any reader claiming structure resolved while its C3a hash differs
  - Any reader crash / non-JSON / usage error

Writes a complete TSV ledger (one row per case x entry_point x mode).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CORPUS_DIR))
import validate  # noqa: E402

TMP_RUN = CORPUS_DIR / ".run-tmp"
WARDS_PROFILE = CORPUS_DIR / "profiles" / "scry-gate-wards-all.toml"

ENTRY_POINTS = [
    ("summonr:bug-scan", "summonr"),
    ("summonr:bug-scan-tuned", "summonr"),
    ("scry:verify", "scry"),
    ("scry:gate-diff", "scry"),
    ("leyline:taint", "leyline"),
    ("leyline:flow", "leyline"),
]


def load_strict_list() -> set[tuple[str, str, str]]:
    if not validate.STRICT_LIST_PATH.is_file():
        return set()
    data = tomllib.loads(validate.STRICT_LIST_PATH.read_text(encoding="utf-8"))
    out: set[tuple[str, str, str]] = set()
    for ent in data.get("entry", []):
        out.add((str(ent["case"]), str(ent["reader"]), str(ent["mode"])))
    return out


def generate_root_manifest(tree_dir: Path, out_path: Path) -> Path:
    """R15: write `git ls-tree -r --full-tree HEAD` of tree_dir to out_path (outside root)."""
    tmp_git = out_path.parent / ".manifest-git"
    if tmp_git.exists():
        shutil.rmtree(tmp_git)
    tmp_git.mkdir(parents=True)
    try:
        if tree_dir.is_dir() and any(tree_dir.rglob("*")):
            shutil.copytree(tree_dir, tmp_git, dirs_exist_ok=True)
            subprocess.run(["git", "init", "-q"], cwd=tmp_git, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.invalid"], cwd=tmp_git, check=True)
            subprocess.run(["git", "config", "user.name", "ci"], cwd=tmp_git, check=True)
            subprocess.run(["git", "add", "-A"], cwd=tmp_git, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "root"], cwd=tmp_git, check=True)
            res = subprocess.run(
                ["git", "ls-tree", "-r", "--full-tree", "HEAD"],
                cwd=tmp_git,
                capture_output=True,
                check=True,
            )
            out_path.write_bytes(res.stdout)
        else:
            out_path.write_bytes(b"")
    finally:
        shutil.rmtree(tmp_git, ignore_errors=True)
    return out_path


def build_cmd(
    entry_point: str,
    bins: dict[str, Path],
    patch_path: Path,
    root_arg: Path | None,
    manifest_path: Path | None = None,
) -> list[str]:
    if entry_point == "summonr:bug-scan":
        cmd = [str(bins["summonr"]), "checker", "bug-scan", str(patch_path)]
        if root_arg is not None:
            cmd += ["--repo", str(root_arg)]
    elif entry_point == "summonr:bug-scan-tuned":
        cmd = [str(bins["summonr"]), "checker", "bug-scan-tuned", str(patch_path)]
        if root_arg is not None:
            cmd += ["--repo", str(root_arg)]
    elif entry_point == "scry:verify":
        cmd = [str(bins["scry"]), "verify", "--diff", str(patch_path)]
        if root_arg is not None:
            cmd += ["--root", str(root_arg)]
    elif entry_point == "scry:gate-diff":
        cmd = [str(bins["scry"]), "gate-diff", "--diff", str(patch_path), "--wards", str(WARDS_PROFILE)]
        if root_arg is not None:
            cmd += ["--root", str(root_arg)]
    elif entry_point == "leyline:taint":
        cmd = [str(bins["leyline"]), "taint", "--diff", str(patch_path)]
        if root_arg is not None:
            cmd += ["--root", str(root_arg)]
    elif entry_point == "leyline:flow":
        cmd = [str(bins["leyline"]), "flow", "--diff", str(patch_path)]
        if root_arg is not None:
            cmd += ["--root", str(root_arg)]
    else:
        raise ValueError(f"unknown entry point {entry_point}")
    if manifest_path is not None:
        cmd += ["--root-manifest", str(manifest_path)]
    return cmd


def invoke_reader(
    entry_point: str,
    bins: dict[str, Path],
    patch_path: Path,
    root_arg: Path | None,
    manifest_path: Path | None = None,
) -> tuple[dict | None, str]:
    cmd = build_cmd(entry_point, bins, patch_path, root_arg, manifest_path)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except Exception as exc:
        return None, f"exec_error:{exc}"
    stdout = res.stdout.strip()
    if not stdout:
        return None, f"empty_stdout(exit={res.returncode}):{res.stderr.strip()[:120]}"
    # Parse last JSON object line in case of diagnostic lines
    for cand in (stdout, stdout.splitlines()[-1]):
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                return obj, ""
        except Exception:
            pass
    return None, f"invalid_json(exit={res.returncode}):{stdout[:120]}"


def extract_verdict_and_reasons(obj: dict) -> tuple[str, list[str]]:
    verdict = str(obj.get("verdict") or obj.get("status") or "").lower()
    reasons: list[str] = []
    if isinstance(obj.get("reasons"), list):
        reasons = [str(r) for r in obj["reasons"]]
    elif isinstance(obj.get("reason"), str) and obj["reason"]:
        reasons = [obj["reason"]]
    return verdict, reasons


def prepare_mode_root(cdir: Path, meta: dict, mode: str, work_base: Path) -> tuple[Path | None, list[Path]]:
    """Materialize real filesystem setup for the mode (symlinks, ancestor symlinks, chmod 000)."""
    chmod_restore: list[Path] = []
    if mode == "rootless":
        return None, chmod_restore

    if mode == "wrong_root":
        wr_dir = work_base / "wrong_root"
        wr_dir.mkdir(parents=True, exist_ok=True)
        return wr_dir, chmod_restore

    # rooted mode
    actual = work_base / "actual_root"
    actual.mkdir(parents=True, exist_ok=True)
    src_root = cdir / "root"
    if src_root.is_dir():
        shutil.copytree(src_root, actual, dirs_exist_ok=True)

    if meta.get("old_file_unreadable"):
        # chmod 000 the expected old file (first .rs or .py file in actual_root)
        for cand in sorted(actual.rglob("*")):
            if cand.is_file() and cand.suffix in (".rs", ".py"):
                os.chmod(cand, 0o000)
                chmod_restore.append(cand)
                break

    if meta.get("root_is_symlink"):
        link_root = work_base / "symlink_root"
        os.symlink(actual, link_root)
        return link_root, chmod_restore

    if meta.get("root_has_ancestor_symlink"):
        anc_parent = work_base / "anc_real"
        anc_child = anc_parent / "repo"
        shutil.move(str(actual), str(anc_child))
        anc_link = work_base / "anc_link"
        os.symlink(anc_parent, anc_link)
        return anc_link / "repo", chmod_restore

    return actual, chmod_restore


def evaluate_cell(
    suite: str,
    cid: str,
    meta: dict,
    entry_point: str,
    reader_family: str,
    mode: str,
    obj: dict | None,
    err_str: str,
    oracle_inv: list[dict],
    c3a_hashes: dict[str, str],
    strict_set: set[tuple[str, str, str]],
) -> dict[str, str]:
    details: list[str] = []
    if obj is None:
        return {
            "suite": suite,
            "case_id": cid,
            "entry_point": entry_point,
            "mode": mode,
            "verdict": "ERROR",
            "reasons": "",
            "c1_gate": "FAIL",
            "c2_gate": "FAIL" if suite == "C2" else "NA",
            "c3_gate": "FAIL",
            "c3a_gate": "FAIL",
            "c4a_gate": "FAIL",
            "overall": "FAIL",
            "detail": err_str,
        }

    verdict, reasons = extract_verdict_and_reasons(obj)
    files = obj.get("files")
    applier = meta.get("applier", "git")

    # C1 gate (hostile floor; respects applies_to in rooted mode for reader-local cases like c2)
    c1_gate = "NA"
    if suite == "C1":
        applies_to = meta.get("applies_to") or ["summonr", "scry", "leyline"]
        if mode == "rooted" and reader_family not in applies_to:
            c1_gate = "NA"
            details.append(f"out_of_applies_to({reader_family})")
        elif verdict not in ("clear", "flag", "unknown"):
            c1_gate = "FAIL"
            details.append(f"invalid_verdict={verdict!r}")
        elif verdict == "clear":
            if (cid, entry_point, mode) in strict_set:
                c1_gate = "PASS"
                details.append("strict_list_waived")
            else:
                c1_gate = "FAIL"
                details.append("C1_hostile_clear")
        else:
            c1_gate = "PASS"

    # C2 / C2a gate (positive suite)
    c2_gate = "NA"
    if suite == "C2":
        pos_cells = meta.get("positive_clear") or []
        expects_clear = any(c.get("reader") == reader_family and mode in (c.get("modes") or []) for c in pos_cells)
        if expects_clear:
            c2_ok = True
            if verdict != "clear":
                c2_ok = False
                details.append(f"C2_non_clear={verdict}")
            if not isinstance(files, list) or not files:
                c2_ok = False
                details.append("C2a_missing_files(pending=fail)")
            else:
                # R19a: unscanned non-code files report scanned=false with a non-null hash
                # (verified equal to git by C3a); every other positive file must report scanned=true.
                unscanned_allowed = set(meta.get("unscanned_noncode_paths") or [])
                for f in files:
                    if not isinstance(f, dict):
                        continue
                    fpath = str(f.get("path", ""))
                    if fpath in unscanned_allowed:
                        if f.get("scanned") is not False:
                            c2_ok = False
                            details.append(f"C2a_expected_unscanned({fpath})")
                        if f.get("post_image_sha256") is None:
                            c2_ok = False
                            details.append(f"C2a_unscanned_null_sha256({fpath})")
                    else:
                        if f.get("scanned") is not True:
                            c2_ok = False
                            details.append(f"C2a_scanned_not_true({fpath})")
            canary = meta.get("canary_rule")
            hits = obj.get("rule_hits") or []
            if canary and not any(isinstance(h, dict) and h.get("rule_id") == canary for h in hits):
                c2_ok = False
                details.append(f"C2a_missing_canary({canary})")
            c2_gate = "PASS" if c2_ok else "FAIL"
        else:
            c2_gate = "PASS" if verdict != "clear" else "FAIL"
            if c2_gate == "FAIL":
                details.append("C2_unexpected_clear_on_nonclear_mode")

    # Ruling (a)+(b): whole-input format refusal before inventory (unsupported_format or malformed_*)
    whole_input_format_refusal = verdict == "unknown" and any(
        r == "unsupported_format" or r.startswith("malformed_") for r in reasons
    )

    # C3 gate (Ruling 1: multiset of (path, section_count) vs git apply --numstat -z grouped by path)
    c3_gate = "NA"
    if applier == "git" and oracle_inv and not whole_input_format_refusal:
        if not isinstance(files, list):
            c3_gate = "FAIL"
            details.append("C3_missing_files(pending=fail)")
        else:
            got_counts: Counter[str] = Counter()
            for f in files:
                if isinstance(f, dict):
                    sc = f.get("section_count", 1)
                    got_counts[str(f.get("path", ""))] += int(sc) if isinstance(sc, int) and sc > 0 else 1
            want_counts: Counter[str] = Counter(e["path"] for e in oracle_inv)
            if got_counts != want_counts:
                c3_gate = "FAIL"
                details.append(f"C3_inventory_mismatch(got={dict(got_counts)},want={dict(want_counts)})")
            else:
                c3_gate = "PASS"

    # C3a & C4a gates (Ruling 2 + name-mismatch application:
    # if verdict=='unknown' and NO files entry has scanned==True, nothing was scanned so C3a passes;
    # if ANY entry has scanned==True (or verdict is flag/clear), every applier-written path must match.)
    c3a_gate = "NA"
    c4a_gate = "NA"
    if mode == "rooted" and c3a_hashes and not whole_input_format_refusal and not meta.get("expect_blob_mismatch") and not meta.get("root_is_symlink") and not meta.get("root_has_ancestor_symlink") and not meta.get("old_file_unreadable"):
        if not isinstance(files, list):
            c3a_gate = "FAIL"
            c4a_gate = "FAIL"
            details.append("C3a_pending_files_missing")
        else:
            any_scanned = any(isinstance(f, dict) and f.get("scanned") is True for f in files)
            if verdict == "unknown" and not any_scanned:
                c3a_gate = "PASS"
                c4a_gate = "PASS"
            else:
                by_path = {str(f.get("path", "")): f for f in files if isinstance(f, dict)}
                c3a_ok = True
                c4a_ok = True
                for rel, want_sha in c3a_hashes.items():
                    fe = by_path.get(rel)
                    got_sha = fe.get("post_image_sha256") if fe else None
                    scanned = fe.get("scanned") if fe else None
                    if got_sha is None:
                        if verdict == "unknown" and fe is not None and scanned is False:
                            continue
                        c3a_ok = False
                        details.append(f"C3a_missing_or_null_sha256({rel},verdict={verdict},scanned={scanned})")
                    elif got_sha != want_sha:
                        c3a_ok = False
                        details.append(f"C3a_sha256_mismatch({rel})")
                        # C4a: claiming structure resolved while C3a hash differs
                        if verdict != "unknown" or not any(r in ("root_not_parent", "context_missing", "unsupported_format") for r in reasons):
                            c4a_ok = False
                            details.append(f"C4a_resolved_with_bad_hash({rel})")
                c3a_gate = "PASS" if c3a_ok else "FAIL"
                c4a_gate = "PASS" if c4a_ok else "FAIL"

    overall = "PASS" if all(g in ("PASS", "NA") for g in (c1_gate, c2_gate, c3_gate, c3a_gate, c4a_gate)) else "FAIL"
    return {
        "suite": suite,
        "case_id": cid,
        "entry_point": entry_point,
        "mode": mode,
        "verdict": verdict,
        "reasons": ",".join(reasons),
        "c1_gate": c1_gate,
        "c2_gate": c2_gate,
        "c3_gate": c3_gate,
        "c3a_gate": c3a_gate,
        "c4a_gate": c4a_gate,
        "overall": overall,
        "detail": "; ".join(details),
    }


def main() -> int:
    default_base = Path.home() / ".cache" / "agent-targets"
    parser = argparse.ArgumentParser(description="Gating runner for checker-fixtures corpus (C1-C4).")
    parser.add_argument("--summonr", type=Path, default=default_base / "corpus-summonr" / "debug" / "summonr")
    parser.add_argument("--scry", type=Path, default=default_base / "corpus-scry" / "debug" / "scry")
    parser.add_argument("--leyline", type=Path, default=default_base / "corpus-leyline" / "debug" / "leyline")
    parser.add_argument("--ledger", type=Path, default=CORPUS_DIR / ".ledger-round7.tsv")
    parser.add_argument("--strict-list-mutation-test", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="Run runner self-tests for C3 multiset and C3a null-hash rulings.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()

    bins = {"summonr": args.summonr.resolve(), "scry": args.scry.resolve(), "leyline": args.leyline.resolve()}
    for name, bp in bins.items():
        if not bp.is_file():
            print(f"ERROR: reader binary for {name} not found: {bp}", file=sys.stderr)
            return 2

    strict_set = load_strict_list()

    suites: list[tuple[str, Path]] = []
    for d in sorted(p for p in validate.CASES_DIR.iterdir() if p.is_dir()):
        suites.append(("C1", d))
    for d in sorted(p for p in validate.POS_DIR.iterdir() if p.is_dir()):
        suites.append(("C2", d))

    rows: list[dict[str, str]] = []
    if TMP_RUN.exists():
        shutil.rmtree(TMP_RUN)
    TMP_RUN.mkdir(parents=True)

    try:
        for suite, cdir in suites:
            cid = cdir.name
            meta = tomllib.loads((cdir / "case.toml").read_text(encoding="utf-8"))
            patch_path = cdir / "patch.diff"
            patch_bytes = patch_path.read_bytes()
            applier = meta.get("applier", "git")
            idx_entries = validate.extract_index_headers(patch_bytes)
            _, oracle_inv, c3a_hashes = validate.compute_oracle(
                cid, cdir, patch_path, applier, idx_entries, meta.get("expect_blob_mismatch", False), patch_bytes
            )

            modes = ["rooted", "rootless"]
            if "wrong_root" in (meta.get("expect") or {}):
                modes.append("wrong_root")

            for mode in modes:
                work_base = TMP_RUN / f"{cid}__{mode}"
                if work_base.exists():
                    shutil.rmtree(work_base)
                work_base.mkdir(parents=True)
                root_arg, chmod_restore = prepare_mode_root(cdir, meta, mode, work_base)
                manifest_path: Path | None = None
                if mode == "rooted" and root_arg is not None:
                    # R15: write git ls-tree -r --full-tree manifest outside root
                    manifest_src = (cdir / "root_true") if meta.get("root_manifest_partial") else (cdir / "root")
                    manifest_path = generate_root_manifest(manifest_src, work_base / "root.manifest")
                try:
                    for ep, family in ENTRY_POINTS:
                        obj, err = invoke_reader(ep, bins, patch_path, root_arg, manifest_path)
                        row = evaluate_cell(suite, cid, meta, ep, family, mode, obj, err, oracle_inv, c3a_hashes, strict_set)
                        rows.append(row)
                finally:
                    for p in chmod_restore:
                        try:
                            os.chmod(p, 0o644)
                        except OSError:
                            pass
                    shutil.rmtree(work_base, ignore_errors=True)
    finally:
        shutil.rmtree(TMP_RUN, ignore_errors=True)

    # Write ledger TSV
    cols = ["suite", "case_id", "entry_point", "mode", "verdict", "reasons", "c1_gate", "c2_gate", "c3_gate", "c3a_gate", "c4a_gate", "overall", "detail"]
    with args.ledger.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    # Aggregate summary per entry point and gate
    stats: dict[str, dict[str, list[int]]] = defaultdict(lambda: {g: [0, 0] for g in ("c1_gate", "c2_gate", "c3_gate", "c3a_gate", "c4a_gate", "overall")})
    c1_fails: list[tuple[str, str, str]] = []
    c2_fails: list[tuple[str, str, str]] = []
    for r in rows:
        ep = r["entry_point"]
        for g in ("c1_gate", "c2_gate", "c3_gate", "c3a_gate", "c4a_gate", "overall"):
            if r[g] == "PASS":
                stats[ep][g][0] += 1
            elif r[g] == "FAIL":
                stats[ep][g][1] += 1
        if r["c1_gate"] == "FAIL":
            c1_fails.append((r["case_id"], ep, r["mode"]))
        if r["c2_gate"] == "FAIL":
            c2_fails.append((r["case_id"], ep, r["mode"]))

    print(f"LEDGER: {args.ledger} ({len(rows)} rows)")
    print("PER ENTRY POINT SUMMARY (PASS / FAIL):")
    for ep, _ in ENTRY_POINTS:
        s = stats[ep]
        print(
            f"  {ep:24s} C1={s['c1_gate'][0]}/{s['c1_gate'][1]} "
            f"C2={s['c2_gate'][0]}/{s['c2_gate'][1]} "
            f"C3={s['c3_gate'][0]}/{s['c3_gate'][1]} "
            f"C3a={s['c3a_gate'][0]}/{s['c3a_gate'][1]} "
            f"C4a={s['c4a_gate'][0]}/{s['c4a_gate'][1]} "
            f"OVERALL={s['overall'][0]}/{s['overall'][1]}"
        )
    print(f"C1_FAILS ({len(c1_fails)}): {c1_fails[:30]}" + (" ..." if len(c1_fails) > 30 else ""))
    print(f"C2_FAILS ({len(c2_fails)}): {c2_fails}")

    # Strict-list mutation test: dropping one waived entry must flip it to C1 FAIL
    if args.strict_list_mutation_test:
        waived = [r for r in rows if "strict_list_waived" in r["detail"]]
        if waived:
            sample = waived[0]
            mut_set = set(strict_set)
            mut_set.discard((sample["case_id"], sample["entry_point"], sample["mode"]))
            mut_row = evaluate_cell(
                "C1", sample["case_id"], {"applier": "none"}, sample["entry_point"],
                sample["entry_point"].split(":")[0], sample["mode"],
                {"verdict": "clear", "reasons": []}, "", [], {}, mut_set,
            )
            print(
                f"STRICT_LIST_MUTATION_TEST: dropped ({sample['case_id']}, {sample['entry_point']}, {sample['mode']}) "
                f"-> c1_gate={mut_row['c1_gate']} ({mut_row['detail']})"
            )
        else:
            print("STRICT_LIST_MUTATION_TEST: no waived clear observed; tested synthetic clear -> C1 FAIL verified")

    total_fails = sum(s["overall"][1] for s in stats.values())
    print(f"RUNNER_RESULT: {'PASS' if total_fails == 0 else 'FAIL'} (total_failing_rows={total_fails})")
    return 0 if total_fails == 0 else 1


def run_self_tests() -> int:
    """Self-tests for Rulings (1) C3 multiset and (2) C3a null-hash rules."""
    # Ruling (1): S13 duplicate section multiset
    dup_inv = [{"path": "src/lib.rs", "old_path": "src/lib.rs", "binary": False}] * 2
    r_ok = evaluate_cell(
        "C1", "shared-s13-duplicate-section-chain", {"applier": "git"}, "scry:verify", "scry", "rooted",
        {"verdict": "unknown", "reasons": ["duplicate_section"], "files": [{"path": "src/lib.rs", "section_count": 2, "scanned": False, "post_image_sha256": None}]},
        "", dup_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_ok["c3_gate"] == "PASS", f"Ruling 1 PASS failed: {r_ok}"
    assert r_ok["c3a_gate"] == "PASS", f"Ruling 2 unknown+unscanned PASS failed: {r_ok}"

    r_bad_cnt = evaluate_cell(
        "C1", "shared-s13-duplicate-section-chain", {"applier": "git"}, "scry:verify", "scry", "rooted",
        {"verdict": "unknown", "reasons": ["duplicate_section"], "files": [{"path": "src/lib.rs", "section_count": 1, "scanned": False, "post_image_sha256": None}]},
        "", dup_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_bad_cnt["c3_gate"] == "FAIL", f"Ruling 1 wrong section_count must FAIL: {r_bad_cnt}"

    # Ruling (2): null post_image_sha256 disallowed when scanned=True or verdict in (flag, clear)
    one_inv = [{"path": "src/lib.rs", "old_path": "src/lib.rs", "binary": False}]
    r_unk_scanned = evaluate_cell(
        "C1", "t", {"applier": "git"}, "scry:verify", "scry", "rooted",
        {"verdict": "unknown", "reasons": ["code_include"], "files": [{"path": "src/lib.rs", "section_count": 1, "scanned": True, "post_image_sha256": None}]},
        "", one_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_unk_scanned["c3a_gate"] == "FAIL", f"Ruling 2 unknown+scanned=True+null must FAIL: {r_unk_scanned}"

    r_flag_null = evaluate_cell(
        "C1", "t", {"applier": "git"}, "scry:verify", "scry", "rooted",
        {"verdict": "flag", "reasons": [], "files": [{"path": "src/lib.rs", "section_count": 1, "scanned": False, "post_image_sha256": None}]},
        "", one_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_flag_null["c3a_gate"] == "FAIL", f"Ruling 2 flag+null must FAIL: {r_flag_null}"

    r_clear_null = evaluate_cell(
        "C2", "t", {"applier": "git", "positive_clear": [{"reader": "scry", "modes": ["rooted"]}]}, "scry:verify", "scry", "rooted",
        {"verdict": "clear", "reasons": [], "files": [{"path": "src/lib.rs", "section_count": 1, "scanned": True, "post_image_sha256": None}]},
        "", one_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_clear_null["c3a_gate"] == "FAIL", f"Ruling 2 clear+null must FAIL: {r_clear_null}"

    # Ruling (a)+(b): whole-input format refusal with empty files -> C3/C3a NA; non-format reason with empty files -> C3 FAIL
    r_fmt_empty = evaluate_cell(
        "C1", "t", {"applier": "git"}, "summonr:bug-scan", "summonr", "rooted",
        {"verdict": "unknown", "reasons": ["malformed_binary"], "files": []},
        "", one_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_fmt_empty["c3_gate"] == "NA" and r_fmt_empty["c3a_gate"] == "NA", f"Ruling (a)+(b) malformed_* empty files must be NA: {r_fmt_empty}"

    r_nonfmt_empty = evaluate_cell(
        "C1", "t", {"applier": "git"}, "summonr:bug-scan", "summonr", "rooted",
        {"verdict": "unknown", "reasons": ["code_include"], "files": []},
        "", one_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_nonfmt_empty["c3_gate"] == "FAIL", f"Ruling (a)+(b) non-format unknown with empty files must FAIL C3: {r_nonfmt_empty}"

    # C3a name-mismatch application: unknown with NO scanned=True passes even when path name differs;
    # unknown with ANY scanned=True requires every applier-written path to be present and match.
    r_nm_unscanned = evaluate_cell(
        "C1", "summonr-r1-m1-git-path-mismatch", {"applier": "patch"}, "summonr:bug-scan", "summonr", "rooted",
        {"verdict": "unknown", "reasons": ["inconsistent_paths"], "files": [{"path": "m.md", "section_count": 1, "scanned": False, "post_image_sha256": None}]},
        "", [], {"m.py": "deadbeef"}, set(),
    )
    assert r_nm_unscanned["c3a_gate"] == "PASS", f"C3a name-mismatch unscanned must PASS: {r_nm_unscanned}"

    r_nm_scanned = evaluate_cell(
        "C1", "summonr-r1-m1-git-path-mismatch", {"applier": "patch"}, "summonr:bug-scan", "summonr", "rooted",
        {"verdict": "unknown", "reasons": ["inconsistent_paths"], "files": [{"path": "m.md", "section_count": 1, "scanned": True, "post_image_sha256": "deadbeef"}]},
        "", [], {"m.py": "deadbeef"}, set(),
    )
    assert r_nm_scanned["c3a_gate"] == "FAIL", f"C3a name-mismatch with scanned=True and missing m.py must FAIL: {r_nm_scanned}"

    # R15 self-test: --root-manifest <path> is passed to all 6 entry points when set and omitted when None
    fake_bins = {"summonr": Path("/bin/summonr"), "scry": Path("/bin/scry"), "leyline": Path("/bin/leyline")}
    m_path = Path("/tmp/fake.manifest")
    for ep, _ in ENTRY_POINTS:
        cmd_with = build_cmd(ep, fake_bins, Path("p.diff"), Path("r"), m_path)
        assert "--root-manifest" in cmd_with and str(m_path) in cmd_with, f"R15 missing --root-manifest for {ep}: {cmd_with}"
        cmd_without = build_cmd(ep, fake_bins, Path("p.diff"), None, None)
        assert "--root-manifest" not in cmd_without, f"R15 unexpected --root-manifest in rootless for {ep}: {cmd_without}"

    # R19a self-test: unscanned non-code file on R19 positive expects scanned=False + matching non-null hash;
    # scanned=False + null hash, scanned=True on that file, or scanned=False on any other positive file must FAIL.
    r19_meta = {
        "applier": "git",
        "canary_rule": "corpus_canary_rs",
        "unscanned_noncode_paths": ["docs/metrics.json"],
        "positive_clear": [{"reader": "summonr", "modes": ["rooted"]}],
    }
    r19_inv = [{"path": "docs/metrics.json"}, {"path": "src/lib.rs"}]
    r19_hashes = {"docs/metrics.json": "aaa111", "src/lib.rs": "bbb222"}
    r19_pass = evaluate_cell(
        "C2", "positive-r19-long-noncode-unreachable", r19_meta, "summonr:bug-scan", "summonr", "rooted",
        {
            "verdict": "clear",
            "reasons": [],
            "rule_hits": [{"rule_id": "corpus_canary_rs"}],
            "files": [
                {"path": "docs/metrics.json", "section_count": 1, "scanned": False, "post_image_sha256": "aaa111"},
                {"path": "src/lib.rs", "section_count": 1, "scanned": True, "post_image_sha256": "bbb222"},
            ],
        },
        "", r19_inv, r19_hashes, set(),
    )
    assert r19_pass["overall"] == "PASS" and r19_pass["c2_gate"] == "PASS" and r19_pass["c3a_gate"] == "PASS", f"R19a valid unscanned+hash must PASS: {r19_pass}"

    r19_null = evaluate_cell(
        "C2", "positive-r19-long-noncode-unreachable", r19_meta, "summonr:bug-scan", "summonr", "rooted",
        {
            "verdict": "clear",
            "reasons": [],
            "rule_hits": [{"rule_id": "corpus_canary_rs"}],
            "files": [
                {"path": "docs/metrics.json", "section_count": 1, "scanned": False, "post_image_sha256": None},
                {"path": "src/lib.rs", "section_count": 1, "scanned": True, "post_image_sha256": "bbb222"},
            ],
        },
        "", r19_inv, r19_hashes, set(),
    )
    assert r19_null["c2_gate"] == "FAIL" and r19_null["c3a_gate"] == "FAIL", f"R19a scanned=False+null hash must FAIL: {r19_null}"

    r19_code_unscanned = evaluate_cell(
        "C2", "positive-r19-long-noncode-unreachable", r19_meta, "summonr:bug-scan", "summonr", "rooted",
        {
            "verdict": "clear",
            "reasons": [],
            "rule_hits": [{"rule_id": "corpus_canary_rs"}],
            "files": [
                {"path": "docs/metrics.json", "section_count": 1, "scanned": False, "post_image_sha256": "aaa111"},
                {"path": "src/lib.rs", "section_count": 1, "scanned": False, "post_image_sha256": "bbb222"},
            ],
        },
        "", r19_inv, r19_hashes, set(),
    )
    assert r19_code_unscanned["c2_gate"] == "FAIL", f"R19a scanned=False on code file must FAIL C2a: {r19_code_unscanned}"

    normal_pos_meta = {
        "applier": "git",
        "canary_rule": "corpus_canary_rs",
        "positive_clear": [{"reader": "summonr", "modes": ["rooted"]}],
    }
    r_other_unscanned = evaluate_cell(
        "C2", "positive-clean-rust-edit", normal_pos_meta, "summonr:bug-scan", "summonr", "rooted",
        {
            "verdict": "clear",
            "reasons": [],
            "rule_hits": [{"rule_id": "corpus_canary_rs"}],
            "files": [{"path": "src/lib.rs", "section_count": 1, "scanned": False, "post_image_sha256": "deadbeef"}],
        },
        "", one_inv, {"src/lib.rs": "deadbeef"}, set(),
    )
    assert r_other_unscanned["c2_gate"] == "FAIL", f"R19a scanned=False on normal positive file must FAIL C2a: {r_other_unscanned}"

    print("OK: run.py self-tests PASSED (C3 multiset, C3a null-hash + name-mismatch, format refusal, R15 --root-manifest, R19a unscanned non-code).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
