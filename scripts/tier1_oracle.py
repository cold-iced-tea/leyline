#!/usr/bin/env python3
"""Fail-closed Tier 1 deterministic oracle runner for marain + leyline."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

EXPECTED_SEED = "0x0213_CAFE_BABE_1337"
EXPECTED_CASES = 10_000
RESULT_RE = re.compile(
    r"test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored"
)
ROUNDTRIP_FN_RE = re.compile(r"\bfn\s+seeded_10000_case_generative_roundtrip\s*\(\s*\)\s*\{")
SEED_RE = re.compile(r"\bRng::new\(\s*(0x[0-9A-Fa-f_]+)\s*\)")
CASES_RE = re.compile(r"\bfor\s+case\s+in\s+0\.\.([0-9_]+)\b")


def parse_cargo_test_counts(output: str) -> tuple[int, int, int, bool]:
    passed = 0
    failed = 0
    ignored = 0
    found = False
    for match in RESULT_RE.finditer(output):
        found = True
        passed += int(match.group(2))
        failed += int(match.group(3))
        ignored += int(match.group(4))
    return passed, failed, ignored, found


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )


def _match_raw_string(text: str, i: int) -> tuple[int, int] | None:
    """If text[i:] starts a Rust raw string (r\"...\" or r#\"...\"#), return (end_idx, hashes)."""
    n = len(text)
    j = i
    if j < n and text[j] == "b":
        j += 1
    if j >= n or text[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j >= n or text[j] != '"':
        return None
    j += 1
    closing = '"' + ("#" * hashes)
    end = text.find(closing, j)
    if end == -1:
        return n, hashes
    return end + len(closing), hashes


def strip_rust_comments(text: str) -> str:
    """Strip Rust // and nested /* */ comments while preserving strings and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        if block_depth > 0:
            if i + 1 < n and text[i] == "/" and text[i + 1] == "*":
                block_depth += 1
                i += 2
            elif i + 1 < n and text[i] == "*" and text[i + 1] == "/":
                block_depth -= 1
                i += 2
                if block_depth == 0:
                    out.append(" ")
            else:
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        # Raw string literal (r"...", r#"..."#, br#"..."#)
        if text[i] in ("r", "b"):
            raw_match = _match_raw_string(text, i)
            if raw_match is not None:
                end_idx, _ = raw_match
                out.append(text[i:end_idx])
                i = end_idx
                continue

        # Normal string literal
        if text[i] == '"':
            start = i
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append(text[start:i])
            continue

        # Line comment
        if i + 1 < n and text[i] == "/" and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Block comment start
        if i + 1 < n and text[i] == "/" and text[i + 1] == "*":
            block_depth = 1
            i += 2
            continue

        out.append(text[i])
        i += 1
    return "".join(out)


def extract_roundtrip_fn_body(cleaned: str) -> str | None:
    """Return the active body of fn seeded_10000_case_generative_roundtrip(), or None."""
    matches = list(ROUNDTRIP_FN_RE.finditer(cleaned))
    if len(matches) != 1:
        return None
    brace_open = matches[0].end() - 1
    n = len(cleaned)
    i = brace_open + 1
    depth = 1
    while i < n and depth > 0:
        if cleaned[i] in ("r", "b"):
            raw_match = _match_raw_string(cleaned, i)
            if raw_match is not None:
                i, _ = raw_match
                continue
        if cleaned[i] == '"':
            i += 1
            while i < n:
                if cleaned[i] == "\\" and i + 1 < n:
                    i += 2
                elif cleaned[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if cleaned[i] == "{":
            depth += 1
        elif cleaned[i] == "}":
            depth -= 1
            if depth == 0:
                return cleaned[brace_open + 1 : i]
        i += 1
    return None


def inspect_roundtrip_spec(roundtrip_rs: Path) -> tuple[str | None, int | None]:
    text = roundtrip_rs.read_text(encoding="utf-8")
    cleaned = strip_rust_comments(text)
    body = extract_roundtrip_fn_body(cleaned)
    if body is None:
        return None, None
    seed_matches = SEED_RE.findall(body)
    cases_matches = CASES_RE.findall(body)
    seed = seed_matches[0] if len(seed_matches) == 1 else None
    cases = int(cases_matches[0].replace("_", "")) if len(cases_matches) == 1 else None
    return seed, cases


def resolve_leyline_bin(leyline_dir: Path, explicit_bin: Path | None = None) -> Path:
    if explicit_bin is not None:
        return explicit_bin.resolve()
    target_dir_env = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if target_dir_env:
        target_dir = Path(target_dir_env)
        if not target_dir.is_absolute():
            target_dir = leyline_dir / target_dir
    else:
        target_dir = leyline_dir / "target"
    return target_dir / "debug/leyline"


def run_oracles(
    leyline_dir: Path,
    marain_dir: Path,
    parity_targets: list[Path],
    jobs: int,
    leyline_bin_override: Path | None = None,
) -> dict[str, Any]:
    oracles: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        errors.append("missing required binary: cargo")

    if not leyline_dir.is_dir():
        errors.append("missing leyline directory")
    else:
        for rel in ("Cargo.toml", "scripts/parity.py", "crates/leyline-core/tests/contract.rs"):
            if not (leyline_dir / rel).is_file():
                errors.append(f"missing required leyline file: {rel}")

    if not marain_dir.is_dir():
        errors.append("missing marain directory")
    else:
        for rel in ("Cargo.toml", "tests/roundtrip.rs", "tests/grammar.rs"):
            if not (marain_dir / rel).is_file():
                errors.append(f"missing required marain file: {rel}")

    if not parity_targets:
        errors.append("no parity targets configured")
    else:
        for idx, target in enumerate(parity_targets):
            if not target.is_dir():
                errors.append(f"missing parity target[{idx}]")

    if errors:
        return {
            "format": "leyline-tier1-oracle/1",
            "ok": False,
            "seed": EXPECTED_SEED,
            "errors": errors,
            "oracles": {
                "marain_roundtrip": {"ok": False, "error": "preflight_failed"},
                "marain_grammar": {"ok": False, "error": "preflight_failed"},
                "leyline_contract": {"ok": False, "error": "preflight_failed"},
                "leyline_parity": {"ok": False, "error": "preflight_failed"},
            },
            "summary": {
                "oracles_passed": 0,
                "oracles_total": 4,
                "tests_passed": 0,
                "tests_ignored": 0,
                "generative_cases": 0,
            },
        }

    assert cargo_bin is not None
    jobs_str = str(jobs)
    threads_arg = f"--test-threads={jobs}"

    # 1. marain: seeded 10,000-case generative round-trip oracle
    spec_seed, spec_cases = inspect_roundtrip_spec(marain_dir / "tests/roundtrip.rs")
    if spec_seed != EXPECTED_SEED or spec_cases is None or spec_cases < EXPECTED_CASES:
        oracles["marain_roundtrip"] = {
            "ok": False,
            "seed": spec_seed,
            "cases": spec_cases or 0,
            "tests_passed": 0,
            "tests_failed": 0,
            "tests_ignored": 0,
            "error": (
                f"unexpected roundtrip spec: seed={spec_seed} cases={spec_cases} "
                f"(expected seed={EXPECTED_SEED} cases>={EXPECTED_CASES})"
            ),
        }
    else:
        rt_proc = run_cmd(
            [
                cargo_bin,
                "test",
                "--locked",
                "-j",
                jobs_str,
                "--test",
                "roundtrip",
                "seeded_10000_case_generative_roundtrip",
                "--",
                "--exact",
                threads_arg,
            ],
            cwd=marain_dir,
        )
        rt_passed, rt_failed, rt_ignored, rt_found = parse_cargo_test_counts(rt_proc.stdout)
        rt_ok = (
            rt_proc.returncode == 0
            and rt_found
            and rt_passed == 1
            and rt_failed == 0
            and rt_ignored == 0
        )
        entry: dict[str, Any] = {
            "ok": rt_ok,
            "seed": spec_seed,
            "cases": spec_cases,
            "tests_passed": rt_passed,
            "tests_failed": rt_failed,
            "tests_ignored": rt_ignored,
        }
        if not rt_ok:
            entry["exit_code"] = rt_proc.returncode
            if rt_ignored > 0:
                entry["error"] = f"roundtrip test ignored ({rt_ignored})"
            elif rt_passed != 1:
                entry["error"] = f"expected exactly 1 roundtrip test to pass, got {rt_passed}"
            else:
                entry["error"] = (
                    rt_proc.stdout.strip().splitlines()[-1]
                    if rt_proc.stdout.strip()
                    else "roundtrip failed"
                )
        oracles["marain_roundtrip"] = entry

    # 2. marain: grammar test suite
    gr_proc = run_cmd(
        [
            cargo_bin,
            "test",
            "--locked",
            "-j",
            jobs_str,
            "--test",
            "grammar",
            "--",
            threads_arg,
        ],
        cwd=marain_dir,
    )
    gr_passed, gr_failed, gr_ignored, gr_found = parse_cargo_test_counts(gr_proc.stdout)
    gr_ok = (
        gr_proc.returncode == 0
        and gr_found
        and gr_passed >= 1
        and gr_failed == 0
        and gr_ignored == 0
    )
    gr_entry: dict[str, Any] = {
        "ok": gr_ok,
        "tests_passed": gr_passed,
        "tests_failed": gr_failed,
        "tests_ignored": gr_ignored,
    }
    if not gr_ok:
        gr_entry["exit_code"] = gr_proc.returncode
        if gr_ignored > 0:
            gr_entry["error"] = f"grammar tests ignored ({gr_ignored})"
        else:
            gr_entry["error"] = (
                gr_proc.stdout.strip().splitlines()[-1]
                if gr_proc.stdout.strip()
                else "grammar failed"
            )
    oracles["marain_grammar"] = gr_entry

    # 3. leyline: contract canonicalization & graph matrix
    ct_proc = run_cmd(
        [
            cargo_bin,
            "test",
            "--locked",
            "-j",
            jobs_str,
            "--test",
            "contract",
            "--",
            threads_arg,
        ],
        cwd=leyline_dir,
    )
    ct_passed, ct_failed, ct_ignored, ct_found = parse_cargo_test_counts(ct_proc.stdout)
    ct_ok = (
        ct_proc.returncode == 0
        and ct_found
        and ct_passed >= 1
        and ct_failed == 0
        and ct_ignored == 0
    )
    ct_entry: dict[str, Any] = {
        "ok": ct_ok,
        "tests_passed": ct_passed,
        "tests_failed": ct_failed,
        "tests_ignored": ct_ignored,
    }
    if not ct_ok:
        ct_entry["exit_code"] = ct_proc.returncode
        if ct_ignored > 0:
            ct_entry["error"] = f"contract tests ignored ({ct_ignored})"
        else:
            ct_entry["error"] = (
                ct_proc.stdout.strip().splitlines()[-1]
                if ct_proc.stdout.strip()
                else "contract failed"
            )
    oracles["leyline_contract"] = ct_entry

    # 4. leyline: differential parity oracle (build binary first so parity.py is never stale)
    leyline_bin = resolve_leyline_bin(leyline_dir, leyline_bin_override)
    build_ok = True
    build_exit = 0
    if leyline_bin_override is None:
        build_proc = run_cmd(
            [cargo_bin, "build", "--locked", "-j", jobs_str, "--bin", "leyline"],
            cwd=leyline_dir,
        )
        build_ok = build_proc.returncode == 0
        build_exit = build_proc.returncode

    if not build_ok or not leyline_bin.is_file():
        oracles["leyline_parity"] = {
            "ok": False,
            "targets_checked": len(parity_targets),
            "targets_passed": 0,
            "exit_code": build_exit,
            "error": "failed to build leyline binary for parity oracle",
        }
    else:
        parity_cmd = [
            sys.executable,
            str(leyline_dir / "scripts/parity.py"),
            "--bin",
            str(leyline_bin),
        ] + [str(t) for t in parity_targets]
        pa_proc = run_cmd(parity_cmd, cwd=leyline_dir)
        matched_lines = [
            line for line in pa_proc.stdout.splitlines() if line.strip().endswith("matched")
        ]
        pa_ok = pa_proc.returncode == 0 and len(matched_lines) == len(parity_targets)
        pa_entry: dict[str, Any] = {
            "ok": pa_ok,
            "targets_checked": len(parity_targets),
            "targets_passed": len(matched_lines),
        }
        if not pa_ok:
            pa_entry["exit_code"] = pa_proc.returncode
            pa_entry["error"] = (
                pa_proc.stdout.strip().splitlines()[-1]
                if pa_proc.stdout.strip()
                else "parity failed"
            )
        oracles["leyline_parity"] = pa_entry

    oracles_passed = sum(1 for v in oracles.values() if v.get("ok") is True)
    overall_ok = oracles_passed == len(oracles)
    total_tests_passed = (
        int(oracles["marain_roundtrip"].get("tests_passed", 0))
        + int(oracles["marain_grammar"].get("tests_passed", 0))
        + int(oracles["leyline_contract"].get("tests_passed", 0))
    )
    total_tests_ignored = (
        int(oracles["marain_roundtrip"].get("tests_ignored", 0))
        + int(oracles["marain_grammar"].get("tests_ignored", 0))
        + int(oracles["leyline_contract"].get("tests_ignored", 0))
    )
    gen_cases = (
        int(oracles["marain_roundtrip"].get("cases", 0))
        if oracles["marain_roundtrip"].get("ok") is True
        else 0
    )

    return {
        "format": "leyline-tier1-oracle/1",
        "ok": overall_ok,
        "seed": EXPECTED_SEED,
        "oracles": oracles,
        "summary": {
            "oracles_passed": oracles_passed,
            "oracles_total": len(oracles),
            "tests_passed": total_tests_passed,
            "tests_ignored": total_tests_ignored,
            "generative_cases": gen_cases,
        },
    }


def main(argv: list[str] | None = None) -> int:
    default_leyline = Path(__file__).resolve().parents[1]
    env_marain = os.environ.get("MARAIN_DIR")
    default_marain = Path(env_marain) if env_marain else (default_leyline.parent / "marain")

    parser = argparse.ArgumentParser(
        description="Run fail-closed Tier 1 deterministic oracles (marain + leyline)."
    )
    parser.add_argument(
        "--marain-dir",
        type=Path,
        default=default_marain,
        help="Path to marain repository (or set MARAIN_DIR; defaults to sibling ../marain).",
    )
    parser.add_argument(
        "--leyline-dir",
        type=Path,
        default=default_leyline,
        help="Path to leyline repository (defaults to this script's repository root).",
    )
    parser.add_argument(
        "--bin",
        dest="leyline_bin",
        type=Path,
        default=None,
        help="Optional explicit path to leyline binary (otherwise respects CARGO_TARGET_DIR).",
    )
    parser.add_argument(
        "--parity-target",
        dest="parity_targets",
        action="append",
        type=Path,
        default=[],
        help="Repository path for leyline scripts/parity.py (repeatable).",
    )
    parser.add_argument(
        "extra_parity_targets",
        nargs="*",
        type=Path,
        help="Additional positional repository paths for leyline scripts/parity.py.",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=4,
        help="Parallelism for cargo -j and --test-threads (default: 4).",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Optional path to also write the JSON receipt.",
    )
    args = parser.parse_args(argv)

    targets: list[Path] = list(args.parity_targets) + list(args.extra_parity_targets)
    if not targets:
        env_targets = os.environ.get("LEYLINE_PARITY_TARGETS", "")
        if env_targets.strip():
            targets = [Path(p) for p in env_targets.split(os.pathsep) if p.strip()]
        else:
            targets = [args.leyline_dir]

    receipt = run_oracles(
        leyline_dir=args.leyline_dir.resolve(),
        marain_dir=args.marain_dir.resolve(),
        parity_targets=[t.resolve() for t in targets],
        jobs=max(1, args.jobs),
        leyline_bin_override=args.leyline_bin,
    )
    rendered = json.dumps(receipt, indent=2, sort_keys=False)
    if args.receipt is not None:
        args.receipt.write_text(rendered + "\n", encoding="utf-8")
    print(rendered, flush=True)
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
