#!/usr/bin/env python3
"""Leyline retrieval dev set: reproducible `find` queries on pinned repositories.

This is the set leyline's retrieval is tuned and debugged against. It is built
only from repositories that are NOT in the Exp 70 benchmark slice (see
EXCLUDED below), so tuning here cannot leak into that benchmark.

    python3 scripts/devset.py --binary target/release/leyline            # score
    python3 scripts/devset.py --binary target/release/leyline --summary  # composition only
    python3 scripts/devset.py --binary B --dump-misses N                 # debug rows

Repositories are cloned at pinned revisions into
~/.cache/agent-targets/leyline-devset/repos (override with LEYLINE_DEVSET_CACHE),
from a local checkout when one exists and from GitHub otherwise. Cases are
generated deterministically from each repository's own index:

* define      the bare name of a sampled symbol; gold is that symbol id.
* describe    the first sentence of the symbol's doc comment or docstring;
              gold is that symbol id.
* offtopic    hand-written descriptions of behaviour no dev repository has;
              the honest reply is an abstain (not_found / no matches).

Metrics follow the Exp 70 scorer contract: a find hit counts as an "exact"
claim unless its match_kind is body or relaxed, top-1 and top-5 are over
answered questions, and abstain leaves the accuracy denominators.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

SEED = 70_001
PER_REPO_DEFINE = 14
PER_REPO_DESCRIBE = 14

# The 15 Exp 70 slice repositories. They are never part of the dev set.
EXCLUDED = {
    "rust-lang/log", "sharkdp/fd", "console-rs/indicatif", "psf/requests",
    "rust-random/rand", "pallets/jinja", "encode/httpx", "pallets/flask",
    "encode/starlette", "encode/uvicorn", "pallets/click", "BurntSushi/ripgrep",
    "bitflags/bitflags", "pallets/werkzeug", "crossbeam-rs/crossbeam",
}

HOME = Path.home()
YARD = HOME / ".cache" / "agent-targets" / "yardstick-src"
REPOS = (
    # (github slug, local source or None, pinned revision)
    ("cold-iced-tea/leyline", None, "25a087d3cd52534f7ffc190ff78bf0870ddcdc30"),
    ("cold-iced-tea/scry", HOME / "Work" / "scry", "cbebb31b7159ea80aef874847eb346f1698307db"),
    ("cold-iced-tea/summonr", HOME / "Work" / "summonr", "7758085ee9b117d22e905125f29938c26d000d84"),
    ("BurntSushi/walkdir", YARD / "BurntSushi__walkdir", "b060d3a17dc1cae51281120a711aa24c55487899"),
    ("serde-rs/json", YARD / "serde-rs__json", "fb0e0849a5f39efdf2847519d762fd130ec9f290"),
    ("rust-lang/mdBook", YARD / "rust-lang__mdBook", "c14af2ea0a140c43ab1575686836c8691de60dda"),
    ("sharkdp/bat", YARD / "sharkdp__bat", "696d60bf7920ee35a99b5dff685abbbbcfa24e86"),
    ("encode/httpcore", YARD / "encode__httpcore", "10a658221deb38a4c5b16db55ab554b0bf731707"),
    ("agronholm/anyio", YARD / "agronholm__anyio", "ab0a88f80c7cb4c0e55b7c30ecb8f998b16f3f75"),
    ("benoitc/gunicorn", YARD / "benoitc__gunicorn", "5ced50eedef45f46fa77702f6a6c5e3272bb9278"),
    ("docker/docker-py", YARD / "docker__docker-py", "5eb575b01de0dee1e72294b4f70e02056eef331c"),
    ("gitpython-developers/GitPython", YARD / "gitpython-developers__GitPython", "59f9f7b25e50ff44a12062a6ddf2eedd78bc073b"),
    ("urllib3/urllib3", YARD / "urllib3__urllib3", "90afd7d87cb348c16094cc24493971324be928a0"),
)

OFFTOPIC = (
    "render the quaternion skybox with a deferred shading pass",
    "compute the payroll tax withholding for an employee",
    "decode an mp3 frame header and its sample rate",
    "train the convolutional neural network for one epoch",
    "rotate the bitcoin wallet private keys",
    "schedule the elevator car to the nearest floor",
    "estimate the orbit of a comet from telescope observations",
    "convert a recipe between metric and imperial units",
    "calculate the shipping cost for an international parcel",
    "simulate the fluid pressure inside a hydraulic pump",
)

KINDS = ("function", "method", "class", "struct", "trait", "type", "interface")


def cache() -> Path:
    return Path(os.environ.get("LEYLINE_DEVSET_CACHE", HOME / ".cache" / "agent-targets" / "leyline-devset"))


def slug_dir(slug: str) -> str:
    return slug.replace("/", "__")


def ensure_repo(slug: str, local: Path | None, rev: str) -> Path:
    assert slug not in EXCLUDED, slug
    dest = cache() / "repos" / slug_dir(slug)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        src = str(local) if local and local.is_dir() else f"https://github.com/{slug}.git"
        subprocess.check_call(["git", "clone", "-q", "--no-checkout", src, str(dest)])
    subprocess.check_call(["git", "-C", str(dest), "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", rev])
    subprocess.check_call(["git", "-C", str(dest), "reset", "-q", "--hard", rev])
    return dest


def run(binary: str, repo: Path, db: Path, *args: str) -> dict:
    fmt = [] if args[0] == "index" else ["--format", "json"]
    proc = subprocess.run([binary, "--root", str(repo), "--db", str(db), *args, *fmt],
                          text=True, capture_output=True, timeout=300, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"{args}: exit {proc.returncode}: {proc.stderr[-400:]}")
    return json.loads(proc.stdout)


def rust_doc(lines: list[str], start: int) -> str:
    out: list[str] = []
    i = start - 2
    while i >= 0:
        s = lines[i].strip()
        if s.startswith("///"):
            out.append(s[3:].strip())
        elif s.startswith("#[") or s == "":
            if out and s == "":
                break
        else:
            break
        i -= 1
    return " ".join(reversed(out))


def py_doc(lines: list[str], start: int, end: int) -> str:
    body = "\n".join(lines[start - 1:end])
    m = re.search(r':\s*\n\s*(?:[rRuU]?)("""|\'\'\')(.*?)(\1|$)', body, re.S)
    return " ".join(m.group(2).split()) if m else ""


def first_sentence(doc: str) -> str:
    doc = re.sub(r"`|\[|\]\([^)]*\)|\]", "", doc).strip()
    s = re.split(r"(?<=[.!?])\s", doc, maxsplit=1)[0].rstrip(".!? ")
    return s


def cases_for(slug: str, repo: Path, db: Path) -> list[dict]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute(
        f"SELECT id,name,kind,file_path,start_line,end_line FROM nodes WHERE quarantined=0 AND is_test=0 "
        f"AND kind IN ({','.join('?' * len(KINDS))}) ORDER BY id", KINDS).fetchall()
    con.close()
    rows = [r for r in rows if len(r[1]) >= 4 and not r[1].startswith("_")
            and "test" not in r[3].lower() and "bench" not in r[3].lower()]
    rng = random.Random(f"{SEED}:{slug}")
    out = []
    for r in rng.sample(rows, min(PER_REPO_DEFINE, len(rows))):
        out.append({"repo": slug, "kind": "define", "query": r[1], "gold": r[0]})
    described = []
    src_cache: dict[str, list[str]] = {}
    for r in rows:
        lines = src_cache.setdefault(r[3], (repo / r[3]).read_text(encoding="utf-8", errors="replace").splitlines())
        doc = rust_doc(lines, r[4]) if r[3].endswith(".rs") else py_doc(lines, r[4], r[5])
        sent = first_sentence(doc)
        words = sent.split()
        if 4 <= len(words) <= 16 and r[1].lower() not in sent.lower():
            described.append((r[0], sent))
    for gold, sent in rng.sample(described, min(PER_REPO_DESCRIBE, len(described))):
        out.append({"repo": slug, "kind": "describe", "query": sent, "gold": gold})
    for q in OFFTOPIC:
        out.append({"repo": slug, "kind": "offtopic", "query": q, "gold": None})
    return out


def score(case: dict, result: dict) -> dict:
    matches = result.get("matches") if isinstance(result.get("matches"), list) else []
    abstain = result.get("status") == "not_found" or not matches
    ids = [m.get("symbol_id") for m in matches[:5]]
    exact = [m.get("symbol_id") == case["gold"] for m in matches if m.get("match_kind") not in {"body", "relaxed"}]
    return {"abstain": abstain, "top1": bool(ids) and ids[0] == case["gold"],
            "top5": case["gold"] in ids, "exact_n": len(exact), "exact_wrong": exact.count(False),
            "ids": ids, "kinds": [m.get("match_kind") for m in matches[:5]]}


def pct(k: int, n: int) -> str:
    return f"{k}/{n} ({100 * k / n:.1f}%)" if n else "null"


def summarize(rows: list[dict]) -> dict:
    pos = [r for r in rows if r["kind"] != "offtopic"]
    ans = [r for r in pos if not r["abstain"]]
    out = {"n": len(rows),
           "top1": pct(sum(r["top1"] for r in ans), len(ans)),
           "top5": pct(sum(r["top5"] for r in ans), len(ans)),
           "abstain": pct(sum(r["abstain"] for r in rows), len(rows)),
           "exact_wrong": pct(sum(r["exact_wrong"] for r in rows), sum(r["exact_n"] for r in rows))}
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--binary", required=True)
    ap.add_argument("--summary", action="store_true", help="print composition only")
    ap.add_argument("--dump-misses", type=int, default=0)
    ap.add_argument("--kind", choices=("define", "describe", "offtopic"))
    args = ap.parse_args()
    binary = str(Path(args.binary).resolve())
    tag = hashlib.sha256(Path(binary).read_bytes()).hexdigest()[:12]
    all_cases, rows = [], []
    for slug, local, rev in REPOS:
        repo = ensure_repo(slug, local, rev)
        db = cache() / "index" / tag / f"{slug_dir(slug)}.sqlite"
        db.parent.mkdir(parents=True, exist_ok=True)
        run(binary, repo, db, "index")
        cases = cases_for(slug, repo, db)
        all_cases += cases
        if args.summary:
            continue
        for c in cases:
            if args.kind and c["kind"] != args.kind:
                continue
            res = run(binary, repo, db, "find", c["query"], "--limit", "5", "--detail", "preview")
            rows.append({**c, **score(c, res)})
    comp = {k: sum(c["kind"] == k for c in all_cases) for k in ("define", "describe", "offtopic")}
    digest = hashlib.sha256(json.dumps(all_cases, sort_keys=True).encode()).hexdigest()[:16]
    print(json.dumps({"repos": len(REPOS), "cases": len(all_cases), "by_kind": comp, "digest": digest}))
    if args.summary:
        return 0
    print(json.dumps({"all": summarize(rows)}))
    for k in ("define", "describe", "offtopic"):
        print(json.dumps({k: summarize([r for r in rows if r["kind"] == k])}))
    if args.dump_misses:
        bad = [r for r in rows if (r["kind"] == "offtopic") != r["abstain"] or (not r["abstain"] and not r["top1"]) or r["exact_wrong"]]
        for r in bad[: args.dump_misses]:
            print(json.dumps({k: r[k] for k in ("repo", "kind", "query", "gold", "abstain", "ids", "kinds", "exact_wrong")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
