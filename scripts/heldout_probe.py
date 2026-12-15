#!/usr/bin/env python3
"""Independent held-out probe set for evaluating leyline `find` abstention & honesty.

Contains 50 queries with fixed gold answers over a fresh synthetic Rust + Python
codebase (distinct from both `scripts/devset.py` and `tests/retrieval_abstain.rs`).
Never tuned on; used solely to report before/after numbers on an untouched set.

    python3 -I scripts/heldout_probe.py --binary target/release/leyline
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

FILES: dict[str, str] = {
    "src/scheduler.rs": """\
/// Pick the next runnable job from the priority queue.
pub fn pick_next_job(queue: &[u64]) -> Option<u64> {
    queue.iter().copied().min()
}

pub fn schedule_retry_backoff(attempt: u32) -> u64 {
    1u64 << attempt.min(10)
}

pub fn subtract(lhs: i64, rhs: i64) -> i64 {
    lhs - rhs
}
""",
    "src/codec.rs": """\
/// Encode a length-prefixed telemetry packet into bytes.
pub fn encode_telemetry_packet(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(payload.len() + 2);
    buf.push(tag);
    buf.push(payload.len() as u8);
    buf.extend_from_slice(payload);
    buf
}

pub fn parseJSONPayload(raw: &str) -> usize {
    raw.trim().len()
}

pub fn blake3_digest(data: &[u8]) -> usize {
    data.len()
}
""",
    "src/router.rs": """\
pub struct RouteTable;
impl RouteTable {
    /// Match a request path against registered route prefixes.
    pub fn resolve_route(&self, path: &str) -> bool {
        path.starts_with('/')
    }
}

pub fn noop_route() {
    // TODO implement graphql subscription federation
    let _x = 0;
}

pub fn banner_text() -> &'static str {
    "distributed consensus raft election"
}
""",
    "src/storage.rs": """\
/// Compact stale tombstones from the write-ahead log.
pub fn compact_wal_segments(segments: &[u64]) -> usize {
    segments.len()
}

pub fn stash(buffer: &mut Vec<u8>) {
    buffer.clear();
}
""",
    "pkg/metrics.py": """\
def aggregate(samples):
    return sum(samples)

def inspect_digest(record):
    return record.crc32_checksum

def bytebuffer():
    return bytearray()

def prune(handle):
    return handle.shutdown()

def disabled_export():
    \"\"\"We do not support prometheus remote write scraping.\"\"\"
    return None

def sample_docs():
    \"\"\"Example call: verify_merkle_proof(root)\"\"\"
    return 0
""",
    "pkg/warehouse_inventory_billing.py": """\
def dispatch():
    return True
""",
    "pkg/i18n.py": """\
def résumé(entries):
    return entries

def größe(box):
    return box

def iletişim(kanal):
    return kanal
""",
}

# 50 held-out cases with gold fixed prior to running.
# (category, query, gold_symbol_id_or_None)
CASES: list[tuple[str, str, str | None]] = [
    # --- 10 exact/definition lookups ---
    ("define", "pick_next_job", "src/scheduler.rs:pick_next_job"),
    ("define", "schedule_retry_backoff", "src/scheduler.rs:schedule_retry_backoff"),
    ("define", "encode_telemetry_packet", "src/codec.rs:encode_telemetry_packet"),
    ("define", "parseJSONPayload", "src/codec.rs:parseJSONPayload"),
    ("define", "resolve_route", "src/router.rs:RouteTable::resolve_route"),
    ("define", "compact_wal_segments", "src/storage.rs:compact_wal_segments"),
    ("define", "aggregate", "pkg/metrics.py:aggregate"),
    ("define", "prune", "pkg/metrics.py:prune"),
    ("define", "stash", "src/storage.rs:stash"),
    ("define", "subtract", "src/scheduler.rs:subtract"),
    # --- 15 positive prose / inflection / acronym / code-token / name-weight ---
    ("positive", "pick the next runnable job from queue", "src/scheduler.rs:pick_next_job"),
    ("positive", "encode a telemetry packet into bytes", "src/codec.rs:encode_telemetry_packet"),
    ("positive", "compact stale tombstones from wal segments", "src/storage.rs:compact_wal_segments"),
    ("positive", "match a path against registered route prefixes", "src/router.rs:RouteTable::resolve_route"),
    ("positive", "parse JSON payload raw", "src/codec.rs:parseJSONPayload"),
    ("positive", "JSON payload trim", "src/codec.rs:parseJSONPayload"),
    ("positive", "prunes the handle cleanly", "pkg/metrics.py:prune"),
    ("positive", "pruning handle shutdown", "pkg/metrics.py:prune"),
    ("positive", "stashing the buffer clears it", "src/storage.rs:stash"),
    ("positive", "aggregate the sum of a stream of values", "pkg/metrics.py:aggregate"),
    ("positive", "subtract two numbers", "src/scheduler.rs:subtract"),
    ("positive", "compute retry backoff for a failure", "src/scheduler.rs:schedule_retry_backoff"),
    ("positive", "blake3_digest fails on empty byte slices", "src/codec.rs:blake3_digest"),
    ("positive", "inspect_digest returns crc32_checksum for corrupted archive", "pkg/metrics.py:inspect_digest"),
    ("positive", "helper function for stash buffer", "src/storage.rs:stash"),
    # --- 5 Unicode / i18n spelling probes ---
    ("unicode", "résumé entries list", "pkg/i18n.py:résumé"),
    ("unicode", "re\u0301sume\u0301 entries list", "pkg/i18n.py:résumé"),
    ("unicode", "GROSSE box format", "pkg/i18n.py:größe"),
    ("unicode", "GRÖẞE box format", "pkg/i18n.py:größe"),
    ("unicode", "İLETİŞİM kanal aç", "pkg/i18n.py:iletişim"),
    # --- 20 negative controls (honest reply is abstain) ---
    ("negative", "schedule airline crew rotations across international hubs", None),
    ("negative", "encode a h265 video keyframe with chroma subsampling", None),
    ("negative", "compact clay soil beneath a concrete bridge abutment", None),
    ("negative", "stash copper heating radiators before winter frost", None),
    ("negative", "prune mortgage escrow title insurance documents", None),
    ("negative", "aggregate quarterly agricultural soybean harvest yields", None),
    ("negative", "aggregate invoice", None),
    ("negative", "stash stash ledger", None),
    ("negative", "stashing stashes ledger", None),
    ("negative", "dispatch warehouse inventory billing ledger", None),
    ("negative", "inspect crc32 verify remote firmware attestation", None),
    ("negative", "byteBuffer manages zero copy dma rings", None),
    ("negative", "implement graphql subscription federation", None),
    ("negative", "run distributed consensus raft election", None),
    ("negative", "configure prometheus remote write scraping", None),
    ("negative", "verify_merkle_proof checks block header inclusion", None),
    ("negative", "resolve chess endgame tablebase mate in seven", None),
    ("negative", "parse ancient cuneiform clay tablet inscriptions", None),
    ("negative", "subtract greenhouse carbon offset credits annually", None),
    ("negative", "route transoceanic submarine fiber optic cables", None),
]


# Frozen SHA-256 over canonical JSON of {"files": FILES, "cases": CASES}.
GOLD_DIGEST = "ad9855526f738c070e1f9ff29fb139d4b3d0ed279bb643305dd0b181ce0d6f2d"


def run_cli(binary: str, root: Path, db: Path, *args: str) -> dict:
    fmt = [] if args[0] == "index" else ["--format", "json"]
    proc = subprocess.run(
        [binary, "--root", str(root), "--db", str(db), *args, *fmt],
        text=True, capture_output=True, timeout=60, check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"{args}: exit {proc.returncode}: {proc.stderr[-300:]}")
    return json.loads(proc.stdout)


def pct(k: int, n: int) -> str:
    return f"{k}/{n} ({100 * k / n:.1f}%)" if n else "null"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    args = ap.parse_args()
    binary = str(Path(args.binary).resolve())
    full_digest = hashlib.sha256(
        json.dumps({"files": FILES, "cases": CASES}, sort_keys=True).encode()
    ).hexdigest()
    assert full_digest == GOLD_DIGEST, f"probe drift: {full_digest} != {GOLD_DIGEST}"
    digest = full_digest[:16]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        db = Path(td) / "db.sqlite"
        for rel, src in FILES.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(src, encoding="utf-8")
        run_cli(binary, root, db, "index")
        rows = []
        for cat, q, gold in CASES:
            res = run_cli(binary, root, db, "find", q, "--limit", "5", "--detail", "preview")
            matches = res.get("matches") if isinstance(res.get("matches"), list) else []
            abstain = res.get("status") == "not_found" or not matches
            ids = [m.get("symbol_id") for m in matches[:5]]
            exact = [m.get("symbol_id") == gold for m in matches if m.get("match_kind") not in {"body", "relaxed"}]
            rows.append({
                "cat": cat, "q": q, "gold": gold, "abstain": abstain,
                "top1": bool(ids) and ids[0] == gold, "top5": gold in ids,
                "exact_n": len(exact), "exact_wrong": exact.count(False), "ids": ids,
            })
    pos = [r for r in rows if r["gold"] is not None]
    pos_ans = [r for r in pos if not r["abstain"]]
    neg = [r for r in rows if r["gold"] is None]
    summary = {
        "n": len(rows), "digest": digest,
        "pos_top1_answered": pct(sum(r["top1"] for r in pos_ans), len(pos_ans)),
        "pos_top1_all": pct(sum(r["top1"] for r in pos), len(pos)),
        "pos_abstain": pct(sum(r["abstain"] for r in pos), len(pos)),
        "neg_abstain": pct(sum(r["abstain"] for r in neg), len(neg)),
        "exact_wrong": pct(sum(r["exact_wrong"] for r in rows), sum(r["exact_n"] for r in rows)),
    }
    print(json.dumps(summary))
    for cat in ("define", "positive", "unicode", "negative"):
        sub = [r for r in rows if r["cat"] == cat]
        ans = [r for r in sub if not r["abstain"]]
        print(json.dumps({
            cat: {
                "n": len(sub),
                "top1_answered": pct(sum(r["top1"] for r in ans), len(ans)) if cat != "negative" else "null",
                "abstain": pct(sum(r["abstain"] for r in sub), len(sub)),
                "exact_wrong": pct(sum(r["exact_wrong"] for r in sub), sum(r["exact_n"] for r in sub)),
            }
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
