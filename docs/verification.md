# Verification and Tests

## Local test suite, linter, and build

From the repository root:

```sh
cargo test --locked -j 4 -- --test-threads=4
cargo clippy --locked --all-targets -j 4 -- -D warnings
cargo build --locked -j 4
```

## Import cycle check (`graph-check`)

`graph-check --cycles` resolves Rust and Python `IMPORTS` edges in the working tree and exits `0` when acyclic or `1` on any directed module cycle, quarantined file, or error ([`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs)):

```sh
target/debug/leyline --root . index
target/debug/leyline --root . graph-check --cycles --format marain
```

Note: on Leyline's own workspace, `graph-check` currently reports 2 internal Rust module cycles between `crates/leyline-core/src/db/mod.rs` and its submodules (`db/index.rs`, `db/link.rs`) and exits `1`:

```text
@ok task=cli updated=0 inv=[] quarantined=0 loop=ok(0)
@graph_check ok=false cycles=2 files=38 edges=45
  @cycle [rust] crates/leyline-core/src/db/index.rs -> crates/leyline-core/src/db/mod.rs -> crates/leyline-core/src/db/index.rs
  @cycle [rust] crates/leyline-core/src/db/index.rs -> crates/leyline-core/src/db/mod.rs -> crates/leyline-core/src/db/link.rs -> crates/leyline-core/src/db/index.rs
```

## Incremental vs. clean parity (`scripts/parity.py`)

[`scripts/parity.py`](../scripts/parity.py) copies indexed sources of each target repository into a temporary directory, adds a caller and target, deletes and restores the target, and asserts that all `nodes`, `identifier_scope_register`, and `edges` rows match a clean from-scratch index. It also checks SQLite WAL mode, foreign-key integrity, and `nodes_fts` FTS5 integrity (it does not check the separate `nodes_body_fts` index defined in [`crates/leyline-core/src/v3.sql`](../crates/leyline-core/src/v3.sql); imported co-change data is excluded from both sides).

Run it against Leyline itself (or pass additional repository paths, such as local checkouts of `scry` and `summonr`):

```sh
python3 scripts/parity.py .
```

Pass `--bin /path/to/leyline` if you built with a custom `CARGO_TARGET_DIR`.

## Held-out retrieval probe (`scripts/heldout_probe.py`)

[`scripts/heldout_probe.py`](../scripts/heldout_probe.py) runs `50` fixed queries (`10` exact symbol lookups, `15` positive prose queries, `5` Unicode queries, and `20` negative controls where abstaining is expected) over a synthetic Rust and Python fixture:

```sh
python3 scripts/heldout_probe.py --binary target/debug/leyline
```

Sample summary output on this build:

```json
{"n": 50, "digest": "ad9855526f738c07", "pos_top1_answered": "29/29 (100.0%)", "pos_top1_all": "29/30 (96.7%)", "pos_abstain": "1/30 (3.3%)", "neg_abstain": "19/20 (95.0%)", "exact_wrong": "0/10 (0.0%)"}
```

## Tier 1 deterministic oracles (`scripts/tier1_oracle.py`)

With a local checkout of [`marain`](https://github.com/cold-iced-tea/marain), [`scripts/tier1_oracle.py`](../scripts/tier1_oracle.py) runs four fail-closed oracles — `marain`'s `10,000`-case seeded round-trip test (`EXPECTED_CASES` in `scripts/tier1_oracle.py`), `marain`'s grammar suite, `leyline`'s contract test suite, and `scripts/parity.py` — and prints a `leyline-tier1-oracle/1` JSON receipt:

```sh
python3 scripts/tier1_oracle.py --marain-dir /path/to/marain --parity-target .
```

## `leyline <-> marain` main contract gate

[`scripts/marain-main-contract.sh`](../scripts/marain-main-contract.sh) tests `leyline` against `marain`'s `main` branch (or a chosen revision) in an isolated scratch workspace without modifying the committed `marain` pin in [`crates/leyline-core/Cargo.toml`](../crates/leyline-core/Cargo.toml). Requires Python `3.11` or newer (uses standard-library `tomllib`).

```sh
scripts/marain-main-contract.sh
```

Options:

- `--pinned` — test against the committed `marain` revision in `Cargo.lock`.
- `--marain-rev <ref>` — test against a specific `marain` commit or ref.
- `--marain-path <dir>` — test against a local `marain` checkout (read-only).
- `--scry-dir <dir>` / `--summonr-dir <dir>` — local checkouts for the parity check (otherwise shallow-cloned from GitHub).
- `--work-dir <dir>` (or `LEYLINE_CONTRACT_DIR`) — override the scratch root directory (must not be under `/tmp`).
- `--jobs <N>` — parallelism for `cargo -j` and `--test-threads` (default `4`).

It exits `0` only when all checks pass and prints a single verdict line on stdout:

```text
MARAIN-MAIN-CONTRACT marain=<sha> pinned=<sha> result=pass
```

Require `result=pass` (exit `0`) before bumping `leyline` or `marain` in downstream Summonr or Scry, and record the `marain=<sha>` value it passed against in the bump notes or PR. The same gate runs in GitHub Actions ([`.github/workflows/marain-main-contract.yml`](../.github/workflows/marain-main-contract.yml)) on pull requests, manual dispatch, and a daily schedule.
