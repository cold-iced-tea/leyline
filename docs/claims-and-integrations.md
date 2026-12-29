# Claims, Integrations, and Analysis Commands

This document covers hash-pinned claim verification (`claim-check`), integrating Leyline with Summonr and Scry, and the `aspect`, `writ-match`, `strain`, and `foil` commands.

## Hash-pinned claims (`claim-check`)

Claims pin a `TRUE` or `FALSE` verdict to selected BLAKE3 AST fingerprints of an indexed symbol rather than verifying the truth of prose notes or every textual edit. AST hashing skips extra syntax nodes (such as comments and formatting) and hashes documentation separately ([`crates/leyline-core/src/sigil.rs`](../crates/leyline-core/src/sigil.rs)), so edits outside the chosen tier do not invalidate a claim (`interface` claims survive body edits; `doc` claims survive implementation edits). A claim becomes `UNKNOWN` if its tracked fingerprint changes, its anchored symbol is deleted, or an `ident` claim's `bound_ident` disappears, and Leyline reports newly invalidated IDs in `_meta.invalidated_claims` on subsequent queries; syntax errors suspend claims as `DIRTY_SUSPENDED` until recovery, and running `--finalize` while still quarantined makes them terminally `UNKNOWN` ([`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs)).

Example anchoring and verifying a claim against a symbol in this repository (requires `jq`):

```sh
bin=target/debug/leyline
id='crates/leyline-core/src/lib.rs:stable_path_hash'
"$bin" --root . read "$id" | \
  jq -e 'select(.status=="ok") | [{claim_id:"review-1",symbol_id,tier:"impl",expected_sig_hash:.signature_hash,expected_body_hash:.body_hash}]' | \
  "$bin" --root . --task-id review claim-check --action anchor --claims -
"$bin" --root . --task-id review claim-check --action verify --claims '[{"claim_id":"review-1"}]'
```

Output (both `anchor` and `verify` emit `scry-trace/1` JSON):

```json
{"_meta":{"indexed_files_updated":0,"invalidated_claims":[],"loop_signal":{"action":"ok","hit_count":1,"near_duplicate_score":0.0,"repeated_exact":false},"quarantined_symbols":[],"task_id":"review"},"format":"scry-trace/1","links":[],"nodes":[{"id":"review-1","label":"crates/leyline-core/src/lib.rs:stable_path_hash","meta":{"truth":"true"},"status":"TRUE"}],"status":"ok"}
```

Rules implemented in [`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs) and [`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs):

- Use a fresh, unique `claim_id` for every new assertion. Re-anchoring an existing `claim_id` only succeeds if every anchored field matches.
- An anchor accepts `status` of `TRUE` (default) or `FALSE`, and requires `expected_sig_hash` and `expected_body_hash` matching the live symbol.
- Claim tiers:
  - `interface`: tracks `signature_hash`.
  - `impl`: tracks `signature_hash` and `body_hash`.
  - `doc`: requires a non-empty `expected_doc_hash` matching the live `doc_hash`, and tracks `doc_hash`.
  - `ident`: requires `bound_ident` (present in `identifier_scope_register`) and tracks `signature_hash`, `body_hash`, and the bound identifier.
- `UNKNOWN` is terminal. Verification accepts `claim_id` alone or additional expected fields to cross-check.
- Missing claims, mismatches, and `DIRTY_SUSPENDED` (quarantined files) fail closed with CLI exit code `5`.
- A fresh `FALSE` is a current negative assertion; the gate checks freshness, not logical truth.
- Batch size is capped at `1024` claims (`MAX_CLAIMS_BATCH` in [`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs)).

## Summonr integration

The example files in [`integrations/summonr/`](../integrations/summonr) wire Leyline into [Summonr](https://github.com/cold-iced-tea/summonr) as an MCP reagent:

- [`integrations/summonr/config.example`](../integrations/summonr/config.example) launches `leyline --root <repo> --db <graph.sqlite> mcp --verify-only`. Replace the placeholder paths with operator-owned paths and scope `--root` to code the agent may read.
- `--verify-only` rejects attempts to anchor new claims. Keep any anchor-capable process separate and trusted on the same database.
- The four sample rituals (`leyline-find.yaml`, `leyline-deps.yaml`, `leyline-read.yaml`, `leyline-claim-check.yaml`) each configure `requests: 0`, `tokens: 8192`, `tool_calls: 1`, and `time: 60s`. Summonr's model token accounting does not bound the byte size of a source read.
- Compile and inscribe the supplied ritual YAML files in Summonr first, then grant each its matching read operation (for example, `summonr allow leyline-find --from leyline --select leyline_find`). Summonr binds grants to the inscribed ritual's content hash and projects saved rituals through its MCP boundary.

To require claim verification before a local held write in a Summonr build that supports Leyline petition checks, configure `petitions.leyline_claims` alongside the MCP reagent:

```yaml
petitions:
  leyline_claims:
    my-write-ritual:
      review-17: "crates/summonr-core/src/core/petitions.rs:Core::apply_held_write"
```

The map is keyed by originating ritual, then `claim_id`, with each value naming the required symbol ID. Select the relevant symbols explicitly; `petitions.leyline_claims` does not infer them from arbitrary write payloads (any automatic inference in Summonr is a separate opt-in setting). The writing ritual must declare and hold a grant for `leyline.leyline_claim_check` when the write is held and at permit time; the check runs again under the permit deadline using the intersected grants. Missing access, malformed replies, `UNKNOWN`, and `DIRTY_SUSPENDED` mark the petition stale. A ritual without its own entry retains normal Summonr behavior unless it inherits a check from a calling ritual or `auto_infer_leyline_claims` adds one. Because this is a pre-dispatch check, external edits can still race dispatch. Building Leyline does not change any running Summonr service, owner configuration, or live grants.

## Scry integration

With `scry-cli` from [Scry](https://github.com/cold-iced-tea/scry) on `PATH`, you can export git co-change history and ingest it into Leyline:

```sh
mkdir -p ~/.cache/leyline
scry-cli digest repo /path/to/repo --commits 60 > ~/.cache/leyline/digest.json
target/debug/leyline --root /path/to/repo ingest-scry ~/.cache/leyline/digest.json
```

- Ingestion replaces the previous co-change snapshot (up to `65536` arches, `MAX_SCRY_ARCHES` in [`crates/leyline-core/src/db/mod.rs`](../crates/leyline-core/src/db/mod.rs), input capped at `4 MiB`).
- It accepts `co_change_ghost_arches` and `focused.file_co_changes` entries with `a`, `b`, and `co_commits`.
- File pairs link directly with `CO_CHANGES_WITH` edges (`confidence: "git_cochange"`). Module pairs link representative file nodes in both directions, preferring entry files. Endpoints without indexed source remain stored in the snapshot for future resolution.
- `claim-check` outputs `scry-trace/1` JSON suitable for `scry-cli digest trace FILE`, representing `DIRTY_SUSPENDED` as `truth: "unknown"` while retaining `status: "DIRTY_SUSPENDED"` on the node.

## Surface digests, writs, strain, and foil

- **`aspect`**: emits a compact surface digest (`<= 150 B` v0.3 `@aspect` by default) for repository-relative file paths, unified diff files, or `-` for stdin. Example on this repository:

  ```sh
  target/debug/leyline --root . aspect crates/leyline-core/src/lib.rs
  ```

  ```text
  @aspect sig=[fn:now,fn:required,fn:stable_path_hash,md:aspect] taint=[source,transform] motif=[098c1a55,174db0ae,289d8c05,3e0bce04] trunc=true
  ```

- **`writ-match`**: matches a diff's surface digest and `--threshold` paths/symbols against indexed prior owner rulings (`writs`, stored by default in `~/.cache/leyline/writs/<hash>.json`, override with `--writs`). Matches are capped at `64` (`MAX_WRIT_MATCHES` in [`crates/leyline-core/src/writ.rs`](../crates/leyline-core/src/writ.rs)).
- **`strain`**: computes a rolling precursor stress score (`leyline-strain/1` JSON or canonical Marain `@strain` + `@tremor` frame) from near-miss `tremor` records stored in `~/.cache/leyline/tremors/<hash>.json` (override with `--tremors`). Observables are baseline-centered `(value - mu_0).max(0.0)` and clamped to `[0.0, 1.0]`. Window defaults to `20` and caps at `256` (`DEFAULT_STRAIN_WINDOW`, `MAX_STRAIN_WINDOW` in [`crates/leyline-core/src/strain.rs`](../crates/leyline-core/src/strain.rs)).
- **`foil`**: synthesizes bounded AST-guided synthetic defect mutants (`leyline-foil/1` JSON or Marain frame, capped at `16` mutants via `MAX_FOIL_COUNT` in [`crates/leyline-core/src/foil.rs`](../crates/leyline-core/src/foil.rs)), each marked as a simulation (`@foil ... sim=true` in `marain-v03`, positional `@foil` in `marain-1`, `"sim": true` in JSON) with a deterministic, unkeyed BLAKE3 `foil_digest` over its public fields (labeling a simulation rather than proving cryptographic origin). Example on this repository (after `cargo build --locked` and `target/debug/leyline --root . index`):

  ```sh
  target/debug/leyline --root . --task-id foil-demo foil \
    crates/leyline-core/src/graph.rs:canonical_cycle --count 2 --format marain-1
  ```

  ```text
  @1.0 foil-demo !
  @aspect [fn:canonical_cycle,fn:check,fn:clean_rust_segment] [guard,source,transform] [0359c44b,0964d75a,0d91b20d,119550ad] trunc
  @foil foil-2ac067cf8d30 widen_scope crates/leyline-core/src/graph.rs:canonical_cycle blake3:2ac067cf8d30d369
  ```
