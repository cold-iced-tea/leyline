# Leyline

Leyline indexes Rust and Python on demand. The core crate owns parsing, hashing, SQLite and queries. The CLI exposes the same four queries over MCP stdio. Indexing and Scry ingestion are local maintenance commands.

## Quick start

Use Rust 1.88 or newer and a C compiler for bundled SQLite and the tree-sitter grammars. Run from the workspace directory.

```sh
cargo build --locked
bin=target/debug/leyline
"$bin" --root ../summonr index
"$bin" --root ../summonr find apply_held_write --detail fold
"$bin" --root ../summonr read 'crates/summonr-core/src/core/petitions.rs:Core::apply_held_write' --include-imports
"$bin" --root ../summonr deps 'crates/summonr-core/src/core/petitions.rs:Core::apply_held_write' --direction in --edge-kinds CALLS,TESTS
"$bin" --root ../summonr mcp
```

The default WAL database lives under `~/.cache/leyline`, keyed by canonical root. Pin `--db /absolute/path/graph.sqlite` for integrations. Keep that file private and outside the repository. A database belongs to one canonical root. Queries walk non-hidden, non-ignored UTF-8 .rs and .py files, skipping symlinks, build trees and common virtual environments. On Linux a change to mtime or ctime triggers SHA-256 comparison. Only changed contents are parsed. Each refresh, claim sweep, query and frontier update shares a single immediate transaction. A failed request rolls back the transaction.

## Queries

Pass `--task-id` to isolate loop tracking. MCP requires `task_id` in every call. CLI options use dashes where MCP uses underscores. A lookup miss returns `not_found` and `do_not_infer`. The loop action is advisory. A newly visited node resets the task's streak.

| MCP tool | CLI | Inputs |
| --- | --- | --- |
| leyline_find | find QUERY | Optional kind, limit and detail (fold, preview, full). Full caps results at three. |
| leyline_deps | deps SYMBOL | One hop, direction in/out/both and optional edge_kinds array (comma-separated on CLI). |
| leyline_read | read SYMBOL | Optional include_imports. A quarantined symbol returns frozen hashes without source. |
| leyline_claim_check | claim-check | Required action anchor/verify and claims array. Use --claims - to read JSON from stdin. |

Files use the path as their ID. Other nodes use `path:scope::name`. Repeated definitions with the same name get occurrence suffixes. IDs survive line changes, though reordering duplicate definitions can change their identity. Imports store the source declaration. Static call and type resolution uses unique names, qualification and file locality. Method dispatch through objects, import aliases, macros that generate definitions, and ambiguous targets can leave gaps. TESTS describes direct static calls, so a missing TESTS edge cannot establish lack of coverage.

BLAKE3 hashes separate the interface, implementation and documentation. Positional slots normalize simple Rust let bindings and Python assignments. Complex patterns, captures and Python dynamic scope lack complete compiler-level binding analysis. Tree-sitter reports syntax faults, not type errors. During malformed edits unresolved prior definitions in the affected file stay suspended until recovery. Run `index --finalize` or `claim-check --finalize` at the end of an edit stream to invalidate persistent faults.

## Claims

This example uses jq to pin a claim to a live implementation.

```sh
id='crates/summonr-core/src/core/petitions.rs:Core::apply_held_write'
"$bin" --root ../summonr read "$id" |
  jq -e 'select(.status=="ok") | [{claim_id:"review-17",symbol_id,tier:"impl",expected_sig_hash:.signature_hash,expected_body_hash:.body_hash}]' |
  "$bin" --root ../summonr --task-id review claim-check --action anchor --claims -
"$bin" --root ../summonr --task-id review claim-check --action verify --claims '[{"claim_id":"review-17"}]'
```

Use a fresh unique claim ID for every new assertion. An anchor accepts status TRUE (default) or FALSE. The interface tier tracks signature changes. The impl tier tracks signature and body. The doc tier accepts expected_doc_hash and otherwise pins the current documentation. The ident tier requires bound_ident and tracks the name and signature. UNKNOWN is terminal. Verification accepts claim IDs alone or additional expected fields. Missing claims, mismatches and suspension fail closed with CLI exit 5. A fresh FALSE is a current negative assertion. The gate checks freshness, not logical truth. Each successful query reports newly invalidated IDs in _meta.invalidated_claims.

## Summonr

The files in [integrations/summonr](integrations/summonr) use the configured MCP reagent. Replace the absolute paths in config.example with paths owned by the operator. Scope the root to code the agent may read. The server runs with `mcp --verify-only` and rejects attempts to anchor. Only the trusted producer should use an anchor-capable process on the same database.

The owner can compile and inscribe the supplied rituals and grant each its matching read operation. For example, `summonr allow leyline-find --from leyline --select leyline_find` grants the search operation. Summonr projects saved rituals through its MCP boundary. The examples set one tool call, no model requests and an 8192-token mana limit. Summonr's model token accounting does not bound the bytes of a source read.

To require verification on a local held write, use a Summonr build containing the Leyline petition check. Add the following owner configuration alongside the MCP reagent.

```yaml
petitions:
  leyline_claims:
    my-write-ritual:
      review-17: "crates/summonr-core/src/core/petitions.rs:Core::apply_held_write"
```

The map is keyed by originating ritual, then claim ID, with each value naming the required symbol. Select the relevant symbols explicitly. The gate does not infer them from arbitrary write payloads. The writing ritual must declare and have a grant for leyline.leyline_claim_check when the write is held and at permit time. The check runs again under the permit deadline using the intersected grants. Missing access, malformed replies, UNKNOWN and DIRTY_SUSPENDED mark the petition stale. An unconfigured ritual retains normal Summonr behavior. This is a pre-dispatch check. External edits can still race dispatch. No running service, owner configuration or live grants are changed by building Leyline.

## Scry

```sh
scry digest repo ../summonr --commits 60 > /tmp/leyline-digest.json
"$bin" --root ../summonr ingest-scry /tmp/leyline-digest.json
```

Ingestion replaces the previous snapshot. It accepts co_change_ghost_arches and focused.file_co_changes with a, b and co_commits. File pairs link directly. Module pairs link representative file nodes in both directions, preferring entry files. Endpoints without indexed source remain in the snapshot for future resolution. Claim checks emit scry-trace/1 JSON suitable for `scry digest trace FILE`. Suspension is represented as unknown truth with the original status retained on the node.

## Verification

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
python3 scripts/parity.py ../scry ../summonr
(cd ../summonr && cargo test --locked -p summonr-core --lib core::petition_tests)
```

The parity script copies indexed sources to temporary directories, adds a caller and target, deletes and restores the target, and compares all nodes, identifier slots and edges including metadata against a clean build. It also checks WAL, foreign keys and FTS consistency. It excludes imported co-change data from both sides.
