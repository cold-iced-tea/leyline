# CLI, MCP Tools, and Indexing

This document covers Leyline's storage model, CLI subcommands, MCP tools, symbol identity rules, and indexing limits. All limits and flags below come from [`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs), [`crates/leyline-core/src/db/mod.rs`](../crates/leyline-core/src/db/mod.rs), [`crates/leyline-core/src/db/index.rs`](../crates/leyline-core/src/db/index.rs), [`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs), and [`crates/leyline-core/src/schema.sql`](../crates/leyline-core/src/schema.sql).

## Storage and incremental indexing

- The default SQLite WAL database lives under `~/.cache/leyline/<hash>.sqlite`, keyed by a 32-character BLAKE3 hash of the canonical repository root (`stable_path_hash` in [`crates/leyline-core/src/lib.rs`](../crates/leyline-core/src/lib.rs)).
- Pin `--db /absolute/path/graph.sqlite` for integrations. Keep that file private and outside the repository. Each database belongs to one canonical root.
- Queries walk non-hidden, non-ignored UTF-8 `.rs` and `.py` files, skipping symlinks, build trees (`target`, `node_modules`, `venv`, `__pycache__`), and files larger than `16 MiB` (`MAX_INDEX_FILE_BYTES` in [`crates/leyline-core/src/db/mod.rs`](../crates/leyline-core/src/db/mod.rs), which are isolated via quarantine).
- On Linux, a change to `mtime` or `ctime` triggers a SHA-256 comparison; only changed file contents are re-parsed.
- Each refresh, claim sweep, query, and frontier update runs inside a single `IMMEDIATE` SQLite transaction. A failed request rolls back the transaction.

## Queries and MCP tools

Pass `--task-id` on the CLI to isolate loop tracking and claim-check tracking (defaults to `cli`). MCP requires a non-empty `task_id` in every call. CLI options use dashes where MCP uses underscores.

A lookup miss returns `not_found` and `do_not_infer: true`. Loop detection signals (`ok`, `warn`, `halt`) are advisory; visiting a new node resets a task's repeat streak.

| MCP tool | CLI subcommand | Inputs and behavior |
| --- | --- | --- |
| `leyline_find` | `find QUERY` | Optional `--kind`, `--limit` (default `10`, capped at `3` for `full` detail and `100` otherwise in [`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs)), `--detail` (`fold`, `preview`, `full`), and `--with-docs`. |
| `leyline_deps` | `deps SYMBOL` | One hop (`hops: 1`), `--direction` (`in`, `out`, `both`), optional `--edge-kinds` (comma-separated on CLI, array on MCP), `--ego`, and `--max-peers` / `--limit`. |
| `leyline_read` | `read SYMBOL` | Optional `--include-imports`. Quarantined symbols return frozen hashes without source. File reads are capped at `4 MiB` (`MAX_READ_FILE_BYTES` in [`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs)). |
| `leyline_claim_check` | `claim-check` | Required `--action` (`anchor` or `verify`) and `--claims` JSON array (`--claims -` reads stdin). Omitted from MCP when running with `--orth` ([`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs)). |
| — | `index` | Refresh the index under `--root`. Pass `--finalize` at the end of an edit stream to invalidate persistent parse faults. |
| — | `aspect TARGETS` | Compact surface digest (`<= 150 B` v0.3 `@aspect`) for file paths or a unified diff (`-` for stdin). |
| — | `writ-match TARGETS` | Match a diff's surface digest and thresholds against indexed prior owner rulings (`writs`). |
| — | `strain TARGET` | Compute a rolling precursor stress score from near-miss `tremor` records. |
| — | `foil TARGET` | Synthesize bounded AST-guided synthetic defect mutants tagged with `@foil sim=true`. |
| — | `orth-check TARGET` | Validate a Marain wire payload file (or `-` for stdin) against strict bijective decoding. |
| — | `graph-check` | Check the Rust/Python `IMPORTS` graph for directed cycles; exits `1` on cycles, quarantined files, or errors. |
| — | `ingest-scry FILE` | Ingest a Scry repository digest JSON file to populate `CO_CHANGES_WITH` edges. |
| — | `mcp` | Run the MCP server over stdio. Pass `--verify-only` to disallow claim anchoring. |

## Symbol IDs and edges

- File nodes use their repository-relative path as their ID. Other nodes use `path:scope::name`. Repeated definitions with the same name receive occurrence suffixes. IDs survive line shifts, though reordering duplicate definitions can change their identity.
- Imports store the source declaration text.
- Edge kinds in [`crates/leyline-core/src/schema.sql`](../crates/leyline-core/src/schema.sql) are `CONTAINS`, `IMPORTS`, `CALLS`, `INHERITS_OR_IMPLEMENTS`, `USES_TYPE`, `TESTS`, and `CO_CHANGES_WITH`.
- Only `CONTAINS` (syntax tree) and `IMPORTS` (the import statement's own text) are graded `static_exact`. Name-resolved edges (`CALLS`, `TESTS`, `INHERITS_OR_IMPLEMENTS`, `USES_TYPE`) are graded `static_heuristic`, and Scry co-change edges are graded `git_cochange`.
- Static call and type resolution relies on unique names, qualification, and file locality. Method dispatch through objects, import aliases, macro-generated definitions, and ambiguous names can leave gaps or approximate matches. `TESTS` describes direct static calls, so a missing `TESTS` edge cannot prove lack of test coverage.

## Hashing, scope slots, and syntax faults

- BLAKE3 hashes separate each symbol's interface (`signature_hash`), implementation (`body_hash`), and documentation (`doc_hash`).
- Positional De Bruijn-style slots in `identifier_scope_register` normalize simple Rust `let` bindings and Python assignments. Complex patterns, captures, and Python dynamic scope do not have compiler-level binding analysis.
- Tree-sitter reports syntax faults, not type errors. During malformed edits, unresolved prior definitions in the affected file stay quarantined/suspended until the file parses cleanly again. Run `index --finalize` or `claim-check --finalize` at the end of an edit stream to mark persistent faults invalid.
