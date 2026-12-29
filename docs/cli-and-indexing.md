# CLI, MCP Tools, and Indexing

This document covers Leyline's storage model, CLI subcommands, MCP tools, symbol identity rules, and indexing limits. All limits and flags below come from [`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs), [`crates/leyline-core/src/db/mod.rs`](../crates/leyline-core/src/db/mod.rs), [`crates/leyline-core/src/db/index.rs`](../crates/leyline-core/src/db/index.rs), [`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs), and [`crates/leyline-core/src/schema.sql`](../crates/leyline-core/src/schema.sql).

## Storage and incremental indexing

- The default SQLite WAL database lives under `~/.cache/leyline/<hash>.sqlite`, keyed by a 32-character BLAKE3 hash of the canonical repository root (`stable_path_hash` in [`crates/leyline-core/src/lib.rs`](../crates/leyline-core/src/lib.rs)).
- Pin `--db /absolute/path/graph.sqlite` for integrations. Keep that file private and outside the repository. Each database belongs to one canonical root.
- Queries walk non-hidden, non-ignored UTF-8 `.rs` and `.py` files, skipping symlinks, `__pycache__`, top-level `target`/`node_modules`/`venv` directories, and nested `target` (next to `Cargo.toml` or containing `CACHEDIR.TAG`), `node_modules` (next to `package.json`), and `venv` (containing `pyvenv.cfg`) directories ([`crates/leyline-core/src/db/index.rs`](../crates/leyline-core/src/db/index.rs)). Nested directories with those names that lack those markers and are not ignored by `.gitignore` rules can still be indexed. Files larger than `16 MiB` (`MAX_INDEX_FILE_BYTES` in [`crates/leyline-core/src/db/mod.rs`](../crates/leyline-core/src/db/mod.rs)) are isolated via quarantine.
- On Linux, a change to `mtime` or `ctime` triggers a SHA-256 comparison; only changed file contents are re-parsed.
- Each refresh, claim sweep, query, and frontier update runs inside a single `IMMEDIATE` SQLite transaction, which rolls back if the database or query step fails. However, `Engine::run` commits before Marain rendering, `--orth` validation, or CLI stdout writes ([`crates/leyline-core/src/db/mod.rs`](../crates/leyline-core/src/db/mod.rs), [`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs)), so a later rendering or output failure leaves those database updates committed.

## Queries and MCP tools

Pass `--task-id` on the CLI to isolate loop tracking (`query_frontier`) and record the anchoring `run_id` (checked when retrying an identical `anchor` call); defaults to `cli`. Claim IDs are database-wide primary keys ([`crates/leyline-core/src/schema.sql`](../crates/leyline-core/src/schema.sql)), and `claim-check --action verify` looks up claims by `claim_id` alone regardless of `--task-id` ([`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs)). MCP requires a non-empty `task_id` in every call. CLI options use dashes where MCP uses underscores.

A lookup miss returns `not_found` and `do_not_infer: true`. Note that `find` runs an AND-match body search over `nodes_body_fts` before its comment-masking relaxed-OR evidence gate ([`crates/leyline-core/src/query.rs`](../crates/leyline-core/src/query.rs)), so a multi-word query whose words all appear in a symbol's body (including comments or string literals) can still return a `match_kind: "body"` hit instead of `not_found`. Loop detection signals (`ok`, `warn`, `halt`) are advisory; visiting a new node resets a task's repeat streak.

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
