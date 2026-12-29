# Leyline

Leyline reads a software project and builds a local map of how its pieces connect: which functions and types exist, which parts call each other, and which tests check which code.

## What it is for

Large software projects contain hundreds or thousands of files. When a person — or an AI coding assistant — looks at a piece of code, two things go wrong often: it is hard to see what else in the project depends on it, and notes made earlier go out of date as soon as someone edits a file.

Leyline solves both locally on your machine:

- **Search and trace connections** without reading every file. Ask where a function lives, what calls it, or which tests cover it. When a search does not match well, Leyline tries to say "not found" instead of guessing ([lookup rules and limits](docs/cli-and-indexing.md)).
- **Check whether saved fingerprints still match.** A tool can pin a note to a function's signature, body, or documentation fingerprint so Leyline flags it if that tracked part changes ([claim tiers and limits](docs/claims-and-integrations.md)).

## A small example

After indexing Leyline's own codebase (written in Rust), asking what connects to `find_cycles` — the function that checks for circular imports — produces:

```text
@1.0 demo !
@ crates/leyline-core/src/graph.rs:find_cycles
  <= CONTAINS
    crates/leyline-core/src/graph.rs
  <~ CALLS
    crates/leyline-core/src/graph.rs:check source
    crates/leyline-core/src/graph.rs:tests::iterative_find_cycles_handles_deep_chain_without_stack_overflow source
  <~ TESTS
    crates/leyline-core/src/graph.rs:tests::iterative_find_cycles_handles_deep_chain_without_stack_overflow guard
```

In plain English: `find_cycles` lives inside `graph.rs` (`CONTAINS`), is called by `check` and one test (`CALLS`), and is tested by that test (`TESTS`). The `<=` arrow marks a fact read directly from the file structure; `<~` marks a connection matched statically by name rather than a full compiler.

## State today

**Working, early-stage tool** (`0.1.0` in [`crates/leyline-cli/Cargo.toml`](crates/leyline-cli/Cargo.toml)).

- It builds from source, indexes Rust and Python projects into a local SQLite database, and serves both a command-line tool and an MCP server.
- It is built from source rather than distributed as a pre-built package.
- It indexes Rust (`.rs`) and Python (`.py`) files only, using tree-sitter syntax parsing and static name matching rather than a full compiler, so some dynamic calls and indirect references are approximate or omitted.

---

## Install and first run

Requires Rust `1.89` or newer ([`Cargo.toml`](Cargo.toml)) and a C compiler for bundled SQLite and the tree-sitter grammars.

From the repository root:

```sh
cargo build --locked
bin=target/debug/leyline
```

Index this repository and run the core queries against it:

```sh
"$bin" --root . index
"$bin" --root . --task-id demo find find_cycles --format marain-1
"$bin" --root . --task-id demo deps crates/leyline-core/src/graph.rs:find_cycles --direction in --format marain-1
"$bin" --root . --task-id demo read crates/leyline-core/src/lib.rs:stable_path_hash --format marain-1
"$bin" --root . --task-id demo find "render quantum skybox" --format marain-1
```

Sample output from `index` and `read`:

```json
{"_meta":{"indexed_files_updated":38,"invalidated_claims":[],"loop_signal":{"action":"ok","hit_count":0,"near_duplicate_score":0.0,"repeated_exact":false},"quarantined_symbols":[],"task_id":"cli"},"edges":7638,"files":38,"nodes":893,"status":"ok"}
```

```text
@1.0 demo !
@sym crates/leyline-core/src/lib.rs:stable_path_hash [function L42-46]
@src 256
/// Deterministic cryptographic cache-key hash for a canonicalized path (32 lowercase hex chars).
pub fn stable_path_hash(path: &Path) -> String {
    let hex = blake3::hash(path.as_os_str().as_encoded_bytes()).to_hex();
    hex.as_str()[..32].to_owned()
}
```

And on a query with no confident match (`find "render quantum skybox"`):

```text
@1.0 demo !
@not_found "render quantum skybox"
```

To expose the same queries to an AI client over MCP stdio:

```sh
"$bin" --root . mcp
```

By default, Leyline stores its SQLite WAL index under `~/.cache/leyline/<hash>.sqlite`, keyed by the canonical repository root ([`crates/leyline-cli/src/main.rs`](crates/leyline-cli/src/main.rs)). Pass `--db /absolute/path/graph.sqlite` to pin the database location for integrations.

## How it fits with Kash's other projects

Leyline is one piece of a small set of tools for working with code and AI agents:

- **Leyline** (this repository): builds the live local symbol graph for Rust and Python and verifies hash-pinned claims against it.
- **[Summonr](https://github.com/cold-iced-tea/summonr)**: runs AI workflows under explicit permissions. Summonr can invoke Leyline over MCP (`mcp --verify-only`) using the sample configs in [`integrations/summonr/`](integrations/summonr) and check anchored claims before allowing held writes.
- **[Scry](https://github.com/cold-iced-tea/scry)**: 3D/4D visualization engine for codebases, proofs, and traces. Leyline can ingest git co-change digests from `scry-cli` (`ingest-scry`) and emits `scry-trace/1` JSON from `claim-check`.
- **[Marain](https://github.com/cold-iced-tea/marain)**: compact, reversible wire grammar used by Leyline's `--format marain-1` (default for MCP and `--orth`), `--format marain-v03`, and `orth-check`.
- **[Cybernetics Lab](https://github.com/cold-iced-tea/cybernetics-lab)**: benchmarks, assays, and lab notebooks evaluating Summonr, Scry, and Leyline.

## Deeper documentation

- [CLI, MCP tools, and indexing details](docs/cli-and-indexing.md) — all subcommands, symbol IDs, hashing, quarantine behavior, and static-resolution limits.
- [Marain and wire formats](docs/marain-and-wire-formats.md) — `marain-1`, `marain-v03`, legacy `marain`, `LEYLINE_MARAIN_FORMAT`, the compact `@aspect` exception, and `--orth` / `orth-check`.
- [Claims, integrations, and analysis commands](docs/claims-and-integrations.md) — `claim-check`, Summonr MCP and held-write petitions, Scry co-change ingestion, and `aspect` / `writ-match` / `strain` / `foil`.
- [Verification and tests](docs/verification.md) — test suite, clippy, `graph-check`, incremental parity, Tier 1 oracles, and the `leyline <-> marain` contract gate.
- [Changelog](CHANGELOG.md) — notable recent changes.

## License

Copyright 2026 Kash ([@cold-iced-tea](https://github.com/cold-iced-tea)). [Apache License 2.0](LICENSE).
