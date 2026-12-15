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
"$bin" --root ../summonr deps 'crates/summonr-core/src/core/petitions.rs:Core::apply_held_write' --direction out --edge-kinds CALLS --format marain-v03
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
| — | aspect TARGETS | Compact surface digest (50–150 B Marain v0.3 `@aspect`) for file paths or unified diff (`-` for stdin). |
| — | writ-match TARGETS | Match a diff's compact surface digest and thresholds against indexed prior owner rulings (`writ`s). |

Files use the path as their ID. Other nodes use `path:scope::name`. Repeated definitions with the same name get occurrence suffixes. IDs survive line changes, though reordering duplicate definitions can change their identity. Imports store the source declaration. Static call and type resolution uses unique names, qualification and file locality. Method dispatch through objects, import aliases, macros that generate definitions, and ambiguous targets can leave gaps. TESTS describes direct static calls, so a missing TESTS edge cannot establish lack of coverage.

BLAKE3 hashes separate the interface, implementation and documentation. Positional slots normalize simple Rust let bindings and Python assignments. Complex patterns, captures and Python dynamic scope lack complete compiler-level binding analysis. Tree-sitter reports syntax faults, not type errors. During malformed edits unresolved prior definitions in the affected file stay suspended until recovery. Run `index --finalize` or `claim-check --finalize` at the end of an edit stream to invalidate persistent faults.

## Marain output

The CLI defaults to JSON for existing scripts. Pass `--format` on `find`, `deps`, `read`, `writ-match`, `strain` or `foil` for compact text. The three Marain formats are:

| Format | Output |
|---|---|
| `marain-1` | Marain-1 (`@1.0`, A6 "sigil rings"). **This is the default** wherever Leyline picks a Marain format itself: the `--orth` default for every command, and the MCP `format` default (with or without `--orth`). |
| `marain-v03` | Explicit v0.3 (`@ok/0.3`) framing with `act=ASSERT|PETITION`, CPG roles, and optional `--ego` neighborhood views with `current-attention` cues. Its output is byte-identical to what it produced before Marain-1 became the default. |
| `marain` | Legacy unversioned `@ok task=...` text for `find`/`deps`/`read`/`graph-check`. On `aspect` it is the compact `<= 150 B` `@aspect` line, the CLI default for `aspect` without `--orth`. On `writ-match`/`strain`/`foil` it is an alias for `marain-v03`. |

**Deliberate exception: the standalone compact `@aspect` line stays v0.3.** `aspect` without `--format` and without `--orth` prints the v0.3 compact line `@aspect sig=[..] taint=[..] motif=[..]`, byte-identical to before, whatever `LEYLINE_MARAIN_FORMAT` says. Summonr and Scry store this line and compare it as a raw string, and `marain::decode` and `orth-check` read it as a headerless frame. The Marain-1 compact line (`@aspect [..] [..] [..]`) is a standalone line, not a frame, so emitting it by default would break both. This exception stays until Summonr and Scry compare decoded digests. `aspect --orth` still prints a whole frame in the default Marain format (`@1.0` unless `LEYLINE_MARAIN_FORMAT=marain-v03`).

**Choosing v0.3 explicitly.** Use the `--format marain-v03` flag per command, or set `LEYLINE_MARAIN_FORMAT=marain-v03` in the environment to make v0.3 the default everywhere Leyline picks a Marain format (`--orth` and MCP). `LEYLINE_MARAIN_FORMAT` accepts `marain-1` (the default when unset) or `marain-v03`. Leyline reads the variable only when it needs a Marain default (an `--orth` command without `--format`, or `mcp`), and any other value fails closed there. JSON-only commands (`index`, `claim-check`, `ingest-scry`, `--format json`), commands with an explicit `--format`, and `aspect` without `--orth` never read it. Leyline has no config file, so this environment variable is the configuration setting. An explicit `--format` or MCP `"format"` always wins over it. Rollback is setting `LEYLINE_MARAIN_FORMAT=marain-v03` (or flipping the default back); there is no data step.

Compact Marain output omits default `dur=durable` and `conf=exact` tokens, trims full docstrings in `find` unless `--with-docs` is passed, and caps `deps` at 8 peers per group (configurable via `--max-peers` / `--limit`) with explicit Marain truncation markers. The MCP tools return Marain text in `content[0].text`. Pass `"format": "marain-v03"` for v0.3 framing, `"format": "marain"` for the legacy text, or `"format": "json"` for JSON text. MCP preserves the original JSON in `structuredContent` and the complete `_meta` envelope, whatever the text format. Switching formats counts as the same query for loop tracking. Claim checks always emit JSON and do not accept a format option. Each Marain frame is one complete unit: CLI stdout carries one frame (plus a trailing newline), and MCP carries it inside one JSON string. Decode it whole with `marain::decode`; never split or stream it by line.

Writ and tremor stores keep `@aspect` digests as text, and the JSON `aspect` field stays the v0.3 compact line. Marain-1 frames still carry a tremor's `aspect_digest` as the v0.3 line, because the marain grammar requires that canonical form for the field in both versions. `writ-match` and `strain` compare them as decoded `AspectDigest` values, never as strings, so stores holding v0.3 or Marain-1 `@aspect` lines keep exact matches across versions.

Wave 3 Plain Engineering Twin glosses: `aspect` = compact surface digest (`@aspect`, `<= 150 B`), `tally` = hash-pinned primary evidence (`@tally`), `hearsay` = unpinned secondary prose claim (`@hearsay`), `writ` = indexed prior owner ruling (`leyline writ-match`).

```sh
id='crates/summonr-core/src/core/petitions.rs:Core::apply_held_write'
"$bin" --root ../summonr --task-id review find apply_held_write --limit 1 --format marain-v03
"$bin" --root ../summonr deps "$id" --format marain-v03
"$bin" --root ../summonr deps "$id" --format marain-v03 --ego
"$bin" --root ../summonr read "$id" --include-imports --format marain-v03
```

The header reports the task ID, file update count, invalidated claim IDs and loop action with hit count. A search might return

```text
@ok task=review updated=0 inv=[] quarantined=0 loop=ok(1)
src/lib.rs:add [function L1-3] sig=095ad267 body=619caab0 :: pub fn add(x: u32) -> u32
```

Fold omits the signature text. Full indents each source block under its match. Dependency arrows show direction, edge kind and confidence. Reads use `@sym`, optional `@imports` and `@src` sections. A miss emits `@not_found do_not_infer=true` with the quoted lookup. Quarantined reads and search matches show `@quarantined` with frozen hash prefixes or `-` if no valid hash exists.

Marain shows eight-character hash prefixes. Use a JSON read for the full hashes required when anchoring a claim.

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
scry-cli digest repo ../summonr --commits 60 > ~/.cache/leyline/digest.json # requires scry-cli on PATH
"$bin" --root ../summonr ingest-scry ~/.cache/leyline/digest.json
```

Ingestion replaces the previous snapshot. It accepts co_change_ghost_arches and focused.file_co_changes with a, b and co_commits. File pairs link directly. Module pairs link representative file nodes in both directions, preferring entry files. Endpoints without indexed source remain in the snapshot for future resolution. Claim checks emit scry-trace/1 JSON suitable for `scry-cli digest trace FILE`. Suspension is represented as unknown truth with the original status retained on the node.

## Precursor Telemetry, Cloister Boundary, and Inoculation

- **`strain`** (rolling precursor stress score from near-miss `tremor` tags on passing runs):
  `leyline --root <repo> strain <path-or-symbol> [--tremors <path>] [--window 20] [--format json|marain-1|marain-v03]`
  emits `format: "leyline-strain/1"` (or a canonical Marain `@strain` + `@tremor` frame) computed from per-model baseline-centered observables `(value - mu_0).max(0.0)` strictly clamped to `[0.0, 1.0]`.
- **`orth`** (strict bijective wire boundary):
  pass `--orth` to any Marain command (default format `marain-1`, or `LEYLINE_MARAIN_FORMAT`) or run `leyline orth-check <file|->` to enforce canonical bijective Marain-1 or v0.3 wire payloads across cloister walls, failing closed with `E_ORTH_VIOLATION` (exit 1) on loose prose, unpinned `@hearsay`, duplicate attributes, or non-canonical re-encodings.
- **`foil`** (AST-forged synthetic defect mutant carrying unforgeable simulation marker `@foil sim=true`):
  `leyline --root <repo> foil <path-or-symbol> [--count 4] [--format json|marain-1|marain-v03]`
  emits `format: "leyline-foil/1"` (capped at `<= 16` mutants) tagged with unforgeable `@foil sim=true` and `foil_digest`.

## Diff checkers: `taint` and `flow`

```sh
"$bin" taint --diff change.diff --root ../parent-checkout
"$bin" flow --diff - --root ../parent-checkout < change.diff
```

Both commands score one unified diff against the checkout under `--root`, which is the parent of the change. There is **no implicit `--root`** (never defaults to `.`): running without `--root` returns `unknown` (`context_missing`) on any edit to an existing code file or submodule gitlink (and `code_reach_unproven` on non-code edits), while standalone new-file diffs can still be judged from their post-image. Generate diffs with `git diff --full-index --no-renames` (or `git diff --full-index` when renames carry a blob-verified `index` header) so every existing file carries a full blob id; pure 100%-similarity git renames omit the `index` line by default and fail closed as `root_not_parent` under S11 unless `--no-renames` is passed or an `index` line verifies the rename source blob. stdout carries one JSON object, the shared checker contract also used by `scry verify --diff` and summonr's `checker bug-scan`:

```json
{"checker":"leyline-taint","verdict":"flag","reasons":["new_tainted_edge"],"findings":[{"file":"app/store.py","line":3,"rule":"new_tainted_edge","message":"adds a call to a sink-class function (write) from a symbol with no guard-class call"}],"files":[{"path":"app/store.py","post_image_sha256":"...","scanned":true,"section_count":1}],"rule_hits":[{"rule_id":"new_tainted_edge","path":"app/store.py"}],"timing_ms":40,"git_version":"2.56.1"}
```

| exit | verdict | meaning |
|---|---|---|
| 0 | `clear` | every touched code file was indexed on both sides and nothing new was found |
| 1 | `flag` | a new quarantine, tainted edge (`taint`) or tainted flow (`flow`) |
| 3 | `unknown` | not judged; the abstaining finding's `rule` is the reason. Never reported as clear. |
| 2 | (none) | usage error (bad flags, unreadable `--diff` or non-directory `--root`, `--orth`, help or version next to `taint`/`flow`, an unsafe scratch directory); stdout is empty |

If the verdict cannot be written to stdout, the exit code is 3.

**Precedence.** `unsupported_format` / diff-parse aborts come first; then root trust (`context_missing`, `root_not_parent`, which return immediately before evaluating other sections); then encoding and parse checks (`encoding_unverified`, `python_source_encoding`, `python_non_ascii_code`, `parse_error`); then routes and macros (`code_include`, `macro_unverified`, `code_reach_unproven`); then rule hits (`new_quarantine`, `new_tainted_edge`, `new_tainted_flow`, `test_path_hit`, `sink_unreached`). Within rule evaluation, a flag outranks unknown except that any hit touching test code is `unknown` (`test_path_hit`). Advisory findings (`non_code_files_ignored`, `neighbour_names_ambiguous`, `neighbour_files_too_large`, `git_crosscheck_skipped`, and `source_files_skipped` for `taint`) never change the verdict. `git_version` names the git used for the rule B cross-check, or is `null` when none could be run. Logs go to stderr. The verdict is offline and deterministic; only `timing_ms` varies.

**What is compared.** The touched `.rs` and `.py` files and their direct neighbours are copied into a private scratch tree twice, once as they are and once with the diff applied in memory, and each copy is indexed on its own. A neighbour is one hop away, found lexically: it defines a name (or `macro_rules!`) a touched file calls, calls a name a touched file defines, is imported by a touched file, or imports one. A name or module stem shared by more than 16 files selects no neighbours, because Leyline's unique-name resolution could not link it anyway; such names are reported as an advisory. A tainted edge is a call from a non-test symbol (see test exemptions below) to a sink-class callee (a name containing `exec`, `write`, `apply`, `delete` or `send`, or a Python process sink: `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `subprocess.*`, `pty.spawn`, `commands.*`) when that symbol makes no guard-class call (`verify`, `check`, `validate`, `guard`, `redact`, `auth`). The shared word lists come from `@aspect`; Python process sinks are matched on the parsed Python AST (including aliases and `from`-imports) so `subprocess.check_call` / `check_output` are never misread as guards and unrelated `.run()` calls are not flagged. A tainted flow is a resolved call from an unguarded symbol to a symbol with a tainted edge (when either caller or callee is in test code, it abstains with `test_path_hit`); when `flow` sees a new unguarded sink whose callers it cannot prove, it returns `unknown` (`test_path_hit` if in test code, else `sink_unreached`) rather than `clear`. A quarantine is a touched file that no longer parses. A change flags when the changed side has one of these and the parent did not; renamed files keep their parent baseline.

**Rule A: diff grammar.** The diff is read by a strict state machine, ported from scry PR 7 round 2 and no looser than GNU patch. Every line must sit in a state the grammar allows, or the verdict is `unknown`. Inside a file section: `diff --git`, extended headers, `---`/`+++`, then hunks exactly as long as their headers say. A `\ No newline at end of file` marker is legal only right after the last line of its side: after a `-` line no further `-` or ` ` line, after a `+` line no further `+` or ` ` line, after a ` ` line nothing (`misplaced_marker`). Between sections only blank lines, section openers, mbox and `git format-patch` framing (`From `, `From:`, `Date:`, `Subject:`, the commit message up to the first `---`, the diffstat, a `-- ` signature) are allowed; anything else, including a line GNU patch would read as an ed script, normal, context or `Index:` diff, is `unsupported_format`. Disagreeing names, a nonstandard `\` marker, lines past a hunk's count, or a bare CR in a header make the section `unknown`. In an mbox message, `Content-Transfer-Encoding` may only be 7bit, 8bit or binary and `Content-Type` only `text/plain` (charset UTF-8 or US-ASCII); anything else is `unsupported_format`.

**Rule B: git cross-check.** The diff is also fed to `git apply --numstat -z` on stdin, which only reads it; `--apply` and `--index` are never passed and no repository is used. If git refuses the diff, or its added and removed counts for any file differ from the parser's, the verdict is `unknown` (`parse_disagrees_with_git`). If no git can be run, the check is skipped with the advisory `git_crosscheck_skipped` and the verdict stands on rule A alone. git runs with a cleared environment: an absolute program path, `GIT_DIR` pointing nowhere, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `HOME=/nonexistent` and `LC_ALL=C`, so no user or system config, alias or hook applies.

**Coverage before clear (shared rules S1–S14, R1–R35).** All Rust reading uses `tree-sitter-rust` directly (no hand-written Rust lexer), and all `Cargo.toml`/`Cargo.lock`/`.cargo/config*` parsing uses a real TOML parser (`toml`, R25). A verdict is `clear` only when every file and hunk given was analysed. Every section is judged by the class of its names: a code name never becomes inert through its mode. These all make the verdict `unknown`:
- a code file that arrives as a binary patch, a symlink (`120000`, `symlink_entry`), or another non-regular mode (`non_regular_entry`); a gitlink / submodule pointer (`160000`) gives `code_include` in rooted mode without S11 blob-checking its commit ids, and `context_missing` in rootless mode (S10);
- a path appearing in more than one diff section (`duplicate_section`, sections are never chained) or total reconstructed post-image bytes exceeding the cap (`index_budget_exceeded`, S13);
- any changed compiled artefact (`.pyc`, `.pyo`, `.so`, `.so.*`, `.pyd`, `.dylib`, `.dll`, `.rlib`, `.a`) anywhere in the tree, `__pycache__/` included (`code_include`, S14);
- conflicting or malformed mode headers (`header_conflict`), or a new file that is not exactly one `-0,0 +1,N` hunk (`new_file_hunk_shape`; a hunk's new-start number is never trusted);
- a Rust post-image starting (after optional BOM) with `#!` other than exact `#![`, or where tree-sitter produces a `shebang` node anywhere (including after leading spaces, comments, or newlines) (`parse_error`, tightened S1, Rust only; exact `#![` is read normally, and any file-level `#![cfg]`/`#![cfg_attr]` gives `code_reach_unproven`), any `ERROR`/`MISSING` CST node overlapping an added line (`parse_error`), or Rust `c"`/`cr"`/`cr#` C-string literals unless the governing `Cargo.toml` / workspace (R12) proves edition 2021 or later for every target (`[package]`, `[lib]`, `[[bin]]`, `[[test]]`, `[[example]]`, `[[bench]]`) that can compile the file (`parse_error`, S4);
- a bare CR anywhere in a code line or image (`encoding_unverified`, S2), a diff that does not apply, a file or hunk that is not valid UTF-8 (`encoding_unverified`, `scanned=false`, exact raw-byte `post_image_sha256`, full C3 inventory over raw bytes, never lossily decoded, R17/R20), quarantined at the parent, or not indexed (for example under a hidden directory);
- a selected neighbour that does not parse on either side (`neighbour_not_indexed`), and, for `flow`, any `.rs`/`.py` entry the walk had to skip, such as a symlink (`source_files_skipped`); directories are never skipped by name or `CACHEDIR.TAG` alone — only untracked/non-manifest paths outside the verified parent tree are skipped (R8/R27);
- macros, derives and attributes (S6/S7/R1–R3/R2a/R6/R6a/R9/R10/R13/R14/R21/R23–R26/R29/R30): `macro_rules!` and `#[proc_macro*]` (including `#[cfg_attr(..., proc_macro*)]`) definitions are collected across the Cargo module tree reached from the target roots of each touched file's nearest `[package]` (R26) and its governing workspace build graph (R1/R12/R13/R21/R25), following `mod`, `#[path]` (using rustc's exact inline-module and inline-`#[path]` base directory, R24), and `include!`; missing module targets or invalid/unmodeled TOML fail closed (R25/R29); workspace definitions win by name; every macro name resolves through syntax-tree `use` bindings and crate-root `#[macro_use] extern crate` (R9/R30); literal macro routes match the post-image tree (R30); glob imports resolve their target module chain (R2), and item-position std/core macros other than `include!` (such as `thread_local!`) do not poison a glob source when they resolve to std under R9 with no shadowing `use` or definition (R2a); hazards inside std/pinned macro arguments are scored as normal taint/flow rule hits rather than `macro_unverified` (R3); checksum-verified entries on the external no-read list (`external-macros-noread.tsv`, loaded at run time via `--external-macros-noread <PATH>` or `LEYLINE_EXTERNAL_MACROS_NOREAD`, R6/R6a/R23) apply only when the name resolves to that crate's macro (R30); in rootless mode, only `::std::`/`::core::`/`::alloc::` paths stay std (R14);
- code routes (S5/S8/D6/R4/R18/R22/R24/R29, `code_include` with `r#` raw-identifier stripping, raw-string literals `r"..."`/`r#"..."#`, and lexical normalization of `.` and `..` relative to rustc's/Cargo's base directory): any change to a build or startup configuration file under any name of a section (`Cargo.toml`, `Cargo.lock`, `build.rs`, `.cargo/config` or `.cargo/config.toml`, `rust-toolchain*`, `pyproject.toml`, `setup.py`, `setup.cfg`, any `*.pth`, `sitecustomize` / `usercustomize`), any new/changed `#[path]` or `include*`, or any unchanged route whose target is missing or modified in the diff (unchanged literal routes to unchanged verified targets are exempt under R4); a package with a build script makes changed non-code files `code_reach_unproven` unless its whole module tree is proven to read no files (no `std::fs`/`std::io`, `include*`, `Command`, `env!`/`option_env!`, or `[build-dependencies]`, R29); a hit inside a file reached through a `code_include` route gives `unknown` (`code_include`), not `flag` (V3);
- non-code and cross-language edits (S9/R11/R16/R19/R19a/R20/R23/R34): every changed file not scanned as Rust (including `.py` files under R11) gets the Rust S9 route search across `--root` (`code_include` if a literal route proves it; `code_reach_unproven` if any `.rs` file under `--root` has an unresolved or absolute/escaping route, or any `.py` file under `--root` calls a code-loading sink `exec`/`eval`/`compile`/`runpy.*`/`importlib.*`/`__import__`/`zipimport`/`pkgutil`/`pickle.load(s)`/`marshal.load(s)`/`yaml.load` or `unsafe_load` without a safe loader or mutates `sys.path` under R16/R23/R34 — literal paths are matched against file dir, package root, and repo root for `code_include`, cwd-dependent paths give `code_reach_unproven`, and plain `open`/`pathlib` data reads never count); the line cap (`line_too_long`) is a per-file reason reporting full C3 inventory (R20) and applies only to bytes scanned as code, so an unreachable large non-code file reports `scanned=false` with exact `post_image_sha256` and does not block `clear` (R19/R19a);
- Python source that Python reads differently from the index (S3/D4): a coding cookie other than UTF-8 aliases (`utf-8`, `utf8`, `utf_8`, `utf-8-sig`) or `ascii` (`python_source_encoding`) on line 1 or 2 (across LF, CRLF, CR and BOM), or a non-ASCII character outside strings and comments (including inside f-string and t-string replacement fields), which Python NFKC-folds into other names (`python_non_ascii_code`), on either side.

A diff with no Rust or Python file (and no `code_include` / `code_reach_unproven`) is `unknown` with `unsupported_language`.

**Test code is never exempt (D1 / R5 / R31–R33).** Both sides are scanned in full. A new tainted edge or flow that touches proven test code (caller or callee) is a soft `unknown` (`test_path_hit`), never `clear` and never `flag`. Proven test code is: (Rust) a file whose every declaration across every target of its package is under a test target or a literal `#[cfg(test)]` (R32), or an item under built-in `#[test]` (only when crate root has no `#[macro_use] extern crate`, workspace defines no `test`, and nothing binds `test` locally, R33) or a required `cfg(test)` (only when no `.cargo/config*` sets `rustflags`/`rustdocflags` and no build script emits `rustc-cfg`, R31) whose attribute chain the diff did not change, compared with the parent image; (Python) a `test_*.py` or `*_test.py` file under `tests/` or `test/`, or a function named `test_*`. `conftest.py`, `testing/` packages and anything under `src/` are ordinary code. A name with a `..`, `.` or empty component is `unknown` (`invalid_path`).

**`--root` is the parent (S11/S12/R15/R28/R35).** Every component of `--root` is checked with `symlink_metadata` before canonicalising; any symlinked component or tracked symlink (`120000`) anywhere in the root gives `unknown` (`root_not_parent`, S12/R28). Every existing file section and every rename/copy source must carry an `index <old>..<new>` line whose `<old>` id is at least 12 hex characters (generate diffs with `git diff --full-index --no-renames`) and matches the git blob id of the `--root` file; failing to read the expected old file for any reason also gives `unknown` (`root_not_parent`). Under R15/R35, a rooted check requires complete-root proof: either pass `--root-manifest <PATH>` (and optional `--parent-tree <HEX>` binding the manifest's recursive git tree hash, reported in JSON as `parent_tree`), or point `--root` at a clean git work tree verified file-by-file against `git ls-tree -r --full-tree HEAD` (run with `-c core.fsmonitor= -c core.hooksPath=/dev/null`, refusing `core.sparseCheckout`, skip-worktree, assume-unchanged, and tracked symlinks, and reading only tracked `HEAD` paths as parent context). Without `--root`, any edit to an existing code file or submodule gitlink gives `unknown` (`context_missing`).

**Untrusted input.** Names in the diff are data. Each must be a confined relative path with no `..`, `.`, empty or `.git` segment, no backslash, drive prefix or absolute path, and no control or format character, or the section is `unknown` (`unsafe_path`). Quoted names are C-unquoted first. `--root` is only read, never written, through a per-component `O_NOFOLLOW` open, so no symlink inside the checkout is followed; the neighbour walk does not follow links either. Findings carry a sanitized file label, a line number, a rule and a fixed message, never added text.

**Caps (a breach is `unknown`).** Diff: 16 MiB, 64 KiB per line, 1M lines, 5,000 file sections, 100,000 lines per hunk, hunk numbers up to 10^9. Index: 256 touched code files, 50,000 source files walked, 4 MiB per file, 256 MiB scanned, 768 files and 96 MiB per side, 60 s in all. At most 256 findings of each kind are listed; the rest are counted in one `findings_truncated` entry.

**Scratch.** The scratch tree lives under `LEYLINE_SCRATCH_DIR`, or `~/.cache/agent-targets` when it is unset, in a fresh mode-0700 directory removed when the check ends. It must not be inside `--root`, and the base must belong to the effective user and not be group- or world-writable unless the sticky bit is set (else exit 2). The directory is opened once and every file is written relative to that handle with `openat`/`mkdirat` and `O_NOFOLLOW`. git runs in its own process group, which is killed at the deadline.

## Verification

```sh
cargo test --locked -j 4 -- --test-threads=4
cargo clippy --locked --all-targets -j 4 -- -D warnings
cargo build --locked -j 4
target/debug/leyline --root . graph-check --cycles --format marain
python3 scripts/parity.py ../scry ../summonr
python3 scripts/tier1_oracle.py --marain-dir ../marain --parity-target ../scry --parity-target ../summonr
(cd ../summonr && cargo test --locked -p summonr-core --lib core::petition_tests)
```

`graph-check --cycles` resolves Rust and Python `IMPORTS` edges in the working tree and exits `1` on any directed module cycle (`ok: false`, `cycles: [...]`) or `0` when acyclic. `scripts/tier1_oracle.py` runs the fail-closed Tier 1 deterministic oracles (`marain` 10,000-case seeded round-trip + grammar, `leyline` contract matrix + parity) and emits a `leyline-tier1-oracle/1` JSON receipt.

The parity script copies indexed sources to temporary directories, adds a caller and target, deletes and restores the target, and compares all nodes, identifier slots and edges including metadata against a clean build. It also checks WAL, foreign keys and FTS consistency. It excludes imported co-change data from both sides.
