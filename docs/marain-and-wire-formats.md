# Marain and Wire Formats

Leyline's CLI defaults to JSON (`--format json`) for existing scripts, except `aspect` without `--orth` (which defaults to its compact `@aspect` line). Pass `--format` on `find`, `deps`, `read`, `aspect`, `writ-match`, `strain`, or `foil` for compact text output encoded with [`marain`](https://github.com/cold-iced-tea/marain).

All format rules below come from [`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs) and [`crates/leyline-core/src/marain.rs`](../crates/leyline-core/src/marain.rs).

## The three Marain formats

| Format | Output |
| --- | --- |
| `marain-1` | Marain-1 (`@1.0`, A6 sigil rings). **Default** wherever Leyline selects a Marain format on its own: the `--orth` default for every supported command, and the MCP `format` default (with or without `--orth`). |
| `marain-v03` | Explicit v0.3 (`@ok/0.3`) framing with `act=ASSERT|PETITION`, CPG roles, and optional `--ego` neighborhood views with `current-attention` cues. |
| `marain` | Legacy unversioned `@ok task=...` text for `find`, `deps`, `read`, and `graph-check` (includes 8-character `sig=` and `body=` hash prefixes). On `aspect` it emits the compact `<= 150 B` `@aspect` line. On `writ-match`, `strain`, and `foil` it aliases `marain-v03`. |

Note: `graph-check` supports `json`, `marain`, and `marain-v03` only; `marain-1` and `--orth` are rejected ([`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs)). `claim-check`, `index`, and `ingest-scry` emit JSON only.

## Selecting a default with `LEYLINE_MARAIN_FORMAT`

Use `--format marain-v03` per command, or set `LEYLINE_MARAIN_FORMAT=marain-v03` to switch the default everywhere Leyline picks a Marain format (`--orth` without `--format`, and `mcp`).

- Accepted values: `marain-1` (default when unset) or `marain-v03`.
- Leyline reads `LEYLINE_MARAIN_FORMAT` only when it needs a Marain default, and fails closed on any other value there. JSON-only commands, commands with an explicit `--format`, and `aspect` without `--orth` never read it.
- An explicit CLI `--format` flag overrides the environment variable (and does not read it). Under `mcp`, an explicit `"format"` argument overrides a valid `LEYLINE_MARAIN_FORMAT`, but `leyline mcp` validates `LEYLINE_MARAIN_FORMAT` at startup, so an invalid value aborts MCP startup before any tool call can pass an override ([`crates/leyline-cli/src/main.rs`](../crates/leyline-cli/src/main.rs)).
- Rolling back between `marain-1` and `marain-v03` requires no database migration.

## Compact `@aspect` exception

`aspect` without `--format` and without `--orth` always prints the v0.3 compact line (`@aspect sig=[..] taint=[..] motif=[..]`), regardless of `LEYLINE_MARAIN_FORMAT`. Summonr and Scry store and compare that line as a raw string, and `marain::decode` and `orth-check` read it as a headerless frame. `aspect --orth` emits a full frame in the active default Marain format (`@1.0`, or `@ok/0.3` when `LEYLINE_MARAIN_FORMAT=marain-v03`).

Writ and tremor stores keep `@aspect` digests as text, and JSON `aspect` fields keep the v0.3 compact line. In Marain-1 `strain` frames, a tremor's `aspect_digest` field also stays in the v0.3 compact form required by `marain`'s tremor validator. Internally, `writ-match` and `strain` compare decoded `AspectDigest` values rather than raw strings, so stored v0.3 and Marain-1 digests match across versions.

## Output details and examples

In `marain-1` and `marain-v03`, compact output omits default `dur=durable` and `conf=exact` tokens, trims docstrings in `find` unless `--with-docs` or `--detail full` is passed, and caps `deps` at `8` peers per group (`DEFAULT_V03_MAX_PEERS` in [`crates/leyline-core/src/marain.rs`](../crates/leyline-core/src/marain.rs), configurable via `--max-peers` / `--limit`) with truncation markers. Legacy `marain` retains docstrings and uses `marain::limits::MAX_EDGES_PER_GROUP` as its default peer cap.

In MCP mode without `--orth`, `leyline_find`, `leyline_deps`, and `leyline_read` default to `marain-1` (or `LEYLINE_MARAIN_FORMAT`) in `content[0].text` and also accept `"format": "json"` (returning JSON text in `content[0].text`), while returning the full JSON result in `structuredContent` and repeating its metadata in `_meta`. Under `--orth`, only `"marain-v03"` and `"marain-1"` are accepted and only `content[0].text` is emitted. Switching formats counts as the same query for loop tracking.

Each Marain frame is a single complete unit: CLI stdout carries one frame plus a trailing newline, and MCP carries it inside one JSON string. Decode frames whole with `marain::decode`; do not split or stream them by line.

Sample outputs from running against this repository (after `cargo build --locked`):

```sh
bin=target/debug/leyline
"$bin" --root . index
"$bin" --root . --task-id fmt-v03 find find_cycles --limit 1 --format marain-v03
"$bin" --root . --task-id fmt-legacy find find_cycles --limit 1 --format marain
"$bin" --root . --task-id fmt-v03-miss find "render quantum skybox" --format marain-v03
"$bin" --root . --task-id fmt-ego deps crates/leyline-core/src/graph.rs:find_cycles --direction in --format marain-v03 --ego
```

`marain-v03` hit:

```text
@ok/0.3 task=fmt-v03 updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT
crates/leyline-core/src/graph.rs:find_cycles [function L179-221] :: fn find_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>>
```

Legacy `marain` hit (shows 8-character `sig=` and `body=` prefixes; use `--format json` for the full hashes needed to anchor claims):

```text
@ok task=fmt-legacy updated=0 inv=[] quarantined=0 loop=ok(1)
crates/leyline-core/src/graph.rs:find_cycles [function L179-221] sig=072e1e79 body=08d1b5c6 :: fn find_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>>
```

`marain-v03` miss:

```text
@ok/0.3 task=fmt-v03-miss updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT
@not_found do_not_infer=true query="render quantum skybox"
```

`marain-v03 --ego` neighborhood:

```text
@ok/0.3 task=fmt-ego updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT
@ego focus=crates/leyline-core/src/graph.rs:find_cycles hops=1 nodes=4 edges=4 attention=3
  node crates/leyline-core/src/graph.rs:find_cycles hop=0
  node crates/leyline-core/src/graph.rs:tests::iterative_find_cycles_handles_deep_chain_without_stack_overflow hop=1 role=guard conf=heuristic
  node crates/leyline-core/src/graph.rs:check hop=1 role=source conf=heuristic
  node crates/leyline-core/src/graph.rs hop=1
  edge crates/leyline-core/src/graph.rs:tests::iterative_find_cycles_handles_deep_chain_without_stack_overflow -> crates/leyline-core/src/graph.rs:find_cycles kind=CALLS prov=heuristic role=source
  edge crates/leyline-core/src/graph.rs:tests::iterative_find_cycles_handles_deep_chain_without_stack_overflow -> crates/leyline-core/src/graph.rs:find_cycles kind=TESTS prov=heuristic role=guard
  edge crates/leyline-core/src/graph.rs:check -> crates/leyline-core/src/graph.rs:find_cycles kind=CALLS prov=heuristic role=source
  edge crates/leyline-core/src/graph.rs -> crates/leyline-core/src/graph.rs:find_cycles kind=CONTAINS prov=exact
  current-attention crates/leyline-core/src/graph.rs:tests::iterative_find_cycles_handles_deep_chain_without_stack_overflow prio=1 code=TEST_COVERAGE
  current-attention crates/leyline-core/src/graph.rs:check prio=2 code=CALLER_FANIN
  current-attention crates/leyline-core/src/graph.rs prio=3 code=NEIGHBOR_HOP
```

## Strict wire boundary (`--orth` and `orth-check`)

Pass `--orth` to enforce a strict bijective wire boundary (`marain-1` or `marain-v03`), or validate any saved/piped payload with `orth-check`:

```sh
target/debug/leyline --root . --task-id orth-demo --orth find stable_path_hash | \
  target/debug/leyline orth-check -
```

Output:

```json
{"format":"leyline-orth-check/1","orth":true,"status":"ok"}
```

`orth-check` strips a single trailing newline so CLI output pipes cleanly into `orth-check -`. Loose prose, unpinned `@hearsay`, duplicate attributes, or non-canonical re-encodings fail closed with `E_ORTH_VIOLATION` and exit code `1`.

## Glossary of Marain / Leyline terms

- **`aspect`** (`@aspect`, `<= 150 B`): compact surface digest of touched files or a unified diff.
- **`tally`** (`@tally`): hash-pinned primary evidence.
- **`hearsay`** (`@hearsay`): unpinned secondary prose claim (rejected under `--orth`).
- **`writ`**: indexed prior owner ruling matched by `leyline writ-match`.
- **`tremor` / `strain`**: near-miss precursor tag on a passing run (`tremor`) aggregated into a rolling stress score (`strain`).
- **`foil`**: AST-forged synthetic defect mutant marked as a simulation (`@foil ... sim=true` in `marain-v03`, positional `@foil` in `marain-1`, `"sim": true` in JSON) with a deterministic, unkeyed BLAKE3 `foil_digest`.
