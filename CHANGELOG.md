# Changelog

## Unreleased

### Changed

- **`find` marks a hit exact only when identity is proven.** A hit without a `match_kind` reads as exact (and as Marain's default `conf=exact`). It now stays unmarked only when the query is the hit's full symbol ID, or a bare name that exactly one healthy symbol of the requested kind carries. Prefix, signature, file-path and ambiguous same-name header hits keep their rank but carry the existing `match_kind: "relaxed"` grade (`match=relaxed`, `conf=heuristic` in Marain). No wire format changes.
- Edge grades audited: only `CONTAINS` (syntax tree) and `IMPORTS` (the import statement's own text) are `static_exact`; every name-resolved edge (`CALLS`, `TESTS`, `INHERITS_OR_IMPLEMENTS`, `USES_TYPE`) stays `static_heuristic`. `tests/retrieval_honesty.rs` pins this over same-name, glob-import, re-export, trait-dispatch and Python dynamic-attribute fixtures.
- `scripts/devset.py`: a reproducible retrieval dev set on 13 pinned repositories outside the Exp 70 slice, used to tune `find`.

- **Marain-1 (`@1.0`) is now the default Marain format** wherever Leyline picks one itself:
  - the `--orth` default for every command (`find`, `deps`, `read`, `aspect`, `writ-match`, `strain`, `foil`);
  - the MCP `format` default, with and without `--orth` (the `tools/list` schema advertises `"default": "marain-1"`).
- Format names keep their meanings:
  - `marain-v03` is the explicit v0.3 option, and its output is byte-identical to before.
  - `marain` is still the legacy unversioned text, and the compact `@aspect` line on `aspect`.
  - `marain-1` is A6.
  - `json` is unchanged, as is the non-`--orth` CLI default of JSON (compact `@aspect` for `aspect`).
- `writ-match` and `strain` compare stored and fresh `@aspect` digests as decoded `AspectDigest` values instead of raw strings, so v0.3 and Marain-1 `@aspect` lines match each other.
- marain pinned to the cold-iced-tea/marain#7 merge commit (`81a8148`) on marain main.

### Added

- `leyline taint --diff FILE --root CHECKOUT` and `leyline flow --diff FILE --root CHECKOUT` score a unified diff on the shared checker contract (one JSON verdict; exit 0 clear, 1 flag, 3 unknown, 2 usage error). They index only the touched Rust and Python files and their direct neighbours, at the parent and with the diff applied, in a private scratch tree outside the checkout (`LEYLINE_SCRATCH_DIR`, default `~/.cache/agent-targets`). See "Diff checkers" in the README.
- The diff checkers parse with scry PR 7 round 2's grammar (rule A: strict between-section framing, `\ No newline` markers only at the end of their side, mode headers judged per name class), cross-check every diff against `git apply --numstat -z` in a cleared environment (rule B, `parse_disagrees_with_git`; `git_crosscheck_skipped` is advisory when git is missing), and report `git_version` in the JSON. Test exemptions follow crate-level Rust test targets and Python `tests/` or `test/` directories, and in-file test markers added by the diff are not trusted.
- Diff checkers, Stage 4 round 3: every `#[path]` attribute gives `unknown` (`code_include`) whether or not its target exists; `flow` returns `unknown` (`sink_unreached`) when a new unguarded sink has no proven caller rather than clearing; Python process sinks (`os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `subprocess.*`, `pty.spawn`, `commands.*`, including aliases and `from`-imports) are added to `taint` and `flow`.
- Diff checkers, Stage 4 round 2: any change to a build or startup file (`Cargo.toml`, `build.rs`, `.cargo/config[.toml]`, `rust-toolchain*`, `pyproject.toml`, `setup.py`, `setup.cfg`, `*.pth`, `sitecustomize`/`usercustomize`), under either name of a rename, is `unknown` (`code_include`); the Cargo.toml keyword filter is gone. Any non-code file changed or renamed inside a crate `src` tree or Python package is `unknown` (`code_reach_unproven`). A lexical net over added and context lines of Rust hunks makes `include`/`include_str`/`include_bytes`, `path =` in an attribute, and calls of `macro_rules!` macros holding either `unknown` (`code_include`) unless the parsed source places the same include at a Rust file this check indexes; it reads `macro_rules!` bodies, `cfg_attr` and attributes split over lines, and requires string prefixes to be whole tokens (never the tail of a Unicode identifier). A foreign Python coding cookie on line 1 or 2 (across LF, CRLF, CR and BOM) or anywhere in a hunk whose position is not proven is `unknown` (`python_source_encoding`), and Python f-string and t-string replacement fields are indexed as code.
- Diff checkers, Stage 4 round 1: test code is never exempt; a new hit in test code is `unknown` (`test_path_hit`), and only `#[test]` or a required `cfg(test)` the diff did not change counts as Rust test code. Code that arrives by `#[path]`, `include!`, an added `include_str!`/`include_bytes!`, a Cargo.toml target change or a build script is `unknown` (`code_include`). Python with a non-UTF-8-compatible coding cookie or non-ASCII code is `unknown`. Unparseable or skipped neighbours, a `--root` whose blob ids do not match the diff's `index` lines (`root_not_parent`), a new file that is not one `-0,0 +1,N` hunk, and non-plain-text mbox MIME headers are `unknown`. The scratch base is checked and written only through `openat`/`O_NOFOLLOW`; git runs in its own process group; help next to `taint`/`flow` exits 2 and a failed stdout write exits 3.
- `LEYLINE_MARAIN_FORMAT` environment variable (`marain-1` | `marain-v03`) selecting the default Marain format. An explicit `--format` or MCP `"format"` overrides it. It is read only when a Marain default is needed (`--orth` without `--format`, or `mcp`), and any other value fails closed there. JSON-only commands, explicit formats and non-`--orth` `aspect` never read it, so a bad value cannot break them.

### Not changed (deliberate exception)

- `aspect` without `--format` and without `--orth` still prints the v0.3 compact line `@aspect sig=[..] taint=[..] motif=[..]`, byte-identical to before, and `LEYLINE_MARAIN_FORMAT` does not change it. Summonr and Scry store this line and compare it as a raw string, and `marain::decode` and `orth-check` read it as a headerless frame; the Marain-1 compact line is not a frame. The line stays v0.3 until Summonr and Scry compare decoded digests. `aspect --orth` follows the default Marain format and prints a whole frame.

### Not changed (by the marain grammar)

- In `@1.0` strain frames, a tremor's `aspect_digest` value is still the v0.3 compact line. marain's `validate_tremor` requires the canonical v0.3 `@aspect` form for that field in both versions.

### Fixed

- The `marain-v03` report paths (`aspect`, `foil`, `strain`, `writ-match`) build their header with `Header::v03` explicitly, so they keep emitting `@ok/0.3` now that `Header::new` emits `@1.0`.
- A tremor `aspect_digest` that does not survive secret redaction and v0.3 re-encoding is rejected at ingest (`TremorRecord::from_json`, `save_tremors`). `to_marain_tremor` returns an error instead of silently dropping it.
- One stored tremor record that fails validation no longer aborts `strain` for every target. `load_tremors` still rejects structurally malformed stores. `compute_strain` skips each invalid stored record, and the `leyline-strain/1` JSON reports the count as `skipped_invalid`, emitted only when non-zero, so normal output is byte-identical.

### Rollback

Set `LEYLINE_MARAIN_FORMAT=marain-v03`, or flip the default back in `default_marain_format`. No data or schema step is needed; the SQLite schema is unchanged.
