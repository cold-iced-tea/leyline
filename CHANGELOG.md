# Changelog

## Unreleased

### Changed

- **`find` marks a hit exact only when identity is proven.** A hit without a `match_kind` reads as exact (and as Marain's default `conf=exact`). It now stays unmarked only when the query is the hit's full symbol ID, or a bare name that exactly one healthy symbol of the requested kind carries. Prefix, signature, file-path and ambiguous same-name header hits keep their rank but carry the existing `match_kind: "relaxed"` grade (`match=relaxed`, `conf=heuristic` in Marain). No wire format changes.
- **`find` abstains when its any-word fallback has no confident candidate.** The relaxed (OR) tier used to answer every prose query with the owners of its most common word. Candidates are now filtered by a unified evidence gate: shared Unicode diacritic/case-folding normalization (matching FTS5 `unicode61`, NFC/NFD, Turkish `İ`, German `ß`/`ẞ`/`SS`), acronym and digit identifier splitting, final-`e`-preserving canonical stemming with post-stem deduplication, standalone case-preserving verbatim code-token matching in executable code/names only, comment/docstring/string masking and path exclusion so non-executable text alone never answers a query, and weighted strong-name evidence (multiword name, executable body operation, or matching arithmetic operator). With no confident candidate, `find` returns the existing `not_found` reply (`@not_found` in Marain). `crates/leyline-core/tests/retrieval_abstain.rs` covers each rule.
- **`find` ranks prose queries by split identifier words and prefers substantive production definitions.** For whitespace prose queries (skipping exact full-ID matches including spaced file paths and `::` scoped IDs), `rank_by_name_words` shares the unified normalizer/stemmer and promotes symbols whose name plus owner type and file stem cover the query's content words (preserving polarity/negation words such as `without`, `not`, `no`, `never`, `unless`, `except`): full non-test, non-stub coverage is required to outrank existing header/body AND matches or recover from empty results, and ties prefer substantive definitions and existing match evidence over empty/unimplemented stubs before lexical ID; every promoted hit stays graded `relaxed`. Across all tiers, production symbols rank ahead of test symbols unless the query mentions tests or names a full symbol ID. `crates/leyline-core/tests/retrieval_ranking.rs` covers each rule.
- Edge grades audited: only `CONTAINS` (syntax tree) and `IMPORTS` (the import statement's own text) are `static_exact`; every name-resolved edge (`CALLS`, `TESTS`, `INHERITS_OR_IMPLEMENTS`, `USES_TYPE`) stays `static_heuristic`. `crates/leyline-core/tests/retrieval_honesty.rs` pins this over same-name, glob-import, re-export, trait-dispatch and Python dynamic-attribute fixtures.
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
