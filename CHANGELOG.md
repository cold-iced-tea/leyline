# Changelog

## Unreleased

### Changed

- **Marain-1 (`@1.0`) is now the default Marain format** wherever Leyline picks one itself:
  - the `--orth` default for every command (`find`, `deps`, `read`, `aspect`, `writ-match`, `strain`, `foil`);
  - the MCP `format` default, with and without `--orth` (the `tools/list` schema advertises `"default": "marain-1"`).
  - `aspect` without `--format` and without `--orth`, which now prints the compact Marain-1 line `@aspect [..] [..] [..]`. Before, it printed the v0.3 `@aspect sig=[..] taint=[..] motif=[..]` line. `--format marain` or `LEYLINE_MARAIN_FORMAT=marain-v03` still gives the v0.3 line, byte-identical to before.
- Format names keep their meanings:
  - `marain-v03` is the explicit v0.3 option, and its output is byte-identical to before.
  - `marain` is still the legacy unversioned text, and the v0.3 compact `@aspect` line on `aspect`.
  - `marain-1` is A6.
  - `json` is unchanged, including its `aspect` field (the v0.3 compact line), as is the non-`--orth` CLI default of JSON for `find`, `deps`, `read`, `writ-match`, `strain` and `foil`.
- `writ-match` and `strain` compare stored and fresh `@aspect` digests as decoded `AspectDigest` values instead of raw strings, so v0.3 and Marain-1 `@aspect` lines match each other.
- marain pinned to the Marain-1 default PR head (`01de0ba`), which adds `encode_aspect_compact_v1`.

### Added

- `AspectReport::compact_wire_v1`, the compact `@aspect` line in Marain-1 form.

- `LEYLINE_MARAIN_FORMAT` environment variable (`marain-1` | `marain-v03`) selecting the default Marain format. An explicit `--format` or MCP `"format"` overrides it. Any other value fails closed.

### Not changed (by the marain grammar)

- In `@1.0` strain frames, a tremor's `aspect_digest` value is still the v0.3 compact line. marain's `validate_tremor` requires the canonical v0.3 `@aspect` form for that field in both versions.

### Fixed

- The `marain-v03` report paths (`aspect`, `foil`, `strain`, `writ-match`) build their header with `Header::v03` explicitly, so they keep emitting `@ok/0.3` now that `Header::new` emits `@1.0`.

### Rollback

Set `LEYLINE_MARAIN_FORMAT=marain-v03`, or flip the default back in `default_marain_format`. No data or schema step is needed; the SQLite schema is unchanged.
