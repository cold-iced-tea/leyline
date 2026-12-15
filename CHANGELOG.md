# Changelog

## Unreleased

### Changed

- **Marain-1 (`@1.0`) is now the default Marain format** wherever Leyline picks one itself:
  - the `--orth` default for every command (`find`, `deps`, `read`, `aspect`, `writ-match`, `strain`, `foil`);
  - the MCP `format` default, with and without `--orth` (the `tools/list` schema advertises `"default": "marain-1"`).
- Format names keep their meanings:
  - `marain-v03` is the explicit v0.3 option, and its output is byte-identical to before.
  - `marain` is still the legacy unversioned text, and the compact `@aspect` line on `aspect`.
  - `marain-1` is A6.
  - `json` is unchanged, as is the non-`--orth` CLI default of JSON (compact `@aspect` for `aspect`).
- `writ-match` and `strain` compare stored and fresh `@aspect` digests as decoded `AspectDigest` values instead of raw strings, so v0.3 and Marain-1 `@aspect` lines match each other.
- marain pinned to the Marain-1 default PR head (`3c4b68b`).

### Added

- `LEYLINE_MARAIN_FORMAT` environment variable (`marain-1` | `marain-v03`) selecting the default Marain format. An explicit `--format` or MCP `"format"` overrides it. Any other value fails closed.

### Fixed

- The `marain-v03` report paths (`aspect`, `foil`, `strain`, `writ-match`) build their header with `Header::v03` explicitly, so they keep emitting `@ok/0.3` now that `Header::new` emits `@1.0`.

### Rollback

Set `LEYLINE_MARAIN_FORMAT=marain-v03`, or flip the default back in `default_marain_format`. No data or schema step is needed; the SQLite schema is unchanged.
