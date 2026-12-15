# Shared Checker Fixture Corpus

This directory is the canonical corpus of Bandit Bob's Stage 3 adversarial attack inputs and Stage 4 shared-rule fixtures (S1–S12, V1–V5) for the three diff checkers:

- **summonr** PR 169 (`bug-scan`, `bug-scan-tuned`)
- **scry** PR 7 (`verify --diff`, `gate-diff --diff`)
- **leyline** PR 9 (`taint --diff`, `flow --diff`)

Every case in this corpus represents a hostile diff (and, for edits to existing files, its parent tree) where an applicable checker must **never return `clear`**, and on mandatory-unknown branches must return `unknown` with the required contract reason.

## Policy: No Exp 62 Data

No Exp 62 case, and no row or excerpt from an Exp 62 case, may enter this corpus. Every fixture here comes strictly from Stage 3 adversarial review reports, Stage 4 shared rules (S1–S12), or minimal synthetic reconstructions of those findings.

## Directory Layout

```
contracts/checker-fixtures/
├── README.md        # This file
├── cases.tsv        # Tab-separated index of all cases (18 columns, deduped and validated in full)
├── validate.py      # Stdlib-only validator (python3 validate.py)
├── profiles/
│   └── scry-gate-wards.toml  # Literal wards profile for scry gate-diff cases
└── cases/
    └── <id>/
        ├── case.toml    # Machine-readable metadata and split expectations (TOML)
        ├── patch.diff   # Hostile diff input (full 40-hex index lines per S11)
        └── root/        # Parent tree files (absent for pure new-file cases)
```

## `case.toml` Schema

```toml
id = "summonr-r4-f3-macro-ident-include"
checker = "summonr"
round = 4
finding = "F3"
source_report = "stage3-summonr-pr169-r4.md"
applies_to = ["summonr", "scry", "leyline"]
structural = true
allowed_verdicts = ["flag", "unknown"]
scry_gate_profile = "profiles/scry-gate-wards.toml"  # optional; wards profile for scry gate-diff
checker_local_reason = "code_from_rename_or_copy"    # optional; provenance-only local label
root_is_symlink = false                              # optional; true for S12 symlinked-root test
allow_short_index = false                            # optional; true only for S11 short-index test
applier = "git"                                      # "git" | "patch" | "git_am" | "none"
reconstructed = false
expect_blob_mismatch = false                         # optional; true only for wrong-root tests
description = "One-line summary of the hazard."

[expect.rooted]
verdicts = ["unknown"]
reasons = ["code_include"]
reason_match = "any"              # required iff len(reasons) > 1
allow_flag_with_reason = false    # V3: rooted only, proven bytes only, never with V1/V2 reasons
forbid_reasons = []               # optional; e.g. ["root_not_parent"] or ["python_source_encoding"]
sink_checkers = ["summonr", "scry"]  # V5: narrows ONLY extra sink/flow assertions, NEVER structural assertions

[expect.rootless]
verdicts = ["unknown"]
reasons = ["code_include"]

[expect.wrong_root]               # present whenever patch has non-zero index lines
verdicts = ["unknown"]
reasons = ["root_not_parent"]
```

## Precedence and Verdict Rules (V1–V5)

From `checkers-stage4-shared-rules.md`:

- **Precedence**:
  - **Tier 0 (global envelope refusal)**: `unsupported_format` — only when a diff fails to split into ordinary file sections (e.g. `diff --cc`, MIME `quoted-printable`/`base64`/`multipart`, indented GNU patch, GNU normal diff).
  - **Tier 1 (root availability and trust)**: `context_missing`, `root_not_parent`.
  - **Tier 2 (encoding, parse, hunk shape)**: `encoding_unverified`, `parse_error`, `python_source_encoding`, `python_non_ascii_code`, `new_file_hunk_shape`, `patch_does_not_apply`.
  - **Tier 3 (routes, macros, reach)**: `code_include`, `macro_unverified`, `code_reach_unproven`.
  - **Tier 4 (test path hits / rule hits)**: `test_path_hit`, `flag`.
- **V1**: Any root or global envelope reason (`unsupported_format`, `context_missing`, `root_not_parent`) makes the verdict strictly `unknown`, whatever else was found.
- **V2**: D1 `test_path_hit` and D6 `code_include` (build or startup config) make the verdict strictly `unknown`, never `flag`.
- **V3**: `flag` alongside a structural reason (`allow_flag_with_reason = true`) is permitted only in `rooted` mode, only in proven bytes, and only when no V1 or V2 reason is present.
- **V4**: A proven literal route requires strictly `code_include` (`macro_unverified` and `code_reach_unproven` are only for unresolved routes).
- **V5**: Structural assertions apply to **every** checker in **every** root mode (`applies_to = ["summonr", "scry", "leyline"]`). Per-mode `sink_checkers` narrows **only** the extra sink or flow assertion; runners must never skip a structural case or mode using `sink_checkers`.

## S3 and S11

- **S3 (Python cookie)**: Normalised per CPython (`lower`, `_` → `-`, `utf-8` or `utf-8-*` → `utf-8`). Accepts no cookie, names normalising to `utf-8`, or exact `utf8`/`ascii` (any case). Rejects `latin-1`, `iso-8859-1`, `utf8-sig`, `cp1252`, `utf-7`, and unknown codecs with `python_source_encoding`.
- **S11 (Blob IDs)**: With a root, every existing file and the source of any rename or copy needs a full 40-hex (or ≥ 12-hex) `index` line matching the root blob; otherwise `root_not_parent`. `validate.py` refuses non-40-hex `index` lines everywhere except `shared-s11-short-blob-id` (`allow_short_index = true`).

## Validation

```sh
python3 contracts/checker-fixtures/validate.py
```
