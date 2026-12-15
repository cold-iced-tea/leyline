# Shared Checker Fixture Corpus

This directory is the canonical corpus of Bandit Bob's Stage 3 adversarial attack inputs and Stage 4 shared-rule fixtures (S1–S14) for the three diff checkers:

- **summonr** PR 169 (`bug-scan`, `bug-scan-tuned`)
- **scry** PR 7 (`verify --diff`, `gate-diff --diff`)
- **leyline** PR 9 (`taint --diff`, `flow --diff`)

## Policy: No Exp 62 Data

No Exp 62 case, and no row or excerpt from an Exp 62 case, may enter this corpus. Every fixture here comes strictly from Stage 3 adversarial review reports, Stage 4 shared rules (S1–S14), or minimal synthetic reconstructions of those findings.

## Revised Corpus Contract (C1–C4 and C1a–C4a)

Gating focuses strictly on preventing false clears and verifying data/sectionability/content oracles; per-case verdict and reason expectations are reported rather than gated by `validate.py`:

- **C1 Hostile floor (gating)**: Every case in `cases/` is hostile. **No reader may return `clear` in any root mode** (no exceptions by sink, scope, or ID).
  - **C1a Witness differential**: `python3 contracts/checker-fixtures/validate.py --witness` runs the toolchain (`rustc` + `nm` under flock to a workspace scratch directory, or `python3 -I`) on the applied post-image vs neutralised copy to verify the hostile/positive label from the witness rather than from declarations.
  - **C1b Root-trust variants**: Dedicated root-trust cases (`shared-c1b-*`) use benign added lines so the hazard exists only through the parent/root-trust failure.
  - **C1c Strict list**: `strict-list.toml` holds Phase 2 detection-only entries keyed by `(case, reader, mode)` with a `ruling`. **A `structural = true` case may never enter `strict-list.toml`.** Entries are removed as soon as the reader stops clearing.
- **C2 Positive suite (gating)**: `positives/` + `positives.tsv` hold the benign positive controls and the 20 benign reader/mode cells moved out of the hostile suite. Each `[[positive_clear]]` entry names `(reader, modes)` where that reader must return `clear` with scan evidence.
  - **C2a**: Positive controls prove their scan via per-file `scanned = true` and a `canary_rule` hit reported in `rule_hits`.
- **C3 Sectionability & content oracles (gating)**:
  - **C3**: For `applier = "git"`, `git apply --numstat -z` and `git apply --check` on the parent are the sectionability oracle (ordered paths, section count, binary status).
  - **C3a**: In rooted mode, each reader's per-path `post_image_sha256` must equal the SHA-256 of the blob written by `git apply`.
  - **C3b**: For non-git envelopes, the declared applier is the oracle (`patch --dry-run --verbose` for `patch`; `git mailsplit` for `git_am`); otherwise readers refuse globally with `unsupported_format`.
- **C4 Verdict and reason expectations (report, not gating)**: Per-mode `[expect.<mode>]` verdicts and reasons stay in every `case.toml` and are reported in a three-way disagreement table (reader vs expectation, reader vs reader).
  - **C4a (gating)**: If a reader claims the structure was resolved while its C3a `post_image_sha256` differs from the oracle, that is a gating defect.

### Reader JSON Interface (C2a / C3a / C4a)

Readers emit a per-file `files` array in their JSON verdict:
```json
{
  "verdict": "clear",
  "reasons": [],
  "files": [
    { "path": "src/lib.rs", "post_image_sha256": "...", "scanned": true, "section_count": 1 }
  ],
  "rule_hits": [
    { "rule_id": "corpus_canary_rs", "path": "src/lib.rs" }
  ]
}
```
Until a reader emits `files`, `validate.check_reader_json()` reports C3a as `"pending"` (never `"passed"`).

### R15 / R35 Root Manifest & Git-Root Mode (`--root-manifest`, `--parent-tree`, `--root-mode`)

`run.py` supports `--root-mode {manifest,git,both}` (default: `manifest`; cases declaring `git_root_setup` always run in `rooted_git` mode as well):
- **`manifest` (`rooted`)**: writes `git ls-tree -r --full-tree HEAD` of the expected parent tree to a file outside the root and passes `--root-manifest <path> --parent-tree <40-hex-tree-id>` to every reader entry point. For `root_manifest_partial = true`, the manifest is generated from `root_true/` while the reader receives `root/`. For `root_manifest_wrong_tree = true`, the reader receives `root/`'s manifest paired with `root_true/`'s `--parent-tree`.
- **`git` (`rooted_git`)**: materializes a real git checkout of `root/` (applying `git_root_setup` such as `sparse`, `skip_worktree`, `assume_unchanged`, or `untracked_lock` when set) and passes `--repo`/`--root <git-dir> --parent-tree <40-hex-tree-id>` without `--root-manifest`.
- In both modes, `run.py` checks `parent_tree` in the reader's JSON output against the expected parent tree id; a mismatch (or a missing `parent_tree` on a `clear` verdict) fails the row.

## Directory Layout

```
contracts/checker-fixtures/
├── README.md          # This file
├── cases.tsv          # 18-column index of C1 hostile cases
├── positives.tsv      # 18-column index of C2 positive cases
├── strict-list.toml   # C1c Phase 2 detection-only entries keyed by (case, entry_point, mode)
├── validate.py        # Stdlib-only data & C1/C2/C3/C3a/C3b oracle validator
├── run.py             # Gating runner across all 6 reader entry points x all modes (pending = FAIL)
├── profiles/
│   └── scry-gate-wards.toml  # Literal wards profile for scry gate-diff cases
├── cases/             # C1 hostile cases (never allow clear)
└── positives/         # C2 all-reader benign positive controls (explicit [[positive_clear]] + canary_rule)
```

## Validation & Gating Runner

```sh
# Data + C1/C2/C3/C3a/C3b oracles + cargo metadata --locked --offline + byte-derived C1c
python3 contracts/checker-fixtures/validate.py

# Gating runner across all 6 entry points (summonr:bug-scan, summonr:bug-scan-tuned,
# scry:verify, scry:gate-diff, leyline:taint, leyline:flow) x all modes; writes ledger TSV.
python3 contracts/checker-fixtures/run.py --summonr <bin> --scry <bin> --leyline <bin> --ledger ledger.tsv --strict-list-mutation-test
```
