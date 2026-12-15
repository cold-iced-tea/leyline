#!/usr/bin/env bash
# Leyline <-> marain main contract gate.
#
# Resolves marain's origin/main (or a requested revision / local path), builds
# leyline against it in an isolated scratch workspace without modifying the
# committed pin, runs the codec/A6, 10k round-trip, Marain-1/v0.3 default,
# headerless-UID v0.3 default, and scry+summonr parity checks, and prints:
#   MARAIN-MAIN-CONTRACT marain=<sha> pinned=<sha> result=pass|fail

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

MODE="main"
MARAIN_REV=""
MARAIN_PATH=""
SCRY_DIR="${LEYLINE_SCRY_DIR:-}"
SUMMONR_DIR="${LEYLINE_SUMMONR_DIR:-}"
JOBS="${LEYLINE_CONTRACT_JOBS:-4}"
WORK_ROOT="${LEYLINE_CONTRACT_DIR:-${HOME}/.cache/agent-targets/alcuin-contract}"

usage() {
  cat <<'EOF'
Usage: scripts/marain-main-contract.sh [options]

Options:
  --pinned              Run contract against leyline's committed marain pin.
  --marain-rev <ref>    Run contract against a specific marain SHA or ref.
  --marain-path <dir>   Run contract against a local marain checkout (read-only).
  --scry-dir <dir>      Path to scry repo for parity check (default: ../scry or shallow clone).
  --summonr-dir <dir>   Path to summonr repo for parity check (default: ../summonr or shallow clone).
  --jobs <N>            Parallelism for cargo -j and --test-threads (default: 4).
  --work-dir <dir>      Scratch root (default: ~/.cache/agent-targets/alcuin-contract; never /tmp).
  -h, --help            Show this help message.

Environment:
  LEYLINE_CONTRACT_DIR  Override scratch root directory.
  LEYLINE_CONTRACT_JOBS Override parallelism (default: 4).
  LEYLINE_SCRY_DIR      Override scry parity target path.
  LEYLINE_SUMMONR_DIR   Override summonr parity target path.
  MARAIN_GIT_TOKEN      Optional token for fetching private GitHub HTTPS remotes.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pinned)
      MODE="pinned"
      shift
      ;;
    --marain-rev)
      [[ $# -ge 2 ]] || { echo "error: --marain-rev requires an argument" >&2; exit 2; }
      MODE="rev"
      MARAIN_REV="$2"
      shift 2
      ;;
    --marain-path)
      [[ $# -ge 2 ]] || { echo "error: --marain-path requires an argument" >&2; exit 2; }
      MODE="path"
      MARAIN_PATH="$2"
      shift 2
      ;;
    --scry-dir)
      [[ $# -ge 2 ]] || { echo "error: --scry-dir requires an argument" >&2; exit 2; }
      SCRY_DIR="$2"
      shift 2
      ;;
    --summonr-dir)
      [[ $# -ge 2 ]] || { echo "error: --summonr-dir requires an argument" >&2; exit 2; }
      SUMMONR_DIR="$2"
      shift 2
      ;;
    --jobs)
      [[ $# -ge 2 ]] || { echo "error: --jobs requires an argument" >&2; exit 2; }
      JOBS="$2"
      shift 2
      ;;
    --work-dir)
      [[ $# -ge 2 ]] || { echo "error: --work-dir requires an argument" >&2; exit 2; }
      WORK_ROOT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: --jobs must be a positive integer, got: $JOBS" >&2
  exit 2
fi

TARGET_SHA="unknown"
PINNED_SHA="unknown"
RUN_DIR=""
CONTRACT_PASSED=0
EMIT_VERDICT=1

cleanup_and_report() {
  local exit_code=$?
  if [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
    rm -rf "$RUN_DIR"
  fi
  if [[ "$EMIT_VERDICT" -eq 1 ]]; then
    if [[ "$CONTRACT_PASSED" -eq 1 && "$exit_code" -eq 0 ]]; then
      printf 'MARAIN-MAIN-CONTRACT marain=%s pinned=%s result=pass\n' "$TARGET_SHA" "$PINNED_SHA"
    else
      printf 'MARAIN-MAIN-CONTRACT marain=%s pinned=%s result=fail\n' "$TARGET_SHA" "$PINNED_SHA"
      if [[ "$exit_code" -eq 0 ]]; then
        exit_code=1
      fi
    fi
  fi
  exit "$exit_code"
}
trap cleanup_and_report EXIT

log() {
  printf '[marain-main-contract] %s\n' "$*" >&2
}

git_net() {
  if [[ -n "${MARAIN_GIT_TOKEN:-}" ]]; then
    local auth_b64
    auth_b64="$(python3 -I -B -c 'import base64, os; print(base64.b64encode(("x-access-token:" + os.environ["MARAIN_GIT_TOKEN"]).encode()).decode())')"
    git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic ${auth_b64}" "$@"
  else
    git "$@"
  fi
}

# 1. Validate scratch root is never under /tmp.
mkdir -p "$WORK_ROOT"
WORK_ROOT_REAL="$(python3 -I -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$WORK_ROOT")"
case "$WORK_ROOT_REAL" in
  /tmp|/tmp/*)
    log "error: work-dir must not live under /tmp (got $WORK_ROOT_REAL)"
    exit 1
    ;;
esac

# 2. Extract marain remote URL and committed pinned SHA from Cargo.toml + Cargo.lock.
mapfile -t PIN_INFO < <(python3 -I -B - "$REPO_ROOT/crates/leyline-core/Cargo.toml" "$REPO_ROOT/Cargo.lock" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

manifest_path = Path(sys.argv[1])
lock_path = Path(sys.argv[2])

manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
marain_dep = manifest.get("dependencies", {}).get("marain")
if not isinstance(marain_dep, dict):
    raise SystemExit("marain dependency table not found in crates/leyline-core/Cargo.toml")

git_url = marain_dep.get("git")
manifest_rev = marain_dep.get("rev", "")
if not isinstance(git_url, str) or not git_url:
    raise SystemExit("marain.git missing in crates/leyline-core/Cargo.toml")

lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
lock_sha = None
for pkg in lock.get("package", []):
    if pkg.get("name") == "marain":
        source = pkg.get("source", "")
        if "#" in source:
            lock_sha = source.rsplit("#", 1)[1]
            break

if not lock_sha or not re.fullmatch(r"[0-9a-f]{40}", lock_sha):
    raise SystemExit(f"could not resolve 40-char pinned marain SHA from Cargo.lock (got {lock_sha!r})")

if manifest_rev and not lock_sha.startswith(manifest_rev):
    raise SystemExit(f"Cargo.toml rev ({manifest_rev}) does not match Cargo.lock ({lock_sha})")

print(git_url)
print(lock_sha)
PY
)

MARAIN_URL="${PIN_INFO[0]}"
PINNED_SHA="${PIN_INFO[1]}"
log "marain remote: $MARAIN_URL"
log "pinned marain: $PINNED_SHA"

# 3. Resolve target marain SHA.
resolve_remote_ref() {
  local ref="$1"
  local out sha count
  out="$(git_net ls-remote "$MARAIN_URL" "$ref")"
  count="$(printf '%s\n' "$out" | sed '/^[[:space:]]*$/d' | wc -l)"
  if [[ "$count" -ne 1 ]]; then
    log "error: expected 1 ref match for '$ref' on $MARAIN_URL, got $count"
    exit 1
  fi
  sha="$(printf '%s\n' "$out" | awk 'NR==1 {print $1}')"
  if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    log "error: resolved invalid SHA for '$ref': $sha"
    exit 1
  fi
  printf '%s' "$sha"
}

case "$MODE" in
  main)
    TARGET_SHA="$(resolve_remote_ref "refs/heads/main")"
    ;;
  pinned)
    TARGET_SHA="$PINNED_SHA"
    ;;
  rev)
    if [[ "$MARAIN_REV" =~ ^[0-9a-f]{40}$ ]]; then
      TARGET_SHA="$MARAIN_REV"
    else
      TARGET_SHA="$(resolve_remote_ref "$MARAIN_REV")"
    fi
    ;;
  path)
    if [[ ! -f "$MARAIN_PATH/Cargo.toml" ]]; then
      log "error: --marain-path does not contain Cargo.toml: $MARAIN_PATH"
      exit 1
    fi
    MARAIN_PATH="$(python3 -I -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$MARAIN_PATH")"
    if git -C "$MARAIN_PATH" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      TARGET_SHA="$(git -C "$MARAIN_PATH" rev-parse HEAD)"
      if ! git -C "$MARAIN_PATH" diff --quiet || ! git -C "$MARAIN_PATH" diff --cached --quiet; then
        TARGET_SHA="${TARGET_SHA}-dirty"
      fi
    else
      TARGET_SHA="local"
    fi
    ;;
esac

log "target marain: $TARGET_SHA (mode=$MODE)"

# 4. Prepare isolated scratch workspace under WORK_ROOT (never /tmp).
RUN_DIR="$(mktemp -d "$WORK_ROOT_REAL/run.XXXXXX")"
mkdir -p "$RUN_DIR/tmp"
export TMPDIR="$RUN_DIR/tmp"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$WORK_ROOT_REAL/target}"

CARGO_TARGET_REAL="$(python3 -I -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$CARGO_TARGET_DIR")"
case "$CARGO_TARGET_REAL" in
  /tmp|/tmp/*)
    log "error: CARGO_TARGET_DIR must not live under /tmp (got $CARGO_TARGET_REAL)"
    exit 1
    ;;
esac

if [[ "$MODE" == "path" ]]; then
  MARAIN_DIR="$MARAIN_PATH"
else
  MARAIN_DIR="$RUN_DIR/marain"
  log "fetching marain@$TARGET_SHA into scratch checkout..."
  git init -q "$MARAIN_DIR" >&2
  git -C "$MARAIN_DIR" remote add origin "$MARAIN_URL" >&2
  git_net -C "$MARAIN_DIR" fetch -q --depth 1 origin "$TARGET_SHA" >&2
  git -C "$MARAIN_DIR" checkout -q --detach FETCH_HEAD >&2
  FETCHED_SHA="$(git -C "$MARAIN_DIR" rev-parse HEAD)"
  if [[ "$FETCHED_SHA" != "$TARGET_SHA" ]]; then
    log "error: fetched SHA $FETCHED_SHA != expected $TARGET_SHA"
    exit 1
  fi
fi

# 5. Stage a clean copy of leyline with marain pointed at MARAIN_DIR (committed files untouched).
LEYLINE_STAGE="$RUN_DIR/leyline"
mkdir -p "$LEYLINE_STAGE"
cp "$REPO_ROOT/Cargo.toml" "$REPO_ROOT/Cargo.lock" "$LEYLINE_STAGE/"
cp -R "$REPO_ROOT/crates" "$REPO_ROOT/scripts" "$LEYLINE_STAGE/"

python3 -I -B - "$LEYLINE_STAGE/crates/leyline-core/Cargo.toml" "$MARAIN_DIR" <<'PY'
import json
import re
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
marain_dir = sys.argv[2]
text = manifest_path.read_text(encoding="utf-8")

pattern = re.compile(r"^marain\s*=\s*\{[^\n]*\}\s*$", re.MULTILINE)
replacement = f"marain = {{ path = {json.dumps(marain_dir)} }}"
new_text, count = pattern.subn(replacement, text)
if count != 1:
    raise SystemExit(f"expected exactly 1 marain dependency entry, replaced {count}")
manifest_path.write_text(new_text, encoding="utf-8")
PY

# 6. Verify Cargo resolves leyline-core -> marain at MARAIN_DIR (not the old pinned git checkout).
log "verifying cargo dependency resolution against $MARAIN_DIR..."
python3 -I -B - "$LEYLINE_STAGE/Cargo.toml" "$MARAIN_DIR/Cargo.toml" <<'PY'
import json
import os
import subprocess
import sys

stage_manifest = sys.argv[1]
expected_marain_manifest = os.path.realpath(sys.argv[2])

proc = subprocess.run(
    ["cargo", "metadata", "--manifest-path", stage_manifest, "--format-version", "1"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    check=False,
)
if proc.returncode != 0:
    sys.stderr.write(proc.stderr)
    raise SystemExit(proc.returncode)

meta = json.loads(proc.stdout)
marain_pkgs = [p for p in meta["packages"] if p["name"] == "marain"]
if len(marain_pkgs) != 1:
    raise SystemExit(f"expected exactly 1 resolved marain package, got {len(marain_pkgs)}")

pkg = marain_pkgs[0]
actual_manifest = os.path.realpath(pkg["manifest_path"])
if actual_manifest != expected_marain_manifest or pkg.get("source") is not None:
    raise SystemExit(
        f"marain resolved to {actual_manifest} (source={pkg.get('source')}), "
        f"expected local path {expected_marain_manifest}"
    )
PY

# 7. Run marain's 10k round-trip invariant, headerless-UID v0.3 default, Marain-1/A6, and grammar tests.
log "checking marain 10k round-trip spec (fail-closed)..."
python3 -I -B - "$REPO_ROOT/scripts/tier1_oracle.py" "$MARAIN_DIR/tests/roundtrip.rs" <<'PY'
import importlib.util
import sys
from pathlib import Path

oracle_path = Path(sys.argv[1])
roundtrip_rs = Path(sys.argv[2])
if not roundtrip_rs.is_file():
    raise SystemExit(f"missing marain roundtrip test: {roundtrip_rs}")

spec = importlib.util.spec_from_file_location("tier1_oracle", oracle_path)
if spec is None or spec.loader is None:
    raise SystemExit(f"failed to load {oracle_path}")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

seed, cases = mod.inspect_roundtrip_spec(roundtrip_rs)
if seed != mod.EXPECTED_SEED or cases is None or cases < mod.EXPECTED_CASES:
    raise SystemExit(
        f"unexpected marain roundtrip spec: seed={seed} cases={cases} "
        f"(expected seed={mod.EXPECTED_SEED} cases>={mod.EXPECTED_CASES})"
    )
PY

MARAIN_LOCKED=()
if [[ -f "$MARAIN_DIR/Cargo.lock" ]]; then
  MARAIN_LOCKED=(--locked)
fi

run_cargo_test_checked() {
  local label="$1"
  local expected_min="$2"
  local allow_ignored="$3"
  shift 3
  log "running $label..."
  local out_file="$RUN_DIR/tmp/cargo-out.log"
  if ! "$@" >"$out_file" 2>&1; then
    cat "$out_file" >&2
    log "FAILED: $label"
    exit 1
  fi
  cat "$out_file" >&2
  python3 -I -B - "$out_file" "$expected_min" "$allow_ignored" "$label" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
expected_min = int(sys.argv[2])
allow_ignored = int(sys.argv[3])
label = sys.argv[4]
pat = re.compile(r"test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored")
passed = failed = ignored = 0
found = False
for m in pat.finditer(text):
    found = True
    if m.group(1) != "ok":
        raise SystemExit(f"{label}: test result reported FAILED")
    passed += int(m.group(2))
    failed += int(m.group(3))
    ignored += int(m.group(4))
if not found or failed > 0 or (not allow_ignored and ignored > 0) or passed < expected_min:
    raise SystemExit(
        f"{label}: unexpected counts (found={found}, passed={passed}, failed={failed}, ignored={ignored}, min={expected_min})"
    )
PY
}

run_cargo_test_checked \
  "marain 10k generative round-trip invariant" \
  1 \
  0 \
  cargo test --manifest-path "$MARAIN_DIR/Cargo.toml" ${MARAIN_LOCKED[@]+"${MARAIN_LOCKED[@]}"} \
    -j "$JOBS" --test roundtrip seeded_10000_case_generative_roundtrip \
    -- --exact --test-threads="$JOBS"

run_cargo_test_checked \
  "marain headerless-UID v0.3 default invariant" \
  1 \
  0 \
  cargo test --manifest-path "$MARAIN_DIR/Cargo.toml" ${MARAIN_LOCKED[@]+"${MARAIN_LOCKED[@]}"} \
    -j "$JOBS" --test default_version headerless_uid_decode_is_pinned_to_legacy_v03 \
    -- --exact --test-threads="$JOBS"

run_cargo_test_checked \
  "marain grammar suite" \
  1 \
  0 \
  cargo test --manifest-path "$MARAIN_DIR/Cargo.toml" ${MARAIN_LOCKED[@]+"${MARAIN_LOCKED[@]}"} \
    -j "$JOBS" --test grammar \
    -- --test-threads="$JOBS"

run_cargo_test_checked \
  "marain default_version + marain1 (A6) suites" \
  1 \
  1 \
  cargo test --manifest-path "$MARAIN_DIR/Cargo.toml" ${MARAIN_LOCKED[@]+"${MARAIN_LOCKED[@]}"} \
    -j "$JOBS" --test default_version --test marain1 \
    -- --test-threads="$JOBS"

# 8. Run leyline's full workspace test suite against the target marain (codec/A6 round-trip,
#    Marain-1 default, LEYLINE_MARAIN_FORMAT=marain-v03, headerless-UID v0.3 default, contract matrix).
run_cargo_test_checked \
  "leyline workspace tests against target marain" \
  1 \
  1 \
  cargo test --manifest-path "$LEYLINE_STAGE/Cargo.toml" \
    -j "$JOBS" --workspace -- --test-threads="$JOBS"

run_cargo_test_checked \
  "leyline core & CLI marain contract suites (zero ignored)" \
  1 \
  0 \
  cargo test --manifest-path "$LEYLINE_STAGE/Cargo.toml" \
    -j "$JOBS" -p leyline-core --test marain1_opt_in --test aspect_digest_mixed_version --test contract \
    -- --test-threads="$JOBS"

run_cargo_test_checked \
  "leyline CLI/MCP stdio contract suite (zero ignored)" \
  1 \
  0 \
  cargo test --manifest-path "$LEYLINE_STAGE/Cargo.toml" \
    -j "$JOBS" -p leyline-cli --test stdio \
    -- --test-threads="$JOBS"

# 9. Build the leyline binary against target marain and run live CLI format + headerless-UID smoke checks.
log "building leyline binary against target marain..."
cargo build --manifest-path "$LEYLINE_STAGE/Cargo.toml" -j "$JOBS" --bin leyline >&2
LEYLINE_BIN="$CARGO_TARGET_REAL/debug/leyline"
if [[ ! -x "$LEYLINE_BIN" ]]; then
  log "error: built leyline binary not found at $LEYLINE_BIN"
  exit 1
fi

log "verifying live CLI Marain-1 default, LEYLINE_MARAIN_FORMAT=marain-v03, and headerless v0.3 aspect default..."
SMOKE_REPO="$RUN_DIR/smoke-repo"
SMOKE_DB="$RUN_DIR/smoke.sqlite"
mkdir -p "$SMOKE_REPO"
cat >"$SMOKE_REPO/lib.rs" <<'EOF'
pub fn alpha(x: i32) -> i32 {
    beta(x) + 1
}

pub fn beta(y: i32) -> i32 {
    y * 2
}
EOF

# Default --orth (unset LEYLINE_MARAIN_FORMAT) -> Marain-1 (@1.0) and orth-check passes.
OUT_DEFAULT="$(env -u LEYLINE_MARAIN_FORMAT "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" --task-id contract-v1 --orth find alpha)"
if [[ "$OUT_DEFAULT" != "@1.0 "* ]]; then
  log "error: expected @1.0 default --orth output, got: $OUT_DEFAULT"
  exit 1
fi
printf '%s\n' "$OUT_DEFAULT" | "$LEYLINE_BIN" orth-check - >/dev/null

# LEYLINE_MARAIN_FORMAT=marain-v03 -> v0.3 (@ok/0.3) and orth-check passes.
OUT_V03="$(LEYLINE_MARAIN_FORMAT=marain-v03 "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" --task-id contract-v03 --orth find alpha)"
if [[ "$OUT_V03" != "@ok/0.3 "* ]]; then
  log "error: expected @ok/0.3 with LEYLINE_MARAIN_FORMAT=marain-v03, got: $OUT_V03"
  exit 1
fi
printf '%s\n' "$OUT_V03" | "$LEYLINE_BIN" orth-check - >/dev/null

# Invalid LEYLINE_MARAIN_FORMAT must fail closed where a Marain default is needed.
if LEYLINE_MARAIN_FORMAT=marain-invalid "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" --task-id contract-bad --orth find alpha >/dev/null 2>&1; then
  log "error: invalid LEYLINE_MARAIN_FORMAT did not fail closed"
  exit 1
fi

# Non-orth aspect default -> headerless v0.3 compact line (@aspect sig=[...], <= 150 B), invariant to LEYLINE_MARAIN_FORMAT.
ASPECT_DEFAULT="$(env -u LEYLINE_MARAIN_FORMAT "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" aspect lib.rs)"
ASPECT_V1_ENV="$(LEYLINE_MARAIN_FORMAT=marain-1 "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" aspect lib.rs)"
ASPECT_V03_ENV="$(LEYLINE_MARAIN_FORMAT=marain-v03 "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" aspect lib.rs)"
if [[ "$ASPECT_DEFAULT" != "@aspect sig=["* ]]; then
  log "error: expected v0.3 compact @aspect line, got: $ASPECT_DEFAULT"
  exit 1
fi
if [[ "${#ASPECT_DEFAULT}" -gt 150 ]]; then
  log "error: compact @aspect line exceeds 150 bytes (${#ASPECT_DEFAULT} B): $ASPECT_DEFAULT"
  exit 1
fi
if [[ "$ASPECT_DEFAULT" != "$ASPECT_V1_ENV" || "$ASPECT_DEFAULT" != "$ASPECT_V03_ENV" ]]; then
  log "error: non-orth aspect default varied under LEYLINE_MARAIN_FORMAT"
  exit 1
fi

# --orth aspect follows default Marain format (@1.0 or LEYLINE_MARAIN_FORMAT=marain-v03) and passes orth-check.
ASPECT_ORTH_V1="$(env -u LEYLINE_MARAIN_FORMAT "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" --task-id contract-av1 --orth aspect lib.rs)"
if [[ "$ASPECT_ORTH_V1" != "@1.0 "* ]]; then
  log "error: expected @1.0 from --orth aspect, got: $ASPECT_ORTH_V1"
  exit 1
fi
printf '%s\n' "$ASPECT_ORTH_V1" | "$LEYLINE_BIN" orth-check - >/dev/null

ASPECT_ORTH_V03="$(LEYLINE_MARAIN_FORMAT=marain-v03 "$LEYLINE_BIN" --root "$SMOKE_REPO" --db "$SMOKE_DB" --task-id contract-av03 --orth aspect lib.rs)"
if [[ "$ASPECT_ORTH_V03" != "@ok/0.3 "* ]]; then
  log "error: expected @ok/0.3 from LEYLINE_MARAIN_FORMAT=marain-v03 --orth aspect, got: $ASPECT_ORTH_V03"
  exit 1
fi
printf '%s\n' "$ASPECT_ORTH_V03" | "$LEYLINE_BIN" orth-check - >/dev/null

# 10. Resolve scry + summonr parity targets and run scripts/parity.py against the freshly built binary.
ORG_BASE_URL="$(python3 -I -B - "$MARAIN_URL" <<'PY'
import sys
url = sys.argv[1].rstrip("/")
if url.endswith(".git"):
    url = url[:-4]
base = url.rsplit("/", 1)[0]
print(base)
PY
)"

resolve_parity_repo() {
  local name="$1"
  local explicit="$2"
  if [[ -n "$explicit" ]]; then
    if [[ ! -d "$explicit" ]]; then
      log "error: parity target $name does not exist: $explicit"
      exit 1
    fi
    python3 -I -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$explicit"
    return
  fi
  if [[ -d "$REPO_ROOT/../$name" && -f "$REPO_ROOT/../$name/Cargo.toml" ]]; then
    python3 -I -B -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$REPO_ROOT/../$name"
    return
  fi
  local dest="$RUN_DIR/parity-$name"
  local url="${ORG_BASE_URL}/${name}.git"
  log "cloning $name ($url) shallowly for parity check..."
  git_net clone -q --depth 1 --single-branch "$url" "$dest" >&2
  printf '%s' "$dest"
}

SCRY_TARGET="$(resolve_parity_repo scry "$SCRY_DIR")"
SUMMONR_TARGET="$(resolve_parity_repo summonr "$SUMMONR_DIR")"

log "running scry + summonr parity check..."
PARITY_OUT="$RUN_DIR/tmp/parity-out.log"
if ! python3 -I -B "$LEYLINE_STAGE/scripts/parity.py" --bin "$LEYLINE_BIN" "$SCRY_TARGET" "$SUMMONR_TARGET" >"$PARITY_OUT" 2>&1; then
  cat "$PARITY_OUT" >&2
  log "FAILED: scry + summonr parity check"
  exit 1
fi
cat "$PARITY_OUT" >&2
MATCHED_COUNT="$(grep -c ' matched$' "$PARITY_OUT" || true)"
if [[ "$MATCHED_COUNT" -ne 2 ]]; then
  log "error: expected 2 parity targets to match (scry + summonr), got $MATCHED_COUNT"
  exit 1
fi

CONTRACT_PASSED=1
log "all contract gates passed."
