#!/usr/bin/env python3
"""Sync and verify the vendored shared checker-fixtures corpus.

Refreshes tests/fixtures/checker-fixtures/ from a pinned commit of
summonr-team-ops using either a local checkout (`git -C <checkout> archive`)
or GitHub (`gh api`), verifies git blob IDs for every file in the tree, and
runs the corpus's own `validate.py` (TOML schema, no `clear`, patch index
blob IDs, and `git apply --check`).

Runs with `python3 -I` (stdlib only). Never writes staging data under `/tmp`.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VENDOR_DIR = REPO_ROOT / "tests" / "fixtures" / "checker-fixtures"
PIN_PATH = VENDOR_DIR / "PIN"
STAGE_DIR = Path.home() / ".cache" / "agent-targets" / "leyline-checker-fixtures-stage"

DEFAULT_REPO = "cold-iced-tea/summonr-team-ops"
DEFAULT_PATH = "contracts/checker-fixtures"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def git_blob_sha(data: bytes) -> str:
    h = hashlib.sha1()
    h.update(f"blob {len(data)}\0".encode("ascii"))
    h.update(data)
    return h.hexdigest()


def read_pin(pin_path: Path) -> dict[str, str]:
    if not pin_path.is_file():
        raise SystemExit(f"ERROR: PIN file not found: {pin_path}")
    out: dict[str, str] = {}
    for line in pin_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise SystemExit(f"ERROR: malformed PIN line: {line!r}")
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    for req in ("repo", "path", "commit"):
        if req not in out or not out[req]:
            raise SystemExit(f"ERROR: PIN missing required key {req!r}")
    if not SHA_RE.match(out["commit"]):
        raise SystemExit(f"ERROR: PIN commit must be a 40-hex SHA, got {out['commit']!r}")
    return out


def write_pin(pin_path: Path, repo: str, corpus_path: str, commit: str, tree_sha: str) -> None:
    content = (
        f"repo={repo}\n"
        f"path={corpus_path}\n"
        f"commit={commit}\n"
        f"tree={tree_sha}\n"
    )
    pin_path.write_text(content, encoding="utf-8")


def safe_extract_tar(tf: tarfile.TarFile, dest: Path, strip_prefix: str) -> None:
    prefix = strip_prefix.rstrip("/") + "/"
    for member in tf.getmembers():
        if not member.name.startswith(prefix):
            continue
        rel = member.name[len(prefix):]
        if not rel or rel.endswith("/") or member.isdir():
            continue
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            raise SystemExit(f"ERROR: unsafe tar member path: {member.name!r}")
        if member.issym() or member.islnk() or not member.isfile():
            raise SystemExit(f"ERROR: unsupported non-regular tar member: {member.name!r}")
        target = dest / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        src = tf.extractfile(member)
        if src is None:
            raise SystemExit(f"ERROR: failed to read tar member: {member.name!r}")
        with src:
            target.write_bytes(src.read())


def fetch_from_checkout(
    checkout: Path, commit: str, corpus_path: str, dest: Path
) -> tuple[str, dict[str, str]]:
    resolved = subprocess.check_output(
        ["git", "-C", str(checkout), "rev-parse", "--verify", f"{commit}^{{commit}}"],
        text=True,
    ).strip()
    if resolved != commit:
        raise SystemExit(f"ERROR: commit {commit} resolved to {resolved}")

    tree_sha = subprocess.check_output(
        ["git", "-C", str(checkout), "rev-parse", f"{commit}:{corpus_path}"],
        text=True,
    ).strip()

    ls_out = subprocess.check_output(
        ["git", "-C", str(checkout), "ls-tree", "-r", commit, corpus_path],
        text=True,
    )
    expected_blobs: dict[str, str] = {}
    prefix = corpus_path.rstrip("/") + "/"
    for line in ls_out.splitlines():
        meta, path = line.split("\t", 1)
        _mode, kind, sha = meta.split(" ", 2)
        if kind != "blob":
            continue
        if not path.startswith(prefix):
            continue
        expected_blobs[path[len(prefix):]] = sha

    archive_bytes = subprocess.check_output(
        ["git", "-C", str(checkout), "archive", "--format=tar", commit, corpus_path]
    )
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tf:
        safe_extract_tar(tf, dest, corpus_path)

    return tree_sha, expected_blobs


def fetch_from_gh(
    repo: str, commit: str, corpus_path: str, dest: Path
) -> tuple[str, dict[str, str]]:
    tree_json = json.loads(
        subprocess.check_output(
            ["gh", "api", f"repos/{repo}/git/trees/{commit}?recursive=1"],
            text=True,
        )
    )
    if tree_json.get("truncated"):
        raise SystemExit("ERROR: GitHub git tree response was truncated; use --checkout")

    prefix = corpus_path.rstrip("/") + "/"
    tree_sha = ""
    expected_blobs: dict[str, str] = {}
    for entry in tree_json.get("tree", []):
        epath = entry.get("path", "")
        etype = entry.get("type")
        if epath == corpus_path.rstrip("/") and etype == "tree":
            tree_sha = entry["sha"]
        elif epath.startswith(prefix) and etype == "blob":
            expected_blobs[epath[len(prefix):]] = entry["sha"]
    if not expected_blobs or not SHA_RE.match(tree_sha):
        raise SystemExit(f"ERROR: could not find tree {corpus_path!r} at {repo}@{commit}")

    tar_bytes = subprocess.check_output(
        ["gh", "api", f"repos/{repo}/tarball/{commit}"]
    )
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        top_dirs = {m.name.split("/", 1)[0] for m in tf.getmembers() if m.name}
        if len(top_dirs) != 1:
            raise SystemExit(f"ERROR: unexpected tarball root entries: {sorted(top_dirs)}")
        top = next(iter(top_dirs))
        safe_extract_tar(tf, dest, f"{top}/{corpus_path}")

    return tree_sha, expected_blobs


def verify_blobs(directory: Path, expected_blobs: dict[str, str]) -> None:
    actual_files = {
        p.relative_to(directory).as_posix(): p
        for p in sorted(directory.rglob("*"))
        if p.is_file() and p.name != "PIN"
    }
    if set(actual_files) != set(expected_blobs):
        missing = sorted(set(expected_blobs) - set(actual_files))
        extra = sorted(set(actual_files) - set(expected_blobs))
        raise SystemExit(
            f"ERROR: file set mismatch (missing={missing[:5]}, extra={extra[:5]})"
        )
    for rel, want_sha in sorted(expected_blobs.items()):
        got_sha = git_blob_sha(actual_files[rel].read_bytes())
        if got_sha != want_sha:
            raise SystemExit(
                f"ERROR: blob id mismatch for {rel}: expected {want_sha}, got {got_sha}"
            )


def run_validator(directory: Path) -> None:
    validator = directory / "validate.py"
    if not validator.is_file():
        raise SystemExit(f"ERROR: validator missing: {validator}")
    # If `directory` sits inside this repo's Cargo workspace, copy to STAGE_DIR outside the
    # workspace so `cargo metadata --locked --offline` inside fixture roots does not collide with
    # leyline's own root Cargo.toml.
    if REPO_ROOT in directory.resolve().parents:
        val_dir = STAGE_DIR.with_name("leyline-checker-fixtures-check")
        if val_dir.exists():
            shutil.rmtree(val_dir)
        try:
            shutil.copytree(directory, val_dir)
            subprocess.run([sys.executable, "-I", str(val_dir / "validate.py")], check=True)
        finally:
            shutil.rmtree(val_dir, ignore_errors=True)
    else:
        subprocess.run([sys.executable, "-I", str(validator)], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync and verify vendored checker-fixtures from a pinned summonr-team-ops commit."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--checkout",
        type=Path,
        help="Path to a local summonr-team-ops git checkout (uses `git archive`).",
    )
    source.add_argument(
        "--gh",
        action="store_true",
        help="Fetch pinned commit from GitHub via `gh api`.",
    )
    parser.add_argument(
        "--commit",
        help="40-hex commit SHA to sync (defaults to commit recorded in PIN).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help=f"GitHub owner/repo (defaults to PIN or {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--path",
        default=None,
        help=f"Corpus path inside source repo (defaults to PIN or {DEFAULT_PATH}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify the vendored corpus without modifying files.",
    )
    args = parser.parse_args()

    if args.check:
        pin = read_pin(PIN_PATH)
        if args.checkout is not None:
            checkout = args.checkout.resolve()
            ls_out = subprocess.check_output(
                ["git", "-C", str(checkout), "ls-tree", "-r", pin["commit"], pin["path"]],
                text=True,
            )
            prefix = pin["path"].rstrip("/") + "/"
            expected_blobs: dict[str, str] = {}
            for line in ls_out.splitlines():
                meta, path = line.split("\t", 1)
                _mode, kind, sha = meta.split(" ", 2)
                if kind == "blob" and path.startswith(prefix):
                    expected_blobs[path[len(prefix):]] = sha
            verify_blobs(VENDOR_DIR, expected_blobs)
            print(f"OK: verified {len(expected_blobs)} blob IDs against {pin['commit'][:12]}.")
        run_validator(VENDOR_DIR)
        return 0

    if args.checkout is None and not args.gh:
        parser.error("specify --checkout <dir>, --gh, or --check")

    pin = read_pin(PIN_PATH) if PIN_PATH.is_file() else {}
    repo = args.repo or pin.get("repo") or DEFAULT_REPO
    corpus_path = args.path or pin.get("path") or DEFAULT_PATH
    commit = args.commit or pin.get("commit")
    if not commit or not SHA_RE.match(commit):
        raise SystemExit(f"ERROR: expected a 40-hex commit SHA, got {commit!r}")

    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True)
    try:
        if args.checkout is not None:
            tree_sha, expected_blobs = fetch_from_checkout(
                args.checkout.resolve(), commit, corpus_path, STAGE_DIR
            )
        else:
            tree_sha, expected_blobs = fetch_from_gh(repo, commit, corpus_path, STAGE_DIR)

        verify_blobs(STAGE_DIR, expected_blobs)
        write_pin(STAGE_DIR / "PIN", repo, corpus_path, commit, tree_sha)
        run_validator(STAGE_DIR)

        if VENDOR_DIR.exists():
            shutil.rmtree(VENDOR_DIR)
        VENDOR_DIR.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(STAGE_DIR), str(VENDOR_DIR))
        print(
            f"Synced {len(expected_blobs)} files from {repo}@{commit[:12]} "
            f"(tree {tree_sha[:12]}) into {VENDOR_DIR.relative_to(REPO_ROOT)}."
        )
    finally:
        if STAGE_DIR.exists():
            shutil.rmtree(STAGE_DIR, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
