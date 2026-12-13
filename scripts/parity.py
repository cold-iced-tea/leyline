"""Compare clean and incremental graphs in disposable copies of indexed sources."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

repo_root = Path(__file__).resolve().parents[1]


def resolve_bin(explicit_bin: Path | None = None) -> Path:
    if explicit_bin is not None:
        return explicit_bin.resolve()
    target_dir_env = os.environ.get('CARGO_TARGET_DIR', '').strip()
    if target_dir_env:
        target_dir = Path(target_dir_env)
        if not target_dir.is_absolute():
            target_dir = repo_root / target_dir
    else:
        target_dir = repo_root / 'target'
    return target_dir / 'debug/leyline'


def check(project: Path, bin_path: Path):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        root = work / 'repo'

        def index(db, src=root, expected_quarantined=None):
            result = json.loads(subprocess.check_output(
                [bin_path, '--root', src, '--db', work / db, 'index']))
            if expected_quarantined is not None:
                assert result['_meta']['quarantined_symbols'] == expected_quarantined, result
            return result

        original = index('original', project)
        expected_quarantined = original['_meta']['quarantined_symbols']
        quarantined_set = set(expected_quarantined)
        with sqlite3.connect(work / 'original') as conn:
            assert conn.execute('pragma journal_mode').fetchone() == ('wal',)
            for path, in conn.execute('select file_path from files'):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(project / path, root / path)
        baseline = index('live', expected_quarantined=expected_quarantined)
        for key in ('files', 'nodes', 'edges'):
            assert baseline[key] == original[key]
        assert index('live', expected_quarantined=expected_quarantined)['_meta']['indexed_files_updated'] == 0
        rust = next(
            p for p in sorted(root.rglob('*.rs'))
            if p.relative_to(root).as_posix() not in quarantined_set
        )
        with rust.open('a') as out:
            out.write('\n#[test] fn leyline_probe_test(){leyline_probe();}\n')
        helper = root / 'probe.rs'
        helper.write_text('pub fn leyline_probe() {}')
        assert index('live', expected_quarantined=expected_quarantined)['_meta']['indexed_files_updated'] == 2
        helper.unlink()
        index('live', expected_quarantined=expected_quarantined)
        helper.write_text('pub fn leyline_probe() { let foo = 3; }')
        live = index('live', expected_quarantined=expected_quarantined)
        clean = index('clean', expected_quarantined=expected_quarantined)
        with sqlite3.connect(work / 'live') as db:
            db.execute('attach database ? as fresh', (str(work / 'clean'),))
            assert db.execute("select count(*) from edges where dst_id='probe.rs:leyline_probe' and kind='TESTS'").fetchone()[0] == 1
            for table, cols in [('nodes', '*'), ('identifier_scope_register', '*'),
                                ('edges', 'src_id,dst_id,kind,src_file,confidence,metadata_json')]:
                def rows(schema):
                    return sorted(db.execute(f'select {cols} from {schema}.{table}'))
                assert rows('main') == rows('fresh'), table
            assert db.execute('pragma foreign_key_check').fetchall() == []
            db.execute("insert into nodes_fts(nodes_fts,rank) values('integrity-check',1)")
        print(project.name, 'baseline', original, 'edited', live['nodes'], live['edges'], 'matched', flush=True)


def main():
    parser = argparse.ArgumentParser(
        description='Compare clean and incremental graphs in disposable copies of indexed sources.'
    )
    parser.add_argument(
        '--bin',
        dest='bin_path',
        type=Path,
        default=None,
        help='Optional explicit path to leyline binary (otherwise respects CARGO_TARGET_DIR).',
    )
    parser.add_argument('projects', nargs='*', type=Path)
    args = parser.parse_args()
    bin_path = resolve_bin(args.bin_path)
    for project in args.projects:
        check(project.resolve(), bin_path)


if __name__ == '__main__':
    main()
