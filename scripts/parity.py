"""Compare clean and incremental graphs in disposable copies of indexed sources."""
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

bin_path = Path(__file__).resolve().parents[1] / 'target/debug/leyline'


def check(project):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        root = work / 'repo'

        def index(db, src=root):
            result = json.loads(subprocess.check_output(
                [bin_path, '--root', src, '--db', work / db, 'index']))
            assert not result['_meta']['quarantined_symbols'], result
            return result

        original = index('original', project)
        with sqlite3.connect(work / 'original') as conn:
            assert conn.execute('pragma journal_mode').fetchone() == ('wal',)
            for path, in conn.execute('select file_path from files'):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(project / path, root / path)
        baseline = index('live')
        for key in ('files', 'nodes', 'edges'):
            assert baseline[key] == original[key]
        assert index('live')['_meta']['indexed_files_updated'] == 0
        rust = next(root.rglob('*.rs'))
        with rust.open('a') as out:
            out.write('\n#[test] fn leyline_probe_test(){leyline_probe();}\n')
        helper = root / 'probe.rs'
        helper.write_text('pub fn leyline_probe() {}')
        assert index('live')['_meta']['indexed_files_updated'] == 2
        helper.unlink()
        index('live')
        helper.write_text('pub fn leyline_probe() { let foo = 3; }')
        live = index('live')
        clean = index('clean')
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


for arg in sys.argv[1:]:
    check(Path(arg).resolve())
