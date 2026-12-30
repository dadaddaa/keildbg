"""Regress the EXE against capability profiles, not named chip models. No hardware."""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from m6_cli import UvMock

ROOT = Path(__file__).resolve().parents[1]
REGS = (('__currentPC()', 'PC', 'R15'), ('__currentLR()', 'LR', 'R14'),
        ('__currentSP()', 'SP', 'R13'))
KEYS = ('pc', 'lr', 'sp')


def suite(exe, folder):
    env = dict(os.environ, KEILDBG_RS_LOCK_DIR=str(folder / 'locks'))
    results = []

    def call(port, *args, rc=0):
        assert port not in (0, 4823, 4866, 4867)
        p = subprocess.run([exe, '--json', '--port', str(port), *args],
                           capture_output=True, env=env, timeout=12)
        assert p.returncode == rc and not p.stderr, (p.returncode, p.stdout[:400])
        return json.loads(p.stdout)

    def profile(mock, indices, offset):
        chosen = [row[idx] for row, idx in zip(REGS, indices)]
        with mock.lock:
            mock.target = 'profile_' + str(offset)
            mock.cfg['calc_status_overrides'] = {
                expr: (8, 9, 13)[i] for i, row in enumerate(REGS)
                for expr in row if expr not in chosen}
            values = [0x10000 + offset, 0x11110000 + offset, 0x30003000 + offset]
            mock.cfg['calc_value_overrides'] = {
                name: (5, val) for name, val in zip(chosen, values)}
        return chosen, dict(zip(KEYS, values))

    def read(mock, values, wanted=None):
        start = len(mock.requests)
        idx = len(mock.calcs)
        response = call(mock.port, 'regs')
        assert response['registers'] == values and response['ok']
        actual = mock.calcs[idx:]
        if wanted is not None:
            assert actual == wanted, (actual, wanted)
        assert len(set(actual)) == len(actual)
        assert [r['cmd'] for r in mock.requests[start:]] == [0x2004]+[0x200a]*len(actual)+[0x2004]
        return actual

    with UvMock() as mock, UvMock() as other:
        try:
            for j, idxs in enumerate(itertools.product(range(3), repeat=3)):
                call(mock.port, 'service', 'disconnect')
                selected, values = profile(mock, idxs, j)
                cold = [k for row, idx in zip(REGS, idxs) for k in row[:idx+1]]
                read(mock, values, cold)
                selected, values = profile(mock, idxs, j+100)
                read(mock, values, selected)
                results.append(dict(names=selected, cold=len(cold)+2, warm=5))
            # Same socket now rejects every previously successful alias.
            connections = mock.conn_count
            selected, values = profile(mock, (0,1,0), 200)
            read(mock, values, ['R15','__currentPC()','R14','__currentLR()','LR','R13','__currentSP()'])
            read(mock, values, selected)
            assert connections == mock.conn_count
            # A second endpoint accepts all names. It must start with its own defaults.
            read(other, dict(pc=other.pc,lr=0x08000dc4,sp=0x2002ff00), [r[0] for r in REGS])
            selected, values = profile(mock, (2,2,2), 300)
            read(mock, values, [e for row in REGS for e in row])
            with mock.lock:
                mock.cfg['calc_status_overrides'] = {e: 13 for row in REGS for e in row}
            response = call(mock.port, 'regs', rc=1)
            assert not response['ok'] and response['missing'] == ['pc'] and not response.get('registers')
            assert not mock.writes and not other.writes and not mock.bad_frames and not other.bad_frames
            return dict(profiles=results, same_connection_relearned=True, port_isolation=True,
                        unsupported_rejected=True, sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
        finally:
            call(mock.port, 'service', 'stop')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', type=Path, default=ROOT/'dist/keildbg-rs.exe')
    ap.add_argument('--report', type=Path, default=ROOT/'evidence/profiles.json')
    args = ap.parse_args()
    assert __debug__ and args.exe.name == 'keildbg-rs.exe'
    with tempfile.TemporaryDirectory(prefix='register-profiles-') as d:
        target = Path(d)/args.exe.name
        shutil.copyfile(args.exe, target)
        report = suite(target, Path(d))
    args.report.write_text(json.dumps(report, indent=2), 'utf8')
    print('PASS', len(report['profiles']), 'profiles, alias changes, endpoint switch, unsupported target')
