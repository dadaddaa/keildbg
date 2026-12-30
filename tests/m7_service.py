"""M7 Windows regression. Uses only an isolated executable and ephemeral loopback mocks."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from m6_cli import UvMock

ROOT=Path(__file__).resolve().parents[1]
def wait_until(fn, seconds=2):
    end=time.monotonic()+seconds
    while not fn():
        if time.monotonic()>end:
            raise AssertionError("deadline waiting for "+str(fn))
        time.sleep(.025)

def suite(exe, folder, real_idle):
    env=dict(os.environ,KEILDBG_RS_LOCK_DIR=str(folder/'guard'))
    for name in ('KEILDBG_M7_EXIT_SECS','KEILDBG_M7_DISCONNECT_SECS'):
        env.pop(name,None)
    checks=[]
    def passed(name):
        print('PASS',name,flush=True)
        checks.append(name)
    def cli(*args, rc=0):
        p=subprocess.run([exe,*args],env=env,capture_output=True,timeout=15)
        assert p.returncode==rc and not p.stderr,(args,p.returncode,p.stdout[:500],p.stderr[:150])
        return json.loads(p.stdout)
    def service(op='status'):
        return cli('--json','service',op)
    def stop():
        service('stop')
        wait_until(lambda:not service()['running'])
    def query(m,*args,rc=0,direct=False):
        assert m.host=='127.0.0.1' and m.port not in (0,4823)
        return cli(*(['--direct'] if direct else []),'--json','--port',str(m.port),*args,rc=rc)
    def adapter(m):
        assert m.port!=4823
        return subprocess.Popen([exe,'--json','--port',str(m.port),'service','client'],env=env,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    def ask(proc,*args):
        proc.stdin.write(json.dumps(args).encode()+b'\n')
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())
    def finish(proc):
        proc.stdin.close()
        assert proc.wait(5)==0 and proc.stdout.read()==proc.stderr.read()==b''
    try:
        with UvMock() as a, UvMock({'version_body':b'B'}) as b:
            assert not service()['running']
            assert cli('--json','--version')['version']=='0.4.1'
            assert cli('--json','--help')['service']['exit_seconds']==1800
            for args in [('read','x=1'),('mem','invalid','4'),('run',),('bp','clear','*'),('write','0x20000000','1')]:
                assert not query(a,*args,rc=2)['ok']
            assert not service()['running'] and not a.requests
            passed('no startup on help, invalid input, missing confirmation or service status')
            assert query(a,'status',direct=True)['ok'] and not service()['running']
            wait_until(lambda:not a.open_conns)
            passed('one-shot direct mode')
            assert query(a,'status')['ok']
            first=service()
            assert first['connected'] and first['connections']==1 and first['port']==a.port
            assert first['disconnect_seconds']==30 and first['exit_seconds']==1800
            passed('on-demand hidden worker and redirected stdout EOF')
            assert query(a,'read','v0')['value']==0x11223344
            assert query(a,'regs')['pc']==a.pc
            assert query(a,'mem','0x20000000','8')['data_hex']=='44332211efbeadde'
            with a.lock:
                a.mem[0:4]=b'\x20\x01\x00\x00'
            assert query(a,'mem','0x20000000','4')['data_hex']=='20010000'
            assert service()['reused']==4 and a.conn_count==2
            passed('one shared socket, four commands, changing data not cached')
            big=query(a,'mem','0x20000000','65536')
            assert len(big['data_hex'])==131072 and big['data_hex']==a.mem[:65536].hex()
            passed('large IPC response and chunked memory')
            a.running=True
            assert query(a,'status')['debug']['running']
            n=len(a.mem_reads)
            assert not query(a,'mem','0x20000000','4',rc=1)['ok']
            assert len(a.mem_reads)==n and not service()['connected']
            a.running=False
            passed('manual run detected, no implicit stop or unsafe read')
            assert query(a,'status')['ok']
            assert query(b,'status')['uvsock']['version']=='B'
            wait_until(lambda:not a.open_conns)
            assert service()['port']==b.port and len(b.open_conns)==1
            passed('port switch retires previous socket')
            with b.lock:
                for conn in list(b.open_conns):
                    conn.shutdown(socket.SHUT_RDWR)
                    conn.close()
            wait_until(lambda:not b.open_conns)
            assert query(b,'status')['ok'] and b.conn_count==2
            passed('peer close discarded on next explicit query')
            assert not service('disconnect')['connected'] and service()['running']
            wait_until(lambda:not b.open_conns)
            assert service('start')['pid']==first['pid']
            passed('manual disconnect and idempotent start')
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                replies=list(pool.map(lambda _: query(a,'status'), range(10)))
            assert all(d['ok'] for d in replies) and len(a.open_conns)==1
            assert service()['pid']==first['pid']
            passed('concurrent callers serialized')
            stream=adapter(a)
            assert ask(stream,'status')['ok']
            count=len(a.requests)
            for args in [('run',),('cmd','BL'),('flash','X'),('write','0','1'),('read','v0=2'),('bp','clear','*')]:
                assert not ask(stream,*args)['ok']
            assert len(a.requests)==count
            assert ask(stream,'read','v0')['ok']
            finish(stream)
            passed('JSON lines read-only whitelist and repeated queries')
            prior=len(a.requests)
            a.cfg['drop_cmds']={0x2004}
            assert not query(a,'status',rc=1)['ok']
            assert [q['cmd'] for q in a.requests[prior:]]==[1,0x2004]
            assert not service()['connected']
            del a.cfg['drop_cmds']
            assert query(a,'status')['ok']
            passed('unanswered frame never replayed, next request recovers')
            assert not query(a,'stop','--target','WRONG','--confirm','stop',rc=1)['ok']
            assert not service()['connected']
            assert not a.writes and not b.writes and not a.execs and not b.execs
            assert set(a.cmd_counts).issubset({1,0x2004,0x200a,0x200b,0x1017}),a.cmd_counts
            passed('foreground handoff and target mismatch guard')
            stop()
            wait_until(lambda:not a.open_conns)
            passed('explicit stop')
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                replies=list(pool.map(lambda _:query(a,'status'),range(5)))
            assert service()['connections']==1 and service()['queries']==5
            passed('concurrent cold start single worker')
            stop()
            env.update(KEILDBG_M7_DISCONNECT_SECS='1',KEILDBG_M7_EXIT_SECS='3')
            query(a,'status')
            t=time.monotonic()
            before=len(a.requests)
            time.sleep(.55)
            assert service()['connected']
            wait_until(lambda:not a.open_conns,2)
            assert service()['running'] and not service()['connected'] and len(a.requests)==before
            wait_until(lambda:not service()['running'],3)
            assert len(a.requests)==before
            assert 2.8<time.monotonic()-t<4
            passed('accelerated idle disconnect and exit, status does not extend lifetime')
            env.pop('KEILDBG_M7_DISCONNECT_SECS')
            env.pop('KEILDBG_M7_EXIT_SECS')
            query(a,'status')
            pid=service()['pid']
            if real_idle:
                t=time.monotonic()
                count=len(a.requests)
                wait_until(lambda:not a.open_conns,33)
                elapsed=time.monotonic()-t
                assert 29.5<elapsed<32 and service()['pid']==pid and not service()['connected']
                assert len(a.requests)==count
                passed('real 30-second disconnect, zero background requests')
            else:
                elapsed=None
            query(a,'status')
            assert service()['pid']==pid
            passed('on-demand reconnection after idle exit')
            stop()
        # Simulate a debugger that requires short register names: all three built-in function names fail.
        names=['PC','LR','SP']
        funcs=['__current'+n+'()' for n in names]
        first=[e for pair in zip(funcs,names) for e in pair]
        with UvMock({'calc_status_overrides':dict.fromkeys(funcs,13)}) as m, UvMock() as other:
            failures=m.cfg['calc_status_overrides']
            def expect(expressions,rc=0):
                start=len(m.calcs)
                index=len(m.requests)
                result=query(m,'regs',rc=rc)
                assert m.calcs[start:]==expressions,(m.calcs[start:],expressions)
                if not rc:
                    assert result['ok'] and result['pc']==m.pc
                    cmds=[r['cmd'] for r in m.requests[index:]]
                    assert cmds==[0x2004]+[0x200a]*len(expressions)+[0x2004],cmds
                return result
            expect(first)
            m.pc+=4
            expect(names)
            assert m.conn_count==1
            passed('cold eight requests, then five; changing PC and both pause checks')
            query(m,'status')
            expect(names)
            failures.update(PC=9)
            expect(['PC',funcs[0],'R15','LR','SP'])
            expect(['R15','LR','SP'])
            failures['R15']=8
            del failures[funcs[0]]
            expect(['R15',funcs[0],'LR','SP'])
            expect([funcs[0],'LR','SP'])
            passed('independent alias selection, old alias unavailable, ordered relearning')
            failures[funcs[0]]=13
            del failures['R15'],failures['PC']
            expect(first[:2]+names[1:])
            failures['PC']=11
            assert expect(['PC'],rc=1)['status']==11
            assert not service()['connected']
            del failures['PC']
            expect(first)
            passed('device error stops immediately, disconnect discards all names')
            m.running=True
            assert query(m,'status')['debug']['running']
            m.running=False
            expect(first)
            m.debugging=False
            assert not query(m,'status')['debug']['debugging']
            m.debugging=True
            expect(first)
            passed('observed run or debug exit invalidates choices')
            m.cfg['status_sequence']=[(0,bytes([0])),(0,bytes([1]))]
            assert not expect(names,rc=1)['ok'] and not service()['connected']
            expect(first)
            passed('post-read state change rejects sample and invalidates choices')
            service('disconnect')
            expect(first)
            query(other,'regs')
            assert other.calcs==funcs
            expect(first)
            passed('explicit disconnect and port switch isolate register choices')
            stream=adapter(m)
            try:
                start=len(m.calcs)
                for _ in range(2):
                    m.pc+=4
                    assert ask(stream,'regs')['pc']==m.pc
                assert m.calcs[start:]==names*2
            finally:
                finish(stream)
            passed('streaming client shares names but never values')
            start=len(m.calcs)
            assert query(m,'regs',direct=True)['pc']==m.pc
            assert m.calcs[start:]==first
            expect(first)
            assert not m.writes and not m.bad_frames
            passed('direct mode uses fresh candidates and releases background connection')
            stop()
        return {'passed':checks,'default_disconnect_s':elapsed,'sha256':hashlib.sha256(exe.read_bytes()).hexdigest()}
    finally:
        stop()

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--exe',type=Path,default=ROOT/'dist/keildbg-rs.exe')
    ap.add_argument('--report',type=Path,default=ROOT/'evidence/m7.json')
    ap.add_argument('--real-idle',action='store_true')
    args=ap.parse_args()
    assert args.exe.name=='keildbg-rs.exe' and os.name=='nt'
    with tempfile.TemporaryDirectory(prefix='m7-isolated-') as d:
        tmp=Path(d)
        isolated=tmp/'keildbg-rs.exe'
        shutil.copyfile(args.exe,isolated)
        report=suite(isolated,tmp,args.real_idle)
        args.report.parent.mkdir(exist_ok=True,parents=True)
        args.report.write_text(json.dumps(report,indent=2),encoding='utf-8')
