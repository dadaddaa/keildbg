"""Compare CLI and streaming latency with the same loopback mock. Does not open Keil."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time
import hashlib
from m6_cli import UvMock
from m7_service import ROOT

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--baseline',type=Path,required=True,help='Path to the baseline keildbg-rs.exe')
    ap.add_argument('--exe',type=Path,default=ROOT/'dist/keildbg-rs.exe')
    ap.add_argument('--report',type=Path,default=ROOT/'evidence/m7-perf.json')
    args=ap.parse_args()
    result={'metric':'wall_ms','samples':40,'query':'status','mock':True}
    with tempfile.TemporaryDirectory(prefix='kd-perf-') as d, UvMock() as m:
        assert m.host=='127.0.0.1' and m.port!=4823
        base,new=[Path(d)/f for f in ['base.exe','m7.exe']]
        for f,src in [(base,args.baseline),(new,args.exe)]:
            assert src.name=='keildbg-rs.exe'
            shutil.copyfile(src,f)
            result[f.name]=hashlib.sha256(f.read_bytes()).hexdigest()
        env=dict(os.environ,KEILDBG_RS_LOCK_DIR=str(Path(d)/'locks'))
        def cli(exe,*args):
            p=subprocess.run([exe,*args],capture_output=True,env=env,timeout=8,check=True)
            return json.loads(p.stdout)
        flags=['--json','--host','127.0.0.1','--port',str(m.port)]
        def measure(label,fn):
            ms=[]
            for i in range(result['samples']+1):
                t=time.perf_counter_ns()
                value=fn()
                elapsed=(time.perf_counter_ns()-t)/1e6
                assert value['ok'] and value['debug']['debugging'] and not value['debug']['running']
                if i:ms.append(elapsed)
            result[label]={'median_ms':round(statistics.median(ms),3),'mean_ms':round(statistics.mean(ms),3),
                           'p95_ms':round(sorted(ms)[37],3),'raw_ms':ms}
            print(label,result[label]['median_ms'],result[label]['p95_ms'],flush=True)
        try:
            cold=time.perf_counter_ns()
            assert cli(new,*flags,'status')['ok']
            result['cold_ms']=(time.perf_counter_ns()-cold)/1e6
            measure('M7_cli',lambda:cli(new,*flags,'status'))
            with subprocess.Popen([new,*flags,'service','client'],env=env,stdin=-1,stdout=-1) as p:
                def stream():
                    p.stdin.write(b'["status"]\n')
                    p.stdin.flush()
                    return json.loads(p.stdout.readline())
                measure('M7_stream',stream)
                p.stdin.close()
                assert p.wait(6)==0
            st=cli(new,'--json','service','status')
            assert st['connections']==1 and st['queries']==83 and st['reused']==82
            result['reuse']=st
            cli(new,'--json','service','stop')
            measure('baseline_cli',lambda:cli(base,*flags,'status'))
            measure('M7_direct',lambda:cli(new,'--direct',*flags,'status'))
            assert m.conn_count==83 and m.cmd_counts=={1:165,0x2004:165}
            result['active_ops']=0
            args.report.parent.mkdir(parents=True,exist_ok=True)
            args.report.write_text(json.dumps(result,indent=2),encoding='utf8')
        finally:
            cli(new,'--json','service','stop')
if __name__=='__main__':
    main()
