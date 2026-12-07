#!/usr/bin/env python3
"""Six-thread native host groups and sequential guest runs: 1 warmup + 5 samples, N=1/8/32/128."""
import json,os,subprocess,time
from freeze import BASE,ROOT,HOST,EXE,CONFIG,FROZEN,check,sha
from guest_smoke import parse

def main():
    check()
    out=BASE/'results/repeated';out.mkdir(exist_ok=False)
    env=dict(os.environ,RAYON_NUM_THREADS='6',RUST_LOG='info',NO_COLOR='1',CARGO_TERM_COLOR='never')
    env.pop('RUSTFLAGS',None)
    records=[]
    def run(name,args,**fields):
        log=out/(name+'.log');start=time.perf_counter()
        with log.open('xb') as f:
            f.write(('$ '+' '.join(map(str,args))+'\n').encode());f.flush()
            code=subprocess.run(['/usr/bin/time','-l',*map(str,args)],cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT).returncode
        wall=time.perf_counter()-start
        row=dict(name=name,command=list(map(str,args)),returncode=code,cli_wall_s=wall,log=log.name,log_sha256=sha(log),**fields,**parse(log))
        records.append(row)
        (out/'measurements.json').write_text(json.dumps(dict(records=records),indent=2)+'\n')
        assert code==0,log
        return row
    for n in [1,8,32,128]:
        group=out/f'n{n}'
        run(f'host-n{n}',[HOST,'steady',BASE/'fixtures/distinct128.json',str(n),group],phase='host_group',batch=n,rss_scope='Entire host process: setup + 1 warmup + 5 samples; NOT per-sample RSS')
        host=json.loads((group/'host.json').read_text())
        assert len(host['records'])==6 and all(r['native_verified'] and r['adapter_verified'] and r['unique_claims']==n for r in host['records'])
        for index in range(6):
            for mode in (['direct','aggregate'] if index%2==0 else ['aggregate','direct']):
                input_path=group/('direct.json' if mode=='direct' else f'aggregate-{index}.json')
                expected=host['direct_input_sha256'] if mode=='direct' else host['records'][index]['input_sha256']
                assert sha(input_path)==expected
                for phase in ['pure','meter']:
                    row=run(f'n{n}-r{index}-{mode}-{phase}',['cargo','openvm','run','--exe',EXE,'--config',CONFIG,'--target-dir',BASE/'target/openvm-build','--input',input_path,'--mode',phase],phase=phase,batch=n,mode=mode,index=index,warmup=index==0,input_sha256=expected,inner_proof_sha256=host['records'][index]['proof_sha256'] if mode=='aggregate' else None)
                    assert row.get('commitment')==host['commitment'],row
                    if phase=='meter':assert row['trace_cells']>0 and row['instructions']>0
            print(f'n{n} r{index} checked',flush=True)
        check()
    check()
    completed=dict(completed=True,freeze_sha256=sha(FROZEN),measurements_sha256=sha(out/'measurements.json'),host_receipts_sha256={f'n{n}/host.json':sha(out/f'n{n}/host.json') for n in [1,8,32,128]},host_aggregates=24,guest_runs=96,warmups_per_batch=1,measured_per_batch=5,note='Each host aggregate is independently produced and verified; equal proof hashes denote deterministic repeated outputs, not distinct random proofs. Host RSS is per batch process; guest RSS per CLI process.')
    (out/'completed.json').write_text(json.dumps(completed,indent=2)+'\n')
if __name__=='__main__':main()
