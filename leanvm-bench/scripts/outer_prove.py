#!/usr/bin/env python3
"""Explicit opt-in: one N128 outer proof per selected mode, sequentially verified. No recursive setup."""
import argparse,json,os,re,subprocess,time
from pathlib import Path
from freeze import BASE,ROOT,EXE,CONFIG,KEYS,FROZEN,check,sha
from guest_smoke import ANSI,parse

def spans(text):
    return [{'span':m[1],'seconds':float(m[2])*{'ns':1e-9,'µs':1e-6,'us':1e-6,'ms':1e-3,'s':1}[m[3]]} for m in re.finditer(r'\b(app_prove|verify_app_proof|verify_segments|verify|execute_metered)\s+\[\s*([\d.]+)(ns|µs|us|ms|s)\b',ANSI.sub('',text))]
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',type=Path,default=BASE/'results/outer128')
    p.add_argument('--modes',nargs='+',choices=['direct','aggregate'],default=['direct','aggregate'])
    p.add_argument('--discard-proofs',action='store_true')
    args=p.parse_args();assert len(set(args.modes))==len(args.modes)
    check()
    base=BASE/'results/repeated';done=json.loads((base/'completed.json').read_text())
    assert done['completed'] and done['freeze_sha256']==sha(FROZEN)
    assert done['measurements_sha256']==sha(base/'measurements.json')
    assert done['host_receipts_sha256']['n128/host.json']==sha(base/'n128/host.json')
    host=json.loads((base/'n128/host.json').read_text())
    measured=json.loads((base/'measurements.json').read_text())['records']
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
    env=dict(os.environ,RAYON_NUM_THREADS='6',RUST_LOG='info',NO_COLOR='1',CARGO_TERM_COLOR='never')
    env.pop('RUSTFLAGS',None)
    inputs={m:base/'n128'/('direct.json' if m=='direct' else 'aggregate-1.json') for m in args.modes}
    for mode,path in inputs.items():
        expected=host['direct_input_sha256'] if mode=='direct' else host['records'][1]['input_sha256']
        assert sha(path)==expected
        runs=[r for r in measured if r.get('batch')==128 and r.get('mode')==mode and r.get('index')==1 and r.get('phase')=='meter']
        assert len(runs)==1 and runs[0]['input_sha256']==expected and runs[0]['commitment']==host['commitment']
    metadata=dict(freeze_sha256=sha(FROZEN),base_completed_sha256=sha(base/'completed.json'),exe_sha256=sha(EXE),config_sha256=sha(CONFIG),app_pk_sha256=sha(KEYS/'app.pk'),app_vk_sha256=sha(KEYS/'app.vk'),input_sha256={m:sha(p) for m,p in inputs.items()},batch=128,modes=args.modes,threads=6,segment_max_cells=120000000,segment_max_height_bits=22,expected_commitment=host['commitment'],limitation='CLI verify app validates internal App proof, not expected program/public inputs. Expected execution output was checked separately. No production acceptance claim.')
    (out/'metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
    rows=[]
    def save():(out/'measurements.json').write_text(json.dumps({'records':rows},indent=2)+'\n')
    def run(mode,phase,command):
        log=out/f'{mode}-{phase}.log';print(f'Starting {mode} {phase}',flush=True)
        start=time.perf_counter()
        with log.open('xb') as f:
            f.write(('$ '+' '.join(map(str,command))+'\n').encode());f.flush()
            code=subprocess.run(['/usr/bin/time','-l',*map(str,command)],cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT).returncode
        elapsed=time.perf_counter()-start;text=log.read_text(errors='replace')
        row=dict(mode=mode,phase=phase,command=list(map(str,command)),returncode=code,cli_wall_s=elapsed,log=log.name,log_sha256=sha(log),internal_spans=spans(text),**parse(log))
        if phase=='prove':
            row['segments']=len(re.findall(r'\bprove_segment\s+\[',ANSI.sub('',text)))
            app=[s['seconds'] for s in row['internal_spans'] if s['span']=='app_prove']
            if len(app)==1:row['internal_app_prove_s']=app[0]
        rows.append(row);save();assert code==0,log
        return row
    for mode,path in inputs.items():
        check();assert sha(path)==metadata['input_sha256'][mode]
        proof=out/f'{mode}.app.proof'
        row=run(mode,'prove',['cargo','openvm','prove','app','--exe',EXE,'--config',CONFIG,'--target-dir',BASE/'target/openvm-build','--input',path,'--app-pk',KEYS/'app.pk','--proof',proof,'--segment-max-cells','120000000','--segment-max-height-bits','22'])
        verified=run(mode,'verify',['cargo','openvm','verify','app','--app-vk',KEYS/'app.vk','--proof',proof])
        size=proof.stat().st_size;digest=sha(proof)
        for record in (row,verified):record.update(proof_bytes=size,proof_sha256=digest,verified=True)
        save()
        if args.discard_proofs:proof.unlink();row['discarded_after_successful_verification']=True;save()
        check()
    (out/'completed.json').write_text(json.dumps(dict(completed=True,verified_modes=args.modes,freeze_sha256=sha(FROZEN)),indent=2)+'\n')
if __name__=='__main__':main()
