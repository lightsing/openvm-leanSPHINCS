#!/usr/bin/env python3
"""Add proof-only repetitions to a completed frozen auth run; reuse its meter samples."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from auth_bench import ROOT, CONFIG, TARGET, SCHEMES, ANSI, sha, write, source_hashes, summary
from summarize import spans


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--batches',type=int,nargs='+',choices=[32,128],required=True)
    parser.add_argument('--discard-proofs',action='store_true')
    args=parser.parse_args()
    base=args.base.resolve();out=args.out.resolve()
    completed=json.loads((base/'completed.json').read_text())
    assert completed['frozen_sources_unchanged']
    metadata=json.loads((base/'metadata.json').read_text())
    frozen=metadata['source_sha256']
    assert source_hashes()==frozen,'compiled sources changed; do not mix experiments'
    for name,digest in metadata['harness_sha256'].items():
        assert sha(ROOT/'scripts'/name)==digest,f'base harness changed: {name}'
    exe=TARGET/'openvm/release/auth-guest.vmexe'
    keys=ROOT/'target/auth-keys'/sha(CONFIG)[:16]
    assert sha(exe)==metadata['vmexe_sha256']
    assert sha(CONFIG)==metadata['config_sha256']
    assert sha(keys/'openvm/app.vk')==metadata['app_vk_sha256']
    assert sha(Path(shutil.which('cargo-openvm')).resolve())==metadata['cli_binary_sha256']
    base_records=json.loads((base/'measurements.json').read_text())['records']
    for batch in args.batches:
        assert not any(r.get('phase')=='prove' and r.get('batch')==batch for r in base_records),'proof batch already run'
        for scheme in SCHEMES:
            meters=[r for r in base_records if r.get('phase')=='meter' and r.get('batch')==batch and r.get('scheme')==scheme and r.get('sample_kind')=='measured']
            assert len(meters)==metadata['repeats'] and all(r['public_output_matches_host'] for r in meters)
    out.mkdir(parents=True,exist_ok=False)
    env=dict(os.environ,OPENVM_RUST_TOOLCHAIN='nightly-2026-03-17',RUST_LOG='info',RAYON_NUM_THREADS=str(metadata['rayon_threads']),NO_COLOR='1',CARGO_TERM_COLOR='never')
    env.pop('OPENVM_BUILD_LOCKED',None)
    records=[]
    def save():
        write(out/'measurements.json',{'schema':1,'records':records})
        # Base measurements are referenced/aggregated, never rewritten or rerun.
        result=summary(base_records+records)
        result['meter_and_smaller_proof_source']=os.path.relpath(base,out)
        write(out/'summary.json',result)
    def run(name,command,**fields):
        print(f'[{datetime.now().isoformat(timespec="seconds")}] {name}',flush=True)
        command=list(map(str,command));log=out/(name+'.log')
        timed=['/usr/bin/time','-l',*command] if sys.platform=='darwin' else ['/usr/bin/time','-v',*command]
        start=time.perf_counter()
        with log.open('w') as stream:
            stream.write('$ '+' '.join(command)+'\n');stream.flush()
            process=subprocess.run(timed,cwd=ROOT,env=env,stdout=stream,stderr=subprocess.STDOUT)
        elapsed=time.perf_counter()-start
        text=ANSI.sub('',log.read_text(errors='replace'))
        rss=re.search(r'(\d+)\s+maximum resident set size',text) if sys.platform=='darwin' else re.search(r'Maximum resident set size \(kbytes\):\s*(\d+)',text)
        row={'step':name,**fields,'command':command,'returncode':process.returncode,'log':log.name,'cli_wall_seconds':elapsed,
             'peak_rss_bytes':int(rss[1])*(1 if sys.platform=='darwin' else 1024) if rss else None,
             'rss_source':'/usr/bin/time per-command maximum; macOS bytes / Linux KiB converted to bytes','internal_spans':spans(text)}
        for span in row['internal_spans']:
            if span['span']=='app_prove':row['internal_app_prove_seconds']=span['seconds']
        records.append(row);save()
        if process.returncode:raise RuntimeError(f'failed: {log}\n{text[-3000:]}')
        return text,row
    write(out/'metadata.json',{
        'schema':1,'started_utc':datetime.now(timezone.utc).isoformat(),'base':os.path.relpath(base,out),
        'base_metadata_sha256':sha(base/'metadata.json'),'source_sha256':frozen,
        'extension_harness_sha256':sha(Path(__file__)),
        'imported_harness_sha256':{name:sha(ROOT/'scripts'/name) for name in ('auth_bench.py','audit_elf.py','summarize.py')},
        'vmexe_sha256':sha(exe),'config_sha256':sha(CONFIG),'app_vk_sha256':sha(keys/'openvm/app.vk'),
        'cli_binary_sha256':metadata['cli_binary_sha256'],'rayon_threads':metadata['rayon_threads'],
        'repeats':metadata['repeats'],'warmups':metadata['warmups'],'proof_batches':args.batches,
        'segment_max_cells':metadata['segment_max_cells'],'segment_max_height_bits':metadata['segment_max_height_bits'],
        'note':'Proof-only extension; same compiled source/exe/config/key/corpus/CLI. Reuses already completed base pure/meter measurements. Every generated proof verified.'})
    common=['--exe',exe,'--config',CONFIG,'--target-dir',keys]
    for batch in args.batches:
        for iteration in range(-metadata['warmups'],metadata['repeats']):
            kind='warmup' if iteration<0 else 'measured'
            for scheme in (SCHEMES if iteration%2==0 else list(reversed(SCHEMES))):
                input_path=base/f'input-{scheme}-b{batch}-valid.json'
                expected=[r['input_sha256'] for r in base_records if r.get('phase')=='meter' and r.get('scheme')==scheme and r.get('batch')==batch]
                assert expected and all(sha(input_path)==h for h in expected)
                name=f'{kind}-b{batch}-r{iteration}-{scheme}'
                proof=out/(name+'.app.proof')
                fields={'batch':batch,'scheme':scheme,'repeat':iteration,'sample_kind':kind,'input_sha256':sha(input_path)}
                text,row=run(name+'-prove',['cargo','openvm','prove','app',*common,'--input',input_path,'--app-pk',keys/'openvm/app.pk','--proof',proof,
                                           '--segment-max-cells',metadata['segment_max_cells']],phase='prove',**fields)
                row['segments']=len(re.findall(r'\bprove_segment\s+\[',text))
                _,verified=run(name+'-verify',['cargo','openvm','verify','app','--app-vk',keys/'openvm/app.vk','--proof',proof],phase='verify',**fields)
                size=proof.stat().st_size;digest=sha(proof)
                for record in (row,verified):record.update(proof_bytes=size,proof_sha256=digest)
                row['verified']=True;save()
                if args.discard_proofs:proof.unlink();row['proof_discarded_after_verification']=True;save()
                assert source_hashes()==frozen,'compiled source changed during extension'
    write(out/'completed.json',{'completed_utc':datetime.now(timezone.utc).isoformat(),'frozen_sources_unchanged':source_hashes()==frozen})
    print(f'Results: {out}',flush=True)


if __name__=='__main__':main()
