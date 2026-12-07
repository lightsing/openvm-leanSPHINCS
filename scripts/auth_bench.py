#!/usr/bin/env python3
"""Same-executable authentication comparison; sequential, alternated repeated samples."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import struct
import subprocess
import sys
import time

from audit_elf import inspect
from summarize import spans

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'auth-openvm.toml'
TARGET = ROOT / 'target/auth-guest'
SCHEMES = ['ecdsa-recover', 'leansphincs-full-native']
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def source_hashes():
    paths = [ROOT / name for name in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','auth-openvm.toml')]
    for directory in ('crates/auth-core','crates/auth-fixtures','auth-guest','vendor/lean-sphincs','fixtures/auth'):
        paths.extend(p for p in (ROOT / directory).rglob('*') if p.is_file())
    return {str(p.relative_to(ROOT)): sha(p) for p in sorted(paths)}


def capture(command):
    proc = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return {'command':command,'returncode':proc.returncode,'output':proc.stdout.strip()}


def stats(values):
    return {'median':statistics.median(values),'min':min(values),'max':max(values),'samples':len(values)}


def summary(records):
    groups = {}
    for row in records:
        if row.get('sample_kind') != 'measured' or row['returncode']:
            continue
        key = (row['batch'],row['scheme'],row['phase'])
        groups.setdefault(key,[]).append(row)
    rows=[]
    for (batch,scheme,phase), group in sorted(groups.items()):
        metrics={}
        for metric in ('cli_wall_seconds','internal_execute_seconds','internal_meter_seconds','internal_app_prove_seconds',
                       'peak_rss_bytes','instructions','estimated_trace_cells','instructions_per_signature',
                       'estimated_trace_cells_per_signature','proof_bytes','segments'):
            values=[r[metric] for r in group if metric in r and r[metric] is not None]
            if values: metrics[metric]=stats(values)
        rows.append({'batch':batch,'scheme':scheme,'phase':phase,'metrics':metrics})
    ratios=[]
    for batch in sorted({row['batch'] for row in rows}):
        result={'batch':batch,'direction':'leansphincs-full-native / ecdsa-recover'}
        for phase,metric in [('meter','instructions'),('meter','estimated_trace_cells'),('prove','cli_wall_seconds'),('prove','internal_app_prove_seconds')]:
            matching={r['scheme']:r['metrics'][metric]['median'] for r in rows if r['batch']==batch and r['phase']==phase and metric in r['metrics']}
            if len(matching)==2: result[metric+'_ratio']=matching[SCHEMES[1]]/matching[SCHEMES[0]]
        ratios.append(result)
    return {'schema':1,'statistic':'median/min/max of measured repetitions; warmups excluded','rows':rows,'ratios':ratios}


def elf_audit(path):
    result=inspect(path)
    assert result['static_keccak_opcode_sites']
    assert not [s for s in result['keccak_symbols'] if 'backends4soft' in s and 'keccak_p' in s], 'residual software Keccak'
    data=path.read_bytes()
    shoff=struct.unpack_from('<I',data,32)[0]
    shentsize,shnum=struct.unpack_from('<HH',data,46)
    counts={'modular':0,'ecc':0}
    for i in range(shnum):
        _,typ,flags,_,offset,size,*_=struct.unpack_from('<10I',data,shoff+i*shentsize)
        if typ==1 and flags&4:
            for pos in range(offset,offset+size-3,4):
                word=struct.unpack_from('<I',data,pos)[0]
                if word&127==0x2b:
                    funct3=(word>>12)&7
                    if funct3 in (0,1): counts[['modular','ecc'][funct3]]+=1
    assert all(counts.values()), counts
    result['static_accelerator_sites']=counts
    result['note']='Static opcode sites, not dynamic counts. Alloy fallback registry k256 can remain linked; provider dispatch is tested separately.'
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--repeats',type=int,default=5)
    parser.add_argument('--warmups',type=int,default=1)
    parser.add_argument('--batches',nargs='+',type=int,choices=[1,8,32,128],default=[1,8,32,128])
    parser.add_argument('--proof-batches',nargs='*',type=int,choices=[1,8,32,128],default=[1,8])
    parser.add_argument('--threads',type=int,default=6)
    parser.add_argument('--no-build',action='store_true')
    parser.add_argument('--prepare-only',action='store_true',help='build, audit, keygen and smoke; no timed samples')
    parser.add_argument('--discard-proofs',action='store_true',help='delete this run\'s proof only after verification and SHA-256/size recording')
    args=parser.parse_args()
    if args.repeats<5 or args.warmups<1 or args.threads<1: parser.error('need >=5 repeats, >=1 warmup, positive threads')
    if not set(args.proof_batches)<=set(args.batches): parser.error('proof batches must be in batches')
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
    env=dict(os.environ,OPENVM_RUST_TOOLCHAIN='nightly-2026-03-17',RUST_LOG='info',RAYON_NUM_THREADS=str(args.threads),NO_COLOR='1',CARGO_TERM_COLOR='never')
    env.pop('OPENVM_BUILD_LOCKED',None)
    records=[]
    def save():
        write(out/'measurements.json',{'schema':1,'records':records})
        write(out/'summary.json',summary(records))
    def run(name,command,**fields):
        command=list(map(str,command))
        print(f'[{datetime.now().isoformat(timespec="seconds")}] {name}',flush=True)
        log=out/(name+'.log')
        # /usr/bin/time reports RSS for THIS child, not a cumulative Python RUSAGE_CHILDREN maximum.
        timed=['/usr/bin/time','-l',*command] if sys.platform=='darwin' else ['/usr/bin/time','-v',*command]
        start=time.perf_counter()
        with log.open('w') as stream:
            stream.write('$ '+' '.join(command)+'\n');stream.flush()
            process=subprocess.run(timed,cwd=ROOT,env=env,stdout=stream,stderr=subprocess.STDOUT)
        elapsed=time.perf_counter()-start
        clean=ANSI.sub('',log.read_text(errors='replace'))
        rss=re.search(r'(\d+)\s+maximum resident set size',clean) if sys.platform=='darwin' else re.search(r'Maximum resident set size \(kbytes\):\s*(\d+)',clean)
        record={'step':name,**fields,'command':command,'returncode':process.returncode,'log':log.name,'cli_wall_seconds':elapsed,
                'peak_rss_bytes':int(rss[1])*(1 if sys.platform=='darwin' else 1024) if rss else None,
                'rss_source':'/usr/bin/time per-process maximum; macOS bytes / Linux KiB converted to bytes','internal_spans':spans(clean)}
        for span in record['internal_spans']:
            name_to_metric={'execute_e1':'internal_execute_seconds','execute_metered_cost':'internal_meter_seconds','app_prove':'internal_app_prove_seconds'}
            if span['span'] in name_to_metric: record[name_to_metric[span['span']]]=span['seconds']
        records.append(record);save()
        if process.returncode: raise RuntimeError(f'{name} failed: {log}\n{clean[-5000:]}')
        return clean,record

    version=capture(['cargo','openvm','--version'])
    assert 'v1.7.0 (425913bd)' in version['output'],version
    manifest=ROOT/'auth-guest/Cargo.toml'
    compiled_receipt=TARGET/'auth-build-receipt.json'
    if not args.no_build:
        run('host-fixture-build',['cargo','build','--release','--locked','-p','auth-fixtures'])
        run('guest-build',['cargo','openvm','build','--locked','--manifest-path',manifest,'--bin','auth-guest','--bin','auth-provider-smoke',
                           '--config',CONFIG,'--target-dir',TARGET,'--no-default-features'])
        write(compiled_receipt,source_hashes())
    else:
        assert json.loads(compiled_receipt.read_text())==source_hashes(),'stale build/source receipt; rebuild before measuring'
    tree,_=run('guest-features',['cargo','tree','--locked','-p','auth-guest','--target','riscv32im-risc0-zkvm-elf',
                                '--edges','normal,build','--format','{p} features=[{f}]'])
    alloy=set(re.findall(r'alloy-primitives (v[^\n]*? features=\[[^\]]*\])',tree))
    assert len(alloy)==1 and '70a63bd' in next(iter(alloy)),alloy
    features=next(iter(alloy)).split('features=[',1)[1].split(']',1)[0].split(',')
    assert 'native-keccak' in features and not set(features)&{'sha3-keccak','tiny-keccak','keccak-cache','keccak-cache-global','asm-keccak'},features
    assert 'alloy-consensus v1.8.2' in tree and 'crypto-backend' in tree and 'full-native' in tree
    assert re.search(r'k256 v0\.13\.4 \(https://github.com/openvm-org/openvm.git\?tag=v1.7.0#425913bd\)',tree)
    elf=TARGET/'riscv32im-risc0-zkvm-elf/release/auth-guest'
    write(out/'elf-audit.json',elf_audit(elf))
    exe=TARGET/'openvm/release/auth-guest.vmexe'
    keys=ROOT/'target/auth-keys'/sha(CONFIG)[:16]
    run('keygen',['cargo','openvm','keygen','--config',CONFIG,'--target-dir',keys])
    common=['--exe',exe,'--config',CONFIG,'--target-dir',keys]
    run('commit',['cargo','openvm','commit',*common,'--app-pk',keys/'openvm/app.pk'])
    fixtures={}
    fixture_bin=ROOT/'target/release/auth-fixtures'
    corpus=ROOT/'fixtures/auth/corpus.json'
    def make_input(scheme,batch,case):
        value=json.loads(subprocess.check_output([fixture_bin,'input',corpus,scheme,str(batch),case],cwd=ROOT,env=env,text=True))
        path=out/f'input-{scheme}-b{batch}-{case}.json';write(path,value)
        return path,value
    for scheme in SCHEMES:
        for batch in args.batches: fixtures[(scheme,batch)]=make_input(scheme,batch,'valid')
    def check_output(log,expected,record):
        match=re.search(r'Execution output: (\[[^\n]+\])',log)
        assert match and json.loads(match[1])==expected,'public output mismatch'
        record['public_output_matches_host']=True;save()
    for scheme in SCHEMES:
        cases=['wrong-identity','flipped-message','flipped-signature','truncated','extended']
        if scheme==SCHEMES[0]: cases+=['invalid-identity-prefix','invalid-parity','zero-r','zero-s','order-r','order-s','max-r','max-s','high-s']
        for case in cases:
            path,value=make_input(scheme,8,case)
            log,record=run(f'smoke-{scheme}-{case}',['cargo','openvm','run',*common,'--input',path],scheme=scheme,phase='smoke')
            check_output(log,value['expected_public_values'],record)
    smoke_input,_=make_input(SCHEMES[0],8,'valid')
    log,record=run('provider-unchecked-smoke',['cargo','openvm','run','--exe',TARGET/'openvm/release/auth-provider-smoke.vmexe',
                                           '--config',CONFIG,'--input',smoke_input],phase='smoke')
    check_output(log,[0x5a]*32,record)
    frozen=source_hashes()
    cli=Path(shutil.which('cargo-openvm')).resolve()
    metadata={'schema':1,'frozen_utc':datetime.now(timezone.utc).isoformat(),'source_sha256':frozen,
              'harness_sha256':{p.name:sha(p) for p in (ROOT/'scripts').glob('*.py')},
              'config_sha256':sha(CONFIG),'elf_sha256':sha(elf),'vmexe_sha256':sha(exe),'app_vk_sha256':sha(keys/'openvm/app.vk'),
              'cli_binary_sha256':sha(cli),'cli_version':version,'rustc':capture(['rustc','-Vv']),
              'platform':platform.platform(),'logical_cpus':os.cpu_count(),'rayon_threads':args.threads,
              'hardware':[capture(['sysctl','-n',key]) for key in ('machdep.cpu.brand_string','hw.memsize','hw.physicalcpu','hw.logicalcpu')] if sys.platform=='darwin' else [capture(['uname','-a'])],
              'repeats':args.repeats,'warmups':args.warmups,'batches':args.batches,'proof_batches':args.proof_batches,
              'segment_max_cells':120000000,'segment_max_height_bits':22,'corpus_sha256':sha(corpus),
              'statement_note':'same exe/config, scheme-separated commitment to ordered identity32,digest32,result; 65/7740 signature bytes',
              'proof_binding_limit':'CLI verify app validates internal proof consistency without binding expected executable or public statement. Pure/meter outputs checked independently.',
              'ordering':'each repetition reverses scheme order; warmups excluded; all subprocesses sequential'}
    write(out/'metadata.json',metadata)
    print('SOURCE FROZEN; build, tests (external), feature audit, keygen, fixtures and VM smoke precede timed repetitions.',flush=True)
    if args.prepare_only:return
    for batch in args.batches:
        for iteration in range(-args.warmups,args.repeats):
            kind='warmup' if iteration<0 else 'measured'
            order=SCHEMES if iteration%2==0 else list(reversed(SCHEMES))
            for scheme in order:
                path,value=fixtures[(scheme,batch)]
                prefix=f'{kind}-b{batch}-r{iteration}-{scheme}'
                fields={'batch':batch,'scheme':scheme,'repeat':iteration,'sample_kind':kind}
                for mode in ['pure','meter']:
                    log,record=run(prefix+'-'+mode,['cargo','openvm','run',*common,'--input',path,'--mode',mode],phase=mode,**fields)
                    check_output(log,value['expected_public_values'],record)
                    record['input_sha256']=sha(path)
                    record['witness_bytes']=value['witness_bytes']
                    if mode=='meter':
                        record['instructions']=int(re.search(r'Number of instructions executed: (\d+)',log)[1])
                        record['estimated_trace_cells']=int(re.search(r'Total cost: (\d+)',log)[1])
                        record['instructions_per_signature']=record['instructions']/batch
                        record['estimated_trace_cells_per_signature']=record['estimated_trace_cells']/batch
                        record['cycles']=None;record['dynamic_keccak_instructions']=None
                    save()
                if batch in args.proof_batches:
                    proof=out/(prefix+'.app.proof')
                    log,proof_record=run(prefix+'-prove',['cargo','openvm','prove','app',*common,'--input',path,'--app-pk',keys/'openvm/app.pk',
                                                        '--proof',proof,'--segment-max-cells','120000000'],phase='prove',**fields)
                    proof_record['segments']=len(re.findall(r'\bprove_segment\s+\[',log))
                    _,verify_record=run(prefix+'-verify',['cargo','openvm','verify','app','--app-vk',keys/'openvm/app.vk','--proof',proof],phase='verify',**fields)
                    for record in (proof_record,verify_record):
                        record['proof_bytes']=proof.stat().st_size;record['proof_sha256']=sha(proof)
                    proof_record['verified']=True
                    save()
                    if args.discard_proofs:
                        proof.unlink();proof_record['proof_discarded_after_verification']=True;save()
        assert source_hashes()==frozen,'source changed during measurements'
    write(out/'completed.json',{'completed_utc':datetime.now(timezone.utc).isoformat(),'frozen_sources_unchanged':source_hashes()==frozen})
    print(f'Results: {out}',flush=True)


if __name__=='__main__':main()
