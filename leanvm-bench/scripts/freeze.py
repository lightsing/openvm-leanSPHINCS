#!/usr/bin/env python3
"""Freeze and check new experiment sources, unchanged old tracked files and local tools/artifacts."""
import argparse, hashlib, json, os, platform, shutil, subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/'leanvm-bench'
FROZEN=BASE/'results/frozen-manifest.json'
EXE=BASE/'target/openvm-build/openvm/release/leanvm-comparison-guest.vmexe'
ELF=BASE/'target/openvm-build/riscv32im-risc0-zkvm-elf/release/leanvm-comparison-guest'
HOST=BASE/'target/host-native/release/leanvm-cost-host'
CONFIG=BASE/'openvm.toml'
KEYS=BASE/'target/openvm-build/openvm'
def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
    return h.hexdigest()
def command(*args):return subprocess.check_output(args,cwd=ROOT,text=True).strip()
def new_sources():
    result={}
    for folder,dirs,files in os.walk(BASE):
        dirs[:]=[d for d in dirs if d not in ('target','results','__pycache__')]
        for name in files:
            p=Path(folder)/name
            if p.suffix=='.md':continue # Reports/documentation may be written after measurements.
            result[str(p.relative_to(ROOT))]=sha(p)
    return dict(sorted(result.items()))
def check():
    f=json.loads(FROZEN.read_text())
    assert new_sources()==f['new_source_sha256'],'new experiment source changed'
    for path,digest in {**f['old_tracked_sha256'],**f['artifacts_sha256']}.items():
        assert sha(ROOT/path)==digest, f'hash mismatch: {path}'
    assert sha(Path(shutil.which('cargo-openvm')).resolve())==f['cli_binary_sha256']
    return f

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
    if args.check:check();print('Frozen sources/artifacts/CLI unchanged');return
    assert not FROZEN.exists(),'refuse to overwrite freeze'
    subprocess.run(['git','diff','--exit-code','HEAD','--','.',' :!leanvm-bench'.strip()],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    assert CONFIG.read_bytes()==(ROOT/'auth-openvm.toml').read_bytes()
    tracked=command('git','ls-files','-z').split('\0')
    old={p:sha(ROOT/p) for p in tracked if p and not p.startswith('leanvm-bench/')}
    artifacts={str(p.relative_to(ROOT)):sha(p) for p in (EXE,ELF,HOST,KEYS/'app.pk',KEYS/'app.vk')}
    f=dict(schema=1,base_commit=command('git','rev-parse','HEAD'),new_source_sha256=new_sources(),old_tracked_sha256=old,artifacts_sha256=artifacts,cli_path=str(Path(shutil.which('cargo-openvm')).resolve()),cli_binary_sha256=sha(Path(shutil.which('cargo-openvm')).resolve()),cli_version=command('cargo','openvm','--version'),host_rustc=command('rustc','+nightly-2026-12-07','-Vv'),guest_rustc=command('rustc','+nightly-2026-03-17','-Vv'),host_rustflags='-C target-cpu=native',host_build_command="RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-12-07 build --release --locked --manifest-path leanvm-bench/Cargo.toml -p leanvm-cost-host --target-dir leanvm-bench/target/host-native",guest_build_command='env -u RUSTFLAGS -u OPENVM_BUILD_LOCKED OPENVM_RUST_TOOLCHAIN=nightly-2026-03-17 cargo openvm build --manifest-path leanvm-bench/guest/Cargo.toml --bin leanvm-comparison-guest --config leanvm-bench/openvm.toml --target-dir leanvm-bench/target/openvm-build --locked',threads=6,segment_max_cells=120000000,segment_max_height_bits=22,host_platform=platform.platform(),hardware=command('sysctl','-n','machdep.cpu.brand_string'),memory_bytes=int(command('sysctl','-n','hw.memsize')),logical_cpus=int(command('sysctl','-n','hw.logicalcpu')),macos=command('sw_vers'),note='Local artifact hashes require local builds. Old tracked files and prior results remain immutable; Markdown docs excluded only for the new experiment.')
    FROZEN.write_text(json.dumps(f,indent=2)+'\n');check();print(FROZEN)
if __name__=='__main__':main()
