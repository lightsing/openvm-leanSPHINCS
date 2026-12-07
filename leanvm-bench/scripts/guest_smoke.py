#!/usr/bin/env python3
"""Sequential actual-VM correctness and metering only; never generates proofs."""
import argparse, ast, hashlib, json, os, re, subprocess, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "leanvm-bench"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def parse(log):
    text = ANSI.sub("", log.read_text())
    result = {}
    match = re.search(r"Execution output: (\[[^\n]*\])", text)
    if match:
        result["commitment"] = bytes(ast.literal_eval(match[1])).hex()
    for key, pattern in {
        "instructions":r"Number of instructions executed: (\d+)",
        "trace_cells":r"Total cost: (\d+)",
        "peak_rss_bytes":r"(\d+)\s+maximum resident set size",
        "process_instructions_retired":r"(\d+)\s+instructions retired",
        "process_cycles_elapsed":r"(\d+)\s+cycles elapsed",
    }.items():
        match = re.search(pattern,text)
        if match: result[key]=int(match[1])
    match=re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys",text)
    if match: result.update(zip(["process_wall_s","process_user_s","process_sys_s"],map(float,match.groups())))
    for span in ["execute_e1","execute_metered_cost"]:
        match=re.search(rf"{span} \[ ([\d.]+)(ns|µs|us|ms|s)",text)
        if match: result[span+"_s"]=float(match[1])*{"ns":1e-9,"µs":1e-6,"us":1e-6,"ms":1e-3,"s":1}[match[2]]
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--batch",type=int,required=True)
    p.add_argument("--reuse-existing",action="store_true",help="audit and reuse earlier raw runs without overwriting")
    args=p.parse_args()
    out=BASE/"results/preflight"
    inputs=out/f"inputs{args.batch}"
    cases=json.loads((inputs/"cases.json").read_text())
    exe=BASE/"target/openvm-build/openvm/release/leanvm-comparison-guest.vmexe"
    config=BASE/"openvm.toml"
    env=dict(os.environ,RAYON_NUM_THREADS="6",RUST_LOG="info")
    env.pop("RUSTFLAGS",None)
    records=[]
    for mode in ["pure","meter"]:
        for case in cases:
            name=case["name"]
            if mode=="meter" and name not in ["direct","aggregate"]:continue
            log=out/f"{name}{args.batch}-{mode}.log"
            command=["/usr/bin/time","-l","cargo","openvm","run","--exe",str(exe),"--config",str(config),"--target-dir",str(BASE/"target/openvm-build"),"--input",str(inputs/f"{name}.json"),"--mode",mode]
            reused=log.exists()
            if reused:
                assert args.reuse_existing, f"refuse to overwrite {log}"
                assert not case["expected_failure"], "cannot infer reused failure exit code"
                code=0; elapsed=None
            else:
                start=time.monotonic()
                with log.open("xb") as stream:
                    code=subprocess.run(command,cwd=ROOT,env=env,stdout=stream,stderr=subprocess.STDOUT).returncode
                elapsed=time.monotonic()-start
            parsed=parse(log)
            if case["expected_failure"]:
                assert code!=0 and "commitment" not in parsed,(name,code,parsed)
            else:
                assert code==0 and parsed.get("commitment")==case["expected_commitment"],(name,code,parsed)
                if mode=="meter":assert parsed["instructions"]>0 and parsed["trace_cells"]>0
            records.append(dict(case=name,mode=mode,expected=case,command=command,exit_code=code,reused_raw_log=reused,cli_wall_s=elapsed,raw_log=log.name,raw_sha256=sha(log),input_sha256=sha(inputs/f"{name}.json"),**parsed))
            print(f"{name} {mode}: checked",flush=True)
    result=dict(batch=args.batch,exe_sha256=sha(exe),config_sha256=sha(config),threads=6,proofs_generated=False,note="Single preflight; trace cells are not cycles; process counters cover CLI including setup. Initial aggregate meter included keygen.",records=records)
    dest=out/f"guest{args.batch}-checks.json"
    with dest.open("x") as stream:json.dump(result,stream,indent=2);stream.write("\n")
if __name__=="__main__":main()
