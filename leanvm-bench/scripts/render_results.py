#!/usr/bin/env python3
"""Render actual frozen-run results; never substitutes trace cells for proving time."""
import json,statistics
from freeze import BASE,check

def stats(values):
    return {'median':statistics.median(values),'min':min(values),'max':max(values)}
def fmt(value):return f"{value['median']:.6g} [{value['min']:.6g}, {value['max']:.6g}]"
def main():
    check();out=BASE/'results/repeated'
    assert json.loads((out/'completed.json').read_text())['completed']
    records=json.loads((out/'measurements.json').read_text())['records']
    frozen=json.loads((BASE/'results/frozen-manifest.json').read_text())
    rows=[]
    for n in [1,8,32,128]:
        host=json.loads((out/f'n{n}/host.json').read_text())
        measured=[r for r in host['records'] if not r['warmup']];assert len(measured)==5
        row={'n':n,'cold_setup_s':host['cold_setup_s'],'host':{k:stats([r[k] for r in measured]) for k in ['aggregate_s','serialize_s','native_verify_s','adapter_verify_s','proof_bytes']},'unique_proof_hashes_all_six':len({r['proof_sha256'] for r in host['records']}),'guest':{}}
        for mode in ['direct','aggregate']:
            subset=[r for r in records if r.get('batch')==n and r.get('mode')==mode and not r.get('warmup')]
            meter=[r for r in subset if r['phase']=='meter'];pure=[r for r in subset if r['phase']=='pure'];assert len(meter)==len(pure)==5
            row['guest'][mode]={**{k:stats([r[k] for r in meter]) for k in ['instructions','trace_cells']},'pure_internal_s':stats([r['execute_e1_s'] for r in pure]),'pure_cli_s':stats([r['cli_wall_s'] for r in pure]),'meter_internal_s':stats([r['execute_metered_cost_s'] for r in meter]),'meter_cli_s':stats([r['cli_wall_s'] for r in meter]),'peak_rss_bytes':stats([r['peak_rss_bytes'] for r in meter])}
        row['aggregate_over_direct_cells']=row['guest']['aggregate']['trace_cells']['median']/row['guest']['direct']['trace_cells']['median']
        row['aggregate_over_direct_instructions']=row['guest']['aggregate']['instructions']['median']/row['guest']['direct']['instructions']['median']
        rows.append(row)
    summary={'rows':rows,'outer_proofs_measured':False}
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    lines=['# leanVM → OpenVM repeated execution preflight','',f"Hardware: {frozen['hardware']}; {frozen['memory_bytes']/2**30:g} GiB; {frozen['logical_cpus']} logical CPUs. Six prover threads. {frozen['macos'].replace(chr(10), '; ')}.",'','Host uses experimental leanVM, `-C target-cpu=native`, log inverse rate 1, unchanged 125-bit security parameters. One warmup + five measured samples per batch. Setup is separate. Signing is excluded. Each aggregate is actually produced and checked by both upstream and the portable adapter. Equal proof hashes indicate deterministic outputs.','', '| N | Host aggregate s median [min,max] | Native verify s | Serialization s | Inner bytes | Cold setup s |','|---:|---:|---:|---:|---:|---:|']
    for r in rows:lines.append(f"| {r['n']} | {fmt(r['host']['aggregate_s'])} | {fmt(r['host']['native_verify_s'])} | {fmt(r['host']['serialize_s'])} | {fmt(r['host']['proof_bytes'])} | {r['cold_setup_s']:.6g} |")
    lines+=['','Same executable/configuration and ordered public statement. `N=128` contains **128 distinct (pk,message) claims**, using eight test keys and 128 different messages. Counts include the wrapper, prepared-bytecode loading and complete checked verification.','', '| N | Mode | Instructions median | Trace cells median | Pure internal s median [min,max] | Pure CLI s median [min,max] |','|---:|:---|---:|---:|---:|---:|']
    for r in rows:
        for mode,g in r['guest'].items():lines.append(f"| {r['n']} | {mode} | {g['instructions']['median']:,.0f} | {g['trace_cells']['median']:,.0f} | {fmt(g['pure_internal_s'])} | {fmt(g['pure_cli_s'])} |")
    lines+=['','| N | Aggregate/direct instructions | Aggregate/direct cells | Distinct inner proof hashes across 6 invocations |','|---:|---:|---:|---:|']
    for r in rows:lines.append(f"| {r['n']} | {r['aggregate_over_direct_instructions']:.4f} | {r['aggregate_over_direct_cells']:.4f} | {r['unique_proof_hashes_all_six']} |")
    lines+=['','Trace cells are cost estimates, not cycles or proof wall-time ratios. CLI wall includes startup and I/O; printed internal spans are rounded. No outer proof has been measured in this run. A sequencer conclusion requires native aggregate proving + measured aggregate outer proving versus measured direct outer proving, including sequential latency and additional pipeline cores.','', 'Peak RSS and OS-reported retired-instruction/cycle counters are in raw per-process logs/JSON. Host RSS covers the entire batch process (setup + warmup + five samples), not each sample; guest RSS covers one CLI process. OS counters are **not guest cycles**.','', 'Ordinary Keccak-256 is accelerated. Raw Fiat–Shamir Keccak-f and GF(2^64/128) arithmetic remain software. Results apply to this OpenVM v1.7 configuration; there is no general claim about aggregation economics.','', 'CLI `verify app` validates the internal App proof without binding an expected program/public output. Execution output is checked separately; this experiment is not a production verifier.','', 'Evidence: [measurements](measurements.json), [summary](summary.json), [completion](completed.json), [frozen manifest](../frozen-manifest.json).']
    (out/'REPORT.md').write_text('\n'.join(lines)+'\n')
if __name__=='__main__':main()
