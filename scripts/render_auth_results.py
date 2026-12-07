#!/usr/bin/env python3
"""Render measured shared-config medians/ranges without touching raw evidence."""
import argparse
import json
from pathlib import Path


def hardware_description(metadata):
    successful = {
        tuple(record.get('command', [])): record.get('output', '').strip()
        for record in metadata.get('hardware', []) if record.get('returncode') == 0
    }
    cpu = successful.get(('sysctl', '-n', 'machdep.cpu.brand_string'))
    memory = successful.get(('sysctl', '-n', 'hw.memsize'), '')
    parts = [metadata.get('platform', 'Platform not recorded')]
    parts.append(cpu or 'CPU model not recorded')
    parts.append(f"{int(memory) / (1024 ** 3):g} GiB RAM" if memory.isdecimal() else 'RAM not recorded')
    if metadata.get('logical_cpus') is not None:
        parts.append(f"{metadata['logical_cpus']} logical CPUs")
    parts.append(f"{metadata['rayon_threads']} Rayon threads")
    return '; '.join(parts) + '.'


def render(folder):
    data=json.loads((folder/'summary.json').read_text())
    metadata=json.loads((folder/'metadata.json').read_text())
    rows=data['rows']
    def get(batch,scheme,phase):return next(r['metrics'] for r in rows if (r['batch'],r['scheme'],r['phase'])==(batch,scheme,phase))
    def duration(metric,scale=1):
        return f"{metric['median']*scale:.3f} [{metric['min']*scale:.3f}, {metric['max']*scale:.3f}]"
    schemes=['ecdsa-recover','leansphincs-full-native']
    unmeasured=sorted(set(metadata['batches'])-set(metadata['proof_batches']))
    unmeasured_note=(
        '**Batch ' + '/'.join(map(str,unmeasured)) + ' proofs were not run.** Their rows measure execution and trace cost only.'
        if unmeasured else 'Application proofs were measured for every listed batch size.'
    )
    lines=['# Shared-config authentication measurements','',
        hardware_description(metadata),
        'One shared executable,',
        'OpenVM v1.7.0 RV32 I/M + IO + Keccak + secp256k1 modular/ECC config.',
        f"Segmentation: {metadata['segment_max_cells']:,} cells; maximum trace height 2^{metadata['segment_max_height_bits']}.",
        f"Config SHA-256: `{metadata['config_sha256']}` (see frozen metadata).",
        f"Each measured row has {metadata['repeats']} samples after {metadata['warmups']} warmup, with alternating scheme order.",
        'Timings show **median [min, max]**. Warmups are excluded. Both schemes use',
        'the same eight message digests; larger batches cycle eight distinct identities/signatures.',
        '', '## Execution and cost','',
        '| Batch | Scheme | Instructions / signature | Trace cells / signature | Internal execute, ms | CLI execute wall, ms |',
        '| ---: | --- | ---: | ---: | ---: | ---: |']
    for batch in metadata['batches']:
        for scheme in schemes:
            meter=get(batch,scheme,'meter');pure=get(batch,scheme,'pure')
            lines.append(f"| {batch} | {scheme} | {meter['instructions_per_signature']['median']:,.3f} | {meter['estimated_trace_cells_per_signature']['median']:,.3f} | {duration(pure['internal_execute_seconds'],1000)} | {duration(pure['cli_wall_seconds'],1000)} |")
    lines+=['','Instruction and cell totals were identical across repeats for each input.',
            '`Total cost` means estimated trace cells; no guest cycle or dynamic per-opcode counts are available.',
            '', '## Application proofs','',
            '| Batch | Scheme | Internal app_prove, s | CLI prove wall, s | CLI verify wall, s | Proof bytes (median) | Segments | Peak proving RSS, MiB |',
            '| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for batch in metadata['proof_batches']:
        for scheme in schemes:
            proof=get(batch,scheme,'prove');verify=get(batch,scheme,'verify')
            lines.append(f"| {batch} | {scheme} | {duration(proof['internal_app_prove_seconds'])} | {duration(proof['cli_wall_seconds'])} | {duration(verify['cli_wall_seconds'])} | {proof['proof_bytes']['median']:,.0f} | {proof['segments']['median']:g} | {duration(proof['peak_rss_bytes'],1/(1024**2))} |")
    lines+=['',('All generated proofs, including warmups, passed CLI `verify app` before optional deletion.'
                if metadata['proof_batches'] else 'No application proofs were requested for this run.'),
            'Proof sizes/hashes and verification logs are retained. CLI proving wall includes serialization;',
            '`app_prove` is an inclusive internal span with printed precision. Verification wall includes loading.',
            'Per-command peak RSS comes from `/usr/bin/time`, normalized to bytes by the harness and converted here to MiB.',
            unmeasured_note,
            '', '## Equal-batch ratios: leanSPHINCS / ECDSA','',
            '| Batch | Instructions | Trace cells | Internal app_prove | CLI prove wall |',
            '| ---: | ---: | ---: | ---: | ---: |']
    for row in data['ratios']:
        cells=[]
        for key in ('instructions_ratio','estimated_trace_cells_ratio','internal_app_prove_seconds_ratio','cli_wall_seconds_ratio'):
            cells.append(f"{row[key]:.3f}×" if key in row else 'not measured')
        lines.append(f"| {row['batch']} | "+' | '.join(cells)+' |')
    lines+=['','## Interpretation and scope','',
            'The proof wall-time and internal proving ratios can differ because serialized proof sizes',
            'and CLI overhead differ. These repeated samples quantify local variability, not population',
            'confidence intervals. Scheme order alternates but this is one machine/run.',
            '', 'Private signature bytes are 65 for ECDSA and 7,740 for leanSPHINCS; each entry also has',
            '32-byte identity, 32-byte digest, and 4-byte length. ECDSA identity is a zero-padded Ethereum',
            'address; lean identity is its public key. These are different authentication schemes.',
            'Signing and digest generation are excluded. Mutated recovery must match the expected sender.',
            '', 'The checked Alloy entry enforces transaction low-s. Raw unchecked high-s normalization',
            'and parity are tested separately in an untimed VM smoke. This is not an EVM gas benchmark.',
            '', 'CLI `verify app` checks internal proof consistency, not expected program identity/public statement.',
            'The harness records executable/config/key hashes and checks run output against host expectations.',
            'The original lean-only results use another config/corpus/wrapper and are not ratio baselines.',
            '', 'Sources: [metadata](metadata.json), [summary](summary.json), [measurements](measurements.json),',
            '[final read-only audit](audit-final.json), and per-command raw logs in this directory.','']
    (folder/'REPORT.md').write_text('\n'.join(lines))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    args=parser.parse_args();render(args.folder)
