#!/usr/bin/env python3
"""Audit then render a completed proof-only extension into a NEW report.

Reads base/extension evidence, writes only extension REPORT.md and audit-final.json.
Never starts measurements or modifies the historical report/metadata/raw logs.
"""
import argparse
import json
from pathlib import Path

from audit_auth_extension import audit
from auth_bench import SCHEMES
from render_auth_results import hardware_description


def report_text(metadata, base_metadata, data, audit_result):
    batches = metadata['proof_batches']
    base = audit_result['base']
    def metrics(batch, scheme, phase):
        return next(row['metrics'] for row in data['rows'] if
                    (row['batch'], row['scheme'], row['phase']) == (batch, scheme, phase))
    def interval(value, scale=1, precision=3):
        return (f"{value['median'] * scale:,.{precision}f} "
                f"[{value['min'] * scale:,.{precision}f}, {value['max'] * scale:,.{precision}f}]")
    heading = '/'.join(map(str, batches))
    lines = [f'# Authentication proof extension: batch {heading}', '',
        '**Completed and audited.** Timings are measured medians [min, max]; warmups are excluded.',
        f"Base-recorded host: {hardware_description(base_metadata)}",
        'The extension records matching compiled source, executable, config, verifying key and CLI hashes;',
        'it inherits the base workload and does not independently recapture host hardware metadata.',
        f"The same App uses {metadata['rayon_threads']} Rayon threads, a {metadata['segment_max_cells']:,}-cell segmentation limit",
        f"and maximum trace height 2^{metadata['segment_max_height_bits']}. Config SHA-256: `{metadata['config_sha256']}`.",
        'The App config is RV32 I/M + IO + Keccak + secp256k1 modular/ECC; both schemes use one executable.',
        '', f"Each scheme/batch has {metadata['warmups']} warmup and {metadata['repeats']} measured proof samples, alternating scheme order.",
        f"All {audit_result['proof_commands']} extension prove commands have matching successful verification commands.",
        'The execution/meter samples below are reused from the completed base experiment, not newly timed here.', '']
    for batch in batches:
        cycles, tail = divmod(batch, audit_result['corpus_unique_entries'])
        cycle_text = f'{cycles} times' if tail == 0 else f'{cycles} complete times plus {tail} entries'
        lines.append(f"**Batch {batch} cycles the same {audit_result['corpus_unique_entries']} paired identity/message/signature entries {cycle_text}.**")
    lines += ['These are not independent fresh signatures for every batch position. Signing and message hashing remain outside guest timing.',
              '', '## Proof timing and memory', '',
              '| Batch | Scheme | Internal app_prove, s | CLI prove wall, s | CLI verify wall, s | Peak proving RSS, MiB |',
              '| ---: | --- | ---: | ---: | ---: | ---: |']
    for batch in batches:
        for scheme in SCHEMES:
            proof = metrics(batch, scheme, 'prove')
            verify = metrics(batch, scheme, 'verify')
            lines.append(f"| {batch} | {scheme} | {interval(proof['internal_app_prove_seconds'])} | {interval(proof['cli_wall_seconds'])} | {interval(verify['cli_wall_seconds'])} | {interval(proof['peak_rss_bytes'], 1 / 1024**2)} |")
    lines += ['', '| Batch | Scheme | Proof bytes, median [min,max] | Segments, median [min,max] | Peak verification RSS, MiB |',
              '| ---: | --- | ---: | ---: | ---: |']
    for batch in batches:
        for scheme in SCHEMES:
            proof = metrics(batch, scheme, 'prove')
            verify = metrics(batch, scheme, 'verify')
            lines.append(f"| {batch} | {scheme} | {interval(proof['proof_bytes'], precision=0)} | {interval(proof['segments'], precision=0)} | {interval(verify['peak_rss_bytes'], 1 / 1024**2)} |")
    lines += ['', 'Internal `app_prove` is the printed inclusive span and excludes CLI serialization.',
              'CLI proving wall includes startup/loading/serialization; CLI verification wall includes proof loading.',
              'RSS is each command’s `/usr/bin/time` maximum, normalized to bytes then shown in MiB.',
              'Raw consecutive segment IDs, internal spans and RSS units were checked against every sample.',
              '', '## Reused execution/cost and equal-batch ratios', '',
              '| Batch | Scheme | Instructions / signature | Estimated trace cells / signature |',
              '| ---: | --- | ---: | ---: |']
    for batch in batches:
        for scheme in SCHEMES:
            meter = metrics(batch, scheme, 'meter')
            lines.append(f"| {batch} | {scheme} | {meter['instructions_per_signature']['median']:,.3f} | {meter['estimated_trace_cells_per_signature']['median']:,.3f} |")
    lines += ['', 'Ratios are **leanSPHINCS / ECDSA** for the same App/config and batch.', '',
              '| Batch | Instruction ratio | Trace-cell ratio | Internal proving ratio | CLI proving wall ratio |',
              '| ---: | ---: | ---: | ---: | ---: |']
    for row in data['ratios']:
        if row['batch'] in batches:
            values = [f"{row[key]:.3f}×" for key in ('instructions_ratio', 'estimated_trace_cells_ratio',
                                                      'internal_app_prove_seconds_ratio', 'cli_wall_seconds_ratio')]
            lines.append(f"| {row['batch']} | " + ' | '.join(values) + ' |')
    remaining = audit_result['unmeasured_proof_batches']
    if remaining:
        lines += ['', '**Across the base and this extension, only batch ' + '/'.join(map(str, remaining)) + ' remains unproved.**']
    else:
        lines += ['', 'All batch sizes listed in the base experiment now have proof measurements.']
    lines += ['', f"The [original base report]({base}/REPORT.md) remains unchanged as the historical N=1/8 proof report.",
              'It correctly describes coverage at that earlier time. This extension adds only the batches listed above.',
              '', '## Audit scope and limitations', '',
              'The read-only audit checks the base metadata hash, original/extension/imported harness hashes,',
              'compiled source, CLI, executable, config, verifying key and exact ordered corpus input bytes.',
              'It checks complete prove/verify pairs, sample ordering, raw timing/RSS/segment logs and rederives',
              'the combined base+extension medians, ranges, ratios, proof-size and segment statistics.',
              f"Retained proof files independently rehashed: {audit_result['retained_proofs_rehashed']}; proofs deleted after recorded successful verification: {audit_result['proofs_deleted_after_recorded_verification']}.",
              'Deleted proof sizes/digests are runner receipts checked for agreement between prove and verify records;',
              'their missing bytes cannot be independently rehashed. The audit does not rerun proof verification.',
              '', 'The checked Alloy path enforces transaction low-s and compares the recovered Ethereum address',
              'against the expected identity; unchecked high-s behavior is covered by the earlier untimed smoke.',
              'leanSPHINCS uses its existing public-key identity. Signature witnesses remain 65 versus 7,740 bytes.',
              'Trace cells are not guest cycles. Results are local repeated measurements, not confidence intervals.',
              '', 'CLI `verify app` checks internal proof consistency but does not bind an expected executable or public statement.',
              'The shared App identity and base execution outputs are checked separately; no production acceptance claim is made.',
              '', 'Evidence: [extension metadata](metadata.json), [samples](measurements.json), [combined summary](summary.json),',
              f'[read-only audit](audit-final.json), [base metadata]({base}/metadata.json), and the raw per-command logs.', '']
    return '\n'.join(lines)


def render(folder):
    folder = Path(folder).resolve()
    # Gate all writes on completion and a successful read-only audit.
    result = audit(folder)
    metadata = json.loads((folder / 'metadata.json').read_text())
    base_metadata = json.loads((folder / result['base'] / 'metadata.json').read_text())
    data = json.loads((folder / 'summary.json').read_text())
    text = report_text(metadata, base_metadata, data, result)
    (folder / 'audit-final.json').write_text(json.dumps(result, indent=2) + '\n')
    (folder / 'REPORT.md').write_text(text)
    print(f"Audited report: {folder / 'REPORT.md'}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    args = parser.parse_args()
    try:
        render(args.folder)
    except (ValueError, AssertionError, KeyError, FileNotFoundError) as error:
        parser.exit(1, f'Report not generated: {error}\n')
