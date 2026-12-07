#!/usr/bin/env python3
"""Read-only audit of a completed proof-only authentication extension.

Print JSON to stdout. Never launch a runner, prover, verifier or compiler; never
rewrite original evidence. Local compiled artifacts are required for pin checks.
"""
import argparse
import json
import math
import os
from pathlib import Path
import re
import shutil

from auth_bench import ROOT, CONFIG, TARGET, SCHEMES, ANSI, sha, source_hashes, summary
from audit_auth_results import audit as audit_base
from summarize import spans


def require(condition, message):
    if not condition:
        raise ValueError(message)


def option(command, name):
    require(command.count(name) == 1, f'missing/duplicate command option: {name}')
    index = command.index(name) + 1
    require(index < len(command), f'missing command option value: {name}')
    return command[index]


def relative_file(folder, recorded):
    """Prefer evidence colocated in a moved checkout over its old absolute path."""
    local = folder / Path(recorded).name
    return local if local.is_file() else Path(recorded)


def expected_steps(metadata):
    expected = []
    for batch in metadata['proof_batches']:
        for iteration in range(-metadata['warmups'], metadata['repeats']):
            kind = 'warmup' if iteration < 0 else 'measured'
            order = SCHEMES if iteration % 2 == 0 else list(reversed(SCHEMES))
            for scheme in order:
                prefix = f'{kind}-b{batch}-r{iteration}-{scheme}'
                for phase in ('prove', 'verify'):
                    expected.append((prefix + '-' + phase, batch, scheme, iteration, kind, phase))
    return expected


def validate_coverage(records, metadata):
    expected = expected_steps(metadata)
    actual = [(r['step'], r['batch'], r['scheme'], r['repeat'], r['sample_kind'], r['phase']) for r in records]
    require(actual == expected, 'missing/extra/duplicate/out-of-order proof or verify sample')
    return len(expected) // 2


def validate_log(row, raw):
    text = ANSI.sub('', raw)
    require(row['returncode'] == 0, f"failed command: {row['step']}")
    require(text.splitlines()[0] == '$ ' + ' '.join(map(str, row['command'])), 'raw command/record mismatch')
    require(math.isfinite(row['cli_wall_seconds']) and row['cli_wall_seconds'] > 0, 'invalid CLI wall duration')
    mac = re.findall(r'^\s*(\d+)\s+maximum resident set size\s*$', text, re.M)
    linux = re.findall(r'^\s*Maximum resident set size \(kbytes\):\s*(\d+)\s*$', text, re.M)
    require(len(mac) + len(linux) == 1, 'expected one raw per-command RSS value')
    rss = int(mac[0]) if mac else int(linux[0]) * 1024
    require(rss > 0 and row['peak_rss_bytes'] == rss, 'RSS mismatch or incorrect units')
    parsed = spans(text)
    require(row['internal_spans'] == parsed, 'internal span list differs from raw log')
    if row['phase'] == 'prove':
        app = [span for span in parsed if span['span'] == 'app_prove']
        require(len(app) == 1, 'expected exactly one app_prove span')
        require(row['internal_app_prove_seconds'] == app[0]['seconds'], 'app_prove duration mismatch')
        require(row['cli_wall_seconds'] + 0.1 >= app[0]['seconds'], 'internal span exceeds CLI wall time')
        segment_lines = re.findall(r'\bprove_segment\s+\[[^\n]*\]\s+segment:\s*(\d+)', text)
        segment_sites = re.findall(r'\bprove_segment\s+\[', text)
        require(len(segment_lines) == len(segment_sites) > 0, 'unparsed or missing segment log')
        require(list(map(int, segment_lines)) == list(range(len(segment_lines))), 'nonconsecutive/duplicate segment IDs')
        require(row['segments'] == len(segment_lines), 'segment count mismatch')
        completed = re.findall(r'^App proof completed! Writing App proof to (.+)$', text, re.M)
        require(completed == [option(row['command'], '--proof')], 'proof completion path mismatch')
    else:
        require(row['phase'] == 'verify', 'extension contains a non-proof phase')
        require(text.count('Proof verified successfully!') == 1, 'missing proof verification success')
    return 'macOS bytes' if mac else 'Linux KiB converted to bytes'


def validate_input(base, scheme, batch, corpus):
    path = base / f'input-{scheme}-b{batch}-valid.json'
    value = json.loads(path.read_text())
    entries = corpus['entries']
    require(len(entries) == 8, 'expected pinned eight-entry corpus')
    tag = SCHEMES.index(scheme) + 1
    wire = bytearray(b'AUB1' + tag.to_bytes(4, 'little') + batch.to_bytes(4, 'little'))
    prefix = 'ecdsa' if tag == 1 else 'lean'
    for i in range(batch):
        entry = entries[i % len(entries)]
        identity = bytes.fromhex(entry[f'{prefix}_identity'].removeprefix('0x'))
        message = bytes.fromhex(entry['message'].removeprefix('0x'))
        signature = bytes.fromhex(entry[f'{prefix}_signature'].removeprefix('0x'))
        require(len(identity) == len(message) == 32, 'identity/digest width mismatch')
        require(len(signature) == (65 if tag == 1 else 7740), 'signature width mismatch')
        wire.extend(identity + message + len(signature).to_bytes(4, 'little') + signature)
    require(value['input'] == ['0x01' + wire.hex()], 'input differs from exact ordered cyclic corpus')
    require(value['batch'] == batch and value['scheme'] == tag and value['case'] == 'valid', 'input labels mismatch')
    require(value['witness_bytes'] == len(wire) and value['expected_accepted'] == batch, 'input length/result mismatch')
    require(value['unique_corpus_entries'] == min(batch, 8) and value['corpus_cycle_length'] == 8, 'corpus diversity labels mismatch')
    return path


def audit(folder):
    folder = Path(folder).resolve()
    require((folder / 'completed.json').is_file(), 'extension incomplete: completed.json is required')
    completed = json.loads((folder / 'completed.json').read_text())
    require(completed['frozen_sources_unchanged'], 'runner reports source changes')
    metadata = json.loads((folder / 'metadata.json').read_text())
    base = (folder / metadata['base']).resolve()
    require(base != folder, 'extension must reference a separate base run')
    require(sha(base / 'metadata.json') == metadata['base_metadata_sha256'], 'base metadata hash mismatch')
    base_metadata = json.loads((base / 'metadata.json').read_text())
    require(metadata['source_sha256'] == base_metadata['source_sha256'] == source_hashes(), 'frozen compiled source mismatch')
    require(sha(ROOT / 'scripts/auth_extend_proofs.py') == metadata['extension_harness_sha256'], 'extension runner changed')
    for name, digest in metadata['imported_harness_sha256'].items():
        require(sha(ROOT / 'scripts' / name) == digest, f'imported helper changed: {name}')
    require(set(metadata['imported_harness_sha256']) == {'auth_bench.py', 'audit_elf.py', 'summarize.py'}, 'unexpected imported helper set')
    for name, digest in base_metadata['harness_sha256'].items():
        require(sha(ROOT / 'scripts' / name) == digest, f'base harness changed: {name}')
    for key in ('rayon_threads', 'repeats', 'warmups', 'segment_max_cells', 'segment_max_height_bits',
                'config_sha256', 'vmexe_sha256', 'app_vk_sha256', 'cli_binary_sha256'):
        require(metadata[key] == base_metadata[key], f'base/extension setting differs: {key}')
    batches = metadata['proof_batches']
    require(batches and len(set(batches)) == len(batches), 'empty/duplicate extension batch')
    require(set(batches) <= set(base_metadata['batches']), 'extension batch not metered in base')
    require(not set(batches) & set(base_metadata['proof_batches']), 'extension duplicates base proof samples')
    require(sha(CONFIG) == metadata['config_sha256'], 'local config mismatch')
    require(sha(TARGET / 'openvm/release/auth-guest.vmexe') == metadata['vmexe_sha256'], 'local executable mismatch')
    keys = ROOT / 'target/auth-keys' / sha(CONFIG)[:16]
    require(sha(keys / 'openvm/app.vk') == metadata['app_vk_sha256'], 'local verifying key mismatch')
    require(sha(Path(shutil.which('cargo-openvm')).resolve()) == metadata['cli_binary_sha256'], 'local CLI mismatch')
    # Also validates base completion, ELF/corpus pins, raw outputs, original
    # proof evidence and statistics. This is read-only; no proofs are rerun.
    base_audit = audit_base(base)
    records = json.loads((folder / 'measurements.json').read_text())['records']
    base_records = json.loads((base / 'measurements.json').read_text())['records']
    pairs = validate_coverage(records, metadata)
    corpus = json.loads((ROOT / 'fixtures/auth/corpus.json').read_text())
    inputs = {(batch, scheme): validate_input(base, scheme, batch, corpus) for batch in batches for scheme in SCHEMES}
    for (batch, scheme), path in inputs.items():
        meters = [r for r in base_records if r.get('phase') == 'meter' and r.get('batch') == batch and r.get('scheme') == scheme]
        require(len(meters) == metadata['repeats'] + metadata['warmups'], 'base meter coverage mismatch')
        require(all(r['input_sha256'] == sha(path) and r['public_output_matches_host'] for r in meters), 'base input hash/output mismatch')
    units = set()
    proof_files_rehashed = deleted = 0
    for row in records:
        require(Path(row['log']).name == row['step'] + '.log' == row['log'], 'unexpected raw log path')
        units.add(validate_log(row, (folder / row['log']).read_text()))
        path = inputs[(row['batch'], row['scheme'])]
        require(row['input_sha256'] == sha(path), 'extension input hash mismatch')
        require(row['command'][:4] == ['cargo', 'openvm', row['phase'], 'app'], 'unexpected CLI command')
        if row['phase'] == 'prove':
            flags = {'--exe', '--config', '--target-dir', '--input', '--app-pk', '--proof', '--segment-max-cells'}
            require(len(row['command']) == 4 + 2 * len(flags) and set(row['command'][4::2]) == flags, 'unexpected proving options/default overrides')
            require(Path(option(row['command'], '--target-dir')).name == metadata['config_sha256'][:16], 'unexpected key target directory')
            for flag, expected_name in (('--exe', 'auth-guest.vmexe'), ('--config', CONFIG.name),
                                        ('--app-pk', 'app.pk'), ('--input', path.name)):
                require(Path(option(row['command'], flag)).name == expected_name, f'unexpected {flag}')
            require(option(row['command'], '--segment-max-cells') == str(metadata['segment_max_cells']), 'segmentation override differs')
        else:
            require(len(row['command']) == 8 and set(row['command'][4::2]) == {'--app-vk', '--proof'}, 'unexpected verification options')
            require(Path(option(row['command'], '--app-vk')).name == 'app.vk', 'unexpected verification key command')
    for prove, verify in zip(records[::2], records[1::2]):
        require(prove['verified'] is True, 'proof lacks successful verification record')
        require(prove['proof_bytes'] == verify['proof_bytes'] > 0, 'proof sizes mismatch')
        require(prove['proof_sha256'] == verify['proof_sha256'] and re.fullmatch('[0-9a-f]{64}', prove['proof_sha256']), 'invalid/mismatched proof digest')
        recorded = option(prove['command'], '--proof')
        require(recorded == option(verify['command'], '--proof'), 'prove/verify refer to different files')
        require(Path(recorded).name == prove['step'].removesuffix('-prove') + '.app.proof', 'unexpected proof filename')
        proof = relative_file(folder, recorded)
        if prove.get('proof_discarded_after_verification'):
            require(not proof.exists(), 'proof marked deleted still exists')
            deleted += 1
        else:
            require(proof.stat().st_size == prove['proof_bytes'] and sha(proof) == prove['proof_sha256'], 'retained proof bytes/hash mismatch')
            proof_files_rehashed += 1
    expected = summary(base_records + records)
    expected['meter_and_smaller_proof_source'] = metadata['base']
    require(json.loads((folder / 'summary.json').read_text()) == expected, 'combined base+extension summary mismatch')
    remaining = sorted(set(base_metadata['batches']) - set(base_metadata['proof_batches']) - set(batches))
    return {
        'status': 'complete', 'base': os.path.relpath(base, folder),
        'base_metadata_sha256': sha(base / 'metadata.json'),
        'metadata_sha256': sha(folder / 'metadata.json'),
        'base_measurements_sha256': sha(base / 'measurements.json'),
        'measurements_sha256': sha(folder / 'measurements.json'),
        'summary_sha256': sha(folder / 'summary.json'),
        'frozen_source_base_and_extension_harness_cli_exe_config_vk_corpus_input_hashes_match': True,
        'base_audit': base_audit,
        'proof_commands': pairs, 'verify_commands': pairs,
        'measured_proof_pairs': len(batches) * len(SCHEMES) * metadata['repeats'],
        'warmup_proof_pairs': len(batches) * len(SCHEMES) * metadata['warmups'],
        'exact_sample_coverage_and_alternating_order': True,
        'raw_segment_ids_rss_and_internal_spans_match': True,
        'rss_raw_units': sorted(units),
        'cli_wall_note': 'Python perf_counter durations are runner records; rounded external timer text is not substituted.',
        'retained_proofs_rehashed': proof_files_rehashed,
        'proofs_deleted_after_recorded_verification': deleted,
        'deleted_proof_evidence_limit': 'Deleted proof bytes/hashes cannot be independently recomputed; paired runner receipts and successful raw verification logs are checked.',
        'base_plus_extension_summary_recomputed': True,
        'unmeasured_proof_batches': remaining,
        'corpus_unique_entries': 8,
        'corpus_cycles_by_batch': {str(batch): batch / 8 for batch in batches},
        'audit_helper_sha256': sha(Path(__file__)),
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    args = parser.parse_args()
    try:
        result = audit(args.folder)
    except (ValueError, AssertionError, KeyError, FileNotFoundError) as error:
        parser.exit(1, f'Audit failed: {error}\n')
    print(json.dumps(result, indent=2))
