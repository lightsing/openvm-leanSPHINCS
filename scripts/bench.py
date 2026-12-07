#!/usr/bin/env python3
"""Sequential OpenVM CLI experiment. No SDK build, recursion, EVM setup or SRS."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
MODES = {'software': [], 'native-hook': ['native-hook'], 'full-native': ['full-native']}
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def capture(cmd):
    result = subprocess.run(cmd, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return {'command': cmd, 'returncode': result.returncode, 'output': result.stdout.strip()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--modes', nargs='+', choices=MODES, default=list(MODES))
    parser.add_argument('--batches', nargs='+', type=int, choices=range(1, 17), default=[1])
    parser.add_argument('--threads', type=int, default=6)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--skip-proof', action='store_true')
    parser.add_argument('--no-build', action='store_true', help='reuse isolated build dirs; still audit ELF and feature trees')
    parser.add_argument('--smoke', action='store_true', help='also run all invalid fixture cases in every selected mode')
    parser.add_argument('--segment-max-cells', type=int, default=120_000_000,
                        help='same continuation limit for all modes, conservative for a 36 GiB CPU host')
    args = parser.parse_args()
    if args.threads < 1 or args.segment_max_cells < 1:
        parser.error('threads and segment limit must be positive')
    out = (args.out or ROOT / 'results' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')).resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, OPENVM_RUST_TOOLCHAIN='nightly-2026-03-17',
               RUST_LOG='info', NO_COLOR='1', CARGO_TERM_COLOR='never', RAYON_NUM_THREADS=str(args.threads))
    # The v1.7.0 builder adds a second --locked when this env var exists.
    env.pop('OPENVM_BUILD_LOCKED', None)
    records = []
    (ROOT / 'target').mkdir(exist_ok=True)
    metadata = {
        'schema': 1, 'started_utc': datetime.now(timezone.utc).isoformat(),
        'pins': json.loads((ROOT / 'provenance.json').read_text()),
        'platform': platform.platform(), 'machine': platform.machine(), 'logical_cpus': os.cpu_count(),
        'rayon_threads': args.threads, 'segment_max_cells': args.segment_max_cells,
        'segment_max_height_bits': 22,
        'config_sha256': sha(ROOT / 'openvm.toml'), 'cargo_lock_sha256': sha(ROOT / 'Cargo.lock'),
        'source_sha256': {str(p.relative_to(ROOT)): sha(p) for pattern in ('**/*.rs', '**/Cargo.toml', 'scripts/*.py')
                          for p in ROOT.glob(pattern) if 'target' not in p.parts and '.git' not in p.parts},
        'tools': [capture(['cargo', 'openvm', '--version']), capture(['rustc', '-Vv']),
                  capture(['git', 'status', '--short', '--branch'])],
        'hardware': [capture(['sysctl', '-n', key]) for key in ('machdep.cpu.brand_string', 'hw.memsize', 'hw.physicalcpu', 'hw.logicalcpu')]
                    if sys.platform == 'darwin' else [capture(['uname', '-a'])],
        'timing_note': 'CLI wall seconds include process startup/loading. keygen/build separate; raw RUST_LOG=info spans retained.',
        'proof_verification_note': 'CLI verifies internal App proof consistency, not expected executable identity or public values. Run outputs checked separately.',
    }
    cli_version = metadata['tools'][0]
    if cli_version['returncode'] or not re.search(r'\bv1\.7\.0\b', cli_version['output']):
        raise RuntimeError('cargo-openvm v1.7.0 is required')
    (out / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')

    def save():
        (out / 'measurements.json').write_text(json.dumps({'schema': 1, 'records': records}, indent=2) + '\n')

    def run(name, cmd, **fields):
        print(f'[{datetime.now().isoformat(timespec="seconds")}] {name}', flush=True)
        path = out / (name + '.log')
        started = time.perf_counter()
        with path.open('w') as log:
            log.write('$ ' + ' '.join(map(str, cmd)) + '\n'); log.flush()
            proc = subprocess.run(list(map(str, cmd)), cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        elapsed = time.perf_counter() - started
        raw = path.read_text(errors='replace')
        clean = ANSI.sub('', raw)
        record = {'step': name, **fields, 'command': list(map(str, cmd)), 'cli_wall_seconds': elapsed,
                  'returncode': proc.returncode, 'log': path.name}
        # Keep span durations with their labels. Do not turn cumulative/nested
        # span durations into purported standalone execution/proving times.
        record['timing_log_lines'] = [line for line in clean.splitlines()
                                      if re.search(r'\b(execute_e1|execute_metered_cost|prove|verify)\b', line) and re.search(r'\d(?:ns|µs|us|ms|s)\b', line)]
        records.append(record); save()
        if proc.returncode:
            print(clean[-8000:], file=sys.stderr)
            raise RuntimeError(f'{name} failed; raw log: {path}')
        return clean, record

    def feature_args(mode):
        return ['--no-default-features'] + (['--features', ','.join(MODES[mode])] if MODES[mode] else [])

    # All compilation/fixture work precedes timed runs, with no competing host tests.
    run('fixture-build', ['cargo', 'build', '--release', '--locked', '-p', 'bench-core', '--features', 'fixtures', '--bin', 'fixture'])
    fixture_bin = ROOT / 'target/release/fixture'
    cases = ['valid'] + (['invalid-signature', 'invalid-key', 'invalid-message', 'truncated', 'short-key', 'short-message', 'trailing-signature'] if args.smoke else [])
    fixtures = {}
    for batch in args.batches:
        for case in cases:
            if batch != 1 and case != 'valid':
                continue
            result = subprocess.run([fixture_bin, '--batch', str(batch), '--case', case], cwd=ROOT, env=env,
                                    text=True, stdout=subprocess.PIPE, check=True)
            path = out / f'input-{case}-b{batch}.json'
            path.write_text(result.stdout)
            fixtures[(batch, case)] = (path, json.loads(result.stdout))

    for mode in args.modes:
        target = ROOT / 'target/guests' / mode
        common = ['-p', 'leansphincs-guest', '--bin', 'leansphincs-guest', '--target-dir', target]
        if not args.no_build:
            run(f'{mode}-build', ['cargo', 'openvm', 'build', '--locked', '--config', ROOT / 'openvm.toml',
                                 '--init-file-name', 'target/openvm_init.rs', *common, *feature_args(mode)], mode=mode)
        tree, _ = run(f'{mode}-features', ['cargo', 'tree', '--locked', '-p', 'leansphincs-guest', '--target', 'riscv32im-risc0-zkvm-elf',
                                         '--edges', 'normal,build', '--format', '{p} features=[{f}]', *feature_args(mode)], mode=mode)
        alloy = set(re.findall(r'alloy-primitives (v[^\n]*? features=\[[^\]]*\])', tree))
        if len(alloy) != 1:
            raise RuntimeError(f'exactly one Alloy instance required: {alloy}')
        alloy_features = next(iter(alloy)).split('features=[', 1)[1].split(']', 1)[0].split(',')
        if ('native-keccak' in alloy_features) != (mode != 'software') or {'sha3-keccak', 'tiny-keccak'} & set(alloy_features):
            raise RuntimeError(f'wrong Alloy features in {mode}: {alloy_features}')
        if ('full-native' in tree) != (mode == 'full-native'):
            raise RuntimeError(f'wrong accumulator features in {mode}')
        elf = target / 'riscv32im-risc0-zkvm-elf/release/leansphincs-guest'
        run(f'{mode}-elf-audit', [sys.executable, ROOT / 'scripts/audit_elf.py', elf, '--mode', mode], mode=mode)
        vmexe = target / 'openvm/release/leansphincs-guest.vmexe'
        shutil.copy2(vmexe, out / f'{mode}.vmexe')

    keys = ROOT / 'target/bench-keys' / sha(ROOT / 'openvm.toml')[:16]
    # Always keygen explicitly, keeping the cost outside the meter wall time.
    run('keygen', ['cargo', 'openvm', 'keygen', '--config', ROOT / 'openvm.toml', '--target-dir', keys])
    for mode in args.modes:
        vmexe = ROOT / 'target/guests' / mode / 'openvm/release/leansphincs-guest.vmexe'
        common = ['--exe', vmexe, '--config', ROOT / 'openvm.toml', '--target-dir', keys]
        run(f'{mode}-commit', ['cargo', 'openvm', 'commit', *common, '--app-pk', keys / 'openvm/app.pk'], mode=mode)
        for batch in args.batches:
            path, fixture = fixtures[(batch, 'valid')]
            for execution_mode in ['pure', 'meter']:
                log, record = run(f'{mode}-b{batch}-{execution_mode}', ['cargo', 'openvm', 'run', *common, '--input', path,
                                                                     '--mode', execution_mode], mode=mode, batch=batch, phase=execution_mode)
                match = re.search(r'Execution output: (\[[^\n]+\])', log)
                if not match or json.loads(match[1]) != fixture['expected_public_values']:
                    raise RuntimeError(f'public output mismatch in {mode} batch {batch}')
                record['public_output_matches_host'] = True
                record['input_sha256'] = sha(path)
                if execution_mode == 'meter':
                    record['instructions'] = int(re.search(r'Number of instructions executed: (\d+)', log)[1])
                    record['estimated_trace_cells'] = int(re.search(r'Total cost: (\d+)', log)[1])
                    record['cycles'] = None
                    record['dynamic_keccak_instructions'] = None
                    record['analytic_verifier_hash_calls'] = 491 * batch
                    record['analytic_native_verifier_calls'] = (0 if mode == 'software' else 487 if mode == 'native-hook' else 491) * batch
                    record['analytic_native_verifier_permutations'] = (0 if mode == 'software' else 487 if mode == 'native-hook' else 515) * batch
                    record['analytic_statement_hash_calls'] = batch + 1
                save()
            if not args.skip_proof:
                proof = out / f'{mode}-b{batch}.app.proof'
                run(f'{mode}-b{batch}-prove', ['cargo', 'openvm', 'prove', 'app', *common, '--input', path,
                                           '--app-pk', keys / 'openvm/app.pk', '--proof', proof,
                                           '--segment-max-cells', args.segment_max_cells], mode=mode, batch=batch, phase='prove')
                _, record = run(f'{mode}-b{batch}-verify', ['cargo', 'openvm', 'verify', 'app', '--app-vk', keys / 'openvm/app.vk',
                                                         '--proof', proof], mode=mode, batch=batch, phase='verify')
                record['proof_bytes'] = proof.stat().st_size
                record['proof_sha256'] = sha(proof)
                save()
        if args.smoke:
            for case in cases[1:]:
                if (1, case) not in fixtures:
                    raise RuntimeError('--smoke requires batch 1 in --batches')
                path, fixture = fixtures[(1, case)]
                log, record = run(f'{mode}-smoke-{case}', ['cargo', 'openvm', 'run', *common, '--input', path],
                                  mode=mode, case=case, phase='smoke')
                match = re.search(r'Execution output: (\[[^\n]+\])', log)
                if not match or json.loads(match[1]) != fixture['expected_public_values']:
                    raise RuntimeError(f'invalid-input output mismatch in {mode}/{case}')
                record['public_output_matches_host'] = True; save()
    print(f'Results: {out}')


if __name__ == '__main__':
    main()
