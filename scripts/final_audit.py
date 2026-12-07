#!/usr/bin/env python3
"""Record final source/CLI identity and strengthened audits without changing raw logs."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ('initial', 'batch8-meter', 'batch8-full-native')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def main():
    binary = Path(shutil.which('cargo-openvm')).resolve()
    cargo_receipts = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / '.crates2.json'
    receipts = []
    if cargo_receipts.exists():
        installs = json.loads(cargo_receipts.read_text()).get('installs', {})
        for name, receipt in installs.items():
            if name.startswith('cargo-openvm '):
                selected = {key: receipt[key] for key in ('bins', 'features', 'all_features', 'no_default_features', 'profile', 'target', 'rustc') if key in receipt}
                receipts.append({'package': name, 'receipt': selected})
    write(ROOT / 'results/cli-build-receipt.json', {
        'binary_sha256': sha(binary),
        'version': subprocess.check_output(['cargo', 'openvm', '--version'], cwd=ROOT, text=True).strip(),
        'sanitized_cargo_install_receipts': receipts,
        'pinned_default_features_when_defaults_enabled': ['parallel', 'jemalloc', 'evm-verify', 'metrics'],
    })
    for mode in ('software', 'native-hook', 'full-native'):
        elf = ROOT / 'target/guests' / mode / 'riscv32im-risc0-zkvm-elf/release/leansphincs-guest'
        output = subprocess.check_output([sys.executable, ROOT / 'scripts/audit_elf.py', elf, '--mode', mode], cwd=ROOT, text=True)
        result = json.loads(output)
        raw_log = (ROOT / 'results/initial' / f'{mode}-elf-audit.log').read_text()
        original = json.loads(raw_log[raw_log.index('{'):])
        assert result['elf_sha256'] == original['elf_sha256'], 'guest ELF changed after timing'
        write(ROOT / 'results/initial' / f'{mode}-final-elf-audit.json', result)
    source_hashes = {}
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = [name for name in dirs if name not in ('.git', 'target', 'results', '__pycache__')]
        for name in files:
            path = Path(folder) / name
            if name != '.DS_Store':
                source_hashes[str(path.relative_to(ROOT))] = sha(path)
    comparisons = {}
    for name in FOLDERS:
        folder = ROOT / 'results' / name
        metadata = json.loads((folder / 'metadata.json').read_text())
        changed = [file for file, old in metadata['source_sha256'].items() if source_hashes.get(file) != old]
        assert set(changed) <= {'scripts/audit_elf.py'}, changed
        assert metadata['cargo_lock_sha256'] == sha(ROOT / 'Cargo.lock')
        assert metadata['config_sha256'] == sha(ROOT / 'openvm.toml')
        comparisons[name] = {'changed_existing_source_files': changed,
                             'compiled_source_manifest_lock_config_unchanged': True}
    write(ROOT / 'results/final-source-audit.json', {
        'checked_utc': datetime.now(timezone.utc).isoformat(),
        'source_sha256': source_hashes, 'comparisons_to_measurement_metadata': comparisons,
        'note': 'Audit helper enforcement/documentation added after initial timings. Raw measurement/audit logs preserved. No compiled code changed.',
    })
    print('Final ELF hashes, software-permutation differential, compiled inputs and CLI receipt checked.')


if __name__ == '__main__':
    main()
