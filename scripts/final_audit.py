#!/usr/bin/env python3
"""Strict READ-ONLY audit of the historical lean-only snapshot and saved evidence.

The current workspace has evolved. Resolve source identities against the original
publication commit, never claim new code matches old measured inputs, and never
rewrite old raw logs/metadata or final-source-audit.json.
"""
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
HISTORICAL_COMMIT = 'c9cfcf35d0cb4c2ac8b1973cb426652fd3b0048f'


def original(name):
    return subprocess.check_output(['git','show',f'{HISTORICAL_COMMIT}:{name}'],cwd=ROOT)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    final = json.loads(original('results/final-source-audit.json'))
    for name, expected in final['source_sha256'].items():
        assert digest(original(name)) == expected, f'historical source mismatch: {name}'
    for folder in ('initial','batch8-meter','batch8-full-native'):
        metadata=json.loads(original(f'results/{folder}/metadata.json'))
        for name, expected in metadata['source_sha256'].items():
            if name=='scripts/audit_elf.py' and folder=='initial':
                # The exact pre-strengthening helper was not committed; the
                # publication's final audit explicitly records this exception.
                assert final['comparisons_to_measurement_metadata'][folder]['changed_existing_source_files']==[name]
                continue
            assert digest(original(name))==expected, f'historical measured source mismatch: {name}'
        assert digest(original('Cargo.lock'))==metadata['cargo_lock_sha256']
        assert digest(original('openvm.toml'))==metadata['config_sha256']
    tracked=subprocess.check_output(['git','ls-tree','-r','--name-only',HISTORICAL_COMMIT,'results'],cwd=ROOT,text=True).splitlines()
    for name in tracked:
        if name=='results/README.md':continue  # index can describe new experiments
        assert (ROOT/name).read_bytes()==original(name), f'historical evidence modified: {name}'
    print(f'Historical source/evidence verified against {HISTORICAL_COMMIT}; no claim about current source identity.')


if __name__=='__main__':main()
