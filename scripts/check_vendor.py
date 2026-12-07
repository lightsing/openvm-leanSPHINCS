#!/usr/bin/env python3
"""Ensure all retained upstream bytes outside the documented patch stay intact."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / 'vendor/lean-sphincs'
original = json.loads((ROOT / 'vendor/upstream-files.json').read_text())
modified = {'Cargo.toml', 'src/hash.rs', 'src/fors.rs', 'src/wots.rs'}
omitted = {'tests/signing.rs', 'tests/formal_conformance.rs', 'tests/allocations.rs',
           'tests/vectors/sign.json', 'tests/vectors/key_gen.json'}
added = {'src/hash/buffered.rs'}
for name, digest in original.items():
    path = VENDOR / name
    if name in omitted:
        assert not path.exists(), f'unexpected retained file: {name}'
    elif name not in modified:
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, f'upstream drift: {name}'
assert {str(p.relative_to(VENDOR)) for p in VENDOR.rglob('*') if p.is_file()} == set(original) - omitted | added
print('Vendored source matches pinned manifest outside four documented modifications and one added adapter.')
