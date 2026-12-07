#!/usr/bin/env python3
"""Static evidence only: opcode sites are not runtime invocation counts."""
import importlib.util,json,subprocess
from pathlib import Path
from freeze import ROOT,BASE,ELF,sha
spec=importlib.util.spec_from_file_location('original_elf_audit',ROOT/'scripts/audit_elf.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
result=module.inspect(ELF)
assert result['static_keccak_opcode_sites']
raw=[s for s in result['keccak_symbols'] if 'keccak_f' in s and 'leanvm_portable_verifier' in s]
assert raw,'the raw duplex permutation must remain software'
assert not any('backends4soft' in s and 'keccak_p' in s for s in result['keccak_symbols']),'Alloy/leanSPHINCS should use native hash'
tree=subprocess.check_output(['cargo','+nightly-2026-03-17','tree','--locked','--manifest-path',str(BASE/'guest/Cargo.toml'),'-p','leanvm-comparison-guest','--target','riscv32im-risc0-zkvm-elf','-e','features'],cwd=ROOT,text=True)
assert 'native-keccak' in tree
assert 'keccak-cache' not in tree
assert not any(x in tree for x in ['zkdsl_compiler','experimental_lean_vm_core','stable_lean_vm_core','aggregation v'])
result.update(raw_software_permutation_symbols=raw,guest_feature_tree_sha256=__import__('hashlib').sha256(tree.encode()).hexdigest(),config_identical_to_original=(BASE/'openvm.toml').read_bytes()==(ROOT/'auth-openvm.toml').read_bytes(),note='Ordinary Keccak-256 uses native hook. Raw Fiat-Shamir keccak_f and GF64/GF128 remain portable software. No compiler/prover linked. Static site counts are not runtime counts.')
print(json.dumps(result,indent=2))
