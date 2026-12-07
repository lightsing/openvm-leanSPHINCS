#!/usr/bin/env python3
"""Read-only validation of frozen inputs, harness hashes, raw logs and sample coverage."""
import argparse
import json
from pathlib import Path
import re
import shutil
from auth_bench import ROOT, CONFIG, TARGET, SCHEMES, ANSI, sha, source_hashes, summary


def audit(folder):
    metadata=json.loads((folder/'metadata.json').read_text())
    completed=json.loads((folder/'completed.json').read_text())
    records=json.loads((folder/'measurements.json').read_text())['records']
    assert completed['frozen_sources_unchanged']
    assert source_hashes()==metadata['source_sha256'],'compiled inputs differ from measured snapshot'
    for name,digest in metadata['harness_sha256'].items():
        assert sha(ROOT/'scripts'/name)==digest,f'harness changed: {name}'
    assert sha(CONFIG)==metadata['config_sha256']
    assert sha(TARGET/'riscv32im-risc0-zkvm-elf/release/auth-guest')==metadata['elf_sha256']
    assert sha(TARGET/'openvm/release/auth-guest.vmexe')==metadata['vmexe_sha256']
    keys=ROOT/'target/auth-keys'/sha(CONFIG)[:16]
    assert sha(keys/'openvm/app.vk')==metadata['app_vk_sha256']
    assert sha(Path(shutil.which('cargo-openvm')).resolve())==metadata['cli_binary_sha256']
    assert sha(ROOT/'fixtures/auth/corpus.json')==metadata['corpus_sha256']
    assert len({r['step'] for r in records})==len(records),'duplicate sample names'
    for row in records:
        assert row['returncode']==0,row['step']
        log=ANSI.sub('',(folder/row['log']).read_text())
        if row.get('phase') in ('pure','meter','smoke'):
            assert row['public_output_matches_host']
            match=re.search(r'Execution output: (\[[^\n]+\])',log)
            assert match
            if row['step']=='provider-unchecked-smoke':expected=[0x5a]*32
            else:
                input_path=Path(row['command'][row['command'].index('--input')+1])
                local_input=folder/input_path.name
                if local_input.is_file():
                    input_path=local_input
                expected=json.loads(input_path.read_text())['expected_public_values']
            assert json.loads(match[1])==expected
        if row.get('phase')=='meter':
            assert row['instructions']==int(re.search(r'Number of instructions executed: (\d+)',log)[1])
            assert row['estimated_trace_cells']==int(re.search(r'Total cost: (\d+)',log)[1])
            assert row['instructions_per_signature']==row['instructions']/row['batch']
            assert row['estimated_trace_cells_per_signature']==row['estimated_trace_cells']/row['batch']
        if row.get('sample_kind'):
            assert row['peak_rss_bytes']>0,row['step']
        if row.get('phase')=='prove':
            assert row['verified'] and row['proof_bytes']>0 and len(row['proof_sha256'])==64
            verify=next(r for r in records if r['step']==row['step'].removesuffix('-prove')+'-verify')
            assert verify['proof_sha256']==row['proof_sha256'] and verify['proof_bytes']==row['proof_bytes']
            assert 'Proof verified successfully!' in (folder/verify['log']).read_text()
            proof=Path(row['command'][row['command'].index('--proof')+1])
            if row.get('proof_discarded_after_verification'):assert not proof.exists()
            else:assert sha(proof)==row['proof_sha256']
    for batch in metadata['batches']:
        for scheme in SCHEMES:
            phases=['pure','meter']+(['prove','verify'] if batch in metadata['proof_batches'] else [])
            for phase in phases:
                for kind,count in [('measured',metadata['repeats']),('warmup',metadata['warmups'])]:
                    group=[r for r in records if r.get('batch')==batch and r.get('scheme')==scheme and r.get('phase')==phase and r.get('sample_kind')==kind]
                    assert len(group)==count,(batch,scheme,phase,kind,len(group))
            meters=[r for r in records if r.get('batch')==batch and r.get('scheme')==scheme and r.get('phase')=='meter']
            assert len({r['instructions'] for r in meters})==1
            assert len({r['estimated_trace_cells'] for r in meters})==1
    assert json.loads((folder/'summary.json').read_text())==summary(records),'derived statistics mismatch'
    return {'compiled_source_harness_cli_executable_config_corpus_key_hashes_match':True,
            'all_commands_succeeded':True,'proofs_generated_and_verified':len([r for r in records if r.get('phase')=='prove']),
            'measured_proofs':len([r for r in records if r.get('phase')=='prove' and r.get('sample_kind')=='measured']),
            'measured_meter_samples':len([r for r in records if r.get('phase')=='meter' and r.get('sample_kind')=='measured']),
            'vm_smoke_commands':len([r for r in records if r.get('phase')=='smoke']),
            'deterministic_instruction_and_cell_counts_across_repeats':True,
            'unmeasured_proof_batches':sorted(set(metadata['batches'])-set(metadata['proof_batches'])),
            'added_post_freeze_helpers':sorted(p.name for p in (ROOT/'scripts').glob('*.py') if p.name not in metadata['harness_sha256'])}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    args=parser.parse_args()
    print(json.dumps(audit(args.folder.resolve()),indent=2))
