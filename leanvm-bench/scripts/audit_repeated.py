#!/usr/bin/env python3
"""Read-only consistency audit of frozen short runs (not a cryptographic proof verifier)."""
import json
from freeze import BASE,FROZEN,check,sha
from guest_smoke import parse

def main():
    check();out=BASE/'results/repeated';done=json.loads((out/'completed.json').read_text())
    assert done['completed'] and done['freeze_sha256']==sha(FROZEN)
    assert done['measurements_sha256']==sha(out/'measurements.json')
    records=json.loads((out/'measurements.json').read_text())['records'];assert len(records)==100
    corpus=json.loads((BASE/'fixtures/distinct128.json').read_text())['entries'];assert len(corpus)==128
    assert len({bytes.fromhex(e['pk'])+bytes.fromhex(e['message']) for e in corpus})==128
    assert len({bytes.fromhex(e['message']) for e in corpus})==128
    assert all(len(bytes.fromhex(e['signature']))==7740 for e in corpus)
    for row in records:
        log=out/row['log'];assert sha(log)==row['log_sha256'];assert row['returncode']==0
        for k,v in parse(log).items():assert row[k]==v,(row['name'],k)
    for n in [1,8,32,128]:
        group=out/f'n{n}';host=json.loads((group/'host.json').read_text());assert sha(group/'host.json')==done['host_receipts_sha256'][f'n{n}/host.json']
        assert len(host['records'])==6
        for index,h in enumerate(host['records']):
            assert h['index']==index and h['warmup']==(index==0)
            assert h['native_verified'] and h['adapter_verified'] and h['unique_claims']==n
            assert sha(group/h['proof_path'])==h['proof_sha256']
            assert (group/h['proof_path']).stat().st_size==h['proof_bytes']
            assert sha(group/h['input_path'])==h['input_sha256']
            for mode in ['direct','aggregate']:
                for phase in ['pure','meter']:
                    rows=[r for r in records if r.get('batch')==n and r.get('index')==index and r.get('mode')==mode and r.get('phase')==phase]
                    assert len(rows)==1;row=rows[0]
                    assert row['warmup']==(index==0) and row['commitment']==host['commitment']
                    expected=host['direct_input_sha256'] if mode=='direct' else h['input_sha256']
                    assert row['input_sha256']==expected
        assert sha(group/'direct.json')==host['direct_input_sha256']
    print(json.dumps({'passed':True,'native_aggregates_verified':24,'guest_runs_checked':96,'unique_claims_at_128':128,'frozen_manifest_sha256':sha(FROZEN)},indent=2))
if __name__=='__main__':main()
