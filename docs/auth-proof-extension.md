# Batch-128 authentication proof extension

The batch-128 extension is complete. All **12 prove and 12 verify commands**
succeeded, including one warmup and five measured samples per scheme. The
[128-proof report](../results/auth-proof128/REPORT.md) contains measured medians,
ranges, memory, proof sizes and ratios; the [read-only audit](../results/auth-proof128/audit-final.json)
passed. The [original report](../results/auth-repeated/REPORT.md) is preserved
as historical evidence of the earlier N=1/8 proof coverage.

Both schemes use the same frozen guest executable, App config, verifying key,
CLI binary and paired corpus as the base run. Batch 128 cycles **eight distinct
paired identities/messages/signatures sixteen times**. It does not introduce
128 independently generated signatures. Existing N=128 execution/meter samples
are reused; this extension adds only one proof warmup plus five measured proofs
for each scheme, with alternating scheme order and verification of every proof.
**Batch 32 is now the only base batch without proof measurements.**

## Reproduce the audit and report

Run measurements sequentially to avoid competing CPU workloads. Audit and
render an existing run only after `results/auth-proof128/completed.json` exists:

```sh
# Read-only; prints the audit result and fails closed on incomplete evidence.
python3 scripts/audit_auth_extension.py results/auth-proof128
# Audits first; writes only the new extension REPORT.md and audit-final.json.
python3 scripts/render_auth_extension.py results/auth-proof128
```

The independent audit checks:

- Base metadata hash; frozen source, base/extension/imported harness, CLI,
  executable, config, verifying-key and corpus hashes.
- Exact ordered runtime input bytes against the eight-entry cyclic corpus,
  plus matching hashes in base meter and extension proof/verify records.
- Exactly 12 prove and 12 verify commands for this five-repeat/one-warmup run,
  paired in the declared alternating order. Unexpected CLI options or
  segmentation overrides are rejected.
- Raw command headers, successful proof/verify messages, consecutive segment
  IDs, per-command peak RSS (macOS bytes or Linux KiB normalized to bytes),
  and parsed internal spans against each JSON record.
- Matching proof size/hash receipts. Retained proofs are rehashed; deleted
  proof bytes cannot be independently rehashed. For deleted proofs the audit
  checks paired runner receipts and raw successful verification logs.
- Combined base+extension summary equality, including medians/ranges, proof
  sizes, segments, RSS, internal proving, CLI wall time and equal-batch ratios.

CLI wall time remains the runner's `perf_counter` measurement; rounded external
`time` output is not substituted. The report distinguishes internal `app_prove`
from CLI proving/verification wall time and excludes warmups from statistics.
It also distinguishes reused base execution data from newly measured proofs.

These helpers are post-freeze additions. They neither modify the guest/harness
nor rerun cryptography or proofs. Local executable/CLI/key artifacts are still
required for strict identity checking. Input lookup prefers evidence colocated
in the current checkout over recorded old absolute paths.

The CLI App-verifier limitation is unchanged: it checks proof consistency without
binding the expected executable or public statement. Matching program/config
hashes and independently checked base outputs are additional benchmark evidence,
not a production proof-acceptance procedure.
