# Authentication proof extension: batch 128

**Completed and audited.** Timings are measured medians [min, max]; warmups are excluded.
Base-recorded host: macOS-27.2.1-arm64-arm-64bit; Apple M3 Pro; 36 GiB RAM; 12 logical CPUs; 6 Rayon threads.
The extension records matching compiled source, executable, config, verifying key and CLI hashes;
it inherits the base workload and does not independently recapture host hardware metadata.
The same App uses 6 Rayon threads, a 120,000,000-cell segmentation limit
and maximum trace height 2^22. Config SHA-256: `1849490d43b52f9cb0ccc2b0b51f1baa4d39c4a353f8137a888d6737e8392f81`.
The App config is RV32 I/M + IO + Keccak + secp256k1 modular/ECC; both schemes use one executable.

Each scheme/batch has 1 warmup and 5 measured proof samples, alternating scheme order.
All 12 extension prove commands have matching successful verification commands.
The execution/meter samples below are reused from the completed base experiment, not newly timed here.

**Batch 128 cycles the same 8 paired identity/message/signature entries 16 times.**
These are not independent fresh signatures for every batch position. Signing and message hashing remain outside guest timing.

## Proof timing and memory

| Batch | Scheme | Internal app_prove, s | CLI prove wall, s | CLI verify wall, s | Peak proving RSS, MiB |
| ---: | --- | ---: | ---: | ---: | ---: |
| 128 | ecdsa-recover | 21.900 [21.300, 22.100] | 57.265 [56.050, 57.831] | 10.721 [10.691, 10.759] | 2,734.438 [2,696.344, 2,739.359] |
| 128 | leansphincs-full-native | 285.000 [280.000, 287.000] | 550.939 [546.803, 553.841] | 79.562 [79.338, 80.103] | 3,452.891 [3,305.062, 3,466.922] |

| Batch | Scheme | Proof bytes, median [min,max] | Segments, median [min,max] | Peak verification RSS, MiB |
| ---: | --- | ---: | ---: | ---: |
| 128 | ecdsa-recover | 89,808,180 [89,808,180, 89,808,180] | 8 [8, 8] | 120.938 [120.875, 120.984] |
| 128 | leansphincs-full-native | 672,920,636 [672,920,636, 672,920,636] | 100 [100, 100] | 782.844 [782.797, 782.953] |

Internal `app_prove` is the printed inclusive span and excludes CLI serialization.
CLI proving wall includes startup/loading/serialization; CLI verification wall includes proof loading.
RSS is each command’s `/usr/bin/time` maximum, normalized to bytes then shown in MiB.
Raw consecutive segment IDs, internal spans and RSS units were checked against every sample.

## Reused execution/cost and equal-batch ratios

| Batch | Scheme | Instructions / signature | Estimated trace cells / signature |
| ---: | --- | ---: | ---: |
| 128 | ecdsa-recover | 23,712.375 | 4,593,856.164 |
| 128 | leansphincs-full-native | 108,161.438 | 62,014,918.320 |

Ratios are **leanSPHINCS / ECDSA** for the same App/config and batch.

| Batch | Instruction ratio | Trace-cell ratio | Internal proving ratio | CLI proving wall ratio |
| ---: | ---: | ---: | ---: | ---: |
| 128 | 4.561× | 13.500× | 13.014× | 9.621× |

**Across the base and this extension, only batch 32 remains unproved.**

The [original base report](../auth-repeated/REPORT.md) remains unchanged as the historical N=1/8 proof report.
It correctly describes coverage at that earlier time. This extension adds only the batches listed above.

## Audit scope and limitations

The read-only audit checks the base metadata hash, original/extension/imported harness hashes,
compiled source, CLI, executable, config, verifying key and exact ordered corpus input bytes.
It checks complete prove/verify pairs, sample ordering, raw timing/RSS/segment logs and rederives
the combined base+extension medians, ranges, ratios, proof-size and segment statistics.
Retained proof files independently rehashed: 0; proofs deleted after recorded successful verification: 12.
Deleted proof sizes/digests are runner receipts checked for agreement between prove and verify records;
their missing bytes cannot be independently rehashed. The audit does not rerun proof verification.

The checked Alloy path enforces transaction low-s and compares the recovered Ethereum address
against the expected identity; unchecked high-s behavior is covered by the earlier untimed smoke.
leanSPHINCS uses its existing public-key identity. Signature witnesses remain 65 versus 7,740 bytes.
Trace cells are not guest cycles. Results are local repeated measurements, not confidence intervals.

CLI `verify app` checks internal proof consistency but does not bind an expected executable or public statement.
The shared App identity and base execution outputs are checked separately; no production acceptance claim is made.

Evidence: [extension metadata](metadata.json), [samples](measurements.json), [combined summary](summary.json),
[read-only audit](audit-final.json), [base metadata](../auth-repeated/metadata.json), and the raw per-command logs.
