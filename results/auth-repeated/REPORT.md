# Shared-config authentication measurements

macOS-27.2.1-arm64-arm-64bit; Apple M3 Pro; 36 GiB RAM; 12 logical CPUs; 6 Rayon threads.
One shared executable,
OpenVM v1.7.0 RV32 I/M + IO + Keccak + secp256k1 modular/ECC config.
Segmentation: 120,000,000 cells; maximum trace height 2^22.
Config SHA-256: `1849490d43b52f9cb0ccc2b0b51f1baa4d39c4a353f8137a888d6737e8392f81` (see frozen metadata).
Each measured row has 5 samples after 1 warmup, with alternating scheme order.
Timings show **median [min, max]**. Warmups are excluded. Both schemes use
the same eight message digests; larger batches cycle eight distinct identities/signatures.

## Execution and cost

| Batch | Scheme | Instructions / signature | Trace cells / signature | Internal execute, ms | CLI execute wall, ms |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | ecdsa-recover | 24,577.000 | 4,783,497.000 | 0.856 [0.813, 0.914] | 54.568 [52.550, 115.577] |
| 1 | leansphincs-full-native | 108,640.000 | 62,156,044.000 | 0.447 [0.415, 0.536] | 58.344 [52.929, 62.924] |
| 8 | ecdsa-recover | 23,832.375 | 4,617,948.625 | 6.310 [6.160, 6.590] | 60.401 [57.686, 65.869] |
| 8 | leansphincs-full-native | 108,222.375 | 62,031,940.625 | 3.390 [3.340, 3.480] | 59.950 [55.852, 93.574] |
| 32 | ecdsa-recover | 23,736.375 | 4,598,674.656 | 25.500 [25.200, 26.000] | 84.393 [80.913, 87.705] |
| 32 | leansphincs-full-native | 108,173.625 | 62,018,322.781 | 13.600 [13.500, 16.500] | 74.282 [72.102, 84.181] |
| 128 | ecdsa-recover | 23,712.375 | 4,593,856.164 | 100.000 [99.300, 132.000] | 158.443 [156.518, 197.081] |
| 128 | leansphincs-full-native | 108,161.438 | 62,014,918.320 | 53.100 [52.300, 58.100] | 119.194 [112.766, 124.015] |

Instruction and cell totals were identical across repeats for each input.
`Total cost` means estimated trace cells; no guest cycle or dynamic per-opcode counts are available.

## Application proofs

| Batch | Scheme | Internal app_prove, s | CLI prove wall, s | CLI verify wall, s | Proof bytes (median) | Segments | Peak proving RSS, MiB |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | ecdsa-recover | 1.740 [1.320, 2.230] | 6.385 [6.183, 7.670] | 1.401 [1.370, 1.504] | 11,226,929 | 1 | 1971.641 [1969.203, 1977.422] |
| 1 | leansphincs-full-native | 2.970 [2.780, 4.020] | 5.946 [5.784, 7.320] | 0.848 [0.845, 0.915] | 6,824,537 | 1 | 2609.438 [2602.906, 2613.844] |
| 8 | ecdsa-recover | 2.250 [1.990, 2.760] | 7.309 [6.777, 7.748] | 1.458 [1.384, 1.502] | 11,226,929 | 1 | 2223.656 [2222.125, 2243.188] |
| 8 | leansphincs-full-native | 20.200 [19.500, 25.400] | 40.632 [39.073, 45.468] | 5.871 [5.702, 6.060] | 47,198,615 | 7 | 2716.922 [2710.328, 2722.641] |

All generated proofs, including warmups, passed CLI `verify app` before optional deletion.
Proof sizes/hashes and verification logs are retained. CLI proving wall includes serialization;
`app_prove` is an inclusive internal span with printed precision. Verification wall includes loading.
Per-command peak RSS comes from `/usr/bin/time`, normalized to bytes by the harness and converted here to MiB.
**Batch 32/128 proofs were not run.** Their rows measure execution and trace cost only.

## Equal-batch ratios: leanSPHINCS / ECDSA

| Batch | Instructions | Trace cells | Internal app_prove | CLI prove wall |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 4.420× | 12.994× | 1.707× | 0.931× |
| 8 | 4.541× | 13.433× | 8.978× | 5.559× |
| 32 | 4.557× | 13.486× | not measured | not measured |
| 128 | 4.561× | 13.500× | not measured | not measured |

## Interpretation and scope

The proof wall-time and internal proving ratios can differ because serialized proof sizes
and CLI overhead differ. These repeated samples quantify local variability, not population
confidence intervals. Scheme order alternates but this is one machine/run.

Private signature bytes are 65 for ECDSA and 7,740 for leanSPHINCS; each entry also has
32-byte identity, 32-byte digest, and 4-byte length. ECDSA identity is a zero-padded Ethereum
address; lean identity is its public key. These are different authentication schemes.
Signing and digest generation are excluded. Mutated recovery must match the expected sender.

The checked Alloy entry enforces transaction low-s. Raw unchecked high-s normalization
and parity are tested separately in an untimed VM smoke. This is not an EVM gas benchmark.

CLI `verify app` checks internal proof consistency, not expected program identity/public statement.
The harness records executable/config/key hashes and checks run output against host expectations.
The original lean-only results use another config/corpus/wrapper and are not ratio baselines.

Sources: [metadata](metadata.json), [summary](summary.json), [measurements](measurements.json),
[final read-only audit](audit-final.json), and per-command raw logs in this directory.
