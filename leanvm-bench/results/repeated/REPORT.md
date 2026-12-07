# Repeated leanVM → OpenVM measurements

**At N128, aggregate verification does not accelerate this OpenVM guest: it costs 6.7060× the direct-verification trace cells.** This is a measured execution/cell result, not a proof wall-time ratio. The separate [single-sample N128 App proof run](../outer128/REPORT.md) is complete and both proofs verified. Its internal proving observations were 331 s direct and 4581 s aggregate, not a cell-derived estimate or a median.

Hardware: Apple M3 Pro, 36 GiB, 12 logical CPUs; six prover threads. Host target CPU native. ProductName:		macOS; ProductVersion:		27.2.1; BuildVersion:		26B131.

Each N uses one warmup and five measured samples. All 24 host aggregates were produced and verified by upstream and the adapter; all 96 actual guest pure/meter runs matched expected public outputs. The corpus contains 128 distinct messages and (pk,message) pairs with eight deterministic test keys. No signing occurs in measurements.

## Native aggregation

Seconds: median [min,max], excluding warmup. Aggregate includes witness generation/proving and the raw-input clone. Serialization and native verification are separately timed. Cold setup is a single separately measured value per batch process.

| N | Warm aggregate s | Native inner verify s | Serialize s | Inner proof bytes | Cold setup s |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.0393395 [0.0383506, 0.0400461] | 0.00654854 [0.00645342, 0.00671067] | 5.291e-06 [4.75e-06, 5.833e-06] | 236224 [236224, 236224] | 0.547273 |
| 8 | 0.0720727 [0.0717027, 0.0724575] | 0.00715808 [0.00692558, 0.00724337] | 5.25e-06 [4.833e-06, 9.5e-06] | 222000 [222000, 222000] | 0.555571 |
| 32 | 0.163626 [0.16018, 0.174555] | 0.00720404 [0.00698029, 0.00737767] | 6.125e-06 [5.875e-06, 6.125e-06] | 259552 [259552, 259552] | 0.551277 |
| 128 | 0.537234 [0.52531, 0.629568] | 0.00742025 [0.00721175, 0.00758904] | 7.042e-06 [6.875e-06, 1.4167e-05] | 289600 [289600, 289600] | 0.556176 |

## Actual OpenVM guest

Same binary, configuration and ordered public statement for direct and aggregate. One warmup + five measured executions for each mode/phase; ordering alternates per repeat. Pure internal spans are CLI-printed and rounded; CLI wall includes startup/I/O.

| N | Mode | Instructions median | Estimated trace cells median | Pure internal s median [min,max] | Pure CLI s median [min,max] |
|---:|:---|---:|---:|---:|---:|
| 1 | direct | 109,056 | 62,191,317 | 0.000452 [0.000418, 0.000474] | 0.489455 [0.485791, 0.499622] |
| 1 | aggregate | 554,150,351 | 50,425,471,286 | 1.5 [1.46, 1.61] | 2.00758 [1.95715, 2.09379] |
| 8 | direct | 868,400 | 496,479,996 | 0.00326 [0.00319, 0.00335] | 0.504895 [0.493295, 0.550774] |
| 8 | aggregate | 564,718,833 | 51,448,810,695 | 1.51 [1.5, 1.52] | 2.00844 [2.00177, 2.02794] |
| 32 | direct | 3,497,206 | 1,987,529,855 | 0.0133 [0.0128, 0.0137] | 0.513671 [0.512838, 0.517257] |
| 32 | aggregate | 572,006,161 | 52,145,923,442 | 1.54 [1.53, 1.55] | 2.03663 [2.02917, 2.0661] |
| 128 | direct | 14,142,816 | 7,962,335,229 | 0.054 [0.0508, 0.0545] | 0.560899 [0.548149, 0.568853] |
| 128 | aggregate | 584,602,903 | 53,395,718,497 | 1.56 [1.55, 1.59] | 2.055 [2.04664, 2.08249] |

| N | Aggregate/direct instructions | Aggregate/direct cells | Unique proof hashes across 6 host invocations |
|---:|---:|---:|---:|
| 1 | 5081.3376 | 810.8121 | 1 |
| 8 | 650.2981 | 103.6272 | 1 |
| 32 | 163.5609 | 26.2365 | 1 |
| 128 | 41.3357 | 6.7060 | 1 |

Equal inner-proof hashes reflect deterministic output from separately executed/verified host invocations; they do not represent independent random proofs. Counts include runtime input, loading the 5.25 MiB trusted prepared program, complete checked verification and public commitment. Ordinary Keccak-256 is native; raw Fiat–Shamir Keccak-f and GF(2^64/128) remain software. No bytecode evaluation is skipped.

## Sequencer cost criterion

`T_native_aggregate + T_outer_aggregate < T_outer_direct`

Compare consistent boundaries. Native serialization/transfer and cold setup must be added where applicable. Outer proving includes execution, so pure guest time is not added again. On shared six cores, aggregation and outer proving contend for resources; overlapping them is not free. Additional pipeline cores require a separate CPU/memory/throughput comparison. Results apply to this OpenVM v1.7 configuration.

| N128 outer path | Internal app_prove | CLI prove wall | Proof verification | Samples |
|:---|:---|:---|:---|:---|
| direct | 331 s | 591.877350 s | Verified; CLI 79.489205 s | 1 |
| aggregate | 4581 s | 6254.047259 s | Verified; CLI 492.329044 s | 1 |

The outer runs had no dedicated warmup and executed direct before aggregate. These single observations have no statistical-significance claim. Native median + single outer generation-time estimates are **13.8415× internal** and **10.5674× CLI**, not a measured end-to-end pipeline. See the [outer report](../outer128/REPORT.md) for bytes/hashes, 100/1283 segments, verification and resource records. CLI wall includes encoding/file I/O; no component profiling or cell-to-proof-time conversion is claimed. Scope is native inner proving + OpenVM App proof for this 128-signature experiment, excluding recursive aggregation/final SNARK, on-chain work, transaction business execution and signature generation.

## Evidence and limits

- [Raw measurement records](measurements.json), [completion receipt](completed.json), [frozen manifest](../frozen-manifest.json). Native batch receipts: [N1](n1/host.json), [N8](n8/host.json), [N32](n32/host.json), [N128](n128/host.json).
- [Guest negative checks](../preflight/guest128-checks.json), [static guest audit](../preflight/guest-static-audit-final.json), [host tests](../preflight/host-native-tests.log), [helper tests](../preflight/helper-tests-final.log).
- Raw repeated inputs and small inner proofs are retained for hash audit. Peak RSS is measured by `/usr/bin/time -l`: host covers the entire batch process (setup + warmup + five samples), guest covers one CLI process. It is not per-sample host RSS.
- OS-reported process instructions/cycles are not guest cycles. Trace cells are estimated execution cost, not cycles.
- CLI verify app checks internal proof validity without checking expected program/public inputs. Public execution commitments were checked separately. This is an experimental benchmark, not production proof acceptance.
- Earlier generic-CPU single preflight measurements are historical; this table uses only the frozen native-CPU repeated run.
