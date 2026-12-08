# OpenVM v2: comparison of 128 authentication claims

**Local testing has stopped.** Completed observations cover native host execution, guest pure and metered execution in all four modes, and outer proving and binding verification for ECDSA and direct. The user cancelled both aggregate outer runs. All 48 guest observations were retained. See the [README](README.md) for reproduction commands.

## Modes and scope

The same guest binary and union VM configuration select among four modes at runtime.

| Mode | Authentication work | Standard Keccak-256 | Raw Keccak-f in the leanVM transcript |
|---|---|---|---|
| ECDSA | Use Alloy `recover_signer` with the OpenVM v2 k256 provider to recover the address, then compare it with the expected sender | native | Not applicable |
| direct | Verify each full-native leanSPHINCS signature individually | native | Not applicable |
| aggregate software | Verify the same leanVM inner proof | native | Original software implementation |
| aggregate native | Run the identical aggregate verifier | native | v2 `native_keccakf` |

All modes receive the same **128 distinct 32-byte prehashed messages** in the same order. The three leanSPHINCS paths reuse the same signatures and identities. ECDSA rotates through 8 public, deterministic TESTONLY keys and generates 128 unique signatures, so there is no reuse of 8 existing signatures. The workload covers authentication only. It excludes signature generation, full transaction RLP processing, state execution, OpenVM recursive aggregation through the final SNARK, and on-chain verification.

The three lean modes produce the same ordered authentication commitment.

```text
1e2fdbe9b3d0086a60f9a93157ae78720577bfc127cdf65c3d543bbcdaeb3526
```

ECDSA uses its own scheme and sender identity. Its expected output was computed independently.

```text
0298ac763ba3dbd2e0c741b081f4e02710b0682983caa8ab79ab224ca3905fa7
```

Only the difference between the two aggregate modes is used to isolate the effect of raw Keccak-f. Both retain the overwrite sponge, transcript domain separation, the nonce and challenge flow, and all GKR, sumcheck, WHIR, Merkle, bytecode evaluation, expected-claim, and exact proof consumption checks. Both use the raw permutation without substituting Keccak-256, and both perform full protocol verification. [Source changes and provenance](vendor/verifier/PROVENANCE.md)

## Frozen configuration and measurement methods

| Item | Configuration |
|---|---|
| OpenVM | v2.0.0, `15a7ab6baed03d75050dbef2bbad4b4e98fb8dba` |
| leanVM | `b813e6792f81be77b6b6bef8baae539a0426fe48`, original prepared program |
| Inner security parameters | 125 bits, `log_inv_rate = 1` |
| Outer App security parameters | v2 default `app_params_with_100_bits_security(MAX_APP_LOG_STACKED_HEIGHT)` |
| Segmentation | Same for all four modes, `--segment-max-memory 2147483648` (2 GiB byte budget) |
| Threads | 6, with no exclusive allocation of 6 CPU cores implied |
| Native host build | `nightly-2026-12-07`, `-C target-cpu=native`, with an actual build receipt |
| Guest / CLI / SDK helper | `nightly-2026-01-18`, with tco disabled in the CLI |
| Platform | Shared M3 Pro desktop with 36 GiB of memory, recorded as macOS 27.2.1 / arm64 at freeze time |

The [frozen manifest](results/freeze-v2/frozen.json) records the exact compiler, configuration, source, inputs, keys, ELF, exe, and binary hashes. This run referenced the manifest with SHA-256 `7d0a56c8a2a84f22e886767e8a6413b9141d39fd329d79f2ea0b6b92232470fd`. [Freeze reference record](results/formal-v2/freeze-reference.json)

Native inner aggregation ran 1 warmup and 5 measured repetitions in one process, with separate timings for setup, serialization, and native verification. For each guest mode, pure and metered execution each ran 1 warmup and 5 measured repetitions in separate CLI processes. The mode order rotated each round. There were 48 runs in total, including 8 warmups. Outer proving started after all pure and metered runs finished. ECDSA and direct completed. The user first cancelled the software outer run and later stopped the native outer run after it was resumed separately. Host and guest measurements were carried forward during the continuation. Each completed outer mode has **one proving observation and one verification observation**, so outer medians are unavailable.

Resource records collected successfully come from each independent process's `wait4` call and include wall time, user CPU time, system CPU time, and peak RSS. On this platform, RSS is reported in bytes. The parent processes for both aggregate outer runs terminated during cancellation, leaving no final `wait4` wall, CPU, or RSS records. CPU seconds measure cumulative CPU time and cannot be treated as wall seconds or added directly to wall time. SHA-256 hashes were retained for all raw logs.

## Native leanVM inner proof

All timings below are for N128. Measured repetitions exclude the warmup at index 0.

| Stage | Value | Measurement |
|---|---:|---|
| Cold setup | 0.544064667 s | A single cold setup, reported separately |
| Aggregate generation | 0.522993166 s | Median of 5 runs |
| Serialization | 6.583 µs (0.000006583 s) | Median of 5 runs |
| Native verification | 7.280167 ms (0.007280167 s) | Median of 5 runs, using the original leanVM host verifier |
| Inner proof size | 289,600 B | Identical across all 6 runs |

The 5 raw aggregation times were `0.526034375, 0.551189792, 0.518807458, 0.522993166, 0.519410208 s`. All 6 runs regenerated the proof and produced the same serialized proof hash, so the 6 records represent identical proof content. Measured guest runs consistently used the first post-warmup record (index 1). [Raw host records](results/formal-v2/native/host.json), [fresh input and proof references](results/formal-v2/fresh-input-references.json)

Each of the 6 generation records passed both software and native checks in the actual guest, for 12 correctness checks outside the measured guest runs. [Correctness results](results/formal-v2/fresh-proof-correctness/completed.json)

The entire native host process took `4.437099959 s` wall time, `18.387856 s` user CPU time, and `0.437831 s` system CPU time, with a peak RSS of `2,113,748,992 B`. These figures cover setup, warmup, repetitions, serialization, verification, and other work across the entire process. They cannot be used as resource or latency measurements for one aggregation. [Process receipt](results/formal-v2/native-steady.process.json)

## Guest pure and metered execution

Timings are medians of 5 runs after excluding warmups. Instruction and cell counts were identical across all 5 metered runs for each mode.

| Mode | Median pure `execute_e1` (s) | Median pure CLI wall time (s) | Median metered CLI wall time (s) | Instructions | Cells |
|---|---:|---:|---:|---:|---:|
| ECDSA | 0.101 | 0.570984375 | 4.539545416 | 3,386,060 | 189,436,876 |
| direct | 0.108 | 0.592036708 | 4.345316791 | 29,453,231 | 5,378,801,091 |
| aggregate software | 1.65 | 2.122216250 | 5.968620916 | 587,331,111 | 23,073,450,576 |
| aggregate native | 1.53 | 2.012395500 | 6.174398375 | 550,293,849 | 21,663,454,751 |

The `execute_e1` timings were extracted from the saved raw pure execution logs. The frozen harness did not recognize this span name in `reported_internal_spans`, so the empty list gives no timing information. The App internal timings retain the original logs' precision of roughly three significant figures. CLI wall time comes from timing independent processes and includes startup, artifact loading, and other overhead. Report it separately from App internal time. Variations in metered CLI wall time cannot substitute for deterministic cell costs.

Using native raw Keccak-f in the same v2 aggregate verifier reduced instructions by about **6.3060%** and cells by about **6.1109%**. The rounded pure execution medians went from `1.65 → 1.53 s`, a reduction of about **7.27%** across five observations on this shared machine. These observations do not establish a general speedup in an isolated environment. The median metered CLI wall time increased, so both timing measures matter when interpreting the results. Both aggregate modes had higher cell costs than direct, and these data do not support the claim that native raw Keccak-f makes aggregation cheaper than direct.

Evidence for each mode is stored in `results/formal-v2/{mode}-{pure,meter}-{1..5}.log` and the corresponding `.process.json` files. [Software meter index 1](results/formal-v2/aggregate-software-meter-1.process.json), [native meter index 1](results/formal-v2/aggregate-native-meter-1.process.json), [ECDSA pure index 1](results/formal-v2/ecdsa-pure-1.log)

## Outer proving with one observation per completed mode

**Both local aggregate outer runs were cancelled.** The `app_prove` column uses the rounded internal span from the CLI log. Wall and CPU times come from the process receipts. The table preserves each source's precision.

| Mode | `app_prove` (s) | CLI wall time (s) | User CPU (s) | System CPU (s) | Peak RSS (B) | Segments | Proof (B) |
|---|---:|---:|---:|---:|---:|---:|---:|
| ECDSA | 66.1 | 70.455627541 | 346.119740 | 9.053942 | 11,419,697,152 | 5 | 3,646,852 |
| direct | 665 | 669.269710667 | 3,451.564126 | 57.905775 | 11,172,937,728 | 53 | 38,579,505 |
| aggregate software | Cancelled by the user | — | — | — | — | — | — |
| aggregate native | Cancelled by the user | — | — | — | — | — | — |

The 2 GiB budget controls segmentation. Proving reached about 11 GB RSS in this run, so the budget cannot be cited as a 2 GiB process RSS limit. [ECDSA prove receipt](results/formal-v2/ecdsa-prove.process.json), [direct prove receipt](results/formal-v2/direct-prove.process.json)

Before cancellation, `ps` reported an elapsed time of `01:19:28` for the software run, an **observed lower bound of 4,768 s (79 min 28 s)**. The software prover and parent harness then received SIGTERM, and the parent session exited with code 143. The observation gives no completed `app_prove` time, full CLI wall time, or total proving cost. The partial log is only 663 B, and tracing had not flushed a complete `app_prove` span. The log cannot establish total time, final segment count, proof size, or verification outcome. [Cancellation receipt](results/formal-v2/aggregate-software-cancelled.json)

The native-only continuation reused the original frozen configuration and fresh input hashes, retained all 48 existing guest samples, and carried forward the native host and guest measurements. The user then stopped all local testing. Before the stop, `ps` reported a native elapsed time of `21:14`, an **observed lower bound of 1,274 s (21 min 14 s)**. The parent process exited with code 143, leaving no complete outer proof, final `app_prove` time, or final `wait4` resource record. [Continuation startup receipt](results/formal-v2/resume-native-start.json), [all tests stopped receipt](results/formal-v2/all-tests-stopped.json)

The table records the SHA-256 hashes of the completed proofs.

| Mode | Proof SHA-256 |
|---|---|
| ECDSA | `97f1722011739dbbf1d15dbba489cc246d053e0ccc10e1cf7ea4d3e48da497b9` |
| direct | `58d0b476cc1adc164af3dc56ee45e5ee23bfd5033fcfa8e137facbea9ba5d6b1` |
| aggregate software | Cancelled by the user before an outer proof completed |
| aggregate native | Cancelled by the user before an outer proof completed |

## Outer verification and output binding

CLI verification provides an additional cryptographic check. The App-only SDK helper performs the authoritative binding check. It uses the known app.vk and the `app_exe_commit` independently frozen from app.pk and exe, requires an exact match with the 32 canonical public bytes precomputed by the host, and checks that any extra padding is zero. The helper takes the expected output from the host precomputation. It neither fabricates a recursive `app_vm_commit` nor generates recursive keys.

| Mode | SDK internal verification (s) | Executable and expected public output binding |
|---|---:|---|
| ECDSA | 0.209123083 | Passed |
| direct | 1.905314541 | Passed |
| aggregate software | Not run | No completed outer binding receipt |
| aggregate native | Not run | No completed outer binding receipt |

SDK internal verification is timed separately from the full helper process, which also includes file hashing, proof decoding, and other checks. Each verification process below has one observation.

| Verification process | Wall time (s) | User CPU (s) | System CPU (s) | Peak RSS (B) |
|---|---:|---:|---:|---:|
| ECDSA CLI | 0.220629333 | 0.215304 | 0.004524 | 31,358,976 |
| ECDSA binding helper | 0.321360375 | 0.296167 | 0.010289 | 60,293,120 |
| direct CLI | 1.938571958 | 1.922466 | 0.014768 | 113,459,200 |
| direct binding helper | 2.116823875 | 2.084542 | 0.023904 | 142,491,648 |

[ECDSA binding receipt](results/formal-v2/ecdsa-bound.json), [direct binding receipt](results/formal-v2/direct-bound.json). [ECDSA CLI](results/formal-v2/ecdsa-cli-verify.process.json), [ECDSA helper](results/formal-v2/ecdsa-bound-verify.process.json), [direct CLI](results/formal-v2/direct-cli-verify.process.json), and [direct helper](results/formal-v2/direct-bound-verify.process.json) resource receipts.

## Serial cost estimation method

The original plan used this formula to estimate the serial cost of the local aggregate native path.

```text
Estimated serial cost = Median of 5 inner generation runs + One outer app_prove internal time for the mode
                      = 0.522993166 s + T_outer
```

| Path | Calculation | Status |
|---|---|---|
| aggregate software | Unavailable without a completed outer internal time | Cancelled by the user, with only guest data retained |
| aggregate native | `0.522993166 s + T_native_outer` | Cancelled by the user, with no complete outer internal time |

The software run's 4,768 s and the native run's 1,274 s are both lower bounds observed with `ps`. Neither run has the complete timings needed to calculate serial cost or outer speedup.

This estimate combines statistics from different stages and **cannot be reported as measured end-to-end pipeline latency or an end-to-end median**. Cold setup, serialization, native verification, CLI startup, and final outer verification are reported separately and excluded from this calculation. Report the estimate at the precision supported by the rounded outer log. ECDSA and direct have no leanVM inner generation stage in this comparison.

## Evidence and limitations

All 51 positive and negative N128 cases passed for the final guest. The cases cover wrong identities or messages, invalid signatures or proofs, truncation, trailing data, duplicate, deleted, or reordered entries, and deferred binding, among others. Reordering valid entries changes the ordered output. [Final preflight receipt](results/preflight/guest-cases128-final/completed.json)

The shared desktop used system swap. A system snapshot during direct proving recorded `used = 9005.19M`. It was collected during the run and reports system-wide usage, so it provides neither a pre-run baseline nor per-process attribution. It cannot quantify paging costs for any mode or be used to correct timings. These observations came from a shared environment with no exclusive allocation or isolation. [System memory snapshot](results/formal-v2/system-memory-during-direct.json)

CPU activity was relatively low when native outer proving started. During the run, unrelated cargo and rustc builds (`nightly-2026-03-17`) ran concurrently and were left running. The observed interval before cancellation overlapped with those tasks, and the snapshot cannot quantify their impact on any mode. The native timing is incomplete, so the native-to-direct outer time ratio is unavailable. Cumulative CPU times do not account for differences in temperature, clock frequency, or scheduling on a shared machine. Deterministic guest instruction and cell counts remain valid. They cannot be used to convert wall times affected by contention into isolated performance estimates. [Concurrent builds during the native run](results/formal-v2/system-contention-during-native.json)

OpenVM v1 and v2 differ in App security configuration, proof format, and segmentation interface. This report covers v2. Any later v1-to-v2 comparison must be reported separately, and the overall cross-version change cannot be attributed to raw Keccak-f. The two v2 aggregate modes form the controlled software comparison for raw Keccak-f because they use the same binary, configuration, security parameters, inputs, and proof.

The evidence for the local results includes the ECDSA and direct binding receipts, both stop receipts, the frozen manifest, and the supplemental log parsing results. The stop receipts record `all_four_outer_completed=false`, `verified_outer_modes=["ecdsa","direct"]`, and `cancelled_outer_modes=["aggregate-software","aggregate-native"]`. The local tables contain only observations from this machine. The conclusions apply to this machine, this fixed N128 workload, and these security parameters. They do not extrapolate to production keys, full transaction throughput, or on-chain costs. [Separately published and verified GPU results](../vast-v2/RESULTS.md)
