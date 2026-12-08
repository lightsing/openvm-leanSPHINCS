# OpenVM v2 proving results on an RTX 3090 · 2026-12-08

**A single RTX 3090 completed all three OpenVM App proofs for this batch of 128 authentication claims.** All three passed CLI verification and SDK binding verification. The highest sampled GPU memory use was 5,196 MiB. For the centralized-sequencer scenario considered here, generating a leanVM aggregate proof and then proving its verification serially was slower than verifying leanSPHINCS directly. Adding inner generation and serialization to the internal outer timing gives about **209.6 s versus 29 s (7.23×)**. Using CLI wall time for the outer stage gives about **213.49 s versus 32.05 s (6.66×)**. [Raw GPU measurements](results/rtx3090-20261208/gpu-n128/measurements.json) · [Same-machine leanVM measurements](results/rtx3090-20261208/native-n128/host.json)

## Three results on the same GPU

OpenVM v2.0.0 was pinned to `15a7ab6baed03d75050dbef2bbad4b4e98fb8dba`. The CLI build used `parallel,metrics,cuda`, `CUDA_ARCH=86`, and `nightly-2026-01-18`. The machine ran Ubuntu 24.04 and CUDA Toolkit 12.9.1 on an RTX 3090 with 24 GiB of GPU memory and a Xeon E5-2690 v4. All three runs used the original frozen guest, App keys, and their respective frozen inputs, with 6 threads and a 2 GiB segmentation threshold. The App parameters provide 100-bit security, and the leanVM inner parameters provide 125-bit security. Each path handles the same 128 distinct 32-byte prehashed messages with 8 rotating TESTONLY keys. Each mode has one outer sample. Measurements cover App proving and verification. Full transaction execution, recursive aggregation, and SNARK proving are separate workloads. [Run manifest](results/rtx3090-20261208/gpu-n128/run-manifest.json) · [Original frozen manifest](../v2-bench/results/freeze-v2/frozen.json)

| N=128 path | Internal `app_prove` (s) | CLI prove wall time (s) | Segments | App proof (B) | Peak sampled GPU memory (MiB) |
|---|---:|---:|---:|---:|---:|
| aggregate-native (verify a leanVM aggregate proof with native Keccak-f) | 208 | 211.915 | 381 | 236,709,698 | 5,196 |
| ECDSA (recover with Alloy and compare with the expected sender) | 5.69 | 8.605 | 4 | 2,956,851 | 5,156 |
| direct (verify each leanSPHINCS signature individually) | 29 | 32.048 | 51 | 37,200,544 | 5,196 |

The `app_prove` values retain the rounding of the original logs. CLI wall time includes startup, loading, and proof output. GPU memory is the highest whole-card reading sampled at 1 s intervals. Brief peaks can fall between samples. The 2 GiB threshold controls segmentation, and whole-card usage can exceed it. [Per-mode logs and measurement index](results/rtx3090-20261208/gpu-n128/measurements.json)

| Path | CLI verify wall time (s) | SDK internal verification (s) | SDK helper wall time (s) | CLI verification / SDK binding |
|---|---:|---:|---:|---|
| aggregate-native | 21.139 | 19.697 | 21.817 | Passed / Passed |
| ECDSA | 0.593 | 0.314 | 0.539 | Passed / Passed |
| direct | 4.094 | 3.591 | 4.095 | Passed / Passed |

The SDK helper verifies each proof with the known `app.vk` and checks the independently computed executable commitment and expected 32-byte public output. The aggregate-native and direct modes produce the same ordered authentication commitment. The binding receipts in the raw measurements include each proof's SHA-256, segment count, and public output. [Binding receipts](results/rtx3090-20261208/gpu-n128/measurements.json)

## Same-machine leanVM inner proving and serial cost

Inner proofs were generated on the CPU of the same machine with 6 threads. The native host was built with `nightly-2026-12-07` and `-C target-cpu=native`. One process ran one warmup and five measured repetitions. Cold setup was timed once and reported separately. All other timings are medians of the five measured repetitions. [Raw inner proof records](results/rtx3090-20261208/native-n128/host.json)

| Inner stage | Time |
|---|---:|
| Cold setup | 1.496046 s |
| Aggregate proof generation | 1.572438 s |
| Proof serialization | 36.963 µs |
| Native leanVM verification | 24.330609 ms |

All six runs regenerated the inner proof. They produced identical 289,600 B proofs with SHA-256 `21b361f9c2fe5b3e50a5cd15b538eb560a531899bcae1c4aa71260debf3cb9e5`, matching the original fixture. All six newly generated aggregate-native inputs were equal to the frozen input used for the measured GPU proof when parsed as JSON objects. JSON whitespace differences yield different SHA-256 hashes for the raw text bytes. [Inner input binding receipt](results/rtx3090-20261208/fresh-inner-binding.json) · [Original fixture](../v2-bench/fixtures/aggregate128.proof)

| Outer timing measure used for the serial comparison | aggregate-native (inner generation + serialization + outer) | direct (outer) | Ratio |
|---|---:|---:|---:|
| Internal `app_prove` time | 1.57248 + 208 ≈ 209.6 s | 29 s | 7.23× |
| CLI prove wall time | 1.57248 + 211.91542 ≈ 213.49 s | 32.05 s | 6.66× |

The serial cost estimate after warmup adds the median inner generation and serialization times to a single outer observation. Cold setup, inner verification, and outer verification are recorded separately. The measurements do not cover end-to-end latency or sustained throughput with pipelined execution. Even if inner generation took zero time, aggregate-native outer proving in this run would still be slower than direct.

## Earlier local results and comparison limits

The software Keccak-f mode was not run on the GPU. The only paired guest counts come from the earlier run on a shared Apple M3 Pro (36 GiB, OpenVM CPU). Those counts describe the guest costs of the two raw Keccak-f paths. [Local results](../v2-bench/RESULTS.md)

| Earlier Mac guest path | Instructions | Metered cells |
|---|---:|---:|
| aggregate-software | 587,331,111 | 23,073,450,576 |
| aggregate-native | 550,293,849 | 21,663,454,751 |

These counts correspond to about 6.31% fewer instructions and 6.11% fewer cells in the earlier experiment. The three GPU runs have no paired software and native outer observations, so they cannot quantify the GPU outer speedup from the raw Keccak-f permutation. Both machines used a 2 GiB segmentation threshold. The GPU/CPU segment counts were 4/5 for ECDSA and 51/53 for direct. The proving backend, segmentation, and hardware all affect these cross-machine observations, so the differences cannot be attributed to Keccak-f. [GPU measurements](results/rtx3090-20261208/gpu-n128/measurements.json) · [Local results](../v2-bench/RESULTS.md)

## Evidence archive and Vast costs

The repository's evidence directory contains the N=1 preflight, the measured N=128 run, same-machine inner proof measurements, and build logs. The full archive includes the original proofs. After download, all four App proof SHA-256 hashes (one N=1 proof and three N=128 proofs) were checked against the verification receipts and matched. The archive is **412,986,127 B** and has SHA-256 `35f975ebdf9447fb99e9b585f8145d804a1185ac55cc3219dd8267ee1a017073`. The uploaded GitHub Release asset was also verified to match the SHA-256 and size. [Evidence directory](results/rtx3090-20261208/) · [Download verification receipt](results/rtx3090-20261208/download-verified.json) · [Download the full archive](https://github.com/lightsing/openvm-leanSPHINCS/releases/download/vast-v2-rtx3090-128-20261208/openvm-v2-results.tar.gz)

Vast instance `64738834` was destroyed after the results had been downloaded and verified. The instance list was empty at cleanup. The account balance observed after cleanup was **US$0.129266 (about US$0.13)** lower than before rental. The instance was rented for about 29.69 minutes before destruction. At the quoted rate of US$0.2827037037 per hour including disk, the estimated rental cost was **US$0.1399**. The observed balance change and the quote-based estimate are separate measures. Vast may settle charges later, and the final charge is determined by the bill. [Cleanup receipt](results/rtx3090-20261208/cleanup.json) · [Rental quote record](results/rtx3090-20261208/build-plan.json)
