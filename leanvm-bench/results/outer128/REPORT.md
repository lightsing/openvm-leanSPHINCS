# N128 native aggregation + OpenVM App proof

**Aggregation did not reduce proving cost in this experiment.** Combining the
warm native aggregation median with the single measured outer proof gives an
internal-time serial estimate of **4581.537234 s versus 331 s (13.8415×)**.
Both direct and aggregate App proofs passed independent CLI verification.

This covers **128 distinct leanSPHINCS (public key,message) claims**, using the
same OpenVM v1.7 guest binary, configuration and ordered public statement. The
outer proof is an **OpenVM App proof**. It excludes recursive aggregation/final
SNARK, on-chain verification, transaction business execution and signature
generation. It is not a complete production-rollup end-to-end measurement.

## Scope and sampling

Apple M3 Pro, 36 GiB, macOS 27.2.1 (26B131), CPU only; six prover threads,
120,000,000 cells per segment and maximum segment height bits 22. The union
RV32I/M, IO, Keccak, modular/ECC configuration and standard FRI settings are
unchanged. Native leanVM uses the pinned experimental prover, target CPU native,
log inverse rate 1 and unchanged 125-bit security parameters. Source/tool/config
identities are in the [frozen manifest](../frozen-manifest.json) and
[outer metadata](metadata.json).

There was **one outer proof per mode, no dedicated outer warmup**, in fixed
order: direct prove → direct verify → aggregate prove → aggregate verify.
Previous preflight/repeated execution runs had already occurred. These outer
observations are not medians, a randomized comparison, or evidence of statistical
significance. The [native and guest repeated experiment](../repeated/REPORT.md)
separately used one warmup and five measured samples at N=1/8/32/128.

## Single outer observations

| N128 path | Internal `app_prove` s | CLI prove wall s | CLI verify wall s | Segments | App proof bytes | Verified |
|:---|---:|---:|---:|---:|---:|:---|
| direct | 331 | 591.877350 | 79.489205 | 100 | 667,090,632 | Yes |
| aggregate | 4581 | 6254.047259 | 492.329044 | 1283 | 4,247,351,471 | Yes |

`app_prove` spans are printed, rounded internal durations. CLI wall is measured
around the entire command, including loading, encoding/decoding and file I/O.
No internal verification span was emitted; the verify values above are CLI wall,
not isolated cryptographic verification time.

The SDK's pinned [`encode_to_file`](https://github.com/openvm-org/openvm/blob/425913bdc743ef44236daf472ec53c2c05b75fa1/crates/sdk/src/fs.rs#L160)
passes a `File` directly to the
[codec](https://github.com/openvm-org/openvm/blob/425913bdc743ef44236daf472ec53c2c05b75fa1/crates/sdk/src/codec.rs),
without `BufWriter`; the codec issues small writes, including encoded u32 values.
This establishes an unbuffered application-level encoding/file-I/O path, but no
profiling isolated its share of elapsed time. **CLI wall is not the protocol's
intrinsic computation cost**, and the internal/CLI difference is not an I/O-only
measurement. The CLI and its source were not modified.

The guest meter cell ratio was **6.7060×** (53,395,718,497 / 7,962,335,229), whereas
the observed internal outer proof ratio was **13.8399×** (4581 / 331), with
**1283 versus 100 segments**. Estimated trace cost and actual segmentation/proving
are different measurements. No component profile was collected; these differences
are not attributed to a particular hash, field, memory or proof-system component.
The App proof byte ratio was **6.3670×**.

## Native stages and serial cost estimate

Native N128 measurements below are medians [min,max] from five measured samples
after one warmup. Every produced inner proof passed upstream and adapter checks.

| Native stage | Seconds |
|:---|---:|
| Aggregate, including witness generation/proving | 0.537233917 [0.525310041, 0.629568500] |
| Inner proof serialization | 0.000007042 [0.000006875, 0.000014167] |
| Upstream native inner verification | 0.007420250 [0.007211750, 0.007589042] |
| Cold setup, separate single observation | 0.556175708 |

The native inner proof is 289,600 bytes. These native verification measurements
are distinct from executing its verifier inside OpenVM, which is included in the
aggregate App proving path. Adding pure guest execution again would double count
that stage. A separately requested native sanity verification can be added to a
workflow, but is not included in the generation-cost estimate below.

For the requested serial proving comparison, the benefit criterion is:

```text
T_native_aggregate + T_outer_aggregate < T_outer_direct
```

| Timing boundary | Aggregate serial estimate s | Direct observation s | Aggregate/direct |
|:---|---:|---:|---:|
| Native aggregate median + internal `app_prove` | 4581.537234 | 331 | 13.8415× |
| Native aggregate median + CLI prove wall | 6254.584493 | 591.877350 | 10.5674× |

The internal-boundary excess is **4250.537234 s**. These are **compositions of a
native five-sample median and single outer observations**, not samples of an
actually timed end-to-end pipeline and not a new statistical sample set. The
ratios are arithmetic summaries, not confidence estimates. Native serialization
(~7 µs), optional cold setup, transfer/orchestration and the separately reported
outer proof verification are excluded from these generation-only totals and must
be added if the intended workflow includes them.

Under shared six-core resources, overlapping aggregation and outer proving is
not free: they compete for CPU and memory. A pipeline with additional cores needs
a separate resource/throughput measurement. The result answers this 128-signature
native-inner-plus-App-proof experiment under the current OpenVM v1.7 configuration;
it does not establish performance for all sequencers or production rollups.

## Per-process resources

macOS `/usr/bin/time -l` supplies the following whole-command measurements. CPU
user/system seconds accumulate across threads and are not elapsed latency. RSS
and memory footprint are distinct OS-reported metrics, in **bytes**.

| Mode / command | Peak RSS bytes | Peak memory footprint bytes | User CPU s | System CPU s |
|:---|---:|---:|---:|---:|
| direct prove | 3,919,806,464 | 3,984,248,312 | 1771.28 | 307.14 |
| direct verify | 812,515,328 | 805,258,272 | 32.24 | 47.18 |
| aggregate prove | 4,504,469,504 | 8,490,310,496 | 24188.61 | 2347.08 |
| aggregate verify | 5,138,087,936 | 5,133,111,352 | 194.80 | 297.25 |

OS-reported retired instructions/cycles remain in the raw logs and JSON as
**process counters**, not guest cycles. Native RSS in the repeated run covers an
entire batch process (setup, warmup and five samples), not individual samples.

## Evidence and acceptance boundary

[Measurements](measurements.json), [completion receipt](completed.json),
[metadata](metadata.json); raw logs:
[direct prove](direct-prove.log), [direct verify](direct-verify.log),
[aggregate prove](aggregate-prove.log), [aggregate verify](aggregate-verify.log).
Both verify logs say `Proof verified successfully!`; all four commands exited 0.
The runner recorded matching size/hash in prove and verify receipts, then deleted
each large App proof after successful verification. The deleted proof bytes cannot
be rehashed from this checkout; the retained record is the successful-run evidence.

| Mode | Recorded App proof SHA-256 |
|:---|:---|
| direct | `262ac42236d9b5240b74be8da3fda4e9a07056f580e6f4e44079a8b2a18827f6` |
| aggregate | `a75e7e7ef350738bd1870a99f32be8b0a8425ba9fefe0780258499919cae5874` |

Both modes' expected ordered public commitment is
`1e2fdbe9b3d0086a60f9a93157ae78720577bfc127cdf65c3d543bbcdaeb3526`.
Execution outputs were checked in the repeated pure/meter runs, and the outer
runner pinned the exact executable, configuration, keys and input hashes.
**CLI `verify app` validates internal App-proof validity, without binding an
expected program/public output.** This experiment therefore does not claim a
production proof-acceptance policy. The signature and proof systems are experimental.
