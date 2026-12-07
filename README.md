# leanSPHINCS verification in OpenVM

The new [authentication comparison](docs/auth-comparison.md) measures actual Alloy
ecrecover and full-native leanSPHINCS with a shared guest/config, diverse paired
fixtures, and repeated measurements. The [base measured table](results/auth-repeated/REPORT.md)
retains the original five-repeat N=1/8 proof results. The completed and audited
[batch-128 proof report](results/auth-proof128/REPORT.md) adds five measured proofs
per scheme under the same frozen App conditions, cycling eight paired corpus
entries sixteen times. Only N=32 remains without proof measurements. See the
[extension audit and reproduction guide](docs/auth-proof-extension.md).
The tables below retain the original lean-only
experiment; do not compare them directly with the new config.

An independent, reproducible experiment measuring **verification only** for the
experimental Keccak leanSPHINCS configuration in OpenVM **v1.7.0**. This is not a
standard FIPS 205 parameter set or audited production cryptography.

The vendored verifier comes from
[Soubhik-10/lean-crypto](https://github.com/Soubhik-10/lean-crypto/tree/24d9ce71250eb65dc15090e7ccbbdda2942b68a9/crates/lean-sphincs)
at `24d9ce71250eb65dc15090e7ccbbdda2942b68a9`. Alloy is pinned to
`70a63bd609da78dcf03e593ae772fec883ce7768` (1.7.3), shared by the guest and verifier.
Full source/vector pins and licenses are in [provenance.json](provenance.json)
and [vendor/README.md](vendor/README.md). New benchmark code uses the same
MIT OR Apache-2.0 licensing; original upstream notices remain intact.

## Three builds

| Mode | Alloy native hook | FORS/WOTS streaming compression |
| --- | --- | --- |
| `software` | disabled | upstream software streaming |
| `native-hook` | enabled and linked | upstream software streaming |
| `full-native` | enabled and linked | bounded stack buffer → uncached native one-shot |

Alloy's native hook does **not** accelerate its streaming `Keccak256` API. The
small feature-gated adapter preserves the exact concatenation and validates its
1072-byte maximum (48-byte prefix + 64 sixteen-byte WOTS nodes; FORS uses 432).
No signature algorithm, parameters, byte encoding or validation rules change.
The new buffer is explicitly four-byte aligned; original one-shot preimages are
unchanged. [Hash audit](docs/hash-audit.md) explains every hash path, analytic
counts, signing-path coverage, feature isolation and ELF evidence.

Each mode is built separately with `--no-default-features` in its own target
directory. The runner checks one pinned Alloy instance, feature routing, native
opcode sites and the residual software-permutation symbol differential.

## Run

Install Rust `nightly-2026-03-17` with `rust-src`, Python 3.10+, and the
[OpenVM v1.7.0 CLI](https://github.com/openvm-org/openvm/tree/v1.7.0/crates/cli).
An existing `cargo-openvm v1.7.0` installation is reused; the benchmark does not
compile the host SDK. To build the CLI yourself on a supported CPU host:

```sh
cargo install --git https://github.com/openvm-org/openvm.git --tag v1.7.0 \
  --locked --no-default-features --features parallel,metrics cargo-openvm
rustup toolchain install nightly-2026-03-17 --component rust-src,rustfmt,llvm-tools
cargo test --release --locked
cargo test --release --locked --features lean-sphincs/full-native,bench-core/full-native
python3 scripts/check_vendor.py
python3 scripts/bench.py --smoke --threads 6
```

The measured installed CLI was built in release mode for `aarch64-apple-darwin`
with OpenVM's **default features** (`parallel`, `jemalloc`, `evm-verify`, `metrics`),
using `rustc 1.91.0-nightly (425a9c0a0 2025-08-17)`. Its binary SHA-256 and selected
Cargo installation receipt are saved in [results/cli-build-receipt.json](results/cli-build-receipt.json).
The smaller installation command above keeps `parallel,metrics` but changes the
allocator/EVM feature set; remove `--no-default-features --features parallel,metrics`
to reproduce the measured default feature set. These are host CLI build features;
all three guest dependency trees are separately checked. `metrics` enables the
internal tracing spans used in the tables.

The runner sets `OPENVM_RUST_TOOLCHAIN=nightly-2026-03-17`. Avoid exporting
`OPENVM_BUILD_LOCKED`: the v1.7.0 builder would duplicate the explicit `--locked`
argument (the runner removes that environment variable). Cargo.lock is checked in.

```sh
# Reuse previously built guests; measure eight verifications in each mode.
python3 scripts/bench.py --no-build --skip-proof --batches 8 --threads 6
# Generate/verify just the fully accelerated batch proof.
python3 scripts/bench.py --no-build --modes full-native --batches 8 --threads 6
```

For a manual single-mode build:

```sh
OPENVM_RUST_TOOLCHAIN=nightly-2026-03-17 cargo openvm build --locked \
  -p leansphincs-guest --bin leansphincs-guest --no-default-features \
  --features full-native --config openvm.toml --target-dir target/guests/full-native
cargo run --release --locked -p bench-core --features fixtures --bin fixture \
  -- --batch 1 --case valid > target/input.json
```

Use no features for `software`, `--features native-hook` for the partial mode.
The harness uses `run --mode pure`, `run --mode meter`, `prove app`, and
`verify app`; it separately keygens before timings. Configuration enables only
RV32 I/M, IO and Keccak. App FRI uses OpenVM's standard default 100-bit-security
parameters, with log blowup 1; no test FRI settings, ECC, recursion, EVM setup,
or SRS. The shared 120-million-cell continuation limit reduces CPU memory use;
changing it affects proof size and timings.

## Input and public statement

All modes consume the identical deterministic witness derived from the pinned
EthLib `verify_valid_known_answer` vector through `openvm::io::read_vec`, not
compile-time valid inputs. Batches repeat that one vector 1–16 times. This makes
batch scaling reproducible but is not a diverse signature workload.

The envelope is `LSB1 || count:u32le`, followed per entry by three `u32le` lengths
and raw public key, message and signature. Keys/messages must be exactly 32 bytes
to verify; incorrect signature lengths return false. Envelope bounds, truncation,
and trailing bytes are checked separately. The public 32-byte hash commits to the
batch size and ordered raw key/message/result tuples; the signature is a private
witness. The exact domain and encoding live in `crates/bench-core/src/lib.rs`.
The software host oracle computes expected outputs independently of guest routing.

`--smoke` runs signature/key/message mutations, truncated and extended signatures,
and short keys/messages in all modes. Host tests retain all 26 reference vectors,
every signature/key/message-byte mutation, every signature truncation, malformed
envelopes, and streaming/buffered equivalence at rate boundaries and maximum size.
CI runs host checks automatically; manual workflow dispatch adds all-mode guest smoke.

## Measured results

Apple M3 Pro, 36 GiB, macOS 27.2.1, CPU only; six Rayon threads. Each row is
**one sample**, in fixed software → native-hook → full-native order. The same
valid fixture and public commitment were checked in all modes. Build, keygen and
host tests were outside the measured execution/proof commands.

| Batch | Mode | Total instructions | Estimated trace cells | Internal execution span |
| ---: | --- | ---: | ---: | ---: |
| 1 | software | 17,164,660 | 1,551,486,952 | 44.3 ms |
| 1 | native-hook | 1,019,297 | 141,672,205 | 2.69 ms |
| 1 | full-native | 108,746 | 62,165,887 | 0.440 ms |
| 8 | software | 137,083,074 | 12,390,744,031 | 343 ms |
| 8 | native-hook | 8,150,988 | 1,132,380,539 | 21.6 ms |
| 8 | full-native | 866,580 | 496,329,995 | 3.18 ms |

Execution spans are OpenVM's printed `execute_e1` durations, separate from CLI
wall time. Batch-eight execution rows come from `batch8-meter`; the separate
full-native proof run repeated execution (3.34 ms) with identical instruction and
cell totals.

| Batch | Mode | Internal `app_prove` | CLI prove wall | CLI verify wall | Serialized proof bytes | Segments |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | software | 71.7 s | 104.054 s | 9.916 s | 81,369,589 | 25 |
| 1 | native-hook | 5.94 s | 11.270 s | 1.649 s | 13,516,494 | 2 |
| 1 | full-native | 3.60 s | 6.627 s | 0.886 s | 6,806,009 | 1 |
| 8 | full-native | 18.7 s | 37.884 s | 5.914 s | 47,068,919 | 7 |

Every listed proof passed `verify app`, subject to the identity-binding limit
below. Batch-eight software/native-hook proofs were not run. The internal
`app_prove` span includes metered execution and proving but excludes CLI proof
serialization; CLI verify wall includes proof loading/deserialization. The CLI
emitted no separate internal verification span. Printed spans have limited
precision. JSON preserves measured CLI wall times and separately parsed spans.

## Measurements and limits

Curated raw logs, inputs, machine metadata and JSON measurements are retained in
[results/](results/README.md). Large `.vmexe` and `.app.proof` binaries stay local;
their hashes and proof byte sizes are recorded. Every reported value is measured
unless explicitly marked analytic. No cycle or dynamic Keccak-instruction counter
is exposed by this CLI: those JSON fields are `null`. `Total cost` is estimated
**trace cells**, not cycles. Total instructions include witness IO, validation and
public commitment hashing as well as verification.

Execution, proof generation, and proof verification are separate commands.
CLI wall times include startup, loading and proof serialization/deserialization;
`RUST_LOG=info` retains internal spans such as `execute_e1`,
`execute_metered_cost`, and `app_prove`. Single-sample timing is sensitive to
warm caches, CPU scheduling and thermal state; there are no statistical claims.

**App proof limitation:** the v1.7.0 CLI's `verify app` checks internal App-proof
consistency. It does not compare the proof against an expected executable
commitment or expected public values. The runner records each executable
commitment and checks `run` output against the host oracle separately. This is
benchmark evidence, not a production proof-acceptance procedure. A production
checker must bind the expected program identity and statement during verification.
