# leanVM aggregation under OpenVM

**The current N128 aggregate-verification guest is more expensive than direct
leanSPHINCS verification:** roughly 6.7× estimated trace cells and 41.3×
instructions, under the same OpenVM v1.7 executable and configuration. This is
not an acceleration result. The completed [single-sample App proof experiment](results/outer128/REPORT.md)
also found higher cost: direct/aggregate internal `app_prove` **331/4581 s**,
CLI prove **591.877350/6254.047259 s**, and CLI verify **79.489205/492.329044 s**.
Both proofs verified successfully. Outer runs had no dedicated warmup and ran
direct first, then aggregate; these are single observations, not medians.

Combining the native aggregation median (0.537233917 s) with each single outer
observation gives serial generation-cost estimates of **13.8415×** using internal
prove time and **10.5674×** using CLI prove wall. This is a composition of separate
stage measurements, not an actually timed end-to-end pipeline. The **6.7060× cell
ratio is not a proof wall-time ratio**; actual segments were 100/1283. No component
profiling established a causal breakdown. CLI wall includes encoding/file I/O and
is not intrinsic protocol computation cost.

The outer scope is **OpenVM App proof only**: no recursive aggregation/final SNARK,
on-chain verification, transaction business execution or signature generation.
This 128-signature experiment is not a complete production-rollup end-to-end cost.

[Repeated measurements and limitations](results/repeated/REPORT.md) cover
N=1/8/32/128, each with one warmup and five measured samples. All 24 native
aggregates passed upstream and adapter verification; all 96 actual guest
pure/meter runs matched the expected public commitment. The pinned test corpus
has **128 distinct (public key,message) pairs**, eight deterministic public test
keys and 128 different 32-byte messages. Each 7740-byte signature passes both
upstream leanVM and this repository's original vendored lean-sphincs verifier.
Signing is outside all measured phases. The original benchmark is unchanged.

A centralized sequencer benefits in serial proving latency only if

```text
T_native_aggregate + T_outer_aggregate < T_outer_direct
```

Use a consistent timing boundary on both sides. Serialization/transfer and cold
setup are reported separately and must be added when applicable. Outer proving
already executes the guest; do not add pure-VM execution again. On shared six
cores, overlapping native aggregation and outer proving is not free: it competes
for CPU and memory. A pipeline using additional cores needs a separate resource
and throughput comparison. These results apply to this implementation and
OpenVM v1.7 configuration, not aggregation in general.

## What is fixed

- leanVM git revision `b813e6792f81be77b6b6bef8baae539a0426fe48`, experimental prover,
  six threads, `log_inv_rate=1`, unchanged 125-bit security parameters.
- Host `nightly-2026-12-07`, `RUSTFLAGS='-C target-cpu=native'`; this newer compiler
  supports an upstream integer API absent from the old guest toolchain. Flags
  apply only to the host. Early generic-CPU preflight logs remain historical and
  are not the native-CPU repeated benchmark.
- Guest OpenVM v1.7.0, `nightly-2026-03-17`, unchanged copy of `auth-openvm.toml`:
  RV32I/M, IO, Keccak, secp256k1 modular/ECC, standard FRI defaults. Both runtime
  modes share one executable, program commitment, keys and public statement.
- Pinned Alloy primitives revision `70a63bd609da78dcf03e593ae772fec883ce7768`;
  native Keccak-256 without cache features. **Raw Fiat–Shamir Keccak-f and binary
  field arithmetic remain software.** No custom field/permutation extension.

The guest embeds a 5,509,192-byte trusted prepared program, not the 64 MiB raw
bytecode or compiler. The host checks every serialized field and four polynomial
evaluations against upstream. See [verifier provenance](vendor/verifier/PROVENANCE.md),
[patch](vendor/verifier/PATCH.diff) and [program receipt](program/unified.json).
Both upstream licenses are retained.

The leaf-only adapter reconstructs strictly unique sorted claims, empty XMSS,
DA None's zero digest, fixed IV, and the complete deferred claim. Nonzero deferred
coordinates/value are rejected; the fixed program's first word is zero. Checked
execution verification includes `bus.bytecode.evaluate` and exact proof-byte
consumption. Input reordering remains valid for the unordered inner proof but
changes the ordered authentication commitment. Wrong keys/messages, removed or
duplicate claims, corrupted/truncated/trailing proofs, invalid signatures and
malformed transport have host and actual-guest negative coverage. Host tests
also reject substituted program IVs, including a rebuilt statement.

`LVA1` input contains runtime mode, count, ordered `(pk32,message32)` entries and
an exact-length payload: N raw signatures or one aggregate proof. The public
commitment uses the original `auth_core::Scheme::LeanSphincs` seed/step functions.
Invalid cryptographic inputs produce false result commitments; malformed framing
aborts. No host-supplied boolean is trusted.

## Reproduce and inspect

From the repository root (all commands below concern the independent workspace):

```sh
RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-12-07 build --release --locked --manifest-path leanvm-bench/Cargo.toml -p leanvm-cost-host --target-dir leanvm-bench/target/host-native
env -u RUSTFLAGS -u OPENVM_BUILD_LOCKED OPENVM_RUST_TOOLCHAIN=nightly-2026-03-17 cargo openvm build --manifest-path leanvm-bench/guest/Cargo.toml --bin leanvm-comparison-guest --config leanvm-bench/openvm.toml --target-dir leanvm-bench/target/openvm-build --locked
RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-12-07 test --release --locked --manifest-path leanvm-bench/Cargo.toml -p leanvm-portable-verifier -p leanvm-cost-host --target-dir leanvm-bench/target/host-native
python3 -m unittest discover -s leanvm-bench/scripts/tests -v
```

The small native inner proof in `fixtures/aggregate128.proof` is a published test
fixture; binding tests work on a fresh checkout. The independent
[CI workflow](../.github/workflows/leanvm.yml) runs host tests and reconstructs the
prepared program. Actual OpenVM guest tests are recorded locally; CI does not
build the OpenVM CLI or run large proofs.

Fixture/program regeneration uses **new output paths**, so the tools cannot
silently replace evidence:

```sh
leanvm-bench/target/host-native/release/leanvm-cost-host fixtures leanvm-bench/target/check-corpus.json
leanvm-bench/target/host-native/release/leanvm-cost-host prepare leanvm-bench/target/check-unified.prepared
cmp leanvm-bench/fixtures/distinct128.json leanvm-bench/target/check-corpus.json
cmp leanvm-bench/program/unified.prepared leanvm-bench/target/check-unified.prepared
```

The frozen local run uses:

```sh
python3 leanvm-bench/scripts/audit_repeated.py
python3 leanvm-bench/scripts/freeze.py --check
python3 leanvm-bench/scripts/outer_prove.py --out leanvm-bench/results/outer128 --modes direct aggregate --discard-proofs
```

The outer command is explicitly expensive: one full N128 proof per mode,
sequentially verified, six threads, 120 million cells per segment. It checks
exe/config/input/key/CLI/source hashes before running and records internal prove
spans separately from CLI wall, segments, per-process RSS, proof size and hash.
`--discard-proofs` deletes each large outer proof only after successful verification
and size/hash recording. There is no outer median from a single sample.

[The freeze manifest](results/frozen-manifest.json) binds local build artifacts
and tools as well as sources; binary/key hashes need not match on another host.
The strict frozen runner intentionally refuses existing output directories.
For a new measurement campaign, use a separate copy and preserve the published
results/freeze before initializing a new local run. It must be explicitly labeled
as a different run. Do not overwrite the published evidence.

Raw repeated logs, receipts, inner proofs and inputs are retained so the audit can
recheck their hashes. OS-reported retired instructions/cycles describe each host
process, **not guest cycles**. Host peak RSS covers setup plus all six invocations
in that batch process, not individual samples; guest RSS is per CLI invocation.

CLI `verify app` validates the internal App proof but does not bind an expected
program/public output. Expected execution outputs are checked separately. This
experimental-cryptography benchmark makes no production proof-acceptance claim.
