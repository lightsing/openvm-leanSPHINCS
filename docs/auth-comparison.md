# Authentication comparison: Alloy ecrecover and leanSPHINCS

This experiment measures the actual Alloy 1.8.2 checked transaction-recovery entry
against full-native leanSPHINCS. Both use **one executable and one VM config**,
`auth-openvm.toml`, with RV32 I/M, IO, Keccak, secp256k1 coordinate/scalar modular
arithmetic and the Secp256k1Point ECC extension. `openvm::init!()` uses that exact
config's generated initialization. FRI is OpenVM v1.7.0's standard log blowup 1,
193 queries, and 20/20 proof-of-work bits. Both use six Rayon threads and the same
120-million-cell continuation limit. Compare only rows in this experiment: the
older lean-only results use a different config, wrapper, executable and corpus.

## Recovery path and semantics

The guest installs `Arc<Crypto>` once with Alloy's `install_default_provider`,
then reads runtime input. For ECDSA, it constructs an `alloy_primitives::Signature`
and calls `alloy_consensus::crypto::secp256k1::recover_signer`. This checks low-s
as required for Ethereum transactions, then dispatches to the installed provider.
The provider is adapted from the actual Scroll zkvm-prover methods, using the
OpenVM v1.7.0 k256 fork, `recover_from_prehash_noverify`, and its accelerated
modular/ECC operations. It does not perform a second ECDSA verification. Recovered
uncompressed x||y coordinates are hashed with Keccak, and the final 20 bytes form
the Ethereum address. See [provider provenance](../vendor/scroll-crypto/README.md).

Successful key recovery alone is insufficient: mutations can recover a different
valid key. The result is true only if the recovered address matches the supplied
expected identity. Raw wire parity must be 0/1; 27/28 and EIP-155 values are not
this protocol's encoding. The public checked transaction path rejects high-s.
The provider's unchecked recovery normalizes high-s and flips parity, matching
raw ECRECOVER's permissive-s behavior; the separate untimed VM smoke checks that
behavior. This is not a full 128-byte EVM precompile input/gas benchmark.

Alloy primitives uses the original git revision `70a63bd...`, unified through
`[patch.crates-io]`. Alloy consensus is exactly 1.8.2. Its `k256` feature makes the
high-level API available and its `crypto-backend` feature enables dispatch.
Registry k256 may remain linked as Alloy's fallback; it is not globally patched.
The installed provider calls the separately aliased OpenVM k256. Host signing and
recovery use independent registry k256 0.13.4. Feature audits forbid alternate
Keccak backends and global/local Keccak caches. ELF audits require Keccak,
modular and ECC opcode sites and no residual software Keccak permutation.
Static sites are not dynamic operation counts.

## Common input and public statement

Wire format: `AUB1 || scheme:u32le || batch:u32le`, then ordered entries of
`identity32 || digest32 || signature_len:u32le || signature`. Batches 1, 8, 32 and
128 are supported. Signature bytes per entry are 65 for ECDSA and 7740 for lean;
no padding hides this difference. Each entry has 68 more bytes for identity,
digest and length, plus the shared 12-byte envelope. ECDSA input contains no public
key. Its identity is 12 zero bytes plus the expected Ethereum address; lean's
identity is its existing 32-byte public key. No Ethereum address is invented for
leanSPHINCS.

The common public commitment is seeded with
`Keccak("openvm-auth-comparison/v1" || scheme:u32le || batch:u32le)`. Each entry
updates it with `Keccak(previous32 || index:u32le || identity32 || digest32 ||
result:u8)`. Both schemes use this exact shape and native Keccak. The signature
remains a private witness. The scheme tag prevents cross-scheme statement reuse.
Neither signing nor message digest generation runs in the measured guest.

`fixtures/auth/corpus.json` has eight distinct messages and eight distinct
identities/signatures for each scheme. Entry zero uses the pinned EthLib lean
known-answer vector. Seven further lean entries use deterministic public test-only
seeds and upstream signing. Registry k256 signs the same eight digests. Batches
32/128 cycle this diverse corpus explicitly; they are not 32/128 unique samples.
The generator's seeds are public test data and must never be used for real funds.

## Run and validation

Use Python 3.11+ for this new harness (`hashlib.file_digest`), the installed pinned
OpenVM CLI, and the repository Rust toolchain.

```sh
cargo test --release --locked -p auth-core -p auth-fixtures
# Deterministically regenerate into a temporary file and compare if desired:
cargo run --release --locked -p auth-fixtures -- generate > target/auth-corpus.json
cmp fixtures/auth/corpus.json target/auth-corpus.json
# Builds, audits and runs negatives before timing. Defaults: five repeats,
# one warmup per scheme/batch/phase, meter all four sizes, prove batches 1 and 8.
python3 scripts/auth_bench.py --out results/auth-new --discard-proofs
# Preflight only, useful on CI:
python3 scripts/auth_bench.py --out results/auth-smoke --prepare-only
```

`--no-build` requires an exact source/build receipt, preventing stale guest reuse.
`--proof-batches` with no values omits proofs; larger proofs require explicit
batch choices. Repetition alternates scheme order. Every generated proof, including
warmups, is verified. Optional deletion occurs only after successful verification,
recorded size and SHA-256. The process peak RSS comes from `/usr/bin/time` for each
child: macOS reports bytes; Linux reports KiB, converted to bytes. No cumulative
`RUSAGE_CHILDREN` maximum is used. CLI wall and internal execution/app_prove spans
are separate. Summary JSON contains medians/ranges, per-signature instructions and
cells, proof bytes/segments, and lean/ECDSA ratios at equal batch/config. No cycles
or dynamic per-opcode counts are invented.

A separate host integration-test process installs a counting spy with the registry
k256 oracle. It proves actual Alloy dispatch, exact one-call routing, low-s checks
before provider dispatch, unchecked normalization/parity and expected-sender
binding; it asserts no verify-and-compute call. OpenVM's host square-root hint is
unimplemented, so that test does **not** claim host execution of the actual OpenVM
recovery. The actual OpenVM provider runs in guest negative tests across all eight
entries, plus `auth-provider-smoke` for unchecked high-s, wrong parity and malformed
raw scalars/IDs. Untimed smoke binaries are never used for benchmark measurements.

The CLI `verify app` limitation still applies: it verifies internal proof
consistency without checking an expected executable commitment or public statement.
The harness records the program/config/key hashes and compares execution outputs
to the independent host oracle separately. It is not a production acceptance checker.

Historical source evidence is preserved. `scripts/final_audit.py` checks the
original `c9cfcf3` Git snapshot and unchanged old result bytes; it no longer compares
new workspace code with old measurements or overwrites historical audit files.

## Results and deferred work

The separate [batch-128 proof extension](auth-proof-extension.md) is complete
and audited under the same frozen App conditions. Its [report](../results/auth-proof128/REPORT.md)
adds one warmup plus five measured proofs per scheme, with all 12 proofs verified.
Batch 128 cycles eight paired corpus entries sixteen times; **only batch 32
remains without proof measurements**. The base report below is preserved unchanged
as the historical earlier experiment.

The measured [report](../results/auth-repeated/REPORT.md) reports five repetitions
at batches 1/8/32/128 for execution and metering, and five proofs per scheme at
batches 1/8. **The base run did not measure batch 32 or 128 proofs.** Its instruction/cell
scaling alone must not be presented as measured proving-time scaling. The later
extension supplies actual N=128 proving measurements; N=32 proving remains unmeasured.

For a future proof-only extension without repeating the existing meter samples:

```sh
python3 scripts/auth_extend_proofs.py --base results/auth-repeated \
  --out results/auth-proof32 --batches 32 --discard-proofs
```

The extension helper produced the completed batch-128 run; it did not produce
the historical base measurements.
It validates the exact compiled snapshot/executable/config/key/CLI and reuses the
base inputs. It should be run only after budgeting the larger proof workload.

`scripts/audit_auth_results.py results/auth-repeated` performs a read-only final
check of frozen compiled source and all originally recorded harness hashes,
CLI/config/executable/key/corpus identity, raw outputs, sample coverage, deterministic
meter totals, proof verification/deletion records and independently recomputed
summary statistics. Post-freeze report/audit/extension helpers are identified
separately; original measured code and harness remain unchanged.

For the measured 32→128 scaling, ECDSA instructions/signature decrease by about
0.101% and cells/signature by 0.105%; leanSPHINCS decreases by about 0.0113% and
0.00549%, respectively. The eight-entry corpus is cycled identically, so these
small changes reflect amortization of fixed wrapper costs, not new independent
signature samples. Total counts remain identical across all five repetitions
at each batch size.
