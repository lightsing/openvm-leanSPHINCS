# Isolated OpenVM v2 comparison

This nested workspace adds a new experiment. Existing root and `leanvm-bench/`
files are preserved. OpenVM is pinned to v2.0.0 commit
`15a7ab6baed03d75050dbef2bbad4b4e98fb8dba`; leanVM remains
`b813e6792f81be77b6b6bef8baae539a0426fe48` with 125-bit inner parameters.
The final guest passed all 51 N128 correctness cases; the receipt is
[`results/preflight/guest-cases128-final/completed.json`](results/preflight/guest-cases128-final/completed.json).
The local performance run has stopped. The available measurements are in
[RESULTS.md](RESULTS.md).

The workload authenticates already-signed, prehashed 32-byte messages. It
excludes signing, full transaction RLP processing, state execution, OpenVM
recursive aggregation into a final SNARK, and on-chain verification. The
leanVM inner aggregation timings measure proof generation for this fixed
signature-authentication program.

One guest and one union VM config select a runtime mode from a `V2A1` envelope:

| Tag | Mode | Ordinary Keccak-256 | leanVM transcript raw Keccak-f |
|---|---|---|---|
| 0 | Ethereum ECDSA recover + expected sender | native | n/a |
| 1 | direct full-native leanSPHINCS | native | n/a |
| 2 | aggregate verifier software control | native | original software |
| 3 | identical aggregate verifier native-f | native | v2 native instruction |

The three lean paths use the same ordered authentication commitment. The ECDSA
path changes only scheme and identity, using the same 128 distinct messages,
8 rotating deterministic TESTONLY keys and 128 unique signatures. It calls the
same Alloy `recover_signer` entry with the v2 OpenVM k256 provider. On the host,
the input oracle uses independent registry k256 because valid OpenVM recovery
hints require actual VM execution. No Alloy cache features are enabled.

The portable verifier forbids unsafe. `native-keccakf` contains the only authored
unsafe block: an aligned, live 200-byte buffer passed to the v2 intrinsic. Lane
conversion is explicit little endian. The transcript retains its overwrite
sponge, domain tags, capacity, nonce and challenge flow. All checked protocol
identities and expected-claim/bytecode bindings remain enabled. See
[vendor/verifier/PROVENANCE.md](vendor/verifier/PROVENANCE.md) and its two diffs.
The prepared artifact and old inner proofs have source/hash manifests under
`program/` and `fixtures/`; fixture proofs are correctness inputs, not v2 timing.

## Install the pinned CLI and capture the original baseline

Run these commands from the repository root in a fresh checkout. Prerequisites
are Git, Python 3, rustup and the platform's native C/C++ build tools. Keep
`Cargo.lock` files intact. The host toolchain is `nightly-2026-12-07`; the
CLI, guest and SDK helper use `nightly-2026-01-18`. The guest needs rust-src.

```sh
rustup toolchain install nightly-2026-12-07 --profile minimal --component rustfmt
rustup toolchain install nightly-2026-01-18 --profile minimal --component rust-src
mkdir -p target
unset RUSTFLAGS
git clone --no-checkout https://github.com/openvm-org/openvm.git target/openvm-v2-upstream
git -C target/openvm-v2-upstream checkout --detach 15a7ab6baed03d75050dbef2bbad4b4e98fb8dba
git -C target/openvm-v2-upstream submodule update --init --recursive
cargo +nightly-2026-01-18 install --locked \
  --path target/openvm-v2-upstream/crates/cli \
  --root target/openvm-v2-cli --target-dir target/openvm-v2-build \
  --no-default-features --features parallel,metrics --jobs 6
target/openvm-v2-cli/bin/cargo-openvm openvm --version
```

This installs into a repository-local directory and leaves `~/.cargo/bin`
untouched. Every invocation uses this isolated executable, including its
`openvm` subcommand. The build and freeze tools also expect the upstream
checkout at the path shown above. Record the exact compilers with
`rustc +nightly-2026-12-07 -vV` and `rustc +nightly-2026-01-18 -vV`;
freeze records these versions automatically.

Create the original-file baseline before building or freezing. Select paths
from the original commit, **not the new checkout's HEAD**, which also contains
this experiment. The command checks that those original files are unchanged,
then hashes their working-tree bytes. It refuses to replace an existing
baseline; preserve an existing baseline from an earlier run.

```sh
python3 - <<'PY_BASELINE'
from pathlib import Path
import hashlib
import json
import subprocess

baseline = "cfb9d78a0b078f75f32e6edd63f01b74079dee47"
raw = subprocess.check_output([
    "git", "ls-tree", "-r", "--name-only", "-z", baseline,
])
paths = [name.decode() for name in raw.split(b"\0") if name]
subprocess.run(["git", "diff", "--quiet", baseline, "--", *paths], check=True)
files = [name for name in paths if Path(name).is_file()]
assert len(files) == 731, f"unexpected original-file count: {len(files)}"
hashes = {
    name: hashlib.sha256(Path(name).read_bytes()).hexdigest()
    for name in files
}
out = Path("target/v2-tracked-baseline.json")
out.parent.mkdir(parents=True, exist_ok=True)
with out.open("x") as stream:
    json.dump(hashes, stream, sort_keys=True, indent=2)
    stream.write("\n")
PY_BASELINE
```

## Build and preflight

Use unused output-directory names for each run. Build before freeze; building
or regenerating keys after freeze can change the artifacts being measured.

```sh
cargo +nightly-2026-12-07 test --release --locked \
  --manifest-path v2-bench/Cargo.toml \
  -p leanvm-v2-verifier -p v2-auth-core -p v2-bench-host --features prover
# Build after tests so the native binary receipt matches the measured binaries.
# Builds host binaries, the single guest, SDK helper and app-only keys.
v2-bench/scripts/build.sh
mkdir -p v2-bench/results/preflight
v2-bench/target/release/inputs 128 v2-bench/results/preflight/inputs128-NEW
python3 v2-bench/scripts/audit.py --fmt
python3 v2-bench/scripts/harness.py preflight \
  --inputs v2-bench/results/preflight/inputs128-NEW \
  --out v2-bench/results/preflight/guest-cases128-NEW
```

The build script compiles native host binaries with `-C target-cpu=native`
and writes `v2-bench/target/native-build-receipt.json`, including compiler,
command and binary hashes. It clears inherited RUSTFLAGS before guest/SDK
builds. App-only keys are written to `v2-bench/openvm/app.pk` and `app.vk`;
no recursive setup is required. The guest ELF is under
`v2-bench/target/guest-build/riscv32im-risc0-zkvm-elf/release/` and the
transpiled executable under `v2-bench/target/openvm/release/`.

`V2KF` runs known/random full-state permutation and multi-round transcript
checks inside the actual guest. The input generator emits it plus all four
positive paths, wrong identity/message/payload, proof truncation/trailing,
deferred-coordinate/value, duplicate/deleted/reordered claim, ECDSA parity/scalar
and malformed-envelope cases. Reordering valid records changes ordered output.
`host/tests/binding.rs` compares complete checked summaries under both backends;
`upstream_binding.rs` cross-verifies the original signatures and proof.

## App-only proof binding

`sdk-inspector` is a second small workspace so host SDK dependencies do not
enter the guest graph. It uses the exact same v2 source and bitcode format.
Its `freeze APP_PK APP_VK EXE NEW_JSON` independently computes
`Sdk.app_prover(exe).app_exe_commit()` without reading a proof. Its
`verify APP_VK EXE EXPECTED_JSON APP_PROOF HOST_EXPECTED_HEX NEW_RECEIPT`
checks known key/exe hashes, cryptographic validity with the expected exe commit,
all 32 canonical expected output bytes and zero extra padding. Expected output
comes from the host statement oracle, never from the proof being verified.

The CLI's full `AppExecutionCommit.app_vm_commit` refers to recursive aggregation
and cannot be replaced with an app-VK digest. We do not invent that value or run
recursive setup. CLI app verification is an additional cryptographic check;
the app-only SDK helper is authoritative for executable and public-output binding.

## Freeze and run the benchmark

After preflight passes for the final executable, `freeze` saves
source/input/key/ELF/exe/binary hashes, compiler and CLI versions, original
tracked-file baseline hashes and native build evidence. Markdown reports and
results can be added without changing frozen implementation sources.

```sh
python3 v2-bench/scripts/harness.py freeze \
  --inputs v2-bench/results/preflight/inputs128-NEW \
  --native-binary v2-bench/target/release/native \
  --segment-max-memory 2147483648 --out v2-bench/results/freeze-NEW
python3 v2-bench/scripts/harness.py benchmark \
  --freeze v2-bench/results/freeze-NEW/frozen.json \
  --out v2-bench/results/formal-NEW
```

Native leanVM aggregation uses one warmup plus five repeats, 6 threads and an
actual `-C target-cpu=native` build receipt. Setup, serialize and native verify
are separate. Every new proof is checked by both actual guest paths before
measurement. Guest pure/meter use one warmup plus five independent processes,
rotating mode order; the original plan then runs one outer prove and bound
verify per path. The local run finished ECDSA and direct outer proofs before
the user cancelled both aggregate outer proofs. All 48 guest samples are
preserved. Completed processes have raw logs and wait4 wall/CPU/max-RSS receipts;
reported app-internal spans, integer cost, proof bytes/hash and segments are
recorded separately. Outer samples are single runs and do not claim medians.

The v2 config uses upstream default 100-bit App system parameters. Segmentation
is a byte budget (`--segment-max-memory`), initially 2 GiB, equal for all modes;
it is not a cap on process RSS. No v1 FRI/cells/maxheight flags are reused.
Reports must separate v1-to-v2 changes from the within-v2 software/native-f
comparison.

## Current run and interpretation limits

The [Chinese results draft](RESULTS.md) records the local M3 Pro run. The
frozen manifest is [`results/freeze-v2/frozen.json`](results/freeze-v2/frozen.json),
and the output directory is [`results/formal-v2/`](results/formal-v2/).
ECDSA and direct have verified and bound outer proofs. Both aggregate outer
runs were cancelled by the user. The native host aggregation and all four
modes' guest measurements were completed and preserved.

Before cancellation, `ps` observed `01:19:28` (4,768 s) for
`aggregate-software` and `21:14` (1,274 s) for `aggregate-native`.
These are observed elapsed lower bounds. Both runs ended without a complete
proof, a final `app_prove` time, or final wait4 wall/CPU/RSS measurements.
See the [software cancellation receipt](results/formal-v2/aggregate-software-cancelled.json)
and the [all-tests-stopped receipt](results/formal-v2/all-tests-stopped.json).
The reproduction commands above describe the original four-path plan and use
new directory names to preserve this run's artifacts.

The local measurement machine was a shared M3 Pro desktop with 36 GiB memory.
System swap was observed while the direct path was running; the observation is
saved in
[`results/formal-v2/system-memory-during-direct.json`](results/formal-v2/system-memory-during-direct.json).
This does not identify paging attributable to a particular process or mode.
Unrelated cargo/rustc compilation using `nightly-2026-03-17` was also observed
concurrently during native outer proving, after a quieter launch. Those other
workloads were not stopped. See the [native contention snapshot](results/formal-v2/system-contention-during-native.json).
The snapshot cannot quantify the per-mode impact. The partial native run
provides no complete outer timing for a native/direct ratio. Recorded CPU
times do not remove shared thermal, frequency or scheduling effects.
Deterministic instruction/cell counts remain valid. These measurements are
observations on a shared desktop, not an isolated benchmark, and each completed
outer proving result remains a single observation.

Use the two bound-verification receipts, the stop receipts, the frozen manifest,
and the raw process logs to review the local results. The stop receipt records
`all_four_outer_completed=false`. A successful CLI verify alone does not
establish the expected executable or authentication output; the SDK helper
supplies both checks. The remote GPU run has a separate
[runbook](../vast-v2/README.md) and [results](../vast-v2/RESULTS.md) outside the local tables.

Native aggregation's setup and process resource totals are separate from its
five measured aggregation/serialization/verification samples. Guest timings
include both independently launched CLI wall time and any app-internal spans
reported by the CLI. The v2 pure-execution span is named `execute_e1`; the
frozen harness's internal-span parser does not extract that name. The raw logs
remain preserved and hashed, and a results supplement can extract the span
without changing frozen sources. Such durations retain the logging precision
of the original text. Metered cells and instructions are integer costs, not
elapsed-time estimates. A segmentation budget does not bound peak RSS, and
one outer proof per mode supports a single-run comparison only. Results apply
to the recorded machine, compiler, keys, fixed program, messages and security
parameters; they are not a general throughput or production-key claim.
