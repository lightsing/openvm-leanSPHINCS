# Measuring OpenVM v2 App proving on Vast

The remote environment used a single NVIDIA RTX 3090 with 24 GiB of GPU memory, Ubuntu 24.04, and CUDA Toolkit 12.9.1. A single-claim preflight validated the GPU path. The 128-claim run then generated one App proof per mode in the order `aggregate-native → ecdsa → direct`. The software Keccak-f control run was cancelled. The timings cover App proving and verification and exclude recursive proving and SNARKs. [RTX 3090 benchmark results](RESULTS.md)

## Start the cost watchdog locally

After renting the instance, run the commands from the repository root. Set `VAST_INSTANCE_ID` to the rented instance's ID. Set `VAST_DEADLINE_UTC` to the UTC time 5 hours after instance creation, using a timestamp such as `2026-12-08T14:17:00Z`.

```sh
: "${VAST_INSTANCE_ID:?set the instance ID}"
: "${VAST_DEADLINE_UTC:?set the UTC deadline}"
receipts="target/vast-v2/watchdog-${VAST_INSTANCE_ID}"
mkdir -p "$(dirname "$receipts")"
nohup python3 vast-v2/cost_watchdog.py \
  --instance-id "$VAST_INSTANCE_ID" --deadline-utc "$VAST_DEADLINE_UTC" \
  --receipts "$receipts" </dev/null >"$receipts.nohup.log" 2>&1 &
printf 'watchdog PID: %s\n' "$!"
```

To start the countdown when the watchdog starts, replace `--deadline-utc "$VAST_DEADLINE_UTC"` with `--max-seconds 18000`. The script checks the instance every 60 seconds. After the deadline it attempts to destroy only the specified instance ID and retries until Vast confirms the instance is gone. If the instance is destroyed early, the script exits after the next check. Review `events.jsonl` and `completed.json` in the receipts directory.

The RTX 3090 quote was US$0.2827037037 per hour including disk. The estimated rental cost for 5 hours was about US$1.41, and the total budget was US$20. Vast bills for actual usage. The local watchdog enforces only a time deadline, and API errors can delay destruction. Destroy the instance once the results are downloaded, then check the Vast bill and instance status.

## Build the CLI and inspector on the remote machine

On the remote machine, run the following commands from the experiment repository root. The machine needs an NVIDIA driver, CUDA development tools including `nvcc`, Git, rustup, and native C/C++ build tools. Use `nvcc --version` to check the Toolkit version and `nvidia-smi` to confirm the device and driver.

```sh
nvidia-smi
nvcc --version
rustup toolchain install nightly-2026-01-18 --profile minimal --component rust-src
mkdir -p target
unset RUSTFLAGS
git clone --no-checkout https://github.com/openvm-org/openvm.git target/openvm-v2-upstream
git -C target/openvm-v2-upstream checkout --detach 15a7ab6baed03d75050dbef2bbad4b4e98fb8dba
git -C target/openvm-v2-upstream submodule update --init --recursive
CUDA_ARCH=86 cargo +nightly-2026-01-18 install --locked \
  --path target/openvm-v2-upstream/crates/cli \
  --root target/openvm-v2-cli-cuda --target-dir target/openvm-v2-cuda-build \
  --no-default-features --features parallel,metrics,cuda --jobs 6
target/openvm-v2-cli-cuda/bin/cargo-openvm openvm --version

cargo +nightly-2026-01-18 build --release --locked \
  --manifest-path v2-bench/sdk-inspector/Cargo.toml \
  --target-dir target/openvm-v2-inspector-build --bin v2-sdk-inspector --jobs 6
```

The CLI should report `v2.0.0 (15a7ab6) [cuda]`. The inspector uses the CPU SDK from the same OpenVM commit to independently bind and verify the App proofs. The CLI and inspector builds produce binaries for this Linux machine, and the runner records the SHA-256 of each binary.

## Reuse the frozen artifacts and run the preflight

Use the same repository revision as the original freeze and place the original files at the following relative paths on the remote machine. Reuse the existing guest ELF and `.vmexe` builds. The runner uses the `.vmexe` as its executable input. Reuse the original `app.pk`, `app.vk`, and all three input files byte for byte to preserve their SHA-256 hashes.

| File | Path within the remote repository |
| --- | --- |
| Original freeze and executable binding receipt | `v2-bench/results/freeze-v2/{frozen.json,expected-exe.json}` |
| Guest ELF and executable artifact | `v2-bench/target/guest-build/riscv32im-risc0-zkvm-elf/release/v2-comparison-guest` and `v2-bench/target/openvm/release/v2-comparison-guest.vmexe` |
| App proving and verification keys and configuration | `v2-bench/openvm/{app.pk,app.vk}` and `v2-bench/openvm.toml` |
| Preflight input and independently computed expected output | `v2-bench/results/preflight/inputs1/{aggregate-native.json,cases.json}` |
| Inputs for the measured run | `v2-bench/results/formal-v2/inputs128/{aggregate-native,ecdsa,direct}.json` |

The runner checks the SHA-256 of the `.vmexe`, App keys, configuration, guest manifest, and measured-run inputs against the original freeze. It first recomputes the executable commitment using the inspector and compares it with the original receipt. The N=1 preflight checks the witness and public output against `cases.json`. The N=128 run uses `frozen.json.expected_outputs`. The ELF is retained as an original build artifact and can be checked separately with `sha256sum`.

```sh
repo="$(pwd -P)"
cli="$repo/target/openvm-v2-cli-cuda/bin/cargo-openvm"
inspector="$repo/target/openvm-v2-inspector-build/release/v2-sdk-inspector"
freeze="$repo/v2-bench/results/freeze-v2/frozen.json"
freeze_sha256=7d0a56c8a2a84f22e886767e8a6413b9141d39fd329d79f2ea0b6b92232470fd
inputs1="$repo/v2-bench/results/preflight/inputs1"
threads=6
segment_bytes=2147483648

python3 vast-v2/run_remote.py \
  --repo "$repo" --cli "$cli" --inspector "$inspector" \
  --freeze "$freeze" --freeze-sha256 "$freeze_sha256" \
  --inputs "$inputs1" --expected-cases "$inputs1/cases.json" --modes aggregate-native \
  --gpu 0 --threads "$threads" --segment-max-memory "$segment_bytes" \
  --out "$repo/target/vast-v2/gpu-n1"
```

The initial 2 GiB memory threshold triggers OpenVM segmentation. Total GPU memory use can exceed that threshold. Review the preflight `completed.json`, `aggregate-native/prove.log`, and `aggregate-native/gpu-samples.json` before choosing the threshold for the measured run. The GPU peak comes from periodic whole-card samples collected by `nvidia-smi`, which can miss brief peaks between samples. After the single-claim preflight passes, verify the 3090's capacity with the full batch.

## Run the measured 128-claim batch

Use the path variables above in the same shell. If you adjust the thread count or segmentation threshold after the preflight, set the values for the measured run before invoking the runner once for all three modes. The runner records the GPU, thread count, and segmentation threshold shared by the three modes in `run-manifest.json`.

```sh
python3 vast-v2/run_remote.py \
  --repo "$repo" --cli "$cli" --inspector "$inspector" \
  --freeze "$freeze" --freeze-sha256 "$freeze_sha256" \
  --inputs "$repo/v2-bench/results/formal-v2/inputs128" \
  --gpu 0 --threads "$threads" --segment-max-memory "$segment_bytes" \
  --out "$repo/target/vast-v2/gpu-n128"
```

For each mode, the runner executes `prove app` and then `verify app`. It then uses the inspector to verify the proof against the known App verification key and check the independently computed executable commitment and exact public output. If an error occurs, the runner retains existing logs and exits. Use a new `--out` directory for a retry. A complete run produces `completed.json` and `measurements.json`. Each mode's directory contains the proof, raw logs, `wait4` resource statistics, GPU samples, and binding receipt. Compare `app_prove_s`, CLI wall time, segment count, and proof size together. Each path has only one measured sample.

## Optional same-machine measurement of leanVM inner proof generation

Run these commands separately from the GPU runs. They use the same 128-claim fixture to measure aggregate proof generation and record cold setup, aggregation, serialization, and native verification times separately in `host.json`. One warmup precedes five measured samples. The generated outputs go into a separate directory, and the measured GPU runs still use the frozen inputs.

```sh
rustup toolchain install nightly-2026-12-07 --profile minimal
RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-12-07 build \
  --release --locked --manifest-path v2-bench/Cargo.toml \
  --target-dir target/vast-v2/native-build \
  -p v2-bench-host --features prover --bins
RAYON_NUM_THREADS=6 target/vast-v2/native-build/release/native steady \
  v2-bench/fixtures/distinct128.json 128 target/vast-v2/native-n128
```

Download the full output directories before destroying the instance. When comparing the leanVM path with direct leanSPHINCS, add the same-machine inner generation and serialization times to the `aggregate-native` App proving time. Use the same outer timing measure for both paths. For a pipelined analysis, report inner and outer timings separately, then calculate batch latency or throughput based on how the stages actually overlap.
