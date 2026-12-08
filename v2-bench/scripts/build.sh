#!/usr/bin/env bash
set -euo pipefail
bench_dir="$(cd "$(dirname "$0")/.." && pwd)"
repo_dir="$(dirname "$bench_dir")"
cli="$repo_dir/target/openvm-v2-cli/bin/cargo-openvm"
test -x "$cli"
cd "$bench_dir"
unset RUSTFLAGS
# CLI installation is owned externally. Never invokes or overwrites a global CLI.
RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-12-07 build --release --locked -p v2-bench-host --features prover --bins
OPENVM_RUST_TOOLCHAIN=nightly-2026-01-18 "$cli" openvm build --manifest-path guest/Cargo.toml --config openvm.toml --locked --target-dir target/guest-build
cargo +nightly-2026-01-18 build --release --locked --manifest-path sdk-inspector/Cargo.toml --target-dir "$repo_dir/target/openvm-v2-inspector-build" --jobs 6
# App-only keys; no setup/commit command and no recursive keys.
RAYON_NUM_THREADS=6 "$cli" openvm keygen --manifest-path guest/Cargo.toml --target-dir target --config openvm.toml --app-only
python3 - <<'PY'
from pathlib import Path
import hashlib,json,subprocess
r=Path.cwd()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
receipt={"rustflags":"-C target-cpu=native","host_toolchain":"nightly-2026-12-07","host_rustc":subprocess.check_output(['rustc','+nightly-2026-12-07','-vV'],text=True),"command":"RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-12-07 build --release --locked -p v2-bench-host --features prover --bins","native_sha256":sha(r/'target/release/native'),"inputs_sha256":sha(r/'target/release/inputs'),"build_script_sha256":sha(r/'scripts/build.sh')}
(r/'target/native-build-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
PY
