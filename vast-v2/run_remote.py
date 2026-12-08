#!/usr/bin/env python3
"""Measure App proofs on one NVIDIA GPU with the pinned OpenVM v2 CLI."""

import argparse
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading
import time


REV = "15a7ab6baed03d75050dbef2bbad4b4e98fb8dba"
MODE_TAGS = {"aggregate-native": 3, "ecdsa": 0, "direct": 1}
DIAGNOSTIC = "keccakf-diagnostic"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SPAN = re.compile(r"\b(app_prove|prove_segment|execute_metered)\s+\[\s*([\d.]+)(ns|µs|us|ms|s)\b")
SCALE = {"ns": 1e-9, "µs": 1e-6, "us": 1e-6, "ms": 1e-3, "s": 1.0}
GPU_FIELDS = ("index", "uuid", "name", "pci.bus_id", "driver_version", "memory.total")
SAMPLE_FIELDS = ("timestamp", "memory.used", "utilization.gpu", "utilization.memory")
RUNTIME_KEYS = (
    "RAYON_NUM_THREADS", "CUDA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER", "CUDA_MODULE_LOADING",
    "CUDA_LAUNCH_BLOCKING", "OPENVM_RUST_TOOLCHAIN", "RUST_LOG", "RUSTFLAGS", "NO_COLOR",
    "CARGO_TERM_COLOR",
)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, allow_nan=False)
        stream.write("\n")


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def artifact(path):
    return {"path": str(path), "sha256": sha(path), "bytes": path.stat().st_size}


def checked_artifact(path, expected, source_key):
    record = artifact(path)
    require(record["sha256"] == expected, f"SHA-256 mismatch for {path} (source: {source_key})")
    return {**record, "source_key": source_key, "source_sha256": expected}


def frozen_artifact(frozen, path, relative_key):
    # The absolute keys in the original freeze are provenance labels only.
    suffix = "/" + relative_key
    entries = [(key, value) for key, value in frozen["artifacts"].items() if key.endswith(suffix)]
    require(len(entries) == 1, f"missing or ambiguous freeze artifact: {relative_key}")
    key, digest = entries[0]
    return checked_artifact(path, digest, key)


def frozen_key(frozen, path, key):
    return checked_artifact(path, frozen["artifacts"][key], key)


def input_records(args, frozen, modes):
    n = 1 if args.expected_cases else 128
    cases = read_json(args.expected_cases) if args.expected_cases else None
    records = {}
    for mode in modes:
        path = args.inputs / f"{mode}.json"
        if cases is None:
            original_key = str(Path(frozen["inputs"]) / path.name)
            record = frozen_key(frozen, path, original_key)
            expected = frozen["expected_outputs"][mode]
        else:
            matches = [case for case in cases if case["name"] == mode]
            require(len(matches) == 1, f"expected one positive case for {mode}")
            case = matches[0]
            require(case["expected_failure"] is False and case["input"] == path.name
                    and (mode == DIAGNOSTIC or case["accepted"] == n), f"invalid case for {mode}")
            record = artifact(path)
            record["case_name"] = mode
            expected = case["expected_commitment"]
        require(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected),
                f"expected public output for {mode} must encode 32 bytes")
        entries = read_json(path)["input"]
        require(isinstance(entries, list) and len(entries) == 1 and entries[0].startswith("0x01"),
                f"invalid OpenVM input transport for {mode}")
        witness = bytes.fromhex(entries[0][4:])
        if mode == DIAGNOSTIC:
            require(witness == b"V2KF", "unexpected Keccak-f diagnostic witness")
        else:
            header = b"V2A1" + MODE_TAGS[mode].to_bytes(4, "little") + n.to_bytes(4, "little")
            require(witness.startswith(header) and len(witness) >= 16 + n * 64,
                    f"wrong authentication mode or batch size in {path}")
            if cases is not None:
                witness_hash = hashlib.sha256(witness).hexdigest()
                require(witness_hash == case["witness_sha256"] and len(witness) == case["witness_bytes"],
                        f"witness does not match the independent case for {mode}")
                record["case_witness_sha256"] = witness_hash
        records[mode] = {**record, "expected_public_values": expected}
    return records


def metrics(path):
    spans = []
    segments = None
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = ANSI.sub("", line)
            spans.extend({"span": name, "seconds": float(value) * SCALE[unit]}
                         for name, value, unit in SPAN.findall(line))
            match = re.search(r"\bTotal segments: (\d+)", line)
            if match:
                segments = int(match[1])
    app = [item["seconds"] for item in spans if item["span"] == "app_prove"]
    return {"spans": spans, "app_prove_s": app[0] if len(app) == 1 else None,
            "segments_reported": segments}


def interrupt_child(child):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            pass
        if sig == signal.SIGTERM:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                result = os.wait4(child.pid, os.WNOHANG)
                if result[0]:
                    return result
                time.sleep(0.05)
    return os.wait4(child.pid, 0)


def run_child(command, out, label, cwd, env):
    command = list(map(str, command))
    logfile = out / f"{label}.log"
    started_utc, started = utc_now(), time.perf_counter()
    child, usage, failure = None, None, None
    with logfile.open("xb") as stream:
        try:
            child = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                     stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as error:
            failure = error
        if child is not None:
            try:
                _, status, usage = os.wait4(child.pid, 0)
            except KeyboardInterrupt as error:
                failure = error
                _, status, usage = interrupt_child(child)
            child.returncode = os.waitstatus_to_exitcode(status)
        ended, ended_utc = time.perf_counter(), utc_now()
    record = {
        "command": command, "cwd": str(cwd), "started_utc": started_utc, "ended_utc": ended_utc,
        "exit_code": child.returncode if child is not None else None,
        "process_wall_s": ended - started, "environment": {key: env.get(key) for key in RUNTIME_KEYS},
        "process_user_cpu_s": usage.ru_utime if usage is not None else None,
        "process_system_cpu_s": usage.ru_stime if usage is not None else None,
        "process_max_rss_bytes": usage.ru_maxrss * (1024 if sys.platform.startswith("linux") else 1)
        if usage is not None else None,
        "resource_source": "wait4 for this child; Linux KiB converted to bytes",
        "error": type(failure).__name__ if failure is not None else None,
        "log": artifact(logfile), **metrics(logfile),
    }
    write_json(out / f"{label}.process.json", record)
    if isinstance(failure, KeyboardInterrupt):
        raise failure
    if failure is not None or record["exit_code"] != 0:
        raise RuntimeError(f"{label} failed; see {out / (label + '.process.json')} and {logfile}") from failure
    return record


def gpu_query(smi, selector, fields):
    return [smi, "--id", selector, "--query-gpu=" + ",".join(fields), "--format=csv,noheader,nounits"]


def csv_row(raw, fields):
    rows = list(csv.reader(raw.splitlines(), skipinitialspace=True))
    require(len(rows) == 1 and len(rows[0]) == len(fields), "expected one nvidia-smi GPU row")
    return dict(zip(fields, (value.strip() for value in rows[0])))


def gpu_hardware(smi, selector, out, cwd, env):
    run_child(gpu_query(smi, selector, GPU_FIELDS), out, "gpu-query", cwd, env)
    gpu = csv_row((out / "gpu-query.log").read_text(), GPU_FIELDS)
    require(re.fullmatch(r"GPU-[0-9a-fA-F-]+", gpu["uuid"]), "nvidia-smi did not report a GPU UUID")
    run_child([smi, "--id", gpu["uuid"]], out, "nvidia-smi", cwd, env)
    return gpu


def sample_number(value):
    return int(value) if value.isdecimal() else None


@contextmanager
def gpu_samples(smi, uuid, interval, out, env):
    command = gpu_query(smi, uuid, SAMPLE_FIELDS)
    stop = threading.Event()
    errors = []
    summary = {"command": command, "interval_s": interval, "samples": 0, "phase": "prove",
               "peak_sampled_card_memory_mib": None, "peak_sampled_gpu_utilization_pct": None}
    csv_path = out / "gpu-samples.csv"
    with csv_path.open("x", buffering=1, encoding="utf-8") as stream, \
            (out / "gpu-samples.stderr.log").open("xb") as stderr:
        def sample():
            result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=stderr,
                                    timeout=10, check=True, text=True, stdin=subprocess.DEVNULL)
            stream.write(result.stdout)
            row = csv_row(result.stdout, SAMPLE_FIELDS)
            summary["samples"] += 1
            for field, key in (("memory.used", "peak_sampled_card_memory_mib"),
                               ("utilization.gpu", "peak_sampled_gpu_utilization_pct")):
                value = sample_number(row[field])
                if value is not None:
                    previous = summary[key]
                    summary[key] = value if previous is None else max(previous, value)

        def monitor():
            try:
                while not stop.wait(interval):
                    sample()
            except Exception as error:
                errors.append(str(error))

        worker = threading.Thread(target=monitor, name="nvidia-smi sampler")
        try:
            sample()  # Baseline and query validation before starting the timer.
            worker.start()
            yield
        finally:
            stop.set()
            if worker.ident is not None:
                worker.join()  # In-flight nvidia-smi has a bounded subprocess timeout.
            summary.update({"csv": artifact(csv_path), "fields": SAMPLE_FIELDS, "errors": errors})
            write_json(out / "gpu-samples.json", summary)
    require(not errors, f"GPU sampling failed; see {out / 'gpu-samples.json'}")
    require(summary["peak_sampled_card_memory_mib"] is not None,
            f"GPU memory samples unavailable; see {out / 'gpu-samples.csv'}")


def hardware(gpu):
    values = {"os": platform.platform(), "arch": platform.machine(), "logical_cpu_count": os.cpu_count(),
              "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
              "gpu": gpu}
    fields = {
        "cpu_model": (Path("/proc/cpuinfo"), r"^model name\s*:\s*(.+)$"),
        "host_memory_kib": (Path("/proc/meminfo"), r"^MemTotal:\s*(\d+)"),
        "cgroup_v2_memory_max": (Path("/sys/fs/cgroup/memory.max"), r"^(\S+)"),
        "cgroup_v2_cpu_max": (Path("/sys/fs/cgroup/cpu.max"), r"^(.+)"),
    }
    for name, (path, pattern) in fields.items():
        if path.is_file():
            match = re.search(pattern, path.read_text(), re.MULTILINE)
            if match:
                values[name] = match[1]
    return values


def check_binding(binding, expected_exe_hash, expected, proof):
    require(all(binding[field] is True for field in ("verified", "exe_bound", "public_values_bound")),
            "inspector did not verify all bindings")
    require(binding["openvm_rev"] == REV and binding["expected_file_sha256"] == expected_exe_hash,
            "bound proof used the wrong inspector revision or executable commitment file")
    require(binding["expected_public_values"] == expected, "bound proof used different public bytes")
    public = binding["actual_canonical_public_values"]
    expected_values = list(bytes.fromhex(expected))
    require(public[:32] == expected_values and all(value == 0 for value in public[32:]),
            "bound proof reported different canonical public values")
    require(binding["proof_sha256"] == proof["sha256"] and binding["proof_bytes"] == proof["bytes"],
            "bound proof digest or size differs from the produced artifact")
    require(type(binding["segments"]) is int and binding["segments"] > 0, "missing proof segments")


def ensure_unchanged(records):
    for record in records:
        require(sha(Path(record["path"])) == record["sha256"], f"artifact changed: {record['path']}")


def measure(args):
    out = args.out
    cwd = args.repo / "v2-bench"
    expected_exe_path = out / "expected-exe.json"
    config = args.config or cwd / "openvm.toml"
    pk = args.app_pk or cwd / "openvm/app.pk"
    vk = args.app_vk or cwd / "openvm/app.vk"
    target = args.target_dir or cwd / "target"
    exe = args.exe or cwd / "target/openvm/release/v2-comparison-guest.vmexe"
    guest_manifest = cwd / "guest/Cargo.toml"
    modes = [mode for mode in (*MODE_TAGS, DIAGNOSTIC) if mode in args.modes]

    frozen = read_json(args.freeze)
    freeze_ref = artifact(args.freeze)
    if args.freeze_sha256:
        require(freeze_ref["sha256"] == args.freeze_sha256, "original freeze SHA-256 mismatch")
    require(frozen["openvm_rev"] == REV and frozen["n"] == 128, "wrong original OpenVM revision or batch")
    require(frozen["inner_security_bits"] == 125 and frozen["log_inv_rate"] == 1,
            "unexpected original leanVM security parameters")
    originals = {
        "app_pk": frozen_artifact(frozen, pk, "v2-bench/openvm/app.pk"),
        "app_vk": frozen_artifact(frozen, vk, "v2-bench/openvm/app.vk"),
        "exe": frozen_artifact(frozen, exe, "v2-bench/target/openvm/release/v2-comparison-guest.vmexe"),
        "config": frozen_artifact(frozen, config, "v2-bench/openvm.toml"),
        "guest_manifest": checked_artifact(guest_manifest, frozen["sources"]["v2-bench/guest/Cargo.toml"],
                                           "sources:v2-bench/guest/Cargo.toml"),
        "original_expected_exe": frozen_key(frozen, args.original_expected_exe, frozen["expected_exe"]),
    }
    inputs = input_records(args, frozen, modes)
    cli_ref, inspector_ref = artifact(args.cli), artifact(args.inspector)
    original_exe = read_json(args.original_expected_exe)
    env = dict(os.environ, RAYON_NUM_THREADS=str(args.threads),
               OPENVM_RUST_TOOLCHAIN="nightly-2026-01-18", RUST_LOG="info", NO_COLOR="1",
               CARGO_TERM_COLOR="never", CUDA_DEVICE_ORDER="PCI_BUS_ID", TZ="UTC")
    env.pop("RUSTFLAGS", None)
    env.pop("CUDA_LAUNCH_BLOCKING", None)
    gpu = gpu_hardware(args.nvidia_smi, args.gpu, out, cwd, env)
    env["CUDA_VISIBLE_DEVICES"] = gpu["uuid"]
    cli = [args.cli, "openvm"]
    run_child([*cli, "--version"], out, "cli-version", cwd, env)
    version = (out / "cli-version.log").read_text().strip()
    match = re.fullmatch(r"cargo-openvm v2\.0\.0 \(([0-9a-f]{7,40})\) \[cuda\]", version)
    require(match and REV.startswith(match[1]), f"expected CUDA OpenVM pinned to {REV}; got {version!r}")

    write_json(out / "run-manifest.json", {
        "schema": "openvm-v2-vast-app-run/v1", "created_utc": utc_now(),
        "n": 1 if args.expected_cases else 128, "modes": modes, "outer_samples_per_mode": 1,
        "freeze": freeze_ref, "freeze_sha256_pin": args.freeze_sha256,
        "expected_cases": artifact(args.expected_cases) if args.expected_cases else None,
        "openvm_rev": REV, "leanvm_rev": frozen["leanvm_rev"], "cli_version": version,
        "app_security": frozen["app_security"], "inner_security_bits": frozen["inner_security_bits"],
        "log_inv_rate": frozen["log_inv_rate"],
        "provenance": {"original_artifacts": originals, "cli": cli_ref, "inspector": inspector_ref,
                       "runner": artifact(Path(__file__).resolve()), "inputs": inputs},
        "performance": {"threads": args.threads, "segment_max_memory_bytes": args.segment_max_memory,
                        "gpu_sample_interval_s": args.gpu_sample_interval, "target_dir": str(target),
                        "environment": {key: env.get(key) for key in RUNTIME_KEYS}},
        "hardware": hardware(gpu),
    })
    run_child([args.inspector, "freeze", pk, vk, exe, expected_exe_path], out, "expected-exe", cwd, env)
    remote_exe = read_json(expected_exe_path)
    require(remote_exe["schema"] == "openvm-v2-app-exe-only/v1" and remote_exe["openvm_rev"] == REV,
            "inspector returned a different binding schema or OpenVM revision")
    for name in ("app_pk", "app_vk", "exe"):
        require(remote_exe[f"{name}_sha256"] == originals[name]["sha256"],
                f"inspector read a different {name}")
    for name in ("app_exe_commit", "app_config"):
        require(remote_exe[name] == original_exe[name], f"remote inspector reported a different {name}")
    frozen_exe_ref = artifact(expected_exe_path)
    unchanged = [*originals.values(), cli_ref, inspector_ref, frozen_exe_ref, freeze_ref]
    measurements = []
    for mode in modes:
        ensure_unchanged([*unchanged, inputs[mode]])
        mode_out = out / mode
        mode_out.mkdir()
        proof = mode_out / "app.proof"
        bound = mode_out / "bound.json"
        expected = inputs[mode]["expected_public_values"]
        print(f"{utc_now()} {mode} prove", flush=True)
        with gpu_samples(args.nvidia_smi, gpu["uuid"], args.gpu_sample_interval, mode_out, env):
            prove = run_child(
                [*cli, "prove", "app", "--manifest-path", guest_manifest, "--target-dir", target,
                 "--app-pk", pk, "--exe", exe, "--config", config, "--input", inputs[mode]["path"],
                 "--segment-max-memory", args.segment_max_memory, "--proof", proof], mode_out, "prove", cwd, env)
            proof_ref = artifact(proof)
            require(proof_ref["bytes"] > 0, f"empty proof for {mode}")
            write_json(mode_out / "proof.json", proof_ref)
        ensure_unchanged([*unchanged, inputs[mode]])
        cli_verify = run_child([*cli, "verify", "app", "--app-vk", vk, "--proof", proof],
                               mode_out, "cli-verify", cwd, env)
        bound_verify = run_child([args.inspector, "verify", vk, exe, expected_exe_path, proof, expected, bound],
                                 mode_out, "bound-verify", cwd, env)
        binding = read_json(bound)
        check_binding(binding, frozen_exe_ref["sha256"], expected, proof_ref)
        ensure_unchanged([*unchanged, inputs[mode], proof_ref])
        gpu_stats = read_json(mode_out / "gpu-samples.json")
        measurement = {
            "mode": mode, "samples": 1, "input": inputs[mode], "proof": proof_ref,
            "app_prove_s": prove["app_prove_s"], "segments": binding["segments"],
            "prove_process": prove, "cli_verify_process": cli_verify, "bound_verify_process": bound_verify,
            "gpu_sampling": gpu_stats, "binding": binding,
        }
        write_json(mode_out / "measurement.json", measurement)
        require(prove["app_prove_s"] is not None, f"expected one app_prove span in {mode_out / 'prove.log'}")
        measurements.append(measurement)
        print(f"{utc_now()} {mode} verified ({binding['segments']} segments)", flush=True)
    write_json(out / "measurements.json", {"outer": measurements})
    write_json(out / "completed.json", {"modes": modes, "all_bound": True, "finished_utc": utc_now()})


def positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("cli", "inspector", "repo", "inputs", "freeze", "out"):
        parser.add_argument(f"--{path}", required=True, type=Path)
    for path in ("app-pk", "app-vk", "exe", "config", "target-dir", "original-expected-exe"):
        parser.add_argument(f"--{path}", type=Path)
    parser.add_argument("--freeze-sha256", help="optional independently known SHA-256 of frozen.json")
    parser.add_argument("--modes", nargs="+", choices=(*MODE_TAGS, DIAGNOSTIC), default=list(MODE_TAGS),
                        help="select modes, always run in the printed choice order")
    parser.add_argument("--expected-cases", type=Path, help="N=1 only: independent inputs1/cases.json")
    parser.add_argument("--threads", type=positive_int, default=6)
    parser.add_argument("--segment-max-memory", type=positive_int, default=2 * 1024**3, metavar="BYTES")
    parser.add_argument("--gpu", default="0", help="nvidia-smi GPU index or UUID (default: 0)")
    parser.add_argument("--nvidia-smi", default="nvidia-smi", help="nvidia-smi executable or PATH name")
    parser.add_argument("--gpu-sample-interval", type=positive_int, default=1, metavar="SECONDS")
    args = parser.parse_args()
    if len(set(args.modes)) != len(args.modes):
        parser.error("duplicate mode")
    if DIAGNOSTIC in args.modes and not args.expected_cases:
        parser.error(f"{DIAGNOSTIC} requires --expected-cases")
    if args.freeze_sha256 and not re.fullmatch(r"[0-9a-f]{64}", args.freeze_sha256):
        parser.error("--freeze-sha256 must be 64 lowercase hexadecimal characters")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve())
    args.original_expected_exe = args.original_expected_exe or args.freeze.with_name("expected-exe.json")
    smi = shutil.which(args.nvidia_smi)
    if smi is None:
        parser.error("nvidia-smi executable unavailable")
    args.nvidia_smi = str(Path(smi).absolute())
    args.out.mkdir(parents=True, exist_ok=False)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        measure(args)
    except (Exception, KeyboardInterrupt) as error:
        message = str(error) or type(error).__name__
        write_json(args.out / "failed.json", {"utc": utc_now(), "error": message, "type": type(error).__name__})
        print(message, file=sys.stderr)
        return 130 if isinstance(error, KeyboardInterrupt) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
