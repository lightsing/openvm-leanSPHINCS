#!/usr/bin/env python3
"""Explicit v2 CLI, immutable freeze, correctness and opt-in formal measurements.

Never invokes global cargo-openvm, installs a CLI, creates recursive keys, or
compares v2 to v1 as a raw-permutation-only change.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
REV = "15a7ab6baed03d75050dbef2bbad4b4e98fb8dba"
CLI = REPO / "target/openvm-v2-cli/bin/cargo-openvm"
INSPECTOR = REPO / "target/openvm-v2-inspector-build/release/v2-sdk-inspector"
EXE = ROOT / "target/openvm/release/v2-comparison-guest.vmexe"
ELF = ROOT / "target/guest-build/riscv32im-risc0-zkvm-elf/release/v2-comparison-guest"
INPUTS_BIN = ROOT / "target/release/inputs"
BUILD_RECEIPT = ROOT / "target/native-build-receipt.json"
BASELINE = REPO / "target/v2-tracked-baseline.json"
PK = ROOT / "openvm/app.pk"
VK = ROOT / "openvm/app.vk"
CONFIG = ROOT / "openvm.toml"
MODES = ("ecdsa", "direct", "aggregate-software", "aggregate-native")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_new(path, value):
    with Path(path).open("x") as f:
        json.dump(value, f, indent=2)
        f.write("\n")


def versions():
    commands = {
        "cli": [str(CLI), "openvm", "--version"],
        "host_rustc": ["rustc", "+nightly-2026-12-07", "-vV"],
        "guest_and_cli_rustc": ["rustc", "+nightly-2026-01-18", "-vV"],
        "host_cargo": ["cargo", "+nightly-2026-12-07", "-V"],
        "guest_cargo": ["cargo", "+nightly-2026-01-18", "-V"],
    }
    return {k: subprocess.check_output(v, cwd=ROOT, text=True).strip() for k, v in commands.items()}


def source_hashes():
    paths = []
    for base in (ROOT, REPO / "vendor/lean-sphincs"):
        for parent, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in {"target", "results", "openvm", ".git", "__pycache__"}]
            paths.extend(Path(parent) / f for f in files if not f.endswith((".pyc", ".md", ".MD")))
    return {str(p.relative_to(REPO)): sha(p) for p in sorted(paths)}


def metrics(log):
    clean = ANSI.sub("", log)
    scales = {"ns": 1e-9, "µs": 1e-6, "us": 1e-6, "ms": 1e-3, "s": 1.0}
    spans = [{"span": name, "seconds": float(value) * scales[unit]} for name, value, unit in
             re.findall(r"\b(app_prove|prove_segment|execute_metered|execute|execute_metered_cost)\s+\[\s*([\d.]+)(ns|µs|us|ms|s)", clean)]
    def number(pattern):
        match = re.search(pattern, clean)
        return int(match[1]) if match else None
    return {"reported_internal_spans": spans,
            "instructions": number(r"Number of instructions executed: (\d+)"),
            "cells": number(r"Total cost: (\d+)"),
            "segments_reported": number(r"Total segments: (\d+)")}


def run(command, directory, label, *, allow_failure=False, env=None):
    directory = Path(directory)
    logfile = directory / f"{label}.log"
    effective = dict(os.environ, RAYON_NUM_THREADS="6", OPENVM_RUST_TOOLCHAIN="nightly-2026-01-18",
                     RUST_LOG="info", NO_COLOR="1", CARGO_TERM_COLOR="never")
    effective.pop("RUSTFLAGS", None)
    if env:
        effective.update(env)
    started = time.perf_counter()
    with logfile.open("xb") as log:
        proc = subprocess.Popen([str(x) for x in command], cwd=ROOT, env=effective,
                                stdout=log, stderr=subprocess.STDOUT)
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
    record = {"command": [str(x) for x in command], "cwd": str(ROOT), "log": str(logfile),
              "exit_code": proc.returncode, "process_wall_s": time.perf_counter() - started,
              "process_user_cpu_s": usage.ru_utime, "process_system_cpu_s": usage.ru_stime,
              "process_max_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
              "log_sha256": sha(logfile),
              "resource_source": "wait4 for this independent child process; Darwin bytes, Linux KiB converted",
              "environment": {k: effective.get(k) for k in ("RAYON_NUM_THREADS", "OPENVM_RUST_TOOLCHAIN", "RUSTFLAGS", "RUST_LOG", "NO_COLOR", "CARGO_TERM_COLOR")}}
    record.update(metrics(logfile.read_text(errors="replace")))
    write_new(directory / f"{label}.process.json", record)
    if proc.returncode and not allow_failure:
        raise RuntimeError(f"failed {label}: see {logfile}")
    return record, ANSI.sub("", logfile.read_text(errors="replace"))


def assert_output(log, expected):
    matches = re.findall(r"Execution output: (\[[^\n]*\])", log)
    assert len(matches) == 1, "expected exactly one CLI public output"
    actual = bytes(json.loads(matches[0])).hex()
    assert actual == expected, (actual, expected)


def cli(*args):
    assert CLI.is_file() and CLI.resolve() != Path.home() / ".cargo/bin/cargo-openvm"
    return [CLI, "openvm", *args]


def run_input(input_path, mode="pure"):
    return cli("run", "--manifest-path", ROOT / "guest/Cargo.toml", "--target-dir", ROOT / "target",
               "--config", CONFIG, "--exe", EXE, "--mode", mode, "--input", input_path)


def preflight(args):
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    inputs = args.inputs.resolve()
    cases = json.loads((inputs / "cases.json").read_text())
    for case in cases:
        record, log = run(run_input(inputs / case["input"]), out, case["name"], allow_failure=True)
        if case["expected_failure"]:
            assert record["exit_code"] != 0, case["name"]
        else:
            assert record["exit_code"] == 0, case["name"]
            assert_output(log, case["expected_commitment"])
    write_new(out / "completed.json", {"cases": len(cases), "all_passed": True, "formal_timing": False})


def freeze(args):
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert args.segment_max_memory > 0
    # This command does not read a proof. exe commit is computed independently.
    run([INSPECTOR, "freeze", PK, VK, EXE, out / "expected-exe.json"], out, "expected-exe")
    inputs = args.inputs.resolve()
    cases = json.loads((inputs / "cases.json").read_text())
    assert all(next(c for c in cases if c["name"] == m)["accepted"] == 128 for m in MODES)
    build_receipt = json.loads(BUILD_RECEIPT.read_text())
    assert build_receipt["rustflags"] == "-C target-cpu=native"
    assert build_receipt["native_sha256"] == sha(args.native_binary.resolve())
    assert build_receipt["inputs_sha256"] == sha(INPUTS_BIN)
    baseline = json.loads(BASELINE.read_text())
    assert all(sha(REPO / p) == digest for p, digest in baseline.items()), "old tracked file changed"
    assert subprocess.check_output(["git", "-C", str(REPO / "target/openvm-v2-upstream"), "rev-parse", "HEAD"], text=True).strip() == REV
    corpus = json.loads((ROOT / "fixtures/distinct128.json").read_text())
    claims = b"".join(bytes.fromhex(e["pk"] + e["message"]) for e in corpus["entries"])
    outputs = {m: next(c["expected_commitment"] for c in cases if c["name"] == m) for m in MODES}
    assert all(outputs[m] == "1e2fdbe9b3d0086a60f9a93157ae78720577bfc127cdf65c3d543bbcdaeb3526" for m in MODES[1:])
    artifacts = [CLI, INSPECTOR, EXE, ELF, PK, VK, CONFIG, INPUTS_BIN, BUILD_RECEIPT, BASELINE, args.native_binary.resolve(),
                 out / "expected-exe.json", inputs / "cases.json", inputs / "TESTONLY-keys.json",
                 inputs / "ecdsa-distinct128.json"]
    artifacts.extend(inputs / f"{m}.json" for m in MODES)
    manifest = {"openvm_rev": REV, "leanvm_rev": "b813e6792f81be77b6b6bef8baae539a0426fe48",
                "threads": 6, "n": 128, "segment_max_memory_bytes": args.segment_max_memory,
                "app_security": "upstream v2 default app_params_with_100_bits_security(MAX_APP_LOG_STACKED_HEIGHT)",
                "inner_security_bits": 125, "log_inv_rate": 1, "versions": versions(),
                "platform": platform.platform(), "sources": source_hashes(), "old_tracked_baseline": baseline,
                "expected_outputs": outputs, "ordered_lean_claims_sha256": hashlib.sha256(claims).hexdigest(),
                "messages_sha256": hashlib.sha256(b"".join(bytes.fromhex(e["message"]) for e in corpus["entries"])).hexdigest(),
                "native_build_receipt": build_receipt,
                "artifacts": {str(p): sha(p) for p in artifacts}, "native_binary": str(args.native_binary.resolve()),
                "inputs": str(inputs), "expected_exe": str(out / "expected-exe.json"),
                "method": {"native_leanvm": "1 warmup + 5 repeats in one process; setup/serialize/verify separate",
                           "guest_pure_and_meter": "1 warmup + 5 independent CLI processes per mode",
                           "outer": "one prove + bound verify per mode; no median claim"},
                "v1_comparison": "v2 security/proof/segmentation differ; only within-v2 aggregate software/native isolates raw-f"}
    write_new(out / "frozen.json", manifest)


def checked_freeze(path):
    frozen = json.loads(Path(path).read_text())
    assert frozen["openvm_rev"] == REV and frozen["threads"] == 6
    assert source_hashes() == frozen["sources"], "source drift after freeze"
    for path, digest in frozen["artifacts"].items():
        assert sha(path) == digest, f"frozen artifact drift: {path}"
    assert all(sha(REPO / p) == digest for p, digest in frozen["old_tracked_baseline"].items()), "old tracked file drift"
    assert versions() == frozen["versions"], "compiler/CLI drift after freeze"
    return frozen


def benchmark(args):
    frozen = checked_freeze(args.freeze)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    write_new(out / "freeze-reference.json", {"file": str(args.freeze.resolve()), "sha256": sha(args.freeze)})
    # Only this explicit subcommand performs formal long work. Compile flags are
    # evidenced by the frozen build receipt, never by runtime RUSTFLAGS.
    native_dir = out / "native"
    run([frozen["native_binary"], "steady", ROOT / "fixtures/distinct128.json", "128", native_dir], out, "native-steady")
    host = json.loads((native_dir / "host.json").read_text())
    assert len(host["records"]) == 6 and host["security_bits"] == 125 and host["threads"] == 6
    assert host["ordered_claims_sha256"] == frozen["ordered_lean_claims_sha256"]
    assert host["commitment"] == frozen["expected_outputs"]["direct"]
    assert [r["warmup"] for r in host["records"]] == [True, False, False, False, False, False]
    correctness = out / "fresh-proof-correctness"
    correctness.mkdir()
    references = []
    # All six newly generated proofs are checked by both actual guest paths,
    # outside measured repetitions. A single measured proof is fixed below.
    for record in host["records"]:
        proof = native_dir / record["proof_path"]
        assert sha(proof) == record["proof_sha256"] and proof.stat().st_size == record["proof_bytes"]
        for mode, key in (("aggregate-software", "input_path"), ("aggregate-native", "native_input_path")):
            input_path = native_dir / record[key]
            _, log = run(run_input(input_path), correctness, f"{mode}-{record['index']}")
            assert_output(log, frozen["expected_outputs"][mode])
            references.append({"index": record["index"], "warmup": record["warmup"], "mode": mode,
                               "proof": str(proof), "proof_sha256": sha(proof),
                               "input": str(input_path), "input_sha256": sha(input_path)})
    write_new(correctness / "completed.json", {"all_twelve_guest_checks_passed": True, "references": references})
    proof = native_dir / host["records"][1]["proof_path"]
    inputs = out / "inputs128"
    run([INPUTS_BIN, "128", inputs, proof], out, "fresh-inputs")
    cases = json.loads((inputs / "cases.json").read_text())
    positive = {m: next(c for c in cases if c["name"] == m) for m in MODES}
    for mode in MODES:
        assert positive[mode]["accepted"] == 128
        assert positive[mode]["expected_commitment"] == frozen["expected_outputs"][mode]
        envelope_bytes = bytes.fromhex(json.loads((inputs / f"{mode}.json").read_text())["input"][0][4:])
        assert envelope_bytes[:4] == b"V2A1" and int.from_bytes(envelope_bytes[8:12], "little") == 128
        claims = envelope_bytes[12:12 + 128 * 64]
        messages = b"".join(claims[i + 32:i + 64] for i in range(0, len(claims), 64))
        assert hashlib.sha256(messages).hexdigest() == frozen["messages_sha256"]
        if mode != "ecdsa":
            assert hashlib.sha256(claims).hexdigest() == frozen["ordered_lean_claims_sha256"]
    for filename in ("TESTONLY-keys.json", "ecdsa-distinct128.json"):
        assert sha(inputs / filename) == sha(Path(frozen["inputs"]) / filename)
    input_hashes = {m: sha(inputs / f"{m}.json") for m in MODES}
    write_new(out / "fresh-input-references.json", {"native_proof": str(proof), "native_proof_sha256": sha(proof),
               "cases_sha256": sha(inputs / "cases.json"), "input_sha256": input_hashes,
               "expected_outputs": frozen["expected_outputs"], "proof_repeat_index": 1})
    checked_freeze(args.freeze)
    # Finish every pure/meter sample before any outer proof. Rotate mode order
    # each round, with index 0 marked as warmup and indices 1..5 measured.
    guest_samples = []
    for execution in ("pure", "meter"):
        for index in range(6):
            order = MODES[index % 4:] + MODES[:index % 4]
            for mode in order:
                assert sha(inputs / f"{mode}.json") == input_hashes[mode]
                record, log = run(run_input(inputs / f"{mode}.json", execution), out, f"{mode}-{execution}-{index}")
                assert_output(log, frozen["expected_outputs"][mode])
                sample = {"mode": mode, "execution": execution, "warmup": index == 0, "index": index,
                          "round_order": order, "input_sha256": input_hashes[mode], "process": record}
                write_new(out / f"{mode}-{execution}-{index}.sample.json", sample)
                guest_samples.append(sample)
    checked_freeze(args.freeze)
    outer = []
    for mode in MODES:
        assert sha(inputs / f"{mode}.json") == input_hashes[mode]
        proof_path = out / f"{mode}.app.proof"
        prove, _ = run(cli("prove", "app", "--manifest-path", ROOT / "guest/Cargo.toml", "--target-dir", ROOT / "target",
                       "--app-pk", PK, "--exe", EXE, "--config", CONFIG, "--input", inputs / f"{mode}.json",
                       "--segment-max-memory", str(frozen["segment_max_memory_bytes"]), "--proof", proof_path), out, f"{mode}-prove")
        # CLI extra checks cryptography. Do not invent the recursive app_vm_commit
        # required by --app-commit; authoritative app-only binding follows.
        cli_verify, _ = run(cli("verify", "app", "--app-vk", VK, "--proof", proof_path), out, f"{mode}-cli-verify")
        bound_verify, _ = run([INSPECTOR, "verify", VK, EXE, frozen["expected_exe"], proof_path,
                              frozen["expected_outputs"][mode], out / f"{mode}-bound.json"], out, f"{mode}-bound-verify")
        binding = json.loads((out / f"{mode}-bound.json").read_text())
        outer.append({"mode": mode, "samples": 1, "median_claimed": False, "input_sha256": input_hashes[mode],
                      "proof_sha256": sha(proof_path), "proof_bytes": proof_path.stat().st_size,
                      "segments": binding["segments"], "prove_process": prove,
                      "cli_verify_process": cli_verify, "bound_verify_process": bound_verify, "binding": binding})
        checked_freeze(args.freeze)
    write_new(out / "measurements.json", {"guest_samples": guest_samples, "outer": outer, "native": host})
    write_new(out / "completed.json", {"n": 128, "modes": MODES, "all_bound": True,
               "outer_samples_per_mode": 1, "outer_median_claimed": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("preflight")
    p.add_argument("--inputs", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(fn=preflight)
    p = sub.add_parser("freeze")
    p.add_argument("--inputs", type=Path, required=True)
    p.add_argument("--native-binary", type=Path, required=True)
    p.add_argument("--segment-max-memory", type=int, default=2147483648)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(fn=freeze)
    p = sub.add_parser("benchmark")
    p.add_argument("--freeze", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(fn=benchmark)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
