#!/usr/bin/env python3
"""Read-only source/dependency/frozen-baseline checks for the new experiment."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
REV = "15a7ab6baed03d75050dbef2bbad4b4e98fb8dba"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fmt", action="store_true")
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    baseline = REPO / "target/v2-tracked-baseline.json"
    preserved = None
    if baseline.exists():
        original = json.loads(baseline.read_text())
        changed = [name for name, digest in original.items() if sha(REPO / name) != digest]
        assert not changed, changed
        preserved = len(original)
    expected_changes = {"hash.rs", "lib.rs", "layout.rs", "transcript.rs", "diagnostics.rs"}
    actual_changes = []
    for path in (ROOT / "vendor/verifier/src").glob("*.rs"):
        old = REPO / "leanvm-bench/vendor/verifier/src" / path.name
        if not old.exists() or path.read_bytes() != old.read_bytes():
            actual_changes.append(path.name)
    assert set(actual_changes) == expected_changes, actual_changes
    for path in (ROOT / "auth-core/src").rglob("*.rs"):
        # rustfmt can alter whitespace/line wrapping but statement/provider
        # algorithms must remain identical token-for-token to the v1 core.
        old = REPO / "crates/auth-core/src" / path.relative_to(ROOT / "auth-core/src")
        def compact(text):
            return "".join(text.split())
        assert compact(path.read_text()) == compact(old.read_text()), path
    for package in (ROOT, ROOT / "sdk-inspector"):
        data = json.loads(subprocess.check_output(["cargo", "+nightly-2026-12-07", "metadata", "--locked", "--format-version", "1",
                          "--manifest-path", str(package / "Cargo.toml")], text=True))
        for dep in data["packages"]:
            source = dep.get("source") or ""
            if "github.com/openvm-org/openvm" in source:
                assert f"rev={REV}#{REV}" in source, source
        if package == ROOT:
            primitives = [d for d in data["packages"] if d["name"] == "alloy-primitives"]
            consensus = [d for d in data["packages"] if d["name"] == "alloy-consensus"]
            assert len(primitives) == 1 and "70a63bd609da78dcf03e593ae772fec883ce7768" in primitives[0]["source"]
            assert len(consensus) == 1 and consensus[0]["version"] == "1.8.2"
    if args.fmt:
        for parent, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in {"target", "results", "openvm", "__pycache__"}]
            files = [str(Path(parent) / f) for f in files if f.endswith(".rs")]
            if files:
                subprocess.run(["rustfmt", "+nightly-2026-12-07", "--edition", "2024", "--check", *files], check=True)
    result = {"old_tracked_files_preserved": preserved, "verifier_changed_source_files": sorted(actual_changes),
              "auth_core_statement_and_provider_tokens_unchanged": True, "all_openvm_sources_pinned_v2": True,
              "single_pinned_alloy_primitives_and_consensus": True, "formatted": args.fmt}
    if args.out:
        with args.out.open("x") as f:
            json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
