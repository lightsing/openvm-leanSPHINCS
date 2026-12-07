# Measured evidence

## Shared-config authentication comparison

`auth-proof128/` is the completed, audited proof-only extension under the same
frozen App conditions: eight paired corpus entries cycled sixteen times, one
warmup and five measured proofs per scheme. All 12 proofs passed verification.
The [128-proof report](auth-proof128/REPORT.md) gives measured statistics and the
[read-only audit](auth-proof128/audit-final.json) records the checks. Only batch 32
remains without proof measurements. The earlier `auth-repeated/REPORT.md` remains
unchanged as the historical base report. See [extension audit instructions](../docs/auth-proof-extension.md).

`auth-preflight/` retains successful host tests, shared guest build, dependency and
ELF audits, 19 eight-entry malformed/mutation cases and the actual-provider
unchecked recovery smoke. `auth-repeated/` is the new same-executable experiment:
paired diverse fixtures, one warmup and five measured repeats, alternating scheme
order, per-command RSS, and raw logs/JSON. Its `metadata.json` freezes compiled
source, corpus, executable/config/key and CLI hashes before timing. `summary.json`
contains medians/ranges and lean/ECDSA ratios; `completed.json` records successful
completion and unchanged frozen source. Proof files are discarded only after
successful verification plus size/hash recording.

See [authentication comparison](../docs/auth-comparison.md) for semantics and
protocol. **Do not compare these rows directly with the older lean-only tables.**
The guest, config, statement wrapper and corpus differ. Host cycle counters printed
by macOS `/usr/bin/time` are host-process counters, not guest VM cycles; VM cycle
and dynamic Keccak counts remain `null`.

## Original lean-only experiment (historical)

`initial/` contains the curated first sequential three-mode single-signature
experiment: exact input and expected public commitment, host test logs, feature
trees, static ELF audits, executable commitments, meter/pure/prove/verify raw logs,
metadata and machine-readable measurements. The root README describes the
experimental scope and App-verifier limitation.

`batch8-meter/` contains pure/meter runs for all three modes without proofs.
`batch8-full-native/` contains the separate fully accelerated eight-signature
proof and verification. Its instruction/cell totals match the corresponding
meter-only run. Software/native-hook batch-eight proofs were not attempted.

`cli-build-receipt.json` identifies the exact measured host CLI binary and
sanitized Cargo installation receipt. This host compiler differs from the pinned
nightly compiler used to build the guests.

Only logs and JSON are intended for version control. Large executables and proofs
remain ignored locally; their hashes/byte sizes let the logs identify them.
Other timestamped result directories are ignored by default. To curate an
additional run, explicitly unignore its folder in `.gitignore`.

`measurements.json` stores CLI wall times and extracted meter totals. Raw tracing
spans retain OpenVM internal durations. `summary.json`, when present, extracts
those separately without conflating them with CLI wall time. Trace spans have
limited printed precision and nested spans overlap; do not sum them.

Results are single samples, six Rayon threads, sequential CPU execution. Host
builds and tests finish before timed proofs. The continuation limit is shared
across modes (120,000,000 estimated cells, max trace height 2^22); the conservative
limit can yield many segments and larger proofs. App FRI is the v1.7.0 standard
default, not reduced-security test settings.

## Final audit notes

The original `initial/*-elf-audit.log` files are preserved unchanged. After the
first experiment, `scripts/audit_elf.py` was strengthened to enforce the observed
software-permutation symbol differential. `initial/*-final-elf-audit.json` records
the later checks against the same ELF hashes. Final source hashes and comparisons
against each run's original metadata are in `final-source-audit.json`. The only
changed file that existed in the initial run's source-hash set is that audit
helper; compiled Rust, manifests and lockfile are unchanged. New documentation,
summary/vendor-check/final-audit helpers were added after measurements.

`initial/host-tests*.log` contains the complete passing host suites, run before
any timed proofs. The initial and batch-eight experiments were sequential.
