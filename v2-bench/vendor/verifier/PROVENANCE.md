# Portable verifier, OpenVM v2 experiment

Pinned mathematics/protocol upstream: `leanEthereum/leanVM`
`b813e6792f81be77b6b6bef8baae539a0426fe48`, `crates/verifier`.
Both MIT and Apache-2.0 licenses are retained. `UPSTREAM-SHA256.json`
records original source digests. `PATCH.diff` is regenerated against this
exact upstream and includes every source/manifest change. `V2-PATCH.diff`
records only the new experiment's overlay on the unchanged local
`leanvm-bench/vendor/verifier` copy.

The v1 prepared loader and fixed prepared program are reused. Its trusted
serialization interface is not a witness decoder: the sole adapter caller
uses an embedded artifact. `../../program/SOURCES.json` records source and
SHA-256. No bytecode, program IV or expected claims can be supplied by the
witness. The loader retains all fields required by bytecode evaluation.

Ordinary Keccak-256 uses pinned Alloy and its native hook in every guest
mode. Raw Keccak-f is selected explicitly per verification/transcript:
`RawKeccakf::Software` runs the original implementation;
`RawKeccakf::Native` calls the separate safe shim. All transcript raw-f
calls (including initialization, overwrite duplex and nonce grinding) and
the layout's zero-state padding permutation follow that selection.
The native shim serializes 25 lanes into exactly 200 little-endian bytes
and calls OpenVM v2 `native_keccakf`. Its host fallback uses an independent
tiny-keccak permutation; host timing is not evidence of native VM execution.

No sponge is replaced by a digest. The GKR, sumchecks, ring switch, WHIR,
Merkle checks, proof-of-work, bytecode.evaluate, exact proof consumption,
125-bit inner security constants and expected-claim/deferred bindings are
unchanged. Checked verification always sets `checked=true`. Upstream math
files other than backend wiring in hash/lib/transcript/layout are byte
identical to the previous audited local copy. The verifier still forbids
unsafe; the sole authored unsafe block lives in `../../native-keccakf`.

`diagnostics.rs` adds a zero-state known answer, deterministic random full
200-byte differential states and multi-round transcript equivalence. The
same checks run on host and under actual guest input `V2KF`.
