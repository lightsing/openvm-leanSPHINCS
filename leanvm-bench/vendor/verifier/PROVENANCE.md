# Portable verifier provenance

Copied from `leanEthereum/leanVM` commit
`b813e6792f81be77b6b6bef8baae539a0426fe48`, `crates/verifier/src`.
Both upstream MIT and Apache-2.0 licenses are retained. Original source digests
are in `UPSTREAM-SHA256.json`; `PATCH.diff` records every source/manifest change.

Changes: independent package metadata; ordinary `keccak_hash` calls pinned Alloy
Keccak-256 (the guest enables `native-keccak`, without cache features); add the
trusted prepared serialization interface in `prepared.rs`. Raw `keccak_f`, the
transcript, field arithmetic, checked proof verifier and bytecode evaluation are
unchanged. Upstream tests embedded in source are retained.

`Bytecode::from_trusted_static` is explicitly **not a witness decoder**. The adapter
calls it only with `include_bytes!("../../program/unified.prepared")`. Rust's
`'static` lifetime alone does not authenticate bytes: the fixed embedded artifact
and audited host export are the trust boundary. The host exports all fields from
`Bytecode::new`, roundtrips every field, compares IV/length and four evaluations
against upstream, and pins the resulting bytes. No bus evaluation is skipped.

The only RV32 fix needed during development was in our new loader's length limit:
the comparison uses u64 to represent the upstream 2^34 upper bound. Upstream
protocol parameters were not changed.
