# Vendored verifier

`lean-sphincs/` is copied from
[Soubhik-10/lean-crypto](https://github.com/Soubhik-10/lean-crypto/tree/24d9ce71250eb65dc15090e7ccbbdda2942b68a9/crates/lean-sphincs),
revision `24d9ce71250eb65dc15090e7ccbbdda2942b68a9`.
The original MIT and Apache-2.0 licenses remain inside the crate.
`upstream-files.json` records SHA-256 of every file in that original crate.

The local patch is deliberately limited to:

- `Cargo.toml`: add `full-native`, make upstream repository attribution explicit.
- `src/hash.rs`: select a feature-gated accumulator alias.
- `src/fors.rs`, `src/wots.rs`: use that alias for streaming compression parameters.
- New `src/hash/buffered.rs`: safe bounded stack buffer with ordered update/finalize
  and equivalence/overflow tests. It has explicit four-byte alignment to avoid
  the native hook's allocation/copy for an unaligned input buffer.

With the feature disabled, the alias is exactly Alloy's original `Keccak256`.
No algorithm, parameter, validation, wire encoding, address, one-shot preimage,
or SIMD implementation is changed. Signing uses the same accumulator, so the
feature also covers its FORS compression and WOTS public-leaf compression.
Signing and key generation are never measured by the benchmark.

The expensive signing, allocation, and formal-export integration runners and
sign/keygen JSON fixtures are omitted. The complete original Rust implementation,
formal unit-test module, verification conformance suite, 26 verification vectors,
vector provenance/checksums, and crate README/licenses remain. The original vector
README describes the larger upstream corpus; only `ethlib.json` is included here.
Its data are attributed to `ethereum/EthLib` at
`03547dd83f298a63e6dcceff0a0b75f6142490aa`, under CC0-1.0.

Run `python3 scripts/check_vendor.py` from the repository root to check that all
retained files outside the four modified upstream files are byte-identical.
