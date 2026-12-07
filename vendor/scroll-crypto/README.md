# OpenVM Alloy crypto provider provenance

The provider methods and `secp256k1.rs` are adapted from Scroll's zkvm-prover at
`09660efa1706c25f52e443fbe8b1976c3cad90bf`. Exact original file hashes are in
`provenance.json`; the original Scroll MIT license is preserved here. The
upstream secp256k1 module itself attributes the Axiom OpenVM revm implementation
under MIT. Its source attribution comment is retained.

Files: `crates/auth-core/src/provider/{mod.rs,secp256k1.rs}`.

Adaptations: replace `sbv_primitives` imports with the same pinned Alloy types;
install only the Alloy provider (the unrelated revm precompile registry is not
needed); reject raw recovery parity outside 0/1 before the original `expect`;
format with this repository's rustfmt. The original normalization/parity flip,
`recover_from_prehash_noverify`, coordinate encoding, `keccak256`, truncation and
both CryptoProvider methods remain. No second verification is added. The unused
verify-and-compute method is included for faithful trait integration, not measured.

`auth-openvm.toml` copies only secp256k1 coordinate/scalar moduli and curve
parameters from the project's union config. Other curves/precompiles are omitted.
FRI uses OpenVM v1.7.0 standard 193 queries and 20/20 proof-of-work bits, rather
than the project's different 100-query/16-bit settings.
