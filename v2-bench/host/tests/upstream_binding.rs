//! Cross-verification against the pinned original host algorithm (no proving).
use lean_vm::{AggregateClaims, AggregateProof, lean_sphincs as sphincs};
use leanvm_leaf_adapter::verify_leaf_with_permutation;
use leanvm_portable_verifier::RawKeccakf;
#[test]
fn frozen_signatures_and_inner_proof_match_upstream() {
    let f = v2_bench_host::fixture(128);
    let mut claims = AggregateClaims::default();
    for (claim, signature) in f
        .lean_claims
        .iter()
        .zip(f.lean_signatures.chunks_exact(7740))
    {
        let pk = sphincs::LeanSphincsPublicKey::from_bytes(claim[..32].try_into().unwrap());
        let message = claim[32..].try_into().unwrap();
        let sig = sphincs::LeanSphincsSignature::from_bytes(signature.try_into().unwrap());
        assert!(sphincs::verify(&pk, &message, &sig));
        claims.lean_sphincs.push((pk, message));
    }
    claims.lean_sphincs.sort();
    assert!(
        AggregateProof::from_bytes(&f.proof)
            .unwrap()
            .verify(&claims)
    );
    for p in [RawKeccakf::Software, RawKeccakf::Native] {
        assert!(verify_leaf_with_permutation(&f.lean_claims, &f.proof, p));
    }
    let mut wrong = f.proof.clone();
    let end = wrong.len() - 17;
    wrong[end] ^= 1;
    assert!(!AggregateProof::from_bytes(&wrong).is_some_and(|p| p.verify(&claims)));
    for p in [RawKeccakf::Software, RawKeccakf::Native] {
        assert!(!verify_leaf_with_permutation(&f.lean_claims, &wrong, p));
    }
}
