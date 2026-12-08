//! Tests use the pinned public test-key inner-proof fixture (not an outer proof).
use alloy_primitives::keccak256;
use leanvm_portable_verifier::{
    Bytecode, RawKeccakf, verify_execution, verify_execution_with_permutation,
};
use std::{fs, path::PathBuf};
#[test]
fn fixed_program_iv_and_transport_are_not_substitutable() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let proof =
        fs::read(base.join("fixtures/aggregate128.proof")).expect("pinned inner proof fixture");
    let claims = fs::read(base.join("fixtures/aggregate128.claims")).unwrap();
    assert_eq!(u64::from_le_bytes(claims[8..16].try_into().unwrap()), 128);
    let expected_claims = &claims[16..16 + 128 * 64];
    let program = leanvm_leaf_adapter::fixed_program();
    let deferred_len = (program.len().trailing_zeros() as usize + 1) * 16;
    let mut statement = Vec::new();
    statement.extend(program.fiat_shamir_iv());
    statement.extend(keccak256([]).0);
    statement.extend(keccak256(expected_claims).0);
    statement.extend([0; 32]);
    statement.extend(&proof[..deferred_len]);
    let digest = keccak256(&statement);
    let software = verify_execution(&program, &digest.0, &proof[deferred_len..]).unwrap();
    let native = verify_execution_with_permutation(
        &program,
        &digest.0,
        &proof[deferred_len..],
        RawKeccakf::Native,
    )
    .unwrap();
    assert_eq!(
        software, native,
        "entire checked transcript summary is identical"
    );
    let prepared = fs::read(base.join("program/unified.prepared")).unwrap();
    let mut wrong = prepared.clone();
    wrong[16] ^= 1; // Deliberately substitute the trusted IV on HOST ONLY.
    let wrong = Bytecode::from_trusted_static(Box::leak(wrong.into_boxed_slice())).unwrap();
    assert!(verify_execution(&wrong, &digest.0, &proof[deferred_len..]).is_err());
    // Even rebuilding the statement with that substituted IV cannot verify the old proof.
    statement[..32].copy_from_slice(&wrong.fiat_shamir_iv());
    assert!(verify_execution(&wrong, &keccak256(statement).0, &proof[deferred_len..]).is_err());
    let mut trailing = prepared.clone();
    trailing.push(0);
    assert!(Bytecode::from_trusted_static(Box::leak(trailing.into_boxed_slice())).is_err());
    assert!(
        Bytecode::from_trusted_static(Box::leak(
            prepared[..prepared.len() - 1].to_vec().into_boxed_slice()
        ))
        .is_err()
    );
}
