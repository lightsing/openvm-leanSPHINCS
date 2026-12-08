//! Own process: global provider installation is deterministic and cannot race tests.
use alloy_consensus::crypto::{
    CryptoProvider, RecoveryError, install_default_provider,
    secp256k1::{recover_signer, recover_signer_unchecked},
};
use alloy_primitives::{Address, B256, Signature, U256, hex};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use v2_auth_core::{Scheme, authenticate, parse_signature, provider::Crypto};

static RECOVERY_CALLS: AtomicUsize = AtomicUsize::new(0);
static VERIFY_CALLS: AtomicUsize = AtomicUsize::new(0);
struct Spy;
impl CryptoProvider for Spy {
    fn recover_signer_unchecked(
        &self,
        sig: &[u8; 65],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        RECOVERY_CALLS.fetch_add(1, Ordering::SeqCst);
        // Host-only registry-k256 oracle: OpenVM's sqrt hints require a VM.
        let mut signature =
            k256::ecdsa::Signature::from_slice(&sig[..64]).map_err(RecoveryError::from_source)?;
        let mut parity = sig[64];
        if let Some(low) = signature.normalize_s() {
            signature = low;
            parity ^= 1;
        }
        let id = k256::ecdsa::RecoveryId::from_byte(parity).ok_or_else(RecoveryError::new)?;
        let key = k256::ecdsa::VerifyingKey::recover_from_prehash(msg, &signature, id)
            .map_err(RecoveryError::from_source)?;
        let hash = alloy_primitives::keccak256(&key.to_encoded_point(false).as_bytes()[1..]);
        Ok(Address::from_slice(&hash[12..]))
    }
    fn verify_and_compute_signer_unchecked(
        &self,
        _: &[u8; 65],
        _: &[u8; 64],
        _: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        VERIFY_CALLS.fetch_add(1, Ordering::SeqCst);
        panic!("recovery benchmark must not verify a second time")
    }
}

#[test]
fn actual_alloy_entry_dispatches_to_spy_and_binds_sender() {
    install_default_provider(Arc::new(Spy)).expect("fresh integration test process");
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/auth/corpus.json")).unwrap();
    let order = U256::from_be_slice(
        &hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap(),
    );
    for entry in corpus["entries"].as_array().unwrap() {
        let identity: B256 = entry["ecdsa_identity"].as_str().unwrap().parse().unwrap();
        let message: B256 = entry["message"].as_str().unwrap().parse().unwrap();
        let signature = hex::decode(entry["ecdsa_signature"].as_str().unwrap()).unwrap();
        let sig = parse_signature(&signature).unwrap();
        let before = RECOVERY_CALLS.load(Ordering::SeqCst);
        assert!(authenticate(
            Scheme::EcdsaRecover,
            &identity,
            &message,
            &signature
        ));
        assert_eq!(
            RECOVERY_CALLS.load(Ordering::SeqCst),
            before + 1,
            "must traverse installed provider exactly once"
        );
        // Independent registry-k256 recovery and signature verification oracle.
        let oracle_sig = k256::ecdsa::Signature::from_slice(&signature[..64]).unwrap();
        let oracle_key = k256::ecdsa::VerifyingKey::recover_from_prehash(
            &message.0,
            &oracle_sig,
            k256::ecdsa::RecoveryId::from_byte(signature[64]).unwrap(),
        )
        .unwrap();
        let hash = alloy_primitives::keccak256(&oracle_key.to_encoded_point(false).as_bytes()[1..]);
        assert_eq!(&hash[12..], &identity[12..]);
        let high = Signature::new(sig.r(), order - sig.s(), !sig.v());
        let before = RECOVERY_CALLS.load(Ordering::SeqCst);
        assert!(recover_signer(&high, message).is_err());
        assert_eq!(
            RECOVERY_CALLS.load(Ordering::SeqCst),
            before,
            "low-s gate precedes provider"
        );
        assert_eq!(
            recover_signer_unchecked(&high, message).unwrap().as_slice(),
            &identity[12..],
            "unchecked normalizes s and flips parity"
        );
        assert_eq!(RECOVERY_CALLS.load(Ordering::SeqCst), before + 1);
        let wrong_parity_high = Signature::new(high.r(), high.s(), !high.v());
        assert_ne!(
            recover_signer_unchecked(&wrong_parity_high, message)
                .unwrap()
                .as_slice(),
            &identity[12..]
        );
        for parity in [2, 3, 27, 28, 35, 255] {
            let mut bad = signature.clone();
            bad[64] = parity;
            assert!(parse_signature(&bad).is_none());
            assert!(
                Crypto
                    .recover_signer_unchecked(bad.as_slice().try_into().unwrap(), &message.0)
                    .is_err()
            );
        }
        for scalar in [U256::ZERO, order, U256::MAX] {
            for offset in [0, 32] {
                let mut bad = signature.clone();
                bad[offset..offset + 32].copy_from_slice(&scalar.to_be_bytes::<32>());
                assert!(!authenticate(
                    Scheme::EcdsaRecover,
                    &identity,
                    &message,
                    &bad
                ));
                assert!(
                    Crypto
                        .recover_signer_unchecked(bad.as_slice().try_into().unwrap(), &message.0)
                        .is_err()
                );
            }
        }
        let mut bad_msg = message;
        bad_msg[0] ^= 1;
        assert!(!authenticate(
            Scheme::EcdsaRecover,
            &identity,
            &bad_msg,
            &signature
        ));
        // Recovery itself succeeds on the mutated digest; address comparison is essential.
        assert!(recover_signer(&sig, bad_msg).is_ok());
        let mut bad_sig = signature.clone();
        bad_sig[0] ^= 1;
        assert!(!authenticate(
            Scheme::EcdsaRecover,
            &identity,
            &message,
            &bad_sig
        ));
        let mut bad_identity = identity;
        bad_identity[31] ^= 1;
        assert!(!authenticate(
            Scheme::EcdsaRecover,
            &bad_identity,
            &message,
            &signature
        ));
        bad_identity = identity;
        bad_identity[0] = 1;
        assert!(!authenticate(
            Scheme::EcdsaRecover,
            &bad_identity,
            &message,
            &signature
        ));
        for len in [0, 32, 64] {
            assert!(!authenticate(
                Scheme::EcdsaRecover,
                &identity,
                &message,
                &signature[..len]
            ));
        }
        let mut extended = signature;
        extended.push(0);
        assert!(!authenticate(
            Scheme::EcdsaRecover,
            &identity,
            &message,
            &extended
        ));
    }
    assert_eq!(VERIFY_CALLS.load(Ordering::SeqCst), 0);
    assert!(install_default_provider(Arc::new(Crypto)).is_err());
}
