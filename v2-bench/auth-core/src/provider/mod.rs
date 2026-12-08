//! Adapted from Scroll zkvm-prover 09660efa, crypto.rs's Alloy provider.
//! Copyright (c) 2025 Scroll, MIT; see vendor/scroll-crypto/LICENSE-MIT.
use alloy_consensus::crypto::RecoveryError;
use alloy_primitives::Address;
use std::sync::Arc;

pub mod secp256k1;

#[derive(Debug)]
pub struct Crypto;

impl Crypto {
    pub fn install() {
        alloy_consensus::crypto::install_default_provider(Arc::new(Self))
            .expect("crypto provider already set");
    }
}

impl alloy_consensus::crypto::backend::CryptoProvider for Crypto {
    #[inline]
    fn recover_signer_unchecked(
        &self,
        sig: &[u8; 65],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        secp256k1::ecrecover((&sig[..64]).try_into().unwrap(), sig[64], msg)
            .map(|res| Address::from_slice(&res[12..]))
            .map_err(RecoveryError::from_source)
    }

    #[inline]
    fn verify_and_compute_signer_unchecked(
        &self,
        pubkey: &[u8; 65],
        sig: &[u8; 64],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        secp256k1::verify_and_compute_signer_unchecked(pubkey, sig, msg)
            .map_err(RecoveryError::from_source)
    }
}
