//! TESTONLY ECDSA fixtures and independent registry-k256 host recovery oracle.
use alloy_consensus::crypto::{CryptoProvider, RecoveryError};
use alloy_primitives::{Address, B256, keccak256};
use k256::ecdsa::{
    RecoveryId, Signature, SigningKey, VerifyingKey, signature::hazmat::PrehashVerifier,
};
use leanvm_leaf_adapter::Claim;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::{Arc, Once},
};
pub fn base() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}
pub fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}
struct HostOracle;
impl CryptoProvider for HostOracle {
    fn recover_signer_unchecked(
        &self,
        sig: &[u8; 65],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        let mut signature =
            Signature::from_slice(&sig[..64]).map_err(RecoveryError::from_source)?;
        let mut parity = sig[64];
        if let Some(low) = signature.normalize_s() {
            signature = low;
            parity ^= 1;
        }
        let id = RecoveryId::from_byte(parity).ok_or_else(RecoveryError::new)?;
        let key = VerifyingKey::recover_from_prehash(msg, &signature, id)
            .map_err(RecoveryError::from_source)?;
        let hash = keccak256(&key.to_encoded_point(false).as_bytes()[1..]);
        Ok(Address::from_slice(&hash[12..]))
    }
    fn verify_and_compute_signer_unchecked(
        &self,
        _: &[u8; 65],
        _: &[u8; 64],
        _: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        panic!("must recover, not verify")
    }
}
pub fn install_host_oracle() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        alloy_consensus::crypto::install_default_provider(Arc::new(HostOracle))
            .expect("fresh host provider")
    });
}
pub struct Fixture {
    pub lean_claims: Vec<Claim>,
    pub lean_signatures: Vec<u8>,
    pub ecdsa_claims: Vec<Claim>,
    pub ecdsa_signatures: Vec<u8>,
    pub proof: Vec<u8>,
    pub keys: Value,
    pub ecdsa_corpus: Value,
}
pub fn fixture(n: usize) -> Fixture {
    assert!([1, 8, 32, 128].contains(&n));
    let corpus_bytes = fs::read(base().join("fixtures/distinct128.json")).unwrap();
    let corpus: Value = serde_json::from_slice(&corpus_bytes).unwrap();
    let entries = corpus["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 128);
    let domain = "openvm-v2-TESTONLY-ecdsa-seed/v1/";
    let mut key_records = Vec::new();
    let keys:Vec<_>=(0..8).map(|i|{let seed=keccak256(format!("{domain}{i}"));let key=SigningKey::from_bytes((&seed.0).into()).unwrap();let public=key.verifying_key().to_encoded_point(false);let hash=keccak256(&public.as_bytes()[1..]);key_records.push(json!({"key_index":i,"TESTONLY_secret":hex::encode(seed),"public_key":hex::encode(public.as_bytes()),"address":hex::encode(&hash[12..])}));key}).collect();
    let mut lean_claims = Vec::new();
    let mut lean_signatures = Vec::new();
    let mut ecdsa_claims = Vec::new();
    let mut ecdsa_signatures = Vec::new();
    let mut records = Vec::new();
    let mut messages = BTreeSet::new();
    let mut signatures = BTreeSet::new();
    for (i, e) in entries.iter().enumerate() {
        let pk = hex::decode(e["pk"].as_str().unwrap()).unwrap();
        let message: [u8; 32] = hex::decode(e["message"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(messages.insert(message));
        if i < n {
            let sig = hex::decode(e["signature"].as_str().unwrap()).unwrap();
            assert!(reference_sphincs::verify(
                &B256::from_slice(&pk),
                &B256::from(message),
                &sig
            ));
            let mut c = [0; 64];
            c[..32].copy_from_slice(&pk);
            c[32..].copy_from_slice(&message);
            lean_claims.push(c);
            lean_signatures.extend(sig);
        }
        let key = &keys[i % 8];
        let (sig, id) = key.sign_prehash_recoverable(&message).unwrap();
        assert!(id.to_byte() <= 1);
        key.verifying_key().verify_prehash(&message, &sig).unwrap();
        let recovered = VerifyingKey::recover_from_prehash(&message, &sig, id).unwrap();
        assert_eq!(&recovered, key.verifying_key());
        let hash = keccak256(&recovered.to_encoded_point(false).as_bytes()[1..]);
        let mut identity = [0; 32];
        identity[12..].copy_from_slice(&hash[12..]);
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(id.to_byte());
        assert!(signatures.insert(bytes.clone()));
        records.push(json!({"key_index":i%8,"identity":hex::encode(identity),"message":hex::encode(message),"signature":hex::encode(&bytes)}));
        if i < n {
            let mut c = [0; 64];
            c[..32].copy_from_slice(&identity);
            c[32..].copy_from_slice(&message);
            ecdsa_claims.push(c);
            ecdsa_signatures.extend(bytes);
        }
    }
    assert_eq!(messages.len(), 128);
    assert_eq!(signatures.len(), 128);
    Fixture {
        lean_claims,
        lean_signatures,
        ecdsa_claims,
        ecdsa_signatures,
        proof: fs::read(base().join(format!("fixtures/aggregate{n}.proof"))).unwrap(),
        keys: json!({"warning":"PUBLIC DETERMINISTIC TESTONLY KEYS; NEVER FUND","domain":domain,"keys":key_records}),
        ecdsa_corpus: json!({"version":2,"source_corpus_sha256":sha(&corpus_bytes),"unique_messages":128,"unique_signatures":128,"entries":records}),
    }
}
