//! Deterministic TEST ONLY corpus and independent registry-k256 recovery oracle.
use alloy_primitives::{B256, U256, hex, keccak256_uncached};
use auth_core::{MAGIC, Scheme, evaluate_with};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub message: String,
    pub lean_identity: String,
    pub lean_signature: String,
    pub ecdsa_identity: String,
    pub ecdsa_signature: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Corpus {
    pub schema: u32,
    pub warning: String,
    pub generation: String,
    pub entries: Vec<Entry>,
}
pub const ORDER: U256 = U256::from_be_bytes([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
]);
pub fn decode(s: &str) -> Vec<u8> {
    hex::decode(s).expect("fixture hex")
}
fn encoded(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub fn oracle(scheme: Scheme, identity: &B256, message: &B256, signature: &[u8]) -> bool {
    match scheme {
        Scheme::LeanSphincs => lean_sphincs::verify(identity, message, signature),
        Scheme::EcdsaRecover => {
            if signature.len() != 65 || signature[64] > 1 || identity[..12] != [0; 12] {
                return false;
            }
            let Ok(sig) = Signature::from_slice(&signature[..64]) else {
                return false;
            };
            if sig.normalize_s().is_some() {
                return false;
            }
            let id = RecoveryId::from_byte(signature[64]).unwrap();
            let Ok(key) = VerifyingKey::recover_from_prehash(message.as_slice(), &sig, id) else {
                return false;
            };
            let hash = keccak256_uncached(&key.to_encoded_point(false).as_bytes()[1..]);
            hash[12..] == identity[12..]
        }
    }
}

pub fn generate() -> Corpus {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../vendor/lean-sphincs/tests/vectors/ethlib.json"
    ))
    .unwrap();
    let reference = vectors
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "verify_valid_known_answer")
        .unwrap();
    let mut entries = Vec::new();
    for i in 0..8u32 {
        eprintln!("Generating test corpus entry {i}/8 (signing outside timed guest)");
        let (message, lean_pk, lean_sig, name) = if i == 0 {
            (
                reference["message"]
                    .as_str()
                    .unwrap()
                    .parse::<B256>()
                    .unwrap(),
                reference["public_key"]
                    .as_str()
                    .unwrap()
                    .parse::<B256>()
                    .unwrap(),
                decode(reference["signature"].as_str().unwrap()),
                "ethlib-known-answer".to_owned(),
            )
        } else {
            let message = keccak256_uncached(format!("openvm-auth-test-message/{i}"));
            let seed = keccak256_uncached(format!("openvm-auth-TEST-ONLY-lean-seed/{i}"));
            let pk = lean_sphincs::key_gen(&seed);
            let sig = lean_sphincs::sign(&seed, &message).unwrap();
            (
                message,
                pk,
                sig.to_vec(),
                format!("deterministic-test-seed-{i}"),
            )
        };
        assert!(lean_sphincs::verify(&lean_pk, &message, &lean_sig));
        let secret = keccak256_uncached(format!("openvm-auth-TEST-ONLY-ecdsa-seed/{i}"));
        let key = SigningKey::from_slice(secret.as_slice()).unwrap();
        let (sig, recid) = key.sign_prehash_recoverable(message.as_slice()).unwrap();
        assert!(recid.to_byte() <= 1);
        let mut signature = sig.to_bytes().to_vec();
        signature.push(recid.to_byte());
        let mut identity =
            keccak256_uncached(&key.verifying_key().to_encoded_point(false).as_bytes()[1..]);
        identity[..12].fill(0);
        assert!(oracle(
            Scheme::EcdsaRecover,
            &identity,
            &message,
            &signature
        ));
        entries.push(Entry {
            name,
            message: encoded(message),
            lean_identity: encoded(lean_pk),
            lean_signature: encoded(lean_sig),
            ecdsa_identity: encoded(identity),
            ecdsa_signature: encoded(signature),
        });
    }
    Corpus { schema: 1, warning: "PUBLIC FIXED TEST SEEDS ONLY. Never use for real funds or signatures.".into(),
        generation: "Entry 0 lean: pinned EthLib reference. Entries 1..7 lean: keccak('openvm-auth-TEST-ONLY-lean-seed/{i}'). ECDSA 0..7: registry k256 RFC6979 over same message digest with keccak('openvm-auth-TEST-ONLY-ecdsa-seed/{i}'). Digest 1..7: keccak('openvm-auth-test-message/{i}').".into(), entries }
}

pub fn input(corpus: &Corpus, scheme: Scheme, batch: usize, case: &str) -> serde_json::Value {
    assert!([1, 8, 32, 128].contains(&batch));
    assert_eq!(corpus.entries.len(), 8);
    let mut wire = MAGIC.to_vec();
    wire.extend((scheme as u32).to_le_bytes());
    wire.extend((batch as u32).to_le_bytes());
    for i in 0..batch {
        let e = &corpus.entries[i % corpus.entries.len()];
        let (identity, signature) = match scheme {
            Scheme::EcdsaRecover => (&e.ecdsa_identity, &e.ecdsa_signature),
            Scheme::LeanSphincs => (&e.lean_identity, &e.lean_signature),
        };
        let mut identity = decode(identity);
        let mut message = decode(&e.message);
        let mut signature = decode(signature);
        match case {
            "valid" => (),
            "wrong-identity" => identity[31] ^= 1,
            "invalid-identity-prefix" => identity[0] ^= 1,
            "flipped-message" => message[0] ^= 1,
            "flipped-signature" => signature[0] ^= 1,
            "truncated" => {
                signature.pop();
            }
            "extended" => signature.push(0),
            "invalid-parity" => {
                assert_eq!(scheme, Scheme::EcdsaRecover);
                signature[64] = 2;
            }
            "zero-r" => signature[..32].fill(0),
            "zero-s" => signature[32..64].fill(0),
            "order-r" => signature[..32].copy_from_slice(&ORDER.to_be_bytes::<32>()),
            "order-s" => signature[32..64].copy_from_slice(&ORDER.to_be_bytes::<32>()),
            "max-r" => signature[..32].fill(255),
            "max-s" => signature[32..64].fill(255),
            "high-s" => {
                let s = ORDER - U256::from_be_slice(&signature[32..64]);
                signature[32..64].copy_from_slice(&s.to_be_bytes::<32>());
                signature[64] ^= 1;
            }
            _ => panic!("unknown case {case}"),
        }
        wire.extend(identity);
        wire.extend(message);
        wire.extend((signature.len() as u32).to_le_bytes());
        wire.extend(signature);
    }
    let output = evaluate_with(&wire, oracle).unwrap();
    assert_eq!(
        output.accepted as usize,
        if case == "valid" { batch } else { 0 },
        "case {case}"
    );
    serde_json::json!({"input":[format!("0x01{}",hex::encode(&wire))], "scheme":scheme as u32,"batch":batch,"case":case,
        "unique_corpus_entries":batch.min(8),"corpus_cycle_length":8,"witness_bytes":wire.len(),
        "signature_bytes_per_entry":if scheme == Scheme::EcdsaRecover {65} else {7740},
        "expected_accepted":output.accepted,"expected_commitment":encoded(output.commitment),
        "expected_public_values":output.commitment.as_slice()})
}
