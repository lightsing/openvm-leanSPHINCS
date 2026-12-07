//! Shared witness decoder and public statement for the three benchmark modes.
#![no_std]
#![forbid(unsafe_code)]

use alloy_primitives::{B256, keccak256_uncached};

pub const MAX_BATCH: usize = 16;
pub const MAX_SIGNATURE: usize = lean_sphincs::SIGNATURE_BYTES + 1;
pub const MAX_WITNESS: usize = 8 + MAX_BATCH * (12 + 64 + 64 + MAX_SIGNATURE);
pub const MAGIC: &[u8; 4] = b"LSB1";
const DOMAIN: &[u8] = b"openvm-leanSPHINCS/statement/v1";

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooLarge,
    Truncated,
    Magic,
    Batch,
    FieldLength,
    Trailing,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Output {
    pub commitment: B256,
    pub accepted: u32,
    pub batch: u32,
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(DecodeError::Truncated)?;
        self.0 = tail;
        Ok(head)
    }
    fn word(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }
}

/// Envelope: LSB1 || count:u32le || repeated(pk_len,msg_len,sig_len:u32le,
/// pk bytes, message bytes, signature bytes). Exact consumption is required.
/// Invalid cryptographic inputs return false; malformed envelopes return Err.
/// Output commits to batch size and ordered (raw pk, raw message, result).
/// Signatures are private witnesses, deliberately not part of the statement.
pub fn evaluate(witness: &[u8]) -> Result<Output, DecodeError> {
    if witness.len() > MAX_WITNESS {
        return Err(DecodeError::TooLarge);
    }
    let mut reader = Reader(witness);
    if reader.take(4)? != MAGIC {
        return Err(DecodeError::Magic);
    }
    let batch = reader.word()?;
    if batch == 0 || batch as usize > MAX_BATCH {
        return Err(DecodeError::Batch);
    }
    let mut seed = [0u8; DOMAIN.len() + 4];
    seed[..DOMAIN.len()].copy_from_slice(DOMAIN);
    seed[DOMAIN.len()..].copy_from_slice(&batch.to_le_bytes());
    let mut commitment = keccak256_uncached(seed);
    let mut accepted = 0;
    for index in 0..batch {
        let pk_len = reader.word()? as usize;
        let message_len = reader.word()? as usize;
        let signature_len = reader.word()? as usize;
        if pk_len > 64 || message_len > 64 || signature_len > MAX_SIGNATURE {
            return Err(DecodeError::FieldLength);
        }
        let pk = reader.take(pk_len)?;
        let message = reader.take(message_len)?;
        let signature = reader.take(signature_len)?;
        let valid = match (B256::try_from(pk), B256::try_from(message)) {
            (Ok(pk), Ok(message)) => lean_sphincs::verify(&pk, &message, signature),
            _ => false,
        };
        accepted += u32::from(valid);
        // Fixed-width chaining value and index; explicit lengths make the
        // variable-width raw key/message encoding unambiguous.
        let mut preimage = [0u8; 32 + 4 + 4 + 4 + 64 + 64 + 1];
        preimage[..32].copy_from_slice(commitment.as_slice());
        preimage[32..36].copy_from_slice(&index.to_le_bytes());
        preimage[36..40].copy_from_slice(&(pk_len as u32).to_le_bytes());
        preimage[40..44].copy_from_slice(&(message_len as u32).to_le_bytes());
        preimage[44..44 + pk_len].copy_from_slice(pk);
        let end = 44 + pk_len + message_len;
        preimage[44 + pk_len..end].copy_from_slice(message);
        preimage[end] = u8::from(valid);
        commitment = keccak256_uncached(&preimage[..end + 1]);
    }
    if !reader.0.is_empty() {
        return Err(DecodeError::Trailing);
    }
    Ok(Output {
        commitment,
        accepted,
        batch,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn envelope(pk: &[u8], message: &[u8], signature: &[u8], count: u32) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(count.to_le_bytes());
        for _ in 0..count {
            for len in [pk.len(), message.len(), signature.len()] {
                bytes.extend((len as u32).to_le_bytes());
            }
            bytes.extend(pk);
            bytes.extend(message);
            bytes.extend(signature);
        }
        bytes
    }

    #[test]
    fn reference_vectors_and_binding() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../vendor/lean-sphincs/tests/vectors/ethlib.json"
        ))
        .unwrap();
        for case in cases.as_array().unwrap() {
            let decode =
                |name: &str| alloy_primitives::hex::decode(case[name].as_str().unwrap()).unwrap();
            let (pk, message, signature) =
                (decode("public_key"), decode("message"), decode("signature"));
            // Corpus includes signatures much larger than the envelope cap.
            // The upstream conformance suite separately exercises those.
            if pk.len() > 64 || message.len() > 64 || signature.len() > MAX_SIGNATURE {
                continue;
            }
            let wire = envelope(&pk, &message, &signature, 1);
            let output = evaluate(&wire).unwrap();
            assert_eq!(
                output.accepted == 1,
                case["expected"].as_bool().unwrap_or(false),
                "{}",
                case["name"]
            );
            if output.accepted == 1 {
                let mut bad_pk = pk.clone();
                bad_pk[0] ^= 1;
                let changed = evaluate(&envelope(&bad_pk, &message, &signature, 1)).unwrap();
                assert_eq!(changed.accepted, 0);
                assert_ne!(changed.commitment, output.commitment);
                let mut bad_message = message.clone();
                bad_message[0] ^= 1;
                assert_ne!(
                    evaluate(&envelope(&pk, &bad_message, &signature, 1))
                        .unwrap()
                        .commitment,
                    output.commitment
                );
                let batch = evaluate(&envelope(&pk, &message, &signature, 8)).unwrap();
                assert_eq!(batch.accepted, 8);
                assert_ne!(batch.commitment, output.commitment);
            }
        }
    }

    #[test]
    fn rejects_malformed_envelopes_without_panicking() {
        let wire = envelope(&[0; 32], &[0; 32], &[0; 4], 1);
        for len in 0..wire.len() {
            assert!(evaluate(&wire[..len]).is_err());
        }
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(evaluate(&trailing), Err(DecodeError::Trailing));
        for batch in [0, 17, u32::MAX] {
            let mut bytes = wire.clone();
            bytes[4..8].copy_from_slice(&batch.to_le_bytes());
            assert_eq!(evaluate(&bytes), Err(DecodeError::Batch));
        }
        let mut bytes = wire.clone();
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(evaluate(&bytes), Err(DecodeError::FieldLength));
        let mut bytes = wire;
        bytes[0] ^= 1;
        assert_eq!(evaluate(&bytes), Err(DecodeError::Magic));
        assert_eq!(
            evaluate(&std::vec![0; MAX_WITNESS + 1]),
            Err(DecodeError::TooLarge)
        );
    }
}
