//! Common runtime envelope and public statement for authentication comparisons.
#![forbid(unsafe_code)]

use alloy_primitives::{B256, Signature, keccak256_uncached};
pub mod provider;

pub const MAX_BATCH: usize = 128;
pub const MAGIC: &[u8; 4] = b"AUB1";
pub const DOMAIN: &[u8] = b"openvm-auth-comparison/v1";
pub const MAX_SIGNATURE: usize = 7741;
pub const MAX_WITNESS: usize = 12 + MAX_BATCH * (68 + MAX_SIGNATURE);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Scheme {
    EcdsaRecover = 1,
    LeanSphincs = 2,
}
impl Scheme {
    pub fn from_tag(tag: u32) -> Option<Self> {
        match tag {
            1 => Some(Self::EcdsaRecover),
            2 => Some(Self::LeanSphincs),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum DecodeError {
    TooLarge,
    Truncated,
    Magic,
    Scheme,
    Batch,
    SignatureLength,
    Trailing,
}
#[derive(Debug, Eq, PartialEq)]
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
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

/// Parse raw r||s||parity with parity strictly 0/1 (not 27/28 or EIP-155).
pub fn parse_signature(bytes: &[u8]) -> Option<Signature> {
    if bytes.len() != 65 || bytes[64] > 1 {
        return None;
    }
    Some(Signature::from_bytes_and_parity(
        &bytes[..64],
        bytes[64] == 1,
    ))
}

/// Actual Alloy transaction recovery entry, followed by expected-sender comparison.
/// The guest installs the OpenVM provider before calling this function.
pub fn authenticate(scheme: Scheme, identity: &B256, message: &B256, signature: &[u8]) -> bool {
    match scheme {
        Scheme::EcdsaRecover => {
            if identity[..12] != [0; 12] {
                return false;
            }
            let Some(sig) = parse_signature(signature) else {
                return false;
            };
            alloy_consensus::crypto::secp256k1::recover_signer(&sig, *message)
                .is_ok_and(|sender| sender.as_slice() == &identity[12..])
        }
        Scheme::LeanSphincs => lean_sphincs::verify(identity, message, signature),
    }
}

pub fn statement_seed(scheme: Scheme, batch: u32) -> B256 {
    let mut preimage = [0; DOMAIN.len() + 8];
    preimage[..DOMAIN.len()].copy_from_slice(DOMAIN);
    preimage[DOMAIN.len()..DOMAIN.len() + 4].copy_from_slice(&(scheme as u32).to_le_bytes());
    preimage[DOMAIN.len() + 4..].copy_from_slice(&batch.to_le_bytes());
    keccak256_uncached(preimage)
}

pub fn statement_step(
    previous: B256,
    index: u32,
    identity: B256,
    message: B256,
    accepted: bool,
) -> B256 {
    let mut preimage = [0u8; 101];
    preimage[..32].copy_from_slice(previous.as_slice());
    preimage[32..36].copy_from_slice(&index.to_le_bytes());
    preimage[36..68].copy_from_slice(identity.as_slice());
    preimage[68..100].copy_from_slice(message.as_slice());
    preimage[100] = u8::from(accepted);
    keccak256_uncached(preimage)
}

/// AUB1 || scheme:u32le || count:u32le || entries(identity32,message32,
/// signature_len:u32le,signature). No extra ECDSA public key or hidden padding.
pub fn evaluate(witness: &[u8]) -> Result<Output, DecodeError> {
    evaluate_with(witness, authenticate)
}

/// Shared envelope with a host oracle callback; the guest always uses evaluate.
pub fn evaluate_with(
    witness: &[u8],
    mut verify: impl FnMut(Scheme, &B256, &B256, &[u8]) -> bool,
) -> Result<Output, DecodeError> {
    if witness.len() > MAX_WITNESS {
        return Err(DecodeError::TooLarge);
    }
    let mut reader = Reader(witness);
    if reader.take(4)? != MAGIC {
        return Err(DecodeError::Magic);
    }
    let scheme = Scheme::from_tag(reader.word()?).ok_or(DecodeError::Scheme)?;
    let batch = reader.word()?;
    if !(1..=MAX_BATCH as u32).contains(&batch) {
        return Err(DecodeError::Batch);
    }
    let mut commitment = statement_seed(scheme, batch);
    let mut accepted = 0;
    for index in 0..batch {
        let identity = B256::from_slice(reader.take(32)?);
        let message = B256::from_slice(reader.take(32)?);
        let len = reader.word()? as usize;
        if len > MAX_SIGNATURE {
            return Err(DecodeError::SignatureLength);
        }
        let valid = verify(scheme, &identity, &message, reader.take(len)?);
        accepted += u32::from(valid);
        commitment = statement_step(commitment, index, identity, message, valid);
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
