//! Fixed-program leaf aggregate verification. Claims are unordered for the inner proof,
//! while the public authentication commitment always preserves input order.
#![forbid(unsafe_code)]
use alloy_primitives::{B256, keccak256};
use auth_core::{Scheme, statement_seed, statement_step};
use leanvm_portable_verifier::{Bytecode, verify_execution};

pub type Claim = [u8; 64];
pub const MAX_BATCH: usize = 128;
pub const SIGNATURE_BYTES: usize = 7740;
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;
const PREPARED: &[u8] = include_bytes!("../../program/unified.prepared");

/// Only this fixed compiled artifact supplies the program/IV; the witness contains neither.
pub fn fixed_program() -> Bytecode {
    Bytecode::from_trusted_static(PREPARED).expect("audited static prepared program")
}

/// Reject duplicates, accept reorderings, and reconstruct the exact sorted statement.
/// Restricted to leaves with empty XMSS and no DA. All deferred coordinates and the
/// value must be zero: the exported fixed program has bytecode[0] == 0.
pub fn verify_leaf(ordered: &[Claim], proof: &[u8]) -> bool {
    if ordered.is_empty() || ordered.len() > MAX_BATCH || proof.len() > MAX_PROOF_BYTES {
        return false;
    }
    let mut claims = ordered.to_vec();
    claims.sort_unstable();
    if claims.windows(2).any(|w| w[0] == w[1]) {
        return false;
    }
    let program = fixed_program();
    let deferred_len = (program.len().trailing_zeros() as usize + 1) * 16;
    let Some((deferred, execution)) = proof.split_at_checked(deferred_len) else {
        return false;
    };
    if deferred.iter().any(|&b| b != 0) {
        return false;
    }
    let mut statement = Vec::with_capacity(128 + deferred_len);
    statement.extend(program.fiat_shamir_iv());
    statement.extend(keccak256([]).0); // Empty XMSS claim list.
    statement.extend(keccak256(claims.as_flattened()).0);
    statement.extend([0; 32]); // DA None is zero, NOT H(empty).
    statement.extend(deferred);
    let public_input = keccak256(statement);
    // Checked entry point includes bus.bytecode.evaluate and exact proof consumption.
    verify_execution(&program, &public_input.0, execution).is_ok()
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Shape,
    Mode,
    Batch,
    Length,
    Trailing,
    Duplicate,
}
#[derive(Debug)]
pub struct Output {
    pub commitment: B256,
    pub accepted: usize,
    pub batch: usize,
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (value, rest) = self.0.split_at_checked(n).ok_or(DecodeError::Length)?;
        self.0 = rest;
        Ok(value)
    }
    fn word(&mut self) -> Result<usize, DecodeError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
}

/// LVA1 || mode:u32le (0 direct,1 aggregate) || N:u32le || N*(pk32,msg32)
/// || payload_len:u32le || payload. Direct payload: N*7740 signatures;
/// aggregate payload: exactly one upstream AggregateProof encoding.
/// The mode is not in the public statement: both modes prove the SAME ordered claims.
pub fn evaluate(witness: &[u8]) -> Result<Output, DecodeError> {
    if witness.len() > 16 + MAX_BATCH * 64 + MAX_PROOF_BYTES {
        return Err(DecodeError::Length);
    }
    let mut reader = Reader(witness);
    if reader.take(4)? != b"LVA1" {
        return Err(DecodeError::Shape);
    }
    let mode = reader.word()?;
    if mode > 1 {
        return Err(DecodeError::Mode);
    }
    let n = reader.word()?;
    if !(1..=MAX_BATCH).contains(&n) {
        return Err(DecodeError::Batch);
    }
    let claims: Vec<Claim> = reader
        .take(n * 64)?
        .chunks_exact(64)
        .map(|b| b.try_into().unwrap())
        .collect();
    let mut sorted = claims.clone();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err(DecodeError::Duplicate);
    }
    let len = reader.word()?;
    let payload = reader.take(len)?;
    if !reader.0.is_empty() {
        return Err(DecodeError::Trailing);
    }
    if len > MAX_PROOF_BYTES || (mode == 0 && len != n * SIGNATURE_BYTES) {
        return Err(DecodeError::Length);
    }
    let aggregate_ok = mode == 1 && verify_leaf(&claims, payload);
    let mut commitment = statement_seed(Scheme::LeanSphincs, n as u32);
    let mut accepted = 0;
    for (index, claim) in claims.iter().enumerate() {
        let identity = B256::from_slice(&claim[..32]);
        let message = B256::from_slice(&claim[32..]);
        let valid = if mode == 1 {
            aggregate_ok
        } else {
            auth_core::authenticate(
                Scheme::LeanSphincs,
                &identity,
                &message,
                &payload[index * SIGNATURE_BYTES..(index + 1) * SIGNATURE_BYTES],
            )
        };
        accepted += usize::from(valid);
        commitment = statement_step(commitment, index as u32, identity, message, valid);
    }
    Ok(Output {
        commitment,
        accepted,
        batch: n,
    })
}
