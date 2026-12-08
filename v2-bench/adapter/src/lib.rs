//! Four runtime modes share one canonical envelope and ordered authentication statement.
#![forbid(unsafe_code)]
use alloy_primitives::{B256, keccak256};
use auth_core::{Scheme, statement_seed, statement_step};
use leanvm_portable_verifier::{Bytecode, RawKeccakf, verify_execution_with_permutation};

pub type Claim = [u8; 64];
pub const MAX_BATCH: usize = 128;
pub const SIGNATURE_BYTES: usize = 7740;
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;
const PREPARED: &[u8] = include_bytes!("../../program/unified.prepared");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Mode {
    EcdsaRecover = 0,
    DirectLean = 1,
    AggregateSoftware = 2,
    AggregateNative = 3,
}
impl Mode {
    pub const ALL: [Self; 4] = [
        Self::EcdsaRecover,
        Self::DirectLean,
        Self::AggregateSoftware,
        Self::AggregateNative,
    ];
    pub fn from_tag(tag: u32) -> Option<Self> {
        Some(match tag {
            0 => Self::EcdsaRecover,
            1 => Self::DirectLean,
            2 => Self::AggregateSoftware,
            3 => Self::AggregateNative,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::EcdsaRecover => "ecdsa",
            Self::DirectLean => "direct",
            Self::AggregateSoftware => "aggregate-software",
            Self::AggregateNative => "aggregate-native",
        }
    }
    fn scheme(self) -> Scheme {
        if self == Self::EcdsaRecover {
            Scheme::EcdsaRecover
        } else {
            Scheme::LeanSphincs
        }
    }
    fn permutation(self) -> Option<RawKeccakf> {
        match self {
            Self::AggregateSoftware => Some(RawKeccakf::Software),
            Self::AggregateNative => Some(RawKeccakf::Native),
            _ => None,
        }
    }
}

/// The witness cannot supply the bytecode or Fiat-Shamir IV.
pub fn fixed_program() -> Bytecode {
    Bytecode::from_trusted_static(PREPARED).expect("audited static prepared program")
}

pub fn verify_leaf(ordered: &[Claim], proof: &[u8]) -> bool {
    verify_leaf_with_permutation(ordered, proof, RawKeccakf::Software)
}

/// Exact expected-claim binding, zero deferred evaluation, full checked protocol.
pub fn verify_leaf_with_permutation(
    ordered: &[Claim],
    proof: &[u8],
    permutation: RawKeccakf,
) -> bool {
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
    statement.extend(keccak256([]).0); // Empty XMSS.
    statement.extend(keccak256(claims.as_flattened()).0);
    statement.extend([0; 32]); // DA None, not H(empty).
    statement.extend(deferred);
    let public_input = keccak256(statement);
    verify_execution_with_permutation(&program, &public_input.0, execution, permutation).is_ok()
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
#[derive(Debug, PartialEq, Eq)]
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

/// V2A1 || mode:u32le || N:u32le || N*(identity32,message32) || payload_len:u32le || payload.
/// ECDSA payload N*65; direct lean N*7740; aggregate one exact upstream proof.
/// All three lean modes have the same ordered public statement (mode is excluded).
pub fn envelope(mode: Mode, claims: &[Claim], payload: &[u8]) -> Vec<u8> {
    let mut bytes = b"V2A1".to_vec();
    bytes.extend((mode as u32).to_le_bytes());
    bytes.extend((claims.len() as u32).to_le_bytes());
    bytes.extend(claims.as_flattened());
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(payload);
    bytes
}

pub fn evaluate(witness: &[u8]) -> Result<Output, DecodeError> {
    if witness.len() > 16 + MAX_BATCH * 64 + MAX_PROOF_BYTES {
        return Err(DecodeError::Length);
    }
    let mut reader = Reader(witness);
    if reader.take(4)? != b"V2A1" {
        return Err(DecodeError::Shape);
    }
    let mode = Mode::from_tag(reader.word()? as u32).ok_or(DecodeError::Mode)?;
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
    let signature_size = if mode == Mode::EcdsaRecover {
        65
    } else {
        SIGNATURE_BYTES
    };
    if len > MAX_PROOF_BYTES || (mode.permutation().is_none() && len != n * signature_size) {
        return Err(DecodeError::Length);
    }
    let aggregate_ok = mode
        .permutation()
        .is_some_and(|p| verify_leaf_with_permutation(&claims, payload, p));
    let mut commitment = statement_seed(mode.scheme(), n as u32);
    let mut accepted = 0;
    for (index, claim) in claims.iter().enumerate() {
        let identity = B256::from_slice(&claim[..32]);
        let message = B256::from_slice(&claim[32..]);
        let valid = if mode.permutation().is_some() {
            aggregate_ok
        } else {
            auth_core::authenticate(
                mode.scheme(),
                &identity,
                &message,
                &payload[index * signature_size..(index + 1) * signature_size],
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

pub fn diagnostic_commitment() -> [u8; 32] {
    leanvm_portable_verifier::diagnostics::permutation_and_transcript_checks()
}
