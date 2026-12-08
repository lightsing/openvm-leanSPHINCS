//! Static-only serialization of Bytecode's prepared fields. This is NOT a witness format.
//! The caller must embed an audited export of Bytecode::new, tied to the fixed program.
use super::{BLOCK_LOG, Bytecode, Digest, K};
use crate::VerifierError;

const MAGIC: &[u8; 8] = b"LVPREP01";
impl Bytecode {
    pub fn to_trusted_prepared_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(MAGIC);
        out.extend((self.len as u64).to_le_bytes());
        out.extend(self.fiat_shamir_iv.0);
        out.extend((self.blocks.len() as u32).to_le_bytes());
        for block in &self.blocks {
            out.extend((block.len() as u32).to_le_bytes());
            for (word, positions) in block {
                out.extend(word.0.to_le_bytes());
                out.extend((positions.len() as u32).to_le_bytes());
                for &position in positions {
                    out.extend(position.to_le_bytes());
                }
            }
        }
        out
    }

    /// Trust boundary: use ONLY a compile-time include_bytes! export, never proof/witness data.
    /// No bytecode hash/encoding check is repeated here; the export is checked against new() on host.
    pub fn from_trusted_static(bytes: &'static [u8]) -> Result<Self, VerifierError> {
        struct Reader(&'static [u8]);
        impl Reader {
            fn take<const N: usize>(&mut self) -> Result<[u8; N], VerifierError> {
                let (value, rest) = self.0.split_first_chunk::<N>().ok_or(VerifierError::BytecodeShape)?;
                self.0 = rest;
                Ok(*value)
            }
            fn u32(&mut self) -> Result<usize, VerifierError> {
                Ok(u32::from_le_bytes(self.take()?) as usize)
            }
        }
        let mut r = Reader(bytes);
        let bad = VerifierError::BytecodeShape;
        if &r.take::<8>()? != MAGIC {
            return Err(bad);
        }
        let len = usize::try_from(u64::from_le_bytes(r.take()?)).map_err(|_| bad)?;
        if !len.is_power_of_two() || len as u64 > 1u64 << (crate::MAX_LOG_BYTECODE + crate::layout::BUS_BITS) {
            return Err(bad);
        }
        let fiat_shamir_iv = Digest(r.take()?);
        let count = r.u32()?;
        if count != len.div_ceil(1 << BLOCK_LOG) || count > r.0.len() / 4 {
            return Err(bad);
        }
        let mut blocks = Vec::with_capacity(count);
        for _ in 0..count {
            let groups = r.u32()?;
            if groups > 1 << BLOCK_LOG || groups > r.0.len() / 12 {
                return Err(bad);
            }
            let mut block = Vec::with_capacity(groups);
            for _ in 0..groups {
                let word = K(u64::from_le_bytes(r.take()?));
                let n = r.u32()?;
                if word == K::ZERO || n == 0 || n > 1 << BLOCK_LOG || n > r.0.len() / 2 {
                    return Err(bad);
                }
                let mut at = Vec::with_capacity(n);
                for _ in 0..n {
                    let index = u16::from_le_bytes(r.take()?);
                    if usize::from(index) >= len.min(1 << BLOCK_LOG) || at.last().is_some_and(|&p| p >= index) {
                        return Err(bad);
                    }
                    at.push(index);
                }
                block.push((word, at));
            }
            blocks.push(block);
        }
        if !r.0.is_empty() {
            return Err(bad);
        }
        Ok(Self {
            len,
            fiat_shamir_iv,
            blocks,
        })
    }
}
