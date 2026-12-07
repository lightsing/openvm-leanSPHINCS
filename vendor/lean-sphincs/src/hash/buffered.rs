//! Local adapter: identical ordered concatenation, one uncached one-shot hash.
use alloy_primitives::{B256, keccak256_uncached};

// Explicit alignment avoids OpenVM's unaligned-input allocation in this new
// buffer. The original hash context and upstream one-shot preimages are untouched.
#[repr(align(4))]
pub(crate) struct BoundedKeccak<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> BoundedKeccak<N> {
    pub(crate) fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    pub(crate) fn update(&mut self, input: impl AsRef<[u8]>) {
        let input = input.as_ref();
        let end = self
            .len
            .checked_add(input.len())
            .expect("Keccak length overflow");
        assert!(end <= N, "Keccak preimage exceeds bounded accumulator");
        self.bytes[self.len..end].copy_from_slice(input);
        self.len = end;
    }

    pub(crate) fn finalize(self) -> B256 {
        keccak256_uncached(&self.bytes[..self.len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Keccak256;

    #[test]
    fn all_lengths_and_chunk_boundaries_match_streaming() {
        let bytes: [u8; 1072] = core::array::from_fn(|i| (i.wrapping_mul(37) ^ (i >> 8)) as u8);
        // Covers every length, including Keccak rate boundaries 135/136/137,
        // FORS 432, WOTS 1072, empty and irregular/empty updates.
        for len in 0..=bytes.len() {
            for chunk in [1, 16, 47, 48, 135, 136, 137, 432, 1072] {
                let mut buffered = BoundedKeccak::<1072>::new();
                let mut streaming = Keccak256::new();
                buffered.update([]);
                for part in bytes[..len].chunks(chunk) {
                    buffered.update(part);
                    streaming.update(part);
                }
                buffered.update([]);
                assert_eq!(
                    buffered.finalize(),
                    streaming.finalize(),
                    "len={len}, chunk={chunk}"
                );
            }
        }
    }

    #[test]
    fn every_two_part_split_matches() {
        let bytes = [0x5a; 1072];
        for len in [
            0, 1, 48, 64, 80, 84, 135, 136, 137, 271, 272, 273, 432, 1072,
        ] {
            for split in 0..=len {
                let mut buffered = BoundedKeccak::<1072>::new();
                buffered.update(&bytes[..split]);
                buffered.update(&bytes[split..len]);
                assert_eq!(buffered.finalize(), keccak256_uncached(&bytes[..len]));
            }
        }
    }

    #[test]
    #[should_panic(expected = "exceeds bounded accumulator")]
    fn overflow_never_truncates() {
        let mut buffered = BoundedKeccak::<1072>::new();
        buffered.update([0; 1072]);
        buffered.update([1]);
    }
}
