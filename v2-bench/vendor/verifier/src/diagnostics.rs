//! The exact same checks run on host and inside the actual v2 guest (V2KF input).
use crate::{Digest, E, RawKeccakf, transcript::Sponge};

/// Known zero-state answer, 64 deterministic pseudorandom 200-byte states and
/// multi-round overwrite transcript equivalence, including absorb/nonce/ground.
/// Returns a deterministic digest suitable for comparison with actual guest output.
pub fn permutation_and_transcript_checks() -> [u8; 32] {
    let mut zero = [0; 25];
    RawKeccakf::Native.apply(&mut zero);
    assert_eq!(
        &zero[..4],
        &[
            0xf1258f7940e1dde7,
            0x84d5ccf933c0478a,
            0xd598261ea65aa9ee,
            0xbd1547306f80494d
        ]
    );
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut log = Vec::new();
    for case in 0..66 {
        let mut software = std::array::from_fn(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        });
        if case == 0 {
            software.fill(0);
        }
        if case == 1 {
            software = std::array::from_fn(|i| u64::from_le_bytes(std::array::from_fn(|j| (8 * i + j) as u8)));
        }
        let mut native = software;
        RawKeccakf::Software.apply(&mut software);
        RawKeccakf::Native.apply(&mut native);
        assert_eq!(software, native, "raw permutation case {case}");
        for lane in native {
            log.extend(lane.to_le_bytes());
        }
    }
    let mut software = Sponge::new(Digest([0xa5; 32]), Digest([0x3c; 32]));
    let mut native = Sponge::new_with_permutation(Digest([0xa5; 32]), Digest([0x3c; 32]), RawKeccakf::Native);
    for round in 0..64u64 {
        for j in 0..(round % 11) {
            let value = E::new(round ^ j, round.wrapping_mul(j + 7));
            software.observe(value);
            native.observe(value);
        }
        if round % 3 == 0 {
            let nonce = E::new(round, !round);
            assert_eq!(software.absorb_nonce(nonce), native.absorb_nonce(nonce));
        }
        for _ in 0..3 {
            let want = software.sample();
            let got = native.sample();
            assert_eq!(want, got, "transcript round {round}");
            log.extend(got.c0.to_le_bytes());
            log.extend(got.c1.to_le_bytes());
        }
    }
    alloy_primitives::keccak256(log).0
}

#[cfg(test)]
mod tests {
    #[test]
    fn raw_f_and_transcript_differential() {
        super::permutation_and_transcript_checks();
    }
}
