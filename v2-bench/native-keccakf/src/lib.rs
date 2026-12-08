//! Safe Keccak-f[1600] ABI bridge. No sponge, padding, or digest replacement.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub const LANES: usize = 25;
pub const BYTES: usize = 200;

/// Explicit little-endian transport avoids aliasing, alignment and endianness casts.
pub fn permute_lanes(state: &mut [u64; LANES]) {
    let mut bytes = [0u8; BYTES];
    for (lane, out) in state.iter().zip(bytes.chunks_exact_mut(8)) {
        out.copy_from_slice(&lane.to_le_bytes());
    }
    permute_bytes(&mut bytes);
    for (lane, input) in state.iter_mut().zip(bytes.chunks_exact(8)) {
        *lane = u64::from_le_bytes(input.try_into().unwrap());
    }
}

/// Accepts exactly one complete 1600-bit state; no raw pointers escape this crate.
pub fn permute_bytes(state: &mut [u8; BYTES]) {
    #[cfg(target_os = "zkvm")]
    {
        #[repr(align(4))]
        struct Aligned([u8; BYTES]);
        let mut aligned = Aligned(*state);
        // SAFETY: uniquely owned live 200-byte buffer, aligned to the v2 MIN_ALIGN
        // requirement (4). The intrinsic reads/writes only these 200 bytes and
        // retains no pointer. Copying bytes preserves little-endian lane encoding.
        unsafe { openvm_keccak256_guest::native_keccakf(aligned.0.as_mut_ptr()) };
        *state = aligned.0;
    }
    #[cfg(not(target_os = "zkvm"))]
    {
        // Independent host oracle; not the portable verifier's permutation code.
        let mut lanes = [0u64; LANES];
        for (lane, input) in lanes.iter_mut().zip(state.chunks_exact(8)) {
            *lane = u64::from_le_bytes(input.try_into().unwrap());
        }
        tiny_keccak::keccakf(&mut lanes);
        for (lane, out) in lanes.iter().zip(state.chunks_exact_mut(8)) {
            out.copy_from_slice(&lane.to_le_bytes());
        }
    }
}
