//! Untimed VM-only checks of the ACTUAL OpenVM provider, including raw unchecked semantics.
use alloy_consensus::crypto::{
    CryptoProvider,
    secp256k1::{recover_signer, recover_signer_unchecked},
};
use alloy_primitives::{B256, Signature, U256};
use auth_core::provider::Crypto;
use openvm_keccak256_guest as _;
#[allow(unused_imports)]
use {
    openvm::platform as openvm_platform, openvm_algebra_guest::IntMod, openvm_k256::Secp256k1Point,
};
openvm::init!();

fn main() {
    Crypto::install();
    let wire = openvm::io::read_vec();
    assert_eq!(&wire[..4], b"AUB1");
    assert_eq!(u32::from_le_bytes(wire[4..8].try_into().unwrap()), 1);
    let count = u32::from_le_bytes(wire[8..12].try_into().unwrap());
    let order = U256::from_be_bytes([
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ]);
    let mut offset = 12;
    for _ in 0..count {
        let identity = &wire[offset..offset + 32];
        let message = B256::from_slice(&wire[offset + 32..offset + 64]);
        assert_eq!(
            u32::from_le_bytes(wire[offset + 64..offset + 68].try_into().unwrap()),
            65
        );
        let raw: [u8; 65] = wire[offset + 68..offset + 133].try_into().unwrap();
        let sig = auth_core::parse_signature(&raw).unwrap();
        assert_eq!(
            recover_signer(&sig, message).unwrap().as_slice(),
            &identity[12..]
        );
        let high = Signature::new(sig.r(), order - sig.s(), !sig.v());
        assert!(recover_signer(&high, message).is_err());
        assert_eq!(
            recover_signer_unchecked(&high, message).unwrap().as_slice(),
            &identity[12..]
        );
        let wrong = Signature::new(high.r(), high.s(), !high.v());
        assert_ne!(
            recover_signer_unchecked(&wrong, message)
                .unwrap()
                .as_slice(),
            &identity[12..]
        );
        for parity in [2, 3, 27, 28, 35, 255] {
            let mut bad = raw;
            bad[64] = parity;
            assert!(Crypto.recover_signer_unchecked(&bad, &message.0).is_err());
        }
        for scalar in [U256::ZERO, order, U256::MAX] {
            for start in [0, 32] {
                let mut bad = raw;
                bad[start..start + 32].copy_from_slice(&scalar.to_be_bytes::<32>());
                assert!(Crypto.recover_signer_unchecked(&bad, &message.0).is_err());
            }
        }
        offset += 133;
    }
    assert_eq!(offset, wire.len());
    openvm::io::reveal_bytes32([0x5a; 32]);
}
