use openvm as _;
// The high-level v2 crate supplies Alloy's native_keccak256 hook.
use openvm_keccak256 as _;
use openvm_keccak256_guest as _;
#[allow(unused_imports)]
use {
    openvm::platform as openvm_platform, openvm_algebra_guest::IntMod, openvm_k256::Secp256k1Point,
};
openvm::init!();
fn main() {
    let witness = openvm::io::read_vec();
    if witness == b"V2KF" {
        openvm::io::reveal_bytes32(leanvm_leaf_adapter::diagnostic_commitment());
        return;
    }
    auth_core::provider::Crypto::install();
    let result = leanvm_leaf_adapter::evaluate(&witness).expect("canonical v2 witness");
    openvm::io::reveal_bytes32(result.commitment.0);
}
