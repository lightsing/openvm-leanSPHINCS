use openvm as _;
use openvm_keccak256_guest as _;
#[allow(unused_imports)]
use {
    openvm::platform as openvm_platform, openvm_algebra_guest::IntMod, openvm_k256::Secp256k1Point,
};
openvm::init!();
fn main() {
    auth_core::provider::Crypto::install();
    let witness = openvm::io::read_vec();
    let result = leanvm_leaf_adapter::evaluate(&witness).expect("canonical comparison witness");
    openvm::io::reveal_bytes32(result.commitment.0);
}
