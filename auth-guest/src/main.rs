use openvm as _;
use openvm_keccak256_guest as _;
// Required by the config-generated OpenVM initialization macros.
#[allow(unused_imports)]
use {
    openvm::platform as openvm_platform, openvm_algebra_guest::IntMod, openvm_k256::Secp256k1Point,
};

openvm::init!();

fn main() {
    auth_core::provider::Crypto::install();
    let witness = openvm::io::read_vec();
    let output = auth_core::evaluate(&witness).expect("invalid authentication envelope");
    openvm::io::reveal_bytes32(output.commitment.0);
}
