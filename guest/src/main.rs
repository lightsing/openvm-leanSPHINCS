#![forbid(unsafe_code)]

use openvm as _;
#[cfg(feature = "native-hook")]
use openvm_keccak256_guest as _;

fn main() {
    // A runtime witness, identical for every mode; no valid constants in the ELF.
    let witness = openvm::io::read_vec();
    let output = bench_core::evaluate(&witness).expect("invalid benchmark envelope");
    openvm::io::reveal_bytes32(output.commitment.0);
}
