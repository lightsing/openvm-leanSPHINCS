//! Emit deterministic CLI input and independently evaluated host public output.
use alloy_primitives::hex;
use bench_core::{MAGIC, MAX_BATCH, evaluate};
use serde_json::{Value, json};

fn main() {
    let mut batch = 1usize;
    let mut case = "valid".to_owned();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--batch" => {
                batch = args
                    .next()
                    .expect("batch value")
                    .parse()
                    .expect("batch integer")
            }
            "--case" => case = args.next().expect("case value"),
            _ => panic!("unknown argument {arg}"),
        }
    }
    assert!((1..=MAX_BATCH).contains(&batch));
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../vendor/lean-sphincs/tests/vectors/ethlib.json"
    ))
    .unwrap();
    let vector = vectors
        .iter()
        .find(|v| v["name"] == "verify_valid_known_answer")
        .unwrap();
    let decode = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();
    let (mut pk, mut message, mut signature) =
        (decode("public_key"), decode("message"), decode("signature"));
    match case.as_str() {
        "valid" => (),
        "invalid-signature" => signature[0] ^= 1,
        "invalid-key" => pk[0] ^= 1,
        "invalid-message" => message[0] ^= 1,
        "truncated" => {
            signature.pop();
        }
        "short-key" => {
            pk.pop();
        }
        "short-message" => {
            message.pop();
        }
        "trailing-signature" => signature.push(0),
        _ => panic!("unknown case {case}"),
    }
    let mut wire = MAGIC.to_vec();
    wire.extend((batch as u32).to_le_bytes());
    for _ in 0..batch {
        for len in [pk.len(), message.len(), signature.len()] {
            wire.extend((len as u32).to_le_bytes());
        }
        wire.extend(&pk);
        wire.extend(&message);
        wire.extend(&signature);
    }
    let output = evaluate(&wire).unwrap();
    assert_eq!(
        output.accepted as usize,
        if case == "valid" { batch } else { 0 }
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "input": [format!("0x01{}", hex::encode(wire))],
            "fixture": "verify_valid_known_answer",
            "case": case, "batch": batch,
            "expected_accepted": output.accepted,
            "expected_commitment": format!("0x{}", hex::encode(output.commitment)),
            "expected_public_values": output.commitment.as_slice(),
        }))
        .unwrap()
    );
}
