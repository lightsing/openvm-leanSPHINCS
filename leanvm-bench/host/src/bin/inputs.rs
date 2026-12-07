//! Generate runtime inputs and host differential/negative evidence; no signing in guests.
use lean_vm::{AggregateClaims, AggregateProof, lean_sphincs::LeanSphincsPublicKey};
use leanvm_leaf_adapter::{Claim, evaluate, verify_leaf};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};
fn envelope(mode: u32, claims: &[Claim], payload: &[u8]) -> Vec<u8> {
    let mut bytes = b"LVA1".to_vec();
    bytes.extend(mode.to_le_bytes());
    bytes.extend((claims.len() as u32).to_le_bytes());
    bytes.extend(claims.as_flattened());
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(payload);
    bytes
}
fn upstream(claims: &[Claim], proof: &[u8]) -> bool {
    let mut expected = AggregateClaims::default();
    expected.lean_sphincs = claims
        .iter()
        .map(|c| {
            (
                LeanSphincsPublicKey::from_bytes(c[..32].try_into().unwrap()),
                c[32..].try_into().unwrap(),
            )
        })
        .collect();
    expected.lean_sphincs.sort();
    AggregateProof::from_bytes(proof).is_some_and(|p| p.verify(&expected))
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 5, "inputs CORPUS PROOF N NEW_OUT");
    let corpus: Value = serde_json::from_slice(&fs::read(&args[1]).unwrap()).unwrap();
    let proof = fs::read(&args[2]).unwrap();
    let n: usize = args[3].parse().unwrap();
    assert!([1, 8, 32, 128].contains(&n));
    let out = PathBuf::from(&args[4]);
    assert!(!out.exists());
    fs::create_dir_all(&out).unwrap();
    let mut claims = Vec::<Claim>::new();
    let mut signatures = Vec::new();
    for e in &corpus["entries"].as_array().unwrap()[..n] {
        let mut claim = hex::decode(e["pk"].as_str().unwrap()).unwrap();
        claim.extend(hex::decode(e["message"].as_str().unwrap()).unwrap());
        claims.push(claim.try_into().unwrap());
        signatures.extend(hex::decode(e["signature"].as_str().unwrap()).unwrap());
    }
    assert!(upstream(&claims, &proof));
    assert!(verify_leaf(&claims, &proof));
    let direct = envelope(0, &claims, &signatures);
    let aggregate = envelope(1, &claims, &proof);
    let want = evaluate(&direct).unwrap();
    assert_eq!(want.accepted, n);
    assert_eq!(evaluate(&aggregate).unwrap().commitment, want.commitment);
    // Independently reviewed original auth-guest result for this exact distinct128 corpus.
    if n == 128 {
        assert_eq!(
            hex::encode(want.commitment),
            "1e2fdbe9b3d0086a60f9a93157ae78720577bfc127cdf65c3d543bbcdaeb3526"
        );
    }
    let mut cases = vec![
        ("direct".to_owned(), direct, Some(n)),
        ("aggregate".to_owned(), aggregate, Some(n)),
    ];
    for (name, mutated) in [
        ("proof-bitflip", {
            let mut p = proof.clone();
            let i = p.len() - 17;
            p[i] ^= 1;
            p
        }),
        ("proof-truncated", proof[..proof.len() - 1].to_vec()),
        ("proof-trailing", {
            let mut p = proof.clone();
            p.push(0);
            p
        }),
        ("wrong-deferred", {
            let mut p = proof.clone();
            p[0] = 1;
            p
        }),
        ("wrong-deferred-value", {
            let mut p = proof.clone();
            p[23 * 16] = 1;
            p
        }),
    ] {
        assert!(!upstream(&claims, &mutated), "upstream {name}");
        assert!(!verify_leaf(&claims, &mutated), "adapter {name}");
        cases.push((name.into(), envelope(1, &claims, &mutated), Some(0)));
    }
    for (name, index) in [("wrong-pk", 0), ("wrong-message", 32)] {
        let mut mutated = claims.clone();
        mutated[0][index] ^= 1;
        assert!(!upstream(&mutated, &proof));
        assert!(!verify_leaf(&mutated, &proof));
        cases.push((name.into(), envelope(1, &mutated, &proof), Some(0)));
    }
    if n > 1 {
        let mut reordered = claims.clone();
        reordered.swap(0, 1);
        assert!(verify_leaf(&reordered, &proof));
        assert!(upstream(&reordered, &proof));
        let input = envelope(1, &reordered, &proof);
        assert_ne!(evaluate(&input).unwrap().commitment, want.commitment);
        cases.push(("reordered".into(), input, Some(n)));
        assert!(!verify_leaf(&claims[..n - 1], &proof));
        assert!(!upstream(&claims[..n - 1], &proof));
        cases.push((
            "deleted-claim".into(),
            envelope(1, &claims[..n - 1], &proof),
            Some(0),
        ));
        let mut duplicate = claims.clone();
        duplicate[0] = duplicate[1];
        cases.push(("duplicate".into(), envelope(1, &duplicate, &proof), None));
    }
    let mut invalid_signatures = signatures.clone();
    invalid_signatures[0] ^= 1;
    cases.push((
        "direct-bad-signature".into(),
        envelope(0, &claims, &invalid_signatures),
        Some(n - 1),
    ));
    let mut trailing = envelope(1, &claims, &proof);
    trailing.push(0);
    cases.push(("envelope-trailing".into(), trailing, None));
    let truncated = envelope(1, &claims, &proof);
    cases.push((
        "envelope-truncated".into(),
        truncated[..truncated.len() - 1].to_vec(),
        None,
    ));
    let mut results = Vec::new();
    for (name, bytes, accepted) in cases {
        let result = evaluate(&bytes);
        let (commitment, should_fail) = match accepted {
            Some(count) => {
                let result = result.unwrap();
                assert_eq!(result.accepted, count, "{name}");
                (Some(hex::encode(result.commitment)), false)
            }
            None => {
                assert!(result.is_err(), "{name}");
                (None, true)
            }
        };
        fs::write(
            out.join(format!("{name}.json")),
            serde_json::to_vec(&json!({"input":[format!("0x01{}",hex::encode(&bytes))]})).unwrap(),
        )
        .unwrap();
        results.push(json!({"name":name,"expected_commitment":commitment,"expected_failure":should_fail,"accepted":accepted,"witness_bytes":bytes.len()}));
    }
    fs::write(
        out.join("cases.json"),
        serde_json::to_vec_pretty(&results).unwrap(),
    )
    .unwrap();
    println!(
        "{} host differential/negative cases passed; commitment {}",
        results.len(),
        hex::encode(want.commitment)
    );
}
