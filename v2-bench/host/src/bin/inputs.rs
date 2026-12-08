//! Generate preflight inputs without generating or timing leanVM proofs.
use leanvm_leaf_adapter::{Mode, envelope, evaluate};
use serde_json::json;
use std::{fs, path::Path};
use v2_bench_host::{fixture, install_host_oracle, sha};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert!(
        (3..=4).contains(&args.len()),
        "inputs N NEW_OUT [NEW_AGGREGATE_PROOF]"
    );
    let n: usize = args[1].parse().unwrap();
    let out = Path::new(&args[2]);
    assert!(!out.exists());
    fs::create_dir_all(out).unwrap();
    install_host_oracle();
    let mut f = fixture(n);
    if args.len() == 4 {
        f.proof = fs::read(&args[3]).unwrap();
    }
    fs::write(
        out.join("TESTONLY-keys.json"),
        serde_json::to_vec_pretty(&f.keys).unwrap(),
    )
    .unwrap();
    fs::write(
        out.join("ecdsa-distinct128.json"),
        serde_json::to_vec_pretty(&f.ecdsa_corpus).unwrap(),
    )
    .unwrap();
    let mut cases: Vec<(String, Vec<u8>, Option<usize>)> = Vec::new();
    for mode in Mode::ALL {
        let (claims, payload) = match mode {
            Mode::EcdsaRecover => (&f.ecdsa_claims, &f.ecdsa_signatures),
            Mode::DirectLean => (&f.lean_claims, &f.lean_signatures),
            _ => (&f.lean_claims, &f.proof),
        };
        cases.push((mode.name().into(), envelope(mode, claims, payload), Some(n)));
        for (name, index) in [("wrong-identity", 0), ("wrong-message", 32)] {
            let mut c = claims.clone();
            c[0][index] ^= 1;
            cases.push((
                format!("{}-{name}", mode.name()),
                envelope(mode, &c, payload),
                Some(if mode as u32 >= 2 { 0 } else { n - 1 }),
            ));
        }
        let mut p = payload.clone();
        let i = if mode as u32 >= 2 { p.len() - 17 } else { 0 };
        p[i] ^= 1;
        cases.push((
            format!("{}-invalid-payload", mode.name()),
            envelope(mode, claims, &p),
            Some(if mode as u32 >= 2 { 0 } else { n - 1 }),
        ));
        let mut bytes = envelope(mode, claims, payload);
        bytes.push(0);
        cases.push((format!("{}-envelope-trailing", mode.name()), bytes, None));
        let mut bytes = envelope(mode, claims, payload);
        bytes.pop();
        cases.push((format!("{}-envelope-truncated", mode.name()), bytes, None));
        if n > 1 {
            let mut c = claims.clone();
            c[0] = c[1];
            cases.push((
                format!("{}-duplicate", mode.name()),
                envelope(mode, &c, payload),
                None,
            ));
            let mut c = claims.clone();
            c.swap(0, 1);
            let mut p = payload.clone();
            if (mode as u32) < 2 {
                let width = if mode == Mode::EcdsaRecover { 65 } else { 7740 };
                for i in 0..width {
                    p.swap(i, width + i);
                }
            }
            let bytes = envelope(mode, &c, &p);
            assert_ne!(
                evaluate(&bytes).unwrap().commitment,
                evaluate(&envelope(mode, claims, payload))
                    .unwrap()
                    .commitment
            );
            cases.push((format!("{}-reordered", mode.name()), bytes, Some(n)));
        }
        if mode as u32 >= 2 {
            for (name, p) in [
                ("proof-truncated", payload[..payload.len() - 1].to_vec()),
                ("proof-trailing", {
                    let mut p = payload.clone();
                    p.push(0);
                    p
                }),
                ("wrong-deferred", {
                    let mut p = payload.clone();
                    p[0] = 1;
                    p
                }),
                ("wrong-deferred-value", {
                    let mut p = payload.clone();
                    p[23 * 16] = 1;
                    p
                }),
            ] {
                cases.push((
                    format!("{}-{name}", mode.name()),
                    envelope(mode, claims, &p),
                    Some(0),
                ));
            }
            if n > 1 {
                cases.push((
                    format!("{}-deleted-claim", mode.name()),
                    envelope(mode, &claims[..n - 1], payload),
                    Some(0),
                ));
            }
        }
        if mode == Mode::EcdsaRecover {
            for parity in [2, 3, 27, 28, 35, 255] {
                let mut p = payload.clone();
                p[64] = parity;
                cases.push((
                    format!("ecdsa-parity-{parity}"),
                    envelope(mode, claims, &p),
                    Some(n - 1),
                ));
            }
            for offset in [0, 32] {
                let mut p = payload.clone();
                p[offset..offset + 32].fill(0);
                cases.push((
                    format!("ecdsa-zero-scalar-{offset}"),
                    envelope(mode, claims, &p),
                    Some(n - 1),
                ));
            }
        }
    }
    let mut records = Vec::new();
    let mut lean = Vec::new();
    for (name, bytes, count) in cases {
        let got = evaluate(&bytes);
        let commitment = match count {
            Some(c) => {
                let got = got.unwrap();
                assert_eq!(got.accepted, c, "{name}");
                Some(hex::encode(got.commitment))
            }
            None => {
                assert!(got.is_err(), "{name}");
                None
            }
        };
        if ["direct", "aggregate-software", "aggregate-native"].contains(&name.as_str()) {
            lean.push(commitment.clone());
        }
        let filename = format!("{name}.json");
        fs::write(
            out.join(&filename),
            serde_json::to_vec(&json!({"input":[format!("0x01{}",hex::encode(&bytes))]})).unwrap(),
        )
        .unwrap();
        records.push(json!({"name":name,"input":filename,"expected_commitment":commitment,"expected_failure":count.is_none(),"accepted":count,"witness_bytes":bytes.len(),"witness_sha256":sha(&bytes)}));
    }
    assert!(lean.windows(2).all(|w| w[0] == w[1]));
    if n == 128 {
        assert_eq!(
            lean[0].as_deref(),
            Some("1e2fdbe9b3d0086a60f9a93157ae78720577bfc127cdf65c3d543bbcdaeb3526")
        );
    }
    let digest = leanvm_leaf_adapter::diagnostic_commitment();
    fs::write(
        out.join("keccakf-diagnostic.json"),
        b"{\"input\":[\"0x0156324b46\"]}",
    )
    .unwrap();
    records.push(json!({"name":"keccakf-diagnostic","input":"keccakf-diagnostic.json","expected_commitment":hex::encode(digest),"expected_failure":false}));
    fs::write(
        out.join("cases.json"),
        serde_json::to_vec_pretty(&records).unwrap(),
    )
    .unwrap();
    println!(
        "{} host cases passed; n={n}; lean commitment {}",
        records.len(),
        lean[0].as_deref().unwrap()
    );
}
