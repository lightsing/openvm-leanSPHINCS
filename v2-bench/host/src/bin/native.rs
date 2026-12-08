use alloy_primitives::{B256, keccak256_uncached};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims, lean_sphincs as sphincs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{BufWriter, Write},
    path::Path,
    time::Instant,
};

const PIN: &str = "b813e6792f81be77b6b6bef8baae539a0426fe48";
#[derive(Serialize, Deserialize)]
struct Entry {
    key_index: usize,
    pk: String,
    message: String,
    signature: String,
}
#[derive(Serialize, Deserialize)]
struct Corpus {
    version: u32,
    seed_domain: String,
    message_domain: String,
    entries: Vec<Entry>,
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .expect("hex")
        .try_into()
        .ok()
        .expect("exact width")
}
fn write_json(path: impl AsRef<Path>, value: &impl Serialize) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}
fn fixtures(path: &Path) {
    assert!(!path.exists(), "refuse to replace corpus");
    let seed_domain = "openvm-leanvm-TEST-ONLY-seed/v1/";
    let message_domain = "openvm-leanvm-distinct-message/v1/";
    let seeds: Vec<_> = (0..8)
        .map(|i| keccak256_uncached(format!("{seed_domain}{i}")))
        .collect();
    let keys: Vec<_> = seeds.iter().map(|s| sphincs::key_gen(&s.0)).collect();
    let mut entries = Vec::new();
    for i in 0..128 {
        let message = keccak256_uncached(format!("{message_domain}{i}"));
        let key_index = i % seeds.len();
        let pk = keys[key_index].to_bytes();
        let sig = sphincs::sign(&seeds[key_index].0, &message.0);
        assert!(sphincs::verify(&keys[key_index], &message.0, &sig));
        let bytes = sig.to_bytes();
        assert_eq!(bytes.len(), 7740);
        assert!(
            reference_sphincs::verify(&B256::from(pk), &message, &bytes),
            "cross-verification {i}"
        );
        entries.push(Entry {
            key_index,
            pk: hex::encode(pk),
            message: hex::encode(message),
            signature: hex::encode(bytes),
        });
        eprintln!("cross-verified distinct signature {}/128", i + 1);
    }
    let corpus = Corpus {
        version: 1,
        seed_domain: seed_domain.into(),
        message_domain: message_domain.into(),
        entries,
    };
    assert_eq!(
        corpus
            .entries
            .iter()
            .map(|e| (&e.pk, &e.message))
            .collect::<BTreeSet<_>>()
            .len(),
        128
    );
    write_json(path, &corpus);
}
fn prove(corpus_path: &Path, n: usize, out: &Path) {
    assert!([1, 8, 32, 128].contains(&n));
    assert!(!out.exists(), "output directory must be new");
    fs::create_dir_all(out).unwrap();
    let corpus_bytes = fs::read(corpus_path).unwrap();
    let corpus: Corpus = serde_json::from_slice(&corpus_bytes).unwrap();
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.entries.len(), 128);
    assert_eq!(
        corpus
            .entries
            .iter()
            .map(|e| (&e.pk, &e.message))
            .collect::<BTreeSet<_>>()
            .len(),
        128
    );
    let raw: Vec<_> = corpus.entries[..n]
        .iter()
        .map(|e| {
            let pk = sphincs::LeanSphincsPublicKey::from_bytes(&fixed(&e.pk));
            let message = fixed(&e.message);
            let bytes: [u8; 7740] = fixed(&e.signature);
            let sig = sphincs::LeanSphincsSignature::from_bytes(&bytes);
            assert!(sphincs::verify(&pk, &message, &sig));
            assert!(reference_sphincs::verify(
                &B256::from(pk.to_bytes()),
                &B256::from(message),
                &bytes
            ));
            (pk, message, sig)
        })
        .collect();
    let mut expected = AggregateClaims::default();
    expected.lean_sphincs = raw.iter().map(|(pk, msg, _)| (pk.clone(), *msg)).collect();
    expected.lean_sphincs.sort();
    assert!(expected.lean_sphincs.windows(2).all(|w| w[0] < w[1]));
    let t = Instant::now();
    lean_vm::setup(6);
    let setup_s = t.elapsed().as_secs_f64();
    let program = aggregation::unified_guest();
    eprintln!(
        "cold setup {setup_s:.6}s; stacked bytecode {} words",
        program.stacked_bytecode().len()
    );
    // Export the exact fixed program outside aggregation timing; no compiler enters a future guest.
    let export_start = Instant::now();
    let mut writer = BufWriter::new(fs::File::create(out.join("stacked-bytecode.u64le")).unwrap());
    let mut bytecode_hash = Sha256::new();
    for &word in program.stacked_bytecode() {
        let bytes = word.to_le_bytes();
        writer.write_all(&bytes).unwrap();
        bytecode_hash.update(bytes);
    }
    writer.flush().unwrap();
    let bytecode_sha256 = hex::encode(bytecode_hash.finalize());
    let export_s = export_start.elapsed().as_secs_f64();
    let t = Instant::now();
    let (claims, proof) =
        lean_vm::aggregate(&[], vec![], raw, None, OutputClaims::All, 1).expect("aggregate");
    let aggregate_s = t.elapsed().as_secs_f64();
    assert_eq!(claims, expected, "exact sorted claims, no deduplication");
    assert_eq!(claims.num_signature_claims(), n);
    let t = Instant::now();
    let bytes = proof.to_bytes();
    let serialize_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    assert!(proof.verify(&expected), "native verification");
    let verify_s = t.elapsed().as_secs_f64();
    assert!(
        AggregateProof::from_bytes(&bytes)
            .unwrap()
            .verify(&expected)
    );
    fs::write(out.join("aggregate.proof"), &bytes).unwrap();
    fs::write(out.join("claims.bin"), claims.to_bytes()).unwrap();
    let receipt = serde_json::json!({"phase":"preflight-single-not-steady-benchmark","upstream_rev":PIN,"threads":6,"log_inv_rate":1,"n":n,"unique_claims":n,"corpus_sha256":sha(&corpus_bytes),"cold_setup_s":setup_s,"bytecode_export_s":export_s,"stacked_bytecode_sha256":bytecode_sha256,"stacked_bytecode_encoding":"u64 little-endian, exact hypercube order","aggregate_s":aggregate_s,"serialize_s":serialize_s,"native_verify_s":verify_s,"proof_bytes":bytes.len(),"proof_sha256":sha(&bytes),"stacked_bytecode_words":program.stacked_bytecode().len(),"fiat_shamir_iv":hex::encode(program.bytecode().fiat_shamir_iv()),"native_verified":true});
    write_json(out.join("receipt.json"), &receipt);
    println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
}
fn prepare(out: &Path) {
    assert!(!out.exists(), "refuse to overwrite prepared artifact");
    lean_vm::setup(6);
    let program = aggregation::unified_guest();
    let fresh = leanvm_portable_verifier::Bytecode::new(program.stacked_bytecode()).unwrap();
    assert_eq!(fresh.len(), program.bytecode().len());
    assert_eq!(fresh.fiat_shamir_iv(), program.bytecode().fiat_shamir_iv());
    let bytes = fresh.to_trusted_prepared_bytes();
    let restored = leanvm_portable_verifier::Bytecode::from_trusted_static(Box::leak(
        bytes.clone().into_boxed_slice(),
    ))
    .unwrap();
    // This canonical serialization contains EVERY field: len, IV, groups, words and positions.
    assert_eq!(restored.to_trusted_prepared_bytes(), bytes);
    let vars = fresh.len().trailing_zeros() as usize;
    for seed in [0u64, 1, 0x123456789abcdef0, 0xfedcba9876543210] {
        let point: Vec<_> = (0..vars)
            .map(|i| {
                if seed <= 1 {
                    leanvm_portable_verifier::E::new(seed, 0)
                } else {
                    leanvm_portable_verifier::E::new(
                        seed.wrapping_mul(i as u64 + 1),
                        seed.rotate_left(i as u32),
                    )
                }
            })
            .collect();
        let upstream: Vec<_> = point
            .iter()
            .map(|e| upstream_verifier::E::new(e.c0, e.c1))
            .collect();
        let expected = program.bytecode().evaluate(&upstream).unwrap();
        let got = restored.evaluate(&point).unwrap();
        assert_eq!((got.c0, got.c1), (expected.c0, expected.c1));
        assert_eq!(got, fresh.evaluate(&point).unwrap());
    }
    assert_eq!(
        program.stacked_bytecode()[0],
        0,
        "leaf deferred value must be zero"
    );
    fs::write(out, &bytes).unwrap();
    write_json(
        out.with_extension("json"),
        &serde_json::json!({"upstream_rev":PIN,"prepared_sha256":sha(&bytes),"prepared_bytes":bytes.len(),"len":fresh.len(),"iv":hex::encode(fresh.fiat_shamir_iv()),"first_word":program.stacked_bytecode()[0],"all_fields_roundtrip":true,"upstream_evaluate_differentials":4}),
    );
    println!(
        "prepared {} bytes; every field roundtrips; four upstream evaluate differentials passed",
        bytes.len()
    );
}
fn envelope(mode: u32, claims: &[[u8; 64]], payload: &[u8]) -> Vec<u8> {
    let mut bytes = b"V2A1".to_vec();
    bytes.extend((mode + 1).to_le_bytes());
    bytes.extend((claims.len() as u32).to_le_bytes());
    bytes.extend(claims.as_flattened());
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(payload);
    bytes
}
fn input_json(out: &Path, bytes: &[u8]) {
    write_json(
        out,
        &serde_json::json!({"input":[format!("0x01{}",hex::encode(bytes))]}),
    );
}
fn steady(corpus_path: &Path, n: usize, out: &Path) {
    assert!([1, 8, 32, 128].contains(&n));
    assert!(!out.exists(), "output directory must be new");
    fs::create_dir_all(out).unwrap();
    let corpus_bytes = fs::read(corpus_path).unwrap();
    let corpus: Corpus = serde_json::from_slice(&corpus_bytes).unwrap();
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.entries.len(), 128);
    assert_eq!(
        corpus
            .entries
            .iter()
            .map(|e| (&e.pk, &e.message))
            .collect::<BTreeSet<_>>()
            .len(),
        128
    );
    let raw: Vec<_> = corpus.entries[..n]
        .iter()
        .map(|e| {
            let pk = sphincs::LeanSphincsPublicKey::from_bytes(&fixed(&e.pk));
            let message = fixed(&e.message);
            let bytes: [u8; 7740] = fixed(&e.signature);
            let sig = sphincs::LeanSphincsSignature::from_bytes(&bytes);
            assert!(sphincs::verify(&pk, &message, &sig));
            assert!(reference_sphincs::verify(
                &B256::from(pk.to_bytes()),
                &B256::from(message),
                &bytes
            ));
            (pk, message, sig)
        })
        .collect();
    let mut expected = AggregateClaims::default();
    expected.lean_sphincs = raw.iter().map(|(pk, msg, _)| (pk.clone(), *msg)).collect();
    expected.lean_sphincs.sort();
    assert!(expected.lean_sphincs.windows(2).all(|w| w[0] < w[1]));

    let ordered: Vec<[u8; 64]> = raw
        .iter()
        .map(|(pk, msg, _)| {
            let mut c = [0; 64];
            c[..32].copy_from_slice(&pk.to_bytes());
            c[32..].copy_from_slice(msg);
            c
        })
        .collect();
    let signatures: Vec<u8> = raw.iter().flat_map(|(_, _, sig)| sig.to_bytes()).collect();
    let direct = envelope(0, &ordered, &signatures);
    let output = leanvm_leaf_adapter::evaluate(&direct).unwrap();
    assert_eq!(output.accepted, n);
    input_json(&out.join("direct.json"), &direct);
    let t = Instant::now();
    lean_vm::setup(6);
    let cold_setup_s = t.elapsed().as_secs_f64();
    let program = aggregation::unified_guest();
    let prepared = leanvm_leaf_adapter::fixed_program();
    assert_eq!(
        program.bytecode().fiat_shamir_iv(),
        prepared.fiat_shamir_iv()
    );
    assert_eq!(program.stacked_bytecode().len(), prepared.len());
    let mut records = Vec::new();
    fs::create_dir(out.join("proofs")).unwrap();
    for index in 0..6 {
        let warmup = index == 0;
        let t = Instant::now();
        let (claims, proof) =
            lean_vm::aggregate(&[], vec![], raw.clone(), None, OutputClaims::All, 1).unwrap();
        let aggregate_s = t.elapsed().as_secs_f64();
        assert_eq!(claims, expected);
        assert_eq!(claims.num_signature_claims(), n);
        let t = Instant::now();
        let bytes = proof.to_bytes();
        let serialize_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let valid = proof.verify(&expected);
        let native_verify_s = t.elapsed().as_secs_f64();
        assert!(valid);
        let witness = envelope(1, &ordered, &bytes);
        let t = Instant::now();
        let verified = leanvm_leaf_adapter::evaluate(&witness).unwrap();
        let adapter_verify_s = t.elapsed().as_secs_f64();
        assert_eq!(verified.accepted, n);
        assert_eq!(verified.commitment, output.commitment);
        let native_witness = leanvm_leaf_adapter::envelope(
            leanvm_leaf_adapter::Mode::AggregateNative,
            &ordered,
            &bytes,
        );
        let t = Instant::now();
        let native_verified = leanvm_leaf_adapter::evaluate(&native_witness).unwrap();
        let adapter_native_verify_s = t.elapsed().as_secs_f64();
        assert_eq!(native_verified, verified);
        let hash = sha(&bytes);
        let proof_name = format!("proofs/{hash}.proof");
        if !out.join(&proof_name).exists() {
            fs::write(out.join(&proof_name), &bytes).unwrap();
        }
        let input_name = format!("aggregate-{index}.json");
        input_json(&out.join(&input_name), &witness);
        let native_input_name = format!("aggregate-native-{index}.json");
        input_json(&out.join(&native_input_name), &native_witness);
        records.push(serde_json::json!({"adapter_native_verify_s":adapter_native_verify_s,"native_input_path":native_input_name,"index":index,"warmup":warmup,"aggregate_s":aggregate_s,"serialize_s":serialize_s,"native_verify_s":native_verify_s,"adapter_verify_s":adapter_verify_s,"proof_bytes":bytes.len(),"proof_sha256":hash,"proof_path":proof_name,"input_path":input_name,"input_sha256":sha(&fs::read(out.join(&input_name)).unwrap()),"native_verified":true,"adapter_verified":true,"unique_claims":n}));
        eprintln!(
            "batch {n} index {index} warmup={warmup} aggregate={aggregate_s:.9}s verify={native_verify_s:.9}s proof={} bytes",
            bytes.len()
        );
    }
    write_json(
        out.join("host.json"),
        &serde_json::json!({"n":n,"cold_setup_s":cold_setup_s,"threads":6,"log_inv_rate":1,"security_bits":125,"corpus_sha256":sha(&corpus_bytes),"ordered_claims_sha256":sha(ordered.as_flattened()),"commitment":hex::encode(output.commitment),"direct_input_sha256":sha(&fs::read(out.join("direct.json")).unwrap()),"records":records}),
    );
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("steady") if args.len() == 5 => steady(
            Path::new(&args[2]),
            args[3].parse().unwrap(),
            Path::new(&args[4]),
        ),
        Some("prepare") if args.len() == 3 => prepare(Path::new(&args[2])),
        Some("fixtures") if args.len() == 3 => fixtures(Path::new(&args[2])),
        Some("prove") if args.len() == 5 => prove(
            Path::new(&args[2]),
            args[3].parse().unwrap(),
            Path::new(&args[4]),
        ),
        _ => panic!("usage: leanvm-cost-host fixtures CORPUS | prove CORPUS N NEW_OUT_DIR"),
    }
}
