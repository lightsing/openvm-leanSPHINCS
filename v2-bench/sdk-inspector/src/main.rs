//! App-only executable/public-output binding. Never constructs AppExecutionCommit
//! or asks the SDK to initialize aggregation/recursive proving keys.
use eyre::{Result, ensure};
use openvm_sdk::{
    DefaultStarkEngine, F, SC, Sdk,
    config::AggregationSystemParams,
    fs::read_object_from_file,
    keygen::{AppProvingKey, AppVerifyingKey},
    openvm_circuit::arch::{ContinuationVmProof, instructions::exe::VmExe},
    prover::verify_app_proof_with_expected_exe_commit,
};
use openvm_sdk_config::SdkVmConfig;
use openvm_stark_backend::p3_field::PrimeField32;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, time::Instant};
const REV: &str = "15a7ab6baed03d75050dbef2bbad4b4e98fb8dba";
fn sha(path: &str) -> Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(path)?)))
}
fn write_new(path: &str, value: &Value) -> Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    Ok(())
}
fn freeze(pk_path: &str, vk_path: &str, exe_path: &str, out: &str) -> Result<()> {
    let pk: AppProvingKey<SdkVmConfig> = read_object_from_file(pk_path)?;
    let vk: AppVerifyingKey = read_object_from_file(vk_path)?;
    ensure!(
        serde_json::to_value(pk.get_app_vk())? == serde_json::to_value(&vk)?,
        "app.pk does not match known app.vk"
    );
    let config = serde_json::to_value(pk.app_config())?;
    let exe: VmExe<F> = read_object_from_file(exe_path)?;
    let sdk = Sdk::builder()
        .app_pk(pk)
        .agg_params(AggregationSystemParams::default())
        .build()?;
    let app = sdk.app_prover(exe)?;
    let commit = app.app_exe_commit();
    write_new(
        out,
        &json!({"schema":"openvm-v2-app-exe-only/v1","openvm_rev":REV,
        "app_exe_commit":commit,"app_pk_sha256":sha(pk_path)?,"app_vk_sha256":sha(vk_path)?,
        "exe_sha256":sha(exe_path)?,"app_config":config,"source":"Sdk.app_prover(exe).app_exe_commit(); no proof read; no recursive setup"}),
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"frozen":out,"app_exe_commit":commit}))?
    );
    Ok(())
}
fn verify(
    vk_path: &str,
    exe_path: &str,
    commit_path: &str,
    proof_path: &str,
    expected_hex: &str,
    out: &str,
) -> Result<()> {
    let frozen: Value = serde_json::from_slice(&fs::read(commit_path)?)?;
    ensure!(
        frozen["schema"] == "openvm-v2-app-exe-only/v1" && frozen["openvm_rev"] == REV,
        "wrong frozen commit schema/revision"
    );
    ensure!(
        frozen["app_vk_sha256"] == sha(vk_path)?,
        "known app.vk hash mismatch"
    );
    ensure!(
        frozen["exe_sha256"] == sha(exe_path)?,
        "expected exe hash mismatch"
    );
    let expected = serde_json::from_value(frozen["app_exe_commit"].clone())?;
    let vk: AppVerifyingKey = read_object_from_file(vk_path)?;
    // V2 SDK read_object_from_file uses bitcode, never the v1 u32 transport.
    let proof: ContinuationVmProof<SC> = read_object_from_file(proof_path)?;
    let start = Instant::now();
    verify_app_proof_with_expected_exe_commit::<DefaultStarkEngine>(&vk, &proof, Some(expected))?;
    let verify_s = start.elapsed().as_secs_f64();
    let expected_bytes = hex::decode(expected_hex.trim_start_matches("0x"))?;
    ensure!(
        expected_bytes.len() == 32,
        "expected commitment must be exactly 32 host-computed bytes"
    );
    ensure!(
        vk.num_user_pvs >= 32,
        "public output has fewer than 32 slots"
    );
    let actual_values: Vec<u32> = proof
        .user_public_values
        .public_values
        .iter()
        .map(|v| v.as_canonical_u32())
        .collect();
    ensure!(
        actual_values.len() == vk.num_user_pvs,
        "public values length does not match known app.vk"
    );
    ensure!(
        actual_values[..32]
            .iter()
            .copied()
            .eq(expected_bytes.iter().copied().map(u32::from)),
        "public values do not equal independently expected authentication commitment"
    );
    ensure!(
        actual_values[32..].iter().all(|&v| v == 0),
        "nonzero public output padding"
    );
    write_new(
        out,
        &json!({"verified":true,"exe_bound":true,"public_values_bound":true,"openvm_rev":REV,
        "proof_sha256":sha(proof_path)?,"proof_bytes":fs::metadata(proof_path)?.len(),"segments":proof.per_segment.len(),
        "expected_file_sha256":sha(commit_path)?,"expected_public_values":expected_hex,"actual_canonical_public_values":actual_values,
        "sdk_internal_verify_s":verify_s,"binding":"known app.vk + independently frozen app_exe_commit + host expected public bytes"}),
    )?;
    println!(
        "verified executable and exact public values; {} segments",
        proof.per_segment.len()
    );
    Ok(())
}
fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("freeze") if a.len() == 6 => freeze(&a[2], &a[3], &a[4], &a[5]),
        Some("verify") if a.len() == 8 => verify(&a[2], &a[3], &a[4], &a[5], &a[6], &a[7]),
        _ => eyre::bail!(
            "freeze APP_PK APP_VK EXE NEW_EXPECTED_JSON | verify APP_VK EXE EXPECTED_JSON APP_PROOF HOST_EXPECTED_HEX NEW_RECEIPT_JSON"
        ),
    }
}
