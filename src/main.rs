//! CLI runner for `miden-pqc-difftest`.

use std::{path::Path, process::ExitCode};

use miden_pqc_difftest::{
    differential::run_differential_and_masm_suite,
    vectors::{load_acvp_suite, load_wycheproof_suite, verify_acvp_suite, verify_wycheproof_suite},
    x25519::run_x25519_probe,
};

fn main() -> ExitCode {
    println!("=== miden-pqc-difftest (0xMiden/miden-vm @ d5e81757) ===");

    // 1. 4-way differential + isolating hint + MASM advice-stack soundness suite.
    let diff = run_differential_and_masm_suite(4);
    println!(
        "[1/4] 4-Way Differential & MASM Soundness: {} checks (keygen={}, cross_sign={}, masm_accept={}, isolating_hints={}, structural_reject={}, masm_soundness_reject={}, discrepancies={})",
        diff.total_checks(),
        diff.keygen_checks,
        diff.cross_sign_checks,
        diff.masm_accept_checks,
        diff.isolating_hint_checks,
        diff.structural_reject_checks,
        diff.masm_soundness_reject_checks,
        diff.discrepancies.len()
    );

    // 2. Independent NIST ACVP-Server FIPS 204 vectors.
    let acvp_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/nist_acvp_vectors.json");
    let acvp_suite = load_acvp_suite(&acvp_path).expect("nist_acvp_vectors.json must load");
    let acvp = verify_acvp_suite(&acvp_suite);
    println!(
        "[2/4] NIST ACVP FIPS 204 ({}): {} checks (keyGen={}, sigGen={}, sigVer={}, prepared_pk={}, discrepancies={})",
        &acvp_suite.commit[..12],
        acvp.total_checks(),
        acvp.keygen_checks,
        acvp.siggen_checks,
        acvp.sigver_checks,
        acvp.prepared_pk_checks,
        acvp.discrepancies.len()
    );

    // 3. C2SP/Wycheproof isolating ML-DSA vectors.
    let wyche_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/wycheproof_isolating_vectors.json");
    let wyche_suite =
        load_wycheproof_suite(&wyche_path).expect("wycheproof_isolating_vectors.json must load");
    let wyche = verify_wycheproof_suite(&wyche_suite);
    println!(
        "[3/4] C2SP/Wycheproof Isolating ({}): {} checks (discrepancies={})",
        &wyche_suite.commit[..12],
        wyche.total_checks(),
        wyche.discrepancies.len()
    );

    // 4. Miden X25519 small-order & RFC 7748 conformance probe.
    let x25519 = run_x25519_probe();
    println!(
        "[4/4] Miden X25519 Probe: ephemeral_small_order_rejected={}/{}, valid_roundtrip={}, static_small_order_all_zero_secrets={}",
        x25519.ephemeral_small_order_rejected,
        x25519.ephemeral_small_order_tested,
        x25519.valid_roundtrip_ok,
        x25519.static_small_order_zero_secret_count
    );
    for detail in &x25519.static_small_order_details {
        println!("      - {detail}");
    }

    let total_discrepancies =
        diff.discrepancies.len() + acvp.discrepancies.len() + wyche.discrepancies.len();
    let total_checks = diff.total_checks()
        + acvp.total_checks()
        + wyche.total_checks()
        + x25519.ephemeral_small_order_tested
        + 1;

    println!(
        "=== TOTAL: {total_checks} ML-DSA & X25519 checks, {total_discrepancies} unexpected ML-DSA discrepancies ==="
    );

    for d in diff
        .discrepancies
        .iter()
        .chain(acvp.discrepancies.iter())
        .chain(wyche.discrepancies.iter())
    {
        eprintln!("DISCREPANCY: {d}");
    }

    if total_discrepancies == 0
        && x25519.valid_roundtrip_ok
        && x25519.ephemeral_small_order_rejected == x25519.ephemeral_small_order_tested
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
