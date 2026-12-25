//! Four-way differential tests across miden-crypto, miden-core-lib, Miden VM MASM,
//! fips204 0.5.2, and ml-dsa 0.1.3, plus MASM advice-stack soundness tests.

use miden_pqc_difftest::differential::run_differential_and_masm_suite;

#[test]
fn four_way_differential_and_masm_soundness_clean() {
    let report = run_differential_and_masm_suite(3);
    assert!(
        report.is_clean(),
        "Differential / MASM soundness discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.keygen_checks, 9);
    assert_eq!(report.cross_sign_checks, 27);
    assert_eq!(report.masm_accept_checks, 27);
    assert!(report.isolating_hint_checks >= 36);
    assert!(report.masm_soundness_reject_checks >= 30);
}
