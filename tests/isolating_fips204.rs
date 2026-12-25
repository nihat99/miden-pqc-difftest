//! Check-isolating FIPS 204 tests:
//! - In-place hint-order and hint-padding mutations on valid Miden Word signatures across all
//!   four verification layers.
//! - Committed C2SP/Wycheproof isolating suite (43 vectors: InfinityNormViolation boundaries,
//!   InvalidHintsEncoding, MissingReduction).
//! - Committed NIST ACVP-Server FIPS 204 suite (36 vectors: keyGen, sigGen, sigVer).

use std::path::Path;

use miden_pqc_difftest::{
    backends::{
        edge_case_words, miden_crypto_keygen_from_seed, miden_crypto_sign_word,
        verify_four_way_word,
    },
    mutations::isolating_hint_mutations,
    params::ParamSet,
    vectors::{load_acvp_suite, load_wycheproof_suite, verify_acvp_suite, verify_wycheproof_suite},
};

#[test]
fn in_place_isolating_hint_mutations_rejected_across_all_layers() {
    let word = edge_case_words()[2];
    let mut total_tested = 0usize;

    for params in ParamSet::ALL {
        let mut seed = [0x11u8; 32];
        seed[0] = params.k() as u8;
        let pk = miden_crypto_keygen_from_seed(params, &seed);
        let sig = miden_crypto_sign_word(params, &seed, word, [0x77; 32]);

        let baseline = verify_four_way_word(params, &pk, word, &sig, true);
        assert!(baseline.is_consistent() && baseline.miden_masm);

        let mutations = isolating_hint_mutations(params, &sig);
        assert!(
            mutations.len() >= 4,
            "[{}] expected at least 4 isolating hint mutations, got {}",
            params.name(),
            mutations.len()
        );
        for m in mutations {
            assert!(m.isolating);
            let verdict = verify_four_way_word(params, &pk, word, &m.sig, false);
            assert!(
                verdict.is_consistent() && !verdict.miden_crypto && !verdict.miden_core_lib,
                "[{}] isolating mutation '{}' was not uniformly rejected: {verdict:?}",
                params.name(),
                m.name
            );
            total_tested += 1;
        }
    }

    assert!(total_tested >= 12);
}

#[test]
fn wycheproof_isolating_vectors_pass() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/wycheproof_isolating_vectors.json");
    let suite = load_wycheproof_suite(&path)
        .expect("committed wycheproof_isolating_vectors.json must load");
    assert_eq!(suite.number_of_tests, 43);

    let report = verify_wycheproof_suite(&suite);
    assert!(
        report.is_clean(),
        "Wycheproof isolating discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.sigver_checks, 43);
}

#[test]
fn nist_acvp_fips204_vectors_pass() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/nist_acvp_vectors.json");
    let suite = load_acvp_suite(&path).expect("committed nist_acvp_vectors.json must load");
    assert_eq!(suite.key_gen.len(), 9);
    assert_eq!(suite.sig_gen.len(), 9);
    assert_eq!(suite.sig_ver.len(), 18);

    let report = verify_acvp_suite(&suite);
    assert!(
        report.is_clean(),
        "NIST ACVP discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.keygen_checks, 9);
    assert_eq!(report.siggen_checks, 9);
    assert_eq!(report.sigver_checks, 18);
    assert_eq!(report.prepared_pk_checks, 9);
}
