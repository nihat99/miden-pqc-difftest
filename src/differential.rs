//! Four-way differential testing and MASM advice-stack soundness suite.

use miden_core::Word;
use miden_core_lib::dsa::ml_dsa::PreparedPublicKey;

use crate::{
    backends::{
        edge_case_words, fips204_keygen_from_seed, fips204_sign_deterministic,
        miden_core_lib_encode_signature, miden_crypto_keygen_from_seed, miden_crypto_sign_word,
        ml_dsa_keygen_from_seed, ml_dsa_sign_deterministic, verify_four_way_word,
    },
    masm::MasmVerifier,
    mutations::{isolating_hint_mutations, masm_advice_mutations, structural_sig_mutations},
    params::ParamSet,
};

/// Summary of a differential & MASM soundness run.
#[derive(Debug, Default, Clone)]
pub struct DiffReport {
    pub keygen_checks: usize,
    pub cross_sign_checks: usize,
    pub masm_accept_checks: usize,
    pub isolating_hint_checks: usize,
    pub structural_reject_checks: usize,
    pub masm_soundness_reject_checks: usize,
    pub discrepancies: Vec<String>,
}

impl DiffReport {
    pub fn is_clean(&self) -> bool {
        self.discrepancies.is_empty()
    }

    pub fn total_checks(&self) -> usize {
        self.keygen_checks
            + self.cross_sign_checks
            + self.isolating_hint_checks
            + self.structural_reject_checks
            + self.masm_soundness_reject_checks
    }
}

/// Runs the complete 4-way differential + isolating hint + MASM soundness suite across all
/// three FIPS 204 parameter sets (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
pub fn run_differential_and_masm_suite(seeds_per_param: usize) -> DiffReport {
    let mut report = DiffReport::default();
    let words = edge_case_words();
    let masm = MasmVerifier::global();

    for params in ParamSet::ALL {
        for idx in 0..seeds_per_param {
            let mut key_seed = [0u8; 32];
            key_seed[0] = idx as u8;
            key_seed[1] = params.k() as u8;
            key_seed[31] = 0xA5;

            // 1. Keygen parity across miden-crypto, ml-dsa 0.1.3, and fips204 0.5.2.
            let pk_miden = miden_crypto_keygen_from_seed(params, &key_seed);
            let pk_mldsa = ml_dsa_keygen_from_seed(params, &key_seed);
            let (pk_fips, _) = fips204_keygen_from_seed(params, &key_seed);
            report.keygen_checks += 1;
            if pk_miden != pk_mldsa || pk_miden != pk_fips {
                report.discrepancies.push(format!(
                    "[{}] keygen mismatch for seed index {idx}",
                    params.name()
                ));
                continue;
            }

            let message = words[idx % words.len()];
            let wrong_message = words[(idx + 1) % words.len()];
            let msg_bytes = message.as_bytes();

            // 2. Cross-sign with three independent signers:
            //    (a) miden-crypto (hedged RNG), (b) fips204 (deterministic), (c) ml-dsa (deterministic).
            let mut rng_seed = [0x61u8; 32];
            rng_seed[0] = idx as u8;
            let sig_miden = miden_crypto_sign_word(params, &key_seed, message, rng_seed);
            let sig_fips = fips204_sign_deterministic(params, &key_seed, &msg_bytes, &[])
                .expect("fips204 deterministic signing must succeed");
            let sig_mldsa = ml_dsa_sign_deterministic(params, &key_seed, &msg_bytes, &[])
                .expect("ml-dsa deterministic signing must succeed");

            if sig_fips != sig_mldsa {
                report.discrepancies.push(format!(
                    "[{}] deterministic signature mismatch between fips204 and ml-dsa (seed {idx})",
                    params.name()
                ));
            }

            for (signer_label, sig) in [
                ("miden-crypto", &sig_miden),
                ("fips204", &sig_fips),
                ("ml-dsa", &sig_mldsa),
            ] {
                let verdict = verify_four_way_word(params, &pk_miden, message, sig, true);
                report.cross_sign_checks += 1;
                if !verdict.is_consistent() || !verdict.miden_masm {
                    report.discrepancies.push(format!(
                        "[{}] cross-sign ({signer_label}) failed 4-way verify: {verdict:?}",
                        params.name()
                    ));
                } else {
                    report.masm_accept_checks += 1;
                }

                // Wrong message must be rejected by all layers.
                let wrong_verdict =
                    verify_four_way_word(params, &pk_miden, wrong_message, sig, false);
                report.structural_reject_checks += 1;
                if !wrong_verdict.is_consistent() || wrong_verdict.miden_crypto {
                    report.discrepancies.push(format!(
                        "[{}] wrong-message ({signer_label}) not uniformly rejected: {wrong_verdict:?}",
                        params.name()
                    ));
                }
            }

            // 3. Check-isolating in-place hint mutations + structural mutations on sig_miden.
            for m in isolating_hint_mutations(params, &sig_miden) {
                let verdict = verify_four_way_word(params, &pk_miden, message, &m.sig, false);
                report.isolating_hint_checks += 1;
                if !verdict.is_consistent() || verdict.miden_crypto || verdict.miden_core_lib {
                    report.discrepancies.push(format!(
                        "[{}] isolating hint mutation {} accepted or inconsistent: {verdict:?}",
                        params.name(),
                        m.name
                    ));
                }
            }

            for m in structural_sig_mutations(params, &sig_miden) {
                let verdict = verify_four_way_word(params, &pk_miden, message, &m.sig, false);
                report.structural_reject_checks += 1;
                if !verdict.is_consistent() || verdict.miden_crypto || verdict.miden_core_lib {
                    report.discrepancies.push(format!(
                        "[{}] structural mutation {} accepted or inconsistent: {verdict:?}",
                        params.name(),
                        m.name
                    ));
                }
            }

            // 4. MASM advice-stack soundness (prover-fraud) tests: run once per parameter set.
            if idx == 0 {
                let (commitment, advice) =
                    miden_core_lib_encode_signature(params, &pk_miden, message, &sig_miden)
                        .expect("valid signature must produce advice");

                // Wrong commitment with valid advice.
                let wrong_commitment = Word::from([9u32, 8, 7, 6]);
                let wrong_pk_res = masm.execute(params, wrong_commitment, message, &advice);
                report.masm_soundness_reject_checks += 1;
                if wrong_pk_res.accepted {
                    report.discrepancies.push(format!(
                        "[{}] MASM accepted wrong public-key commitment",
                        params.name()
                    ));
                }

                // Wrong message with valid advice.
                let wrong_msg_res = masm.execute(params, commitment, wrong_message, &advice);
                report.masm_soundness_reject_checks += 1;
                if wrong_msg_res.accepted {
                    report.discrepancies.push(format!(
                        "[{}] MASM accepted wrong message Word",
                        params.name()
                    ));
                }

                // Tamper each advice-stack section directly.
                for am in masm_advice_mutations(params, &advice) {
                    let res = masm.execute(params, commitment, message, &am.advice);
                    report.masm_soundness_reject_checks += 1;
                    if res.accepted {
                        report.discrepancies.push(format!(
                            "[{}] MASM SOUNDNESS FAILURE: accepted tampered advice {}",
                            params.name(),
                            am.name
                        ));
                    }
                }

                // Also verify PreparedPublicKey rejects truncated / oversized public keys.
                assert!(
                    PreparedPublicKey::new(
                        params.miden_param_set(),
                        &pk_miden[..pk_miden.len() - 1]
                    )
                    .is_none()
                );
            }
        }
    }

    report
}
