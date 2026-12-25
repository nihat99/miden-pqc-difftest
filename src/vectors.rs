//! Verbatim upstream NIST ACVP-Server and C2SP/Wycheproof FIPS 204 test vector suites.

use std::path::Path;

use miden_core_lib::dsa::ml_dsa::PreparedPublicKey;
use serde::Deserialize;

use crate::{
    backends::{
        fips204_keygen_from_seed, fips204_sign_from_sk, fips204_verify, miden_crypto_decode_sig,
        miden_crypto_keygen_from_seed, ml_dsa_keygen_from_seed, ml_dsa_verify,
    },
    params::ParamSet,
};

// ============================================================================
// NIST ACVP-Server FIPS 204 Suite (usnistgov/ACVP-Server @ 3adf0837732e)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpSuite {
    pub source: String,
    pub commit: String,
    pub key_gen: Vec<AcvpKeyGenVector>,
    pub sig_gen: Vec<AcvpSigGenVector>,
    pub sig_ver: Vec<AcvpSigVerVector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpKeyGenVector {
    pub parameter_set: String,
    pub tg_id: usize,
    pub tc_id: usize,
    pub seed_hex: String,
    pub expected_pk_hex: String,
    pub expected_sk_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpSigGenVector {
    pub parameter_set: String,
    pub tg_id: usize,
    pub tc_id: usize,
    pub sk_hex: String,
    pub message_hex: String,
    pub ctx_hex: String,
    pub expected_sig_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpSigVerVector {
    pub parameter_set: String,
    pub tg_id: usize,
    pub tc_id: usize,
    pub pk_hex: String,
    pub message_hex: String,
    pub ctx_hex: String,
    pub sig_hex: String,
    pub expected_valid: bool,
}

/// Loads the committed NIST ACVP-Server FIPS 204 JSON suite.
pub fn load_acvp_suite(path: &Path) -> Result<AcvpSuite, String> {
    let data =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&data).map_err(|e| format!("parse {}: {e}", path.display()))
}

#[derive(Debug, Default, Clone)]
pub struct VectorReport {
    pub keygen_checks: usize,
    pub siggen_checks: usize,
    pub sigver_checks: usize,
    pub prepared_pk_checks: usize,
    pub discrepancies: Vec<String>,
}

impl VectorReport {
    pub fn is_clean(&self) -> bool {
        self.discrepancies.is_empty()
    }

    pub fn total_checks(&self) -> usize {
        self.keygen_checks + self.siggen_checks + self.sigver_checks
    }
}

/// Verifies NIST ACVP-Server vectors:
/// - `keyGen`: checks `miden-crypto::SigningKey::from_seed`, `miden-core-lib::PreparedPublicKey::new`,
///   `ml-dsa` 0.1.3, and `fips204` 0.5.2 against NIST expected `pk` (and `sk` for `fips204`).
/// - `sigGen`: checks deterministic signing from NIST `sk` in `fips204` 0.5.2 bit-for-bit against
///   NIST's expected signature and verifies `miden-crypto::Signature::from_bytes` accepts it.
/// - `sigVer`: checks `ml-dsa` 0.1.3 (Miden's underlying crate), `fips204` 0.5.2, and
///   `miden-crypto::Signature::from_bytes` consistency.
pub fn verify_acvp_suite(suite: &AcvpSuite) -> VectorReport {
    let mut report = VectorReport::default();

    for v in &suite.key_gen {
        let params = ParamSet::from_name(&v.parameter_set).expect("valid parameter set");
        let seed: [u8; 32] = hex::decode(&v.seed_hex)
            .expect("valid seed hex")
            .try_into()
            .expect("32-byte seed");
        let expected_pk = hex::decode(&v.expected_pk_hex).expect("valid pk hex");
        let expected_sk = hex::decode(&v.expected_sk_hex).expect("valid sk hex");

        let pk_miden = miden_crypto_keygen_from_seed(params, &seed);
        let pk_mldsa = ml_dsa_keygen_from_seed(params, &seed);
        let (pk_fips, sk_fips) = fips204_keygen_from_seed(params, &seed);
        report.keygen_checks += 1;

        if pk_miden != expected_pk
            || pk_mldsa != expected_pk
            || pk_fips != expected_pk
            || sk_fips != expected_sk
        {
            report.discrepancies.push(format!(
                "[ACVP keyGen {} tg={} tc={}] mismatch vs NIST expected keypair",
                v.parameter_set, v.tg_id, v.tc_id
            ));
        }

        // PreparedPublicKey must expand every valid NIST public key cleanly.
        report.prepared_pk_checks += 1;
        if PreparedPublicKey::new(params.miden_param_set(), &pk_miden).is_none() {
            report.discrepancies.push(format!(
                "[ACVP keyGen {} tg={} tc={}] PreparedPublicKey::new returned None on valid NIST pk",
                v.parameter_set, v.tg_id, v.tc_id
            ));
        }
    }

    for v in &suite.sig_gen {
        let params = ParamSet::from_name(&v.parameter_set).expect("valid parameter set");
        let sk = hex::decode(&v.sk_hex).expect("valid sk hex");
        let msg = hex::decode(&v.message_hex).expect("valid message hex");
        let ctx = hex::decode(&v.ctx_hex).expect("valid ctx hex");
        let expected_sig = hex::decode(&v.expected_sig_hex).expect("valid sig hex");
        report.siggen_checks += 1;

        // Ensure miden-crypto's Signature::from_bytes accepts every valid NIST signature.
        if !miden_crypto_decode_sig(params, &expected_sig) {
            report.discrepancies.push(format!(
                "[ACVP sigGen {} tg={} tc={}] miden-crypto Signature::from_bytes rejected valid NIST sig",
                v.parameter_set, v.tg_id, v.tc_id
            ));
        }

        // Independent deterministic signing check via fips204 against NIST's expected signature.
        let sig_fips = fips204_sign_from_sk(params, &sk, &msg, &ctx).unwrap_or_default();
        if sig_fips != expected_sig {
            report.discrepancies.push(format!(
                "[ACVP sigGen {} tg={} tc={}] fips204 deterministic sig mismatch vs NIST expected",
                v.parameter_set, v.tg_id, v.tc_id
            ));
        }
    }

    for v in &suite.sig_ver {
        let params = ParamSet::from_name(&v.parameter_set).expect("valid parameter set");
        let pk = hex::decode(&v.pk_hex).expect("valid pk hex");
        let msg = hex::decode(&v.message_hex).expect("valid msg hex");
        let ctx = hex::decode(&v.ctx_hex).expect("valid ctx hex");
        let sig = hex::decode(&v.sig_hex).expect("valid sig hex");

        let ok_mldsa = ml_dsa_verify(params, &pk, &msg, &sig, &ctx);
        let ok_fips = fips204_verify(params, &pk, &msg, &sig, &ctx);
        report.sigver_checks += 1;

        if ok_mldsa != v.expected_valid || ok_fips != v.expected_valid {
            report.discrepancies.push(format!(
                "[ACVP sigVer {} tg={} tc={}] expected={} ml_dsa={} fips204={}",
                v.parameter_set, v.tg_id, v.tc_id, v.expected_valid, ok_mldsa, ok_fips
            ));
        }

        // Valid NIST signatures must also decode in miden-crypto::Signature::from_bytes.
        if v.expected_valid && !miden_crypto_decode_sig(params, &sig) {
            report.discrepancies.push(format!(
                "[ACVP sigVer {} tg={} tc={}] miden-crypto Signature::from_bytes rejected valid NIST sig",
                v.parameter_set, v.tg_id, v.tc_id
            ));
        }
    }

    report
}

// ============================================================================
// C2SP/Wycheproof Isolating ML-DSA Suite (C2SP/wycheproof @ cb2308fa39a7)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WycheproofSuite {
    pub source: String,
    pub commit: String,
    pub number_of_tests: usize,
    pub test_groups: Vec<WycheproofGroup>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WycheproofGroup {
    pub parameter_set: String,
    pub source_file: String,
    pub tests: Vec<WycheproofVector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WycheproofVector {
    pub upstream_tc_id: usize,
    pub comment: String,
    pub public_key_hex: String,
    pub message_hex: String,
    pub ctx_hex: String,
    pub sig_hex: String,
    pub expected_valid: bool,
    pub flags: Vec<String>,
}

/// Loads the committed C2SP/Wycheproof isolating ML-DSA JSON suite.
pub fn load_wycheproof_suite(path: &Path) -> Result<WycheproofSuite, String> {
    let data =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&data).map_err(|e| format!("parse {}: {e}", path.display()))
}

/// Verifies all 43 C2SP/Wycheproof isolating vectors (exact `+/-(gamma1 - beta)`
/// `InfinityNormViolation`, `InvalidHintsEncoding`, `MissingReduction`) against `ml-dsa`
/// 0.1.3 (Miden's underlying crate), `fips204` 0.5.2, and `miden-crypto::Signature::from_bytes`.
pub fn verify_wycheproof_suite(suite: &WycheproofSuite) -> VectorReport {
    let mut report = VectorReport::default();

    for group in &suite.test_groups {
        let params = ParamSet::from_name(&group.parameter_set).expect("valid parameter set");
        for v in &group.tests {
            let pk = hex::decode(&v.public_key_hex).expect("valid pk hex");
            let msg = hex::decode(&v.message_hex).expect("valid msg hex");
            let ctx = hex::decode(&v.ctx_hex).expect("valid ctx hex");
            let sig = hex::decode(&v.sig_hex).expect("valid sig hex");

            let ok_mldsa = ml_dsa_verify(params, &pk, &msg, &sig, &ctx);
            let ok_fips = fips204_verify(params, &pk, &msg, &sig, &ctx);
            report.sigver_checks += 1;

            if ok_mldsa != v.expected_valid || ok_fips != v.expected_valid {
                report.discrepancies.push(format!(
                    "[Wycheproof {} tc={} '{}'] expected={} ml_dsa={} fips204={}",
                    group.parameter_set,
                    v.upstream_tc_id,
                    v.comment,
                    v.expected_valid,
                    ok_mldsa,
                    ok_fips
                ));
            }

            // InvalidHintsEncoding vectors must also be rejected directly at Signature::from_bytes
            // in miden-crypto (independent of message length).
            if v.flags.iter().any(|f| f == "InvalidHintsEncoding")
                && miden_crypto_decode_sig(params, &sig)
            {
                report.discrepancies.push(format!(
                    "[Wycheproof {} tc={} '{}'] miden-crypto Signature::from_bytes accepted InvalidHintsEncoding",
                    group.parameter_set, v.upstream_tc_id, v.comment
                ));
            }
        }
    }

    report
}
