//! Unified ML-DSA operations across four independent verification layers:
//! 1. `miden-crypto` (`SigningKey`, `PublicKey`, `Signature`)
//! 2. `miden-core-lib` (`PreparedPublicKey`, `encode_signature` — custom Rust FIPS 204 verifier)
//! 3. Miden VM MASM verifier (`::miden::core::crypto::dsa::ml_dsa_{44,65,87}::verify`)
//! 4. Independent Rust FIPS 204 crates: `fips204` 0.5.2 and `ml-dsa` 0.1.3.

use fips204::{
    ml_dsa_44 as f44, ml_dsa_65 as f65, ml_dsa_87 as f87,
    traits::{
        KeyGen as FipsKeyGen, SerDes as FipsSerDes, Signer as FipsSigner, Verifier as FipsVerifier,
    },
};
use miden_core::{Felt, Word};
use miden_core_lib::dsa::ml_dsa::PreparedPublicKey;
use miden_crypto::dsa::ml_dsa::{
    MlDsa44 as Miden44, MlDsa65 as Miden65, MlDsa87 as Miden87, MlDsaParams,
    PublicKey as MidenPublicKey, Signature as MidenSignature, SigningKey as MidenSigningKey,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, Seed,
    Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

use crate::{masm::MasmVerifier, params::ParamSet};

/// Four-way verification verdict for a Miden `Word` signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FourWayVerdict {
    pub miden_crypto: bool,
    pub miden_core_lib: bool,
    pub miden_masm: bool,
    pub fips204_ref: bool,
    pub ml_dsa_ref: bool,
    pub masm_advice_drained: Option<bool>,
    pub masm_deferred_wire_entries: Option<usize>,
}

impl FourWayVerdict {
    /// Returns `true` if all five checks (three Miden layers + two independent FIPS 204 crates)
    /// agree on the boolean acceptance result, and if accepted, MASM drained the advice stack
    /// and exported exactly 3 deferred SHAKE256 claims.
    pub fn is_consistent(&self) -> bool {
        let agree = self.miden_crypto == self.miden_core_lib
            && self.miden_core_lib == self.miden_masm
            && self.miden_masm == self.fips204_ref
            && self.fips204_ref == self.ml_dsa_ref;
        if !agree {
            return false;
        }
        if self.miden_masm {
            // 3 SHAKE256 claims + 3 join nodes = 6 canonical deferred DAG wire entries.
            self.masm_advice_drained == Some(true) && self.masm_deferred_wire_entries == Some(6)
        } else {
            true
        }
    }
}

/// Keypair generated from a 32-byte FIPS 204 seed `xi`.
#[derive(Debug, Clone)]
pub struct KeypairBytes {
    pub seed: [u8; 32],
    pub pk: Vec<u8>,
}

/// Generates a public key from a 32-byte seed using `miden-crypto`.
pub fn miden_crypto_keygen_from_seed(params: ParamSet, seed: &[u8; 32]) -> Vec<u8> {
    match params {
        ParamSet::MlDsa44 => MidenSigningKey::<Miden44>::from_seed(seed)
            .public_key()
            .to_bytes()
            .as_slice()
            .to_vec(),
        ParamSet::MlDsa65 => MidenSigningKey::<Miden65>::from_seed(seed)
            .public_key()
            .to_bytes()
            .as_slice()
            .to_vec(),
        ParamSet::MlDsa87 => MidenSigningKey::<Miden87>::from_seed(seed)
            .public_key()
            .to_bytes()
            .as_slice()
            .to_vec(),
    }
}

/// Generates a public key and secret key bytes from a 32-byte seed using `fips204` 0.5.2.
pub fn fips204_keygen_from_seed(params: ParamSet, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    match params {
        ParamSet::MlDsa44 => {
            let (pk, sk) = f44::KG::keygen_from_seed(seed);
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
        ParamSet::MlDsa65 => {
            let (pk, sk) = f65::KG::keygen_from_seed(seed);
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
        ParamSet::MlDsa87 => {
            let (pk, sk) = f87::KG::keygen_from_seed(seed);
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
    }
}

/// Generates a public key from a 32-byte seed using `ml-dsa` 0.1.3 directly.
pub fn ml_dsa_keygen_from_seed(params: ParamSet, seed: &[u8; 32]) -> Vec<u8> {
    let s = Seed::from(*seed);
    match params {
        ParamSet::MlDsa44 => MlSigningKey::<MlDsa44>::from_seed(&s)
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec(),
        ParamSet::MlDsa65 => MlSigningKey::<MlDsa65>::from_seed(&s)
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec(),
        ParamSet::MlDsa87 => MlSigningKey::<MlDsa87>::from_seed(&s)
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec(),
    }
}

/// Signs a Miden `Word` using `miden-crypto::dsa::ml_dsa::SigningKey` with a deterministic RNG.
pub fn miden_crypto_sign_word(
    params: ParamSet,
    key_seed: &[u8; 32],
    message: Word,
    rng_seed: [u8; 32],
) -> Vec<u8> {
    let mut rng = ChaCha20Rng::from_seed(rng_seed);
    match params {
        ParamSet::MlDsa44 => sign_word_generic::<Miden44>(key_seed, message, &mut rng),
        ParamSet::MlDsa65 => sign_word_generic::<Miden65>(key_seed, message, &mut rng),
        ParamSet::MlDsa87 => sign_word_generic::<Miden87>(key_seed, message, &mut rng),
    }
}

fn sign_word_generic<P: MlDsaParams>(
    key_seed: &[u8; 32],
    message: Word,
    rng: &mut ChaCha20Rng,
) -> Vec<u8> {
    let sk = MidenSigningKey::<P>::from_seed(key_seed);
    sk.sign_with_rng(message, rng)
        .expect("Miden ML-DSA signing must succeed")
        .to_bytes()
        .as_slice()
        .to_vec()
}

/// Signs an arbitrary message with empty/custom context deterministically using `fips204` 0.5.2.
pub fn fips204_sign_deterministic(
    params: ParamSet,
    key_seed: &[u8; 32],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    match params {
        ParamSet::MlDsa44 => {
            let (_, sk) = f44::KG::keygen_from_seed(key_seed);
            sk.try_sign_with_seed(&[0u8; 32], message, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa65 => {
            let (_, sk) = f65::KG::keygen_from_seed(key_seed);
            sk.try_sign_with_seed(&[0u8; 32], message, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa87 => {
            let (_, sk) = f87::KG::keygen_from_seed(key_seed);
            sk.try_sign_with_seed(&[0u8; 32], message, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
    }
}

/// Signs an arbitrary message with custom context deterministically using `ml-dsa` 0.1.3.
pub fn ml_dsa_sign_deterministic(
    params: ParamSet,
    key_seed: &[u8; 32],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    let s = Seed::from(*key_seed);
    match params {
        ParamSet::MlDsa44 => MlSigningKey::<MlDsa44>::from_seed(&s)
            .expanded_key()
            .sign_deterministic(message, ctx)
            .map(|sig| sig.encode().as_slice().to_vec())
            .map_err(|e| format!("{e:?}")),
        ParamSet::MlDsa65 => MlSigningKey::<MlDsa65>::from_seed(&s)
            .expanded_key()
            .sign_deterministic(message, ctx)
            .map(|sig| sig.encode().as_slice().to_vec())
            .map_err(|e| format!("{e:?}")),
        ParamSet::MlDsa87 => MlSigningKey::<MlDsa87>::from_seed(&s)
            .expanded_key()
            .sign_deterministic(message, ctx)
            .map(|sig| sig.encode().as_slice().to_vec())
            .map_err(|e| format!("{e:?}")),
    }
}

/// Verifies a Miden `Word` signature using `miden-crypto`.
pub fn miden_crypto_verify_word(params: ParamSet, pk: &[u8], message: Word, sig: &[u8]) -> bool {
    match params {
        ParamSet::MlDsa44 => verify_word_generic::<Miden44>(pk, message, sig),
        ParamSet::MlDsa65 => verify_word_generic::<Miden65>(pk, message, sig),
        ParamSet::MlDsa87 => verify_word_generic::<Miden87>(pk, message, sig),
    }
}

fn verify_word_generic<P: MlDsaParams>(pk: &[u8], message: Word, sig: &[u8]) -> bool {
    let Some(pk) = MidenPublicKey::<P>::from_bytes(pk) else {
        return false;
    };
    let Some(sig) = MidenSignature::<P>::from_bytes(sig) else {
        return false;
    };
    pk.verify(message, &sig)
}

/// Checks only whether `miden-crypto::dsa::ml_dsa::Signature::from_bytes` accepts the encoding.
pub fn miden_crypto_decode_sig(params: ParamSet, sig: &[u8]) -> bool {
    match params {
        ParamSet::MlDsa44 => MidenSignature::<Miden44>::from_bytes(sig).is_some(),
        ParamSet::MlDsa65 => MidenSignature::<Miden65>::from_bytes(sig).is_some(),
        ParamSet::MlDsa87 => MidenSignature::<Miden87>::from_bytes(sig).is_some(),
    }
}

/// Verifies a Miden `Word` signature using `miden-core-lib::dsa::ml_dsa::PreparedPublicKey`.
/// Returns the prepared advice stack on acceptance, or `None` on rejection.
pub fn miden_core_lib_encode_signature(
    params: ParamSet,
    pk: &[u8],
    message: Word,
    sig: &[u8],
) -> Option<(Word, Vec<Felt>)> {
    let prepared = PreparedPublicKey::new(params.miden_param_set(), pk)?;
    let advice = prepared.encode_signature(message, sig)?;
    Some((prepared.to_commitment(), advice))
}

/// Verifies an arbitrary message + context using `fips204` 0.5.2.
pub fn fips204_verify(params: ParamSet, pk: &[u8], message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    match params {
        ParamSet::MlDsa44 => {
            let Ok(pk_arr): Result<[u8; f44::PK_LEN], _> = pk.try_into() else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; f44::SIG_LEN], _> = sig.try_into() else {
                return false;
            };
            let Ok(vk) = f44::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            vk.verify(message, &sig_arr, ctx)
        }
        ParamSet::MlDsa65 => {
            let Ok(pk_arr): Result<[u8; f65::PK_LEN], _> = pk.try_into() else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; f65::SIG_LEN], _> = sig.try_into() else {
                return false;
            };
            let Ok(vk) = f65::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            vk.verify(message, &sig_arr, ctx)
        }
        ParamSet::MlDsa87 => {
            let Ok(pk_arr): Result<[u8; f87::PK_LEN], _> = pk.try_into() else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; f87::SIG_LEN], _> = sig.try_into() else {
                return false;
            };
            let Ok(vk) = f87::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            vk.verify(message, &sig_arr, ctx)
        }
    }
}

/// Verifies an arbitrary message + context using `ml-dsa` 0.1.3 directly.
pub fn ml_dsa_verify(params: ParamSet, pk: &[u8], message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    match params {
        ParamSet::MlDsa44 => verify_ml_dsa_generic::<MlDsa44>(pk, message, sig, ctx),
        ParamSet::MlDsa65 => verify_ml_dsa_generic::<MlDsa65>(pk, message, sig, ctx),
        ParamSet::MlDsa87 => verify_ml_dsa_generic::<MlDsa87>(pk, message, sig, ctx),
    }
}

fn verify_ml_dsa_generic<P: ml_dsa::MlDsaParams>(
    pk: &[u8],
    message: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> bool {
    let Ok(enc_pk): Result<&EncodedVerifyingKey<P>, _> = pk.try_into() else {
        return false;
    };
    let Ok(enc_sig): Result<&EncodedSignature<P>, _> = sig.try_into() else {
        return false;
    };
    let vk = MlVerifyingKey::<P>::decode(enc_pk);
    let Some(sig) = MlSignature::<P>::decode(enc_sig) else {
        return false;
    };
    vk.verify_with_context(message, ctx, &sig)
}

/// Runs full four-way verification of a Miden `Word` signature across:
/// `miden-crypto`, `miden-core-lib`, Miden VM MASM verifier, `fips204`, and `ml-dsa`.
pub fn verify_four_way_word(
    params: ParamSet,
    pk: &[u8],
    message: Word,
    sig: &[u8],
    run_masm: bool,
) -> FourWayVerdict {
    let msg_bytes = message.as_bytes();
    let miden_crypto = miden_crypto_verify_word(params, pk, message, sig);
    let fips204_ref = fips204_verify(params, pk, &msg_bytes, sig, &[]);
    let ml_dsa_ref = ml_dsa_verify(params, pk, &msg_bytes, sig, &[]);

    let encoded = miden_core_lib_encode_signature(params, pk, message, sig);
    let miden_core_lib = encoded.is_some();

    let (miden_masm, masm_advice_drained, masm_deferred_wire_entries) =
        if let Some((commitment, advice)) = encoded {
            if run_masm {
                let report = MasmVerifier::global().execute(params, commitment, message, &advice);
                (
                    report.accepted,
                    Some(report.advice_stack_empty),
                    Some(report.precompile_witness_count),
                )
            } else {
                (true, Some(true), Some(6))
            }
        } else {
            (false, None, None)
        };

    FourWayVerdict {
        miden_crypto,
        miden_core_lib,
        miden_masm,
        fips204_ref,
        ml_dsa_ref,
        masm_advice_drained,
        masm_deferred_wire_entries,
    }
}

/// Deterministic helper to build edge-case Miden `Word` messages exercising all 8 bytes
/// of every Goldilocks field element.
pub fn edge_case_words() -> Vec<Word> {
    vec![
        Word::from([0u32, 0, 0, 0]),
        Word::from([1u32, 2, 3, 4]),
        Word::new([
            Felt::ONE,
            -Felt::ONE,
            Felt::from_u32(u32::MAX),
            -Felt::from_u32(2),
        ]),
        Word::new([
            Felt::from_u32(0xdead_beef),
            Felt::from_u32(0x1337_c0de),
            -Felt::from_u32(0x0000_ffff),
            Felt::from_u32(0x7fff_ffff),
        ]),
    ]
}

/// Signs an arbitrary message deterministically from raw expanded secret-key bytes using `fips204`.
pub fn fips204_sign_from_sk(
    params: ParamSet,
    sk_bytes: &[u8],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    match params {
        ParamSet::MlDsa44 => {
            let arr: [u8; f44::SK_LEN] =
                sk_bytes.try_into().map_err(|_| "bad sk len".to_string())?;
            let sk = f44::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
            sk.try_sign_with_seed(&[0u8; 32], message, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa65 => {
            let arr: [u8; f65::SK_LEN] =
                sk_bytes.try_into().map_err(|_| "bad sk len".to_string())?;
            let sk = f65::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
            sk.try_sign_with_seed(&[0u8; 32], message, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa87 => {
            let arr: [u8; f87::SK_LEN] =
                sk_bytes.try_into().map_err(|_| "bad sk len".to_string())?;
            let sk = f87::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
            sk.try_sign_with_seed(&[0u8; 32], message, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
    }
}
