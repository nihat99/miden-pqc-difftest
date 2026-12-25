//! Check-isolating FIPS 204 hint mutations, structural signature mutations, and
//! Miden MASM advice-stack soundness (prover-fraud) mutations.
//!
//! We explicitly distinguish:
//! - **Check-isolating FIPS 204 mutations**: in-place transformations of a valid signature that
//!   preserve `w'_1` and `c_tilde` identically so ONLY the targeted `HintBitUnpack` invariant
//!   fails (non-increasing index, duplicate index, non-zero trailing padding, backward row
//!   limit, or `omega + 1` overflow).
//! - **Structural mutations**: length truncation/extension, bit-flips in `c_tilde`/`z`/`pk`, and
//!   message mismatches.
//! - **MASM advice-stack soundness mutations**: direct tampering of the advice stack fed into
//!   `::miden::core::crypto::dsa::ml_dsa_{44,65,87}::verify` (bypassing
//!   `PreparedPublicKey::encode_signature`), verifying that the MASM verifier itself rejects
//!   forged prover witnesses.

use miden_core::Felt;

use crate::params::ParamSet;

/// A named signature mutation with its isolation classification.
#[derive(Debug, Clone)]
pub struct SigMutation {
    pub name: &'static str,
    pub isolating: bool,
    pub sig: Vec<u8>,
}

/// Builds check-isolating in-place hint mutations from a valid signature.
///
/// Swapping two adjacent hint indices inside a row with >= 2 hints, or duplicating an index,
/// preserves the decoded hint bitvector (and therefore `w'_1` and `c_tilde`) if a buggy
/// verifier omitted the strict-order check in `HintBitUnpack` (FIPS 204 Algorithm 21).
pub fn isolating_hint_mutations(params: ParamSet, valid_sig: &[u8]) -> Vec<SigMutation> {
    assert_eq!(valid_sig.len(), params.sig_len());
    let h_off = params.hint_offset();
    let omega = params.omega();
    let k = params.k();
    let mut out = Vec::new();

    // Parse row boundaries y[omega..omega+k].
    let y = &valid_sig[h_off..h_off + omega + k];
    let mut prev_end = 0usize;
    let mut swapped = None;
    let mut duplicated = None;
    for row in 0..k {
        let end = y[omega + row] as usize;
        if end >= prev_end + 2 {
            if swapped.is_none() {
                let mut m = valid_sig.to_vec();
                m.swap(h_off + prev_end, h_off + prev_end + 1);
                swapped = Some(m);
            }
            if duplicated.is_none() {
                let mut m = valid_sig.to_vec();
                m[h_off + prev_end + 1] = m[h_off + prev_end];
                duplicated = Some(m);
            }
        }
        prev_end = end;
    }

    if let Some(sig) = swapped {
        out.push(SigMutation {
            name: "HintDescendingIndexInPoly (in-place swap)",
            isolating: true,
            sig,
        });
    }
    if let Some(sig) = duplicated {
        out.push(SigMutation {
            name: "HintDuplicateIndexInPoly (in-place duplicate)",
            isolating: true,
            sig,
        });
    }

    let total_hints = y[omega + k - 1] as usize;
    if total_hints < omega {
        // Non-zero byte in unused hint padding slice y[total_hints..omega].
        let mut m = valid_sig.to_vec();
        m[h_off + total_hints] = 1;
        out.push(SigMutation {
            name: "HintNonZeroPadding",
            isolating: true,
            sig: m,
        });
    }

    // Backward row boundary: set last row end < previous row end (if prev > 0).
    for row in 1..k {
        let prev = y[omega + row - 1];
        let curr = y[omega + row];
        if prev > 0 && curr >= prev {
            let mut m = valid_sig.to_vec();
            m[h_off + omega + row] = prev - 1;
            out.push(SigMutation {
                name: "HintRowLimitBackward",
                isolating: true,
                sig: m,
            });
            break;
        }
    }

    // Row limit exceeds omega (omega + 1).
    {
        let mut m = valid_sig.to_vec();
        m[h_off + omega + k - 1] = (omega as u8).saturating_add(1);
        out.push(SigMutation {
            name: "HintRowLimitExceedsOmega",
            isolating: true,
            sig: m,
        });
    }

    out
}

/// Builds non-isolating structural signature mutations (truncation, extension, bit-flips).
pub fn structural_sig_mutations(params: ParamSet, valid_sig: &[u8]) -> Vec<SigMutation> {
    let mut out = Vec::new();

    // Truncated by 1 byte.
    out.push(SigMutation {
        name: "TruncatedSigMinus1",
        isolating: false,
        sig: valid_sig[..valid_sig.len() - 1].to_vec(),
    });

    // Extended by 1 byte.
    let mut extended = valid_sig.to_vec();
    extended.push(0x00);
    out.push(SigMutation {
        name: "ExtendedSigPlus1",
        isolating: false,
        sig: extended,
    });

    // Flip 1 bit in c_tilde.
    let mut flip_c = valid_sig.to_vec();
    flip_c[0] ^= 0x01;
    out.push(SigMutation {
        name: "BitFlipCTilde",
        isolating: false,
        sig: flip_c,
    });

    // Flip 1 bit in z.
    let mut flip_z = valid_sig.to_vec();
    flip_z[params.c_tilde_len()] ^= 0x01;
    out.push(SigMutation {
        name: "BitFlipResponseZ",
        isolating: false,
        sig: flip_z,
    });

    out
}

/// A named adversarial mutation applied directly to a valid MASM advice stack.
#[derive(Debug, Clone)]
pub struct AdviceMutation {
    pub name: &'static str,
    pub advice: Vec<Felt>,
}

/// Builds adversarial MASM advice-stack mutations targeting every section of the witness
/// layout produced by `PreparedPublicKey::encode_signature`:
/// - `tr` limbs (`[0..16]`)
/// - `c_tilde` challenge limbs (`[16..16 + challenge_len/4]`)
/// - Fiat-Shamir row-check `point` (`[16 + challenge_len/4..+4]`)
/// - response `z` and its complement (`[header_len..header_len + 2*l*256]`)
/// - interleaved prepared-key / row-product witness polynomials
/// - trailing hint count and reverse hint gap encoding.
pub fn masm_advice_mutations(params: ParamSet, valid_advice: &[Felt]) -> Vec<AdviceMutation> {
    let challenge_limbs = params.c_tilde_len() / 4;
    let tr_limbs = 16; // 64 bytes / 4
    let point_offset = tr_limbs + challenge_limbs;
    let header_len = point_offset + 4;
    let response_len = 2 * params.l() * 256;
    let rows_offset = header_len + response_len;
    let row_block_len = (params.l() + 1 + 4) * 256;
    let hints_count_offset = rows_offset + params.k() * row_block_len;

    let mut out = Vec::new();

    // 1. Tamper tr (public key hash).
    {
        let mut a = valid_advice.to_vec();
        a[0] += Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperTr",
            advice: a,
        });
    }

    // 2. Tamper c_tilde (challenge seed).
    {
        let mut a = valid_advice.to_vec();
        a[tr_limbs] += Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperChallenge",
            advice: a,
        });
    }

    // 3. Tamper Fiat-Shamir row-check point alpha_0.
    {
        let mut a = valid_advice.to_vec();
        a[point_offset] += Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperRowCheckPoint",
            advice: a,
        });
    }

    // 4. Tamper z response polynomial (violates z + comp == 2*bound & transcript).
    {
        let mut a = valid_advice.to_vec();
        a[header_len] += Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperResponseZ",
            advice: a,
        });
    }

    // 5. Tamper z AND complement oppositely (preserves z + comp == 2*bound, must still fail
    //    transcript / row identity check).
    {
        let mut a = valid_advice.to_vec();
        a[header_len] += Felt::ONE;
        a[header_len + 256] -= Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperZAndComplementPaired",
            advice: a,
        });
    }

    // 6. Tamper prepared public-key polynomial element in row 0.
    {
        let mut a = valid_advice.to_vec();
        a[rows_offset] += Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperPreparedKeyRow0",
            advice: a,
        });
    }

    // 7. Tamper witness x polynomial in row 0.
    {
        let mut a = valid_advice.to_vec();
        let x_offset = rows_offset + (params.l() + 1) * 256;
        a[x_offset] += Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperWitnessXRow0",
            advice: a,
        });
    }

    // 8. Tamper hint count to omega + 1.
    if hints_count_offset < valid_advice.len() {
        let mut a = valid_advice.to_vec();
        a[hints_count_offset] = Felt::from_u32((params.omega() + 1) as u32);
        out.push(AdviceMutation {
            name: "AdviceTamperHintCountExceedsOmega",
            advice: a,
        });
    }

    // 9. Tamper first hint gap to a negative field element (-1 = p - 1), simulating
    //    non-increasing hint positions.
    if hints_count_offset + 1 < valid_advice.len() {
        let mut a = valid_advice.to_vec();
        a[hints_count_offset + 1] = -Felt::ONE;
        out.push(AdviceMutation {
            name: "AdviceTamperNegativeHintGap",
            advice: a,
        });
    }

    out
}
