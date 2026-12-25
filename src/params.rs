//! FIPS 204 (ML-DSA) Table 1 parameter sets mapped to Miden's Rust and MASM verifiers.

use miden_core_lib::dsa::ml_dsa::ParameterSet as MidenParamSet;

/// Supported FIPS 204 ML-DSA parameter sets (all three are implemented in Miden).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParamSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl ParamSet {
    /// All three FIPS 204 parameter sets in ascending security order.
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// Canonical NIST FIPS 204 name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Corresponding `miden_core_lib::dsa::ml_dsa::ParameterSet`.
    pub const fn miden_param_set(self) -> MidenParamSet {
        match self {
            Self::MlDsa44 => MidenParamSet::MlDsa44,
            Self::MlDsa65 => MidenParamSet::MlDsa65,
            Self::MlDsa87 => MidenParamSet::MlDsa87,
        }
    }

    /// Miden core library MASM module name under `::miden::core::crypto::dsa::`.
    pub const fn masm_module(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml_dsa_44",
            Self::MlDsa65 => "ml_dsa_65",
            Self::MlDsa87 => "ml_dsa_87",
        }
    }

    /// Parse from NIST / Wycheproof parameter-set string.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Matrix rows `k`.
    pub const fn k(self) -> usize {
        match self {
            Self::MlDsa44 => 4,
            Self::MlDsa65 => 6,
            Self::MlDsa87 => 8,
        }
    }

    /// Matrix columns `l`.
    pub const fn l(self) -> usize {
        match self {
            Self::MlDsa44 => 4,
            Self::MlDsa65 => 5,
            Self::MlDsa87 => 7,
        }
    }

    /// Secret key coefficient bound `eta`.
    pub const fn eta(self) -> usize {
        match self {
            Self::MlDsa44 | Self::MlDsa87 => 2,
            Self::MlDsa65 => 4,
        }
    }

    /// Challenge polynomial Hamming weight `tau`.
    pub const fn tau(self) -> usize {
        match self {
            Self::MlDsa44 => 39,
            Self::MlDsa65 => 49,
            Self::MlDsa87 => 60,
        }
    }

    /// `beta = tau * eta`.
    pub const fn beta(self) -> u32 {
        (self.tau() * self.eta()) as u32
    }

    /// Masking range `gamma1`.
    pub const fn gamma1(self) -> u32 {
        match self {
            Self::MlDsa44 => 1 << 17,
            Self::MlDsa65 | Self::MlDsa87 => 1 << 19,
        }
    }

    /// Maximum total hint weight `omega`.
    pub const fn omega(self) -> usize {
        match self {
            Self::MlDsa44 => 80,
            Self::MlDsa65 => 55,
            Self::MlDsa87 => 75,
        }
    }

    /// Challenge hash `c_tilde` length in bytes (`lambda / 4`).
    pub const fn c_tilde_len(self) -> usize {
        match self {
            Self::MlDsa44 => 32,
            Self::MlDsa65 => 48,
            Self::MlDsa87 => 64,
        }
    }

    /// Bit-width of each packed `z` coefficient (`1 + bitlen(gamma1 - 1)`).
    pub const fn z_bits(self) -> usize {
        match self {
            Self::MlDsa44 => 18,
            Self::MlDsa65 | Self::MlDsa87 => 20,
        }
    }

    /// Byte length of the packed `z` vector (`l * 32 * z_bits`).
    pub const fn z_len(self) -> usize {
        self.l() * 32 * self.z_bits()
    }

    /// Byte offset where the hint encoding begins inside a signature.
    pub const fn hint_offset(self) -> usize {
        self.c_tilde_len() + self.z_len()
    }

    /// Encoded public key length in bytes (`32 + 320 * k`).
    pub const fn pk_len(self) -> usize {
        32 + 320 * self.k()
    }

    /// Encoded signature length in bytes (`c_tilde_len + z_len + omega + k`).
    pub const fn sig_len(self) -> usize {
        self.c_tilde_len() + self.z_len() + self.omega() + self.k()
    }
}
