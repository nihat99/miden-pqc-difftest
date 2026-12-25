//! X25519 small-order and RFC 7748 conformance probe for `miden-crypto`.
//!
//! Checks two surfaces in `miden_crypto::ecdh::x25519` at pinned rev `d5e81757`:
//! 1. `EphemeralPublicKey::read_from_bytes` MUST reject all Curve25519 small-order Montgomery
//!    points (identity, order-2, order-4, order-8).
//! 2. `EphemeralSecretKey::diffie_hellman` / `X25519::exchange_ephemeral_static` against
//!    small-order Ed25519 static `PublicKey`s: documents whether `miden-crypto` returns an
//!    all-zero shared secret without an RFC 7748 Section 6.1 check (tracking
//!    `0xMiden/miden-vm#4372`).

use miden_crypto::{
    dsa::eddsa_25519_sha512::PublicKey as Ed25519PublicKey,
    ecdh::x25519::{EphemeralPublicKey, EphemeralSecretKey},
    utils::Deserializable,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

/// Canonical RFC 7748 / Curve25519 low-order Montgomery u-coordinates (all must be rejected
/// by `EphemeralPublicKey::read_from_bytes`).
pub const SMALL_ORDER_MONTGOMERY_POINTS: &[(&str, [u8; 32])] = &[
    ("zero (identity)", [0u8; 32]),
    ("one (order 4)", {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    }),
    (
        "order-8 point A (325606250916557431795983626356110631294008115727848805560023387167927233504)",
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
    ),
    (
        "order-8 point B (39382357235489614581723060781553021112529911719440698176882885853963445705823)",
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ),
    (
        "p - 1 (order 2)",
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ),
    (
        "p (0 mod p)",
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ),
    (
        "p + 1 (1 mod p)",
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ),
];

/// Small-order compressed Edwards25519 points (identity and order-2).
pub const SMALL_ORDER_EDWARDS_POINTS: &[(&str, [u8; 32])] = &[
    ("Edwards identity (0, 1)", {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    }),
    (
        "Edwards order-2 (0, -1)",
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ),
];

/// Summary of the X25519 small-order conformance probe.
#[derive(Debug, Clone)]
pub struct X25519ProbeReport {
    pub ephemeral_small_order_tested: usize,
    pub ephemeral_small_order_rejected: usize,
    pub valid_roundtrip_ok: bool,
    pub static_small_order_zero_secret_count: usize,
    pub static_small_order_details: Vec<String>,
}

/// Runs the deterministic X25519 small-order and roundtrip probe against `miden-crypto`.
pub fn run_x25519_probe() -> X25519ProbeReport {
    let mut ephemeral_rejected = 0usize;
    for &(_label, bytes) in SMALL_ORDER_MONTGOMERY_POINTS {
        if EphemeralPublicKey::read_from_bytes(&bytes).is_err() {
            ephemeral_rejected += 1;
        }
    }

    // Valid key-agreement roundtrip check.
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let static_sk = miden_crypto::dsa::eddsa_25519_sha512::KeyExchangeKey::with_rng(&mut rng);
    let static_pk = static_sk.public_key();
    let eph_sk = EphemeralSecretKey::with_rng(&mut rng);
    let eph_pk = eph_sk.public_key();
    let ss_sender = eph_sk.diffie_hellman(&static_pk);
    let ss_receiver = static_sk.get_shared_secret(eph_pk);
    let valid_roundtrip_ok =
        ss_sender.as_ref() == ss_receiver.as_ref() && ss_sender.as_ref().iter().any(|&b| b != 0);

    // Probe small-order static Ed25519 public keys against EphemeralSecretKey::diffie_hellman
    // (tracks upstream issue 0xMiden/miden-vm#4372).
    let mut zero_secret_count = 0usize;
    let mut details = Vec::new();
    for &(label, bytes) in SMALL_ORDER_EDWARDS_POINTS {
        match Ed25519PublicKey::read_from_bytes(&bytes) {
            Ok(pk) => {
                let eph_sk = EphemeralSecretKey::with_rng(&mut rng);
                let ss = eph_sk.diffie_hellman(&pk);
                let is_all_zero = ss.as_ref().iter().all(|&b| b == 0);
                if is_all_zero {
                    zero_secret_count += 1;
                }
                details.push(format!(
                    "{label}: Ed25519PublicKey::read_from_bytes=Ok, diffie_hellman all_zero={is_all_zero}"
                ));
            }
            Err(_) => {
                details.push(format!(
                    "{label}: Ed25519PublicKey::read_from_bytes=Err (rejected at deserialization)"
                ));
            }
        }
    }

    X25519ProbeReport {
        ephemeral_small_order_tested: SMALL_ORDER_MONTGOMERY_POINTS.len(),
        ephemeral_small_order_rejected: ephemeral_rejected,
        valid_roundtrip_ok,
        static_small_order_zero_secret_count: zero_secret_count,
        static_small_order_details: details,
    }
}
