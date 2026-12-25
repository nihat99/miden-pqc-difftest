//! X25519 small-order and RFC 7748 conformance probe against miden-crypto.

use miden_pqc_difftest::x25519::run_x25519_probe;

#[test]
fn x25519_ephemeral_small_order_rejected_and_roundtrip_passes() {
    let report = run_x25519_probe();
    assert!(
        report.valid_roundtrip_ok,
        "valid X25519 key agreement must match"
    );
    assert_eq!(
        report.ephemeral_small_order_rejected, report.ephemeral_small_order_tested,
        "EphemeralPublicKey::read_from_bytes must reject all Curve25519 small-order points"
    );
}
