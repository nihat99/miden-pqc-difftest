# miden-pqc-difftest

Differential, check-isolating FIPS 204, Miden VM MASM soundness, and X25519 conformance test harness targeting **[`0xMiden/miden-vm`](https://github.com/0xMiden/miden-vm)** (pinned at `d5e81757e76722ad6eeda3bc6c98aad2718dff6f`).

## Why This Exists

Miden's ML-DSA (FIPS 204) integration spans **three distinct layers** across all three parameter sets (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`):

1. **`miden-crypto`** (`crates/crypto/src/dsa/ml_dsa.rs`): wraps RustCrypto's `ml-dsa` `0.1.3` for 32-byte Miden `Word` signing and verification.
2. **`miden-core-lib`** (`crates/lib/core/src/dsa/ml_dsa.rs`): a **custom, from-scratch Rust FIPS 204 implementation** (`PreparedPublicKey`, `Signature::decode`, `inverse_ntt`, `rej_ntt_poly`, `sample_in_ball`, `decompose`, `use_hint`, and `encode_signature`) that verifies signatures and prepares prover advice for the VM.
3. **Miden VM MASM Verifiers** (`::miden::core::crypto::dsa::ml_dsa_{44,65,87}::verify`): assembly programs executed on `miden-processor` that verify the algebraic row identities, response bounds, Fiat-Shamir folding point, hint ordering, and defer exactly 3 SHAKE256 precompile claims.

This harness cross-checks all three Miden layers against two independent Rust FIPS 204 implementations (**`fips204` `0.5.2`** and **`ml-dsa` `0.1.3`**), independent **NIST ACVP-Server** vectors, **C2SP/Wycheproof** check-isolating vectors, direct **MASM advice-stack tampering**, and a deterministic **X25519** small-order probe.

## What Is Tested

| Suite | Coverage |
|---|---|
| **4-Way Differential Cross-Signing** | Generates keys from deterministic seeds across `ML-DSA-44/65/87`, cross-signs edge-case Miden `Word`s with `miden-crypto`, `fips204` `0.5.2`, and `ml-dsa` `0.1.3`, and verifies every signature across `miden-crypto`, `miden-core-lib::PreparedPublicKey`, **live Miden VM MASM execution** (`miden-processor`), `fips204`, and `ml-dsa`. Asserts advice stack drainage and 6 canonical deferred DAG wire entries (3 SHAKE256 claims + 3 join nodes). |
| **MASM Advice-Stack Soundness (Prover-Fraud)** | Bypasses `PreparedPublicKey::encode_signature` and feeds tampered advice stacks directly into `ml_dsa_{44,65,87}::verify` on `miden-processor`: tampered `tr`, tampered `c_tilde`, tampered Fiat-Shamir row-check `point`, tampered `z`, paired `z` + complement tampering, tampered prepared-key row, tampered row witness `x`, `hint_count = omega + 1`, negative hint gap (`-1 mod p`), wrong commitment, and wrong message `Word`. |
| **In-Place Check-Isolating Hint Suite** | Mutates valid Miden `Word` signatures **in place** (swapping adjacent hint indices, duplicating an existing hint index, setting non-zero unused hint padding, backward row boundary, and `omega + 1` overflow) so that `w'_1` and `c_tilde` remain unchanged if a verifier omits `HintBitUnpack` strict-ordering checks (FIPS 204 Algorithm 21). |
| **Independent NIST ACVP-Server Vectors** | 36 verbatim vectors (`vectors/nist_acvp_vectors.json`) from [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server) (`3adf0837732e`): 9 `ML-DSA-keyGen-FIPS204` checked directly against `miden-crypto::SigningKey::from_seed`, `PreparedPublicKey::new`, `ml-dsa`, and `fips204`; 9 `sigGen` and 18 `sigVer` checked against `fips204`, `ml-dsa`, and `miden-crypto::Signature::from_bytes`. |
| **C2SP/Wycheproof Isolating Suite** | 43 verbatim vectors (`vectors/wycheproof_isolating_vectors.json`) from [`C2SP/wycheproof`](https://github.com/C2SP/wycheproof) (`cb2308fa39a7`, Apache-2.0): exact `+/-(gamma1 - beta)` `InfinityNormViolation` vectors (where `c_tilde` still matches if the infinity-norm check is omitted), `InvalidHintsEncoding`, and ML-DSA-87 `MissingReduction` NTT edge cases. |
| **Miden X25519 Small-Order Probe** | Tests `miden_crypto::ecdh::x25519::EphemeralPublicKey::read_from_bytes` against 7 canonical Curve25519 small-order Montgomery points and probes `EphemeralSecretKey::diffie_hellman` against small-order static `Ed25519PublicKey`s. |

## Check-Isolating vs. Structural Tests

Following best practices for cryptographic differential testing, this harness separates:

- **Check-isolating tests**: transformations or upstream vectors where *only* the targeted FIPS 204 check fails while the recomputed challenge `c_tilde` would still match if that check were omitted (e.g., in-place hint-index swaps/duplicates and C2SP/Wycheproof `InfinityNormViolation` boundary vectors).
- **Structural mutations**: length truncation/extension, bit-flips in `c_tilde` or `z`, and message mismatches.
- **MASM prover-fraud mutations**: direct witness tampering against the compiled MASM circuit on `miden-processor`.

## Findings & Documented Nuances (`0xMiden/miden-vm @ d5e81757`)

1. **ML-DSA Conformance & MASM Soundness (0 discrepancies across 304 checks):**
   - All three Miden layers (`miden-crypto`, `miden-core-lib::PreparedPublicKey`, and live MASM execution of `ml_dsa_44/65/87::verify`) agree 100% with `fips204` `0.5.2`, `ml-dsa` `0.1.3`, NIST ACVP, and C2SP/Wycheproof.
   - All 33 direct MASM advice-stack tampering cases (11 per parameter set) are cleanly rejected by the VM.
2. **Bounded `SampleInBall` Stream (Documented Design Bound):**
   - Miden's `PreparedPublicKey::encode_signature` and MASM verifiers bound `SampleInBall` (FIPS 204 Algorithm 29) to **2 SHAKE256 rate blocks (272 bytes)** (`CHALLENGE_BYTES = 2 * 136`), returning `None` if a challenge seed `c_tilde` ever requires more than 272 bytes. For uniform `c_tilde` this occurs with negligible probability, but it is a deliberate bounded-stream deviation from unbounded FIPS 204 Algorithm 29 worth noting for formal-verification audits.
3. **X25519 Small-Order Static Key Behavior (Reproduces [`0xMiden/miden-vm#4372`](https://github.com/0xMiden/miden-vm/issues/4372)):**
   - `EphemeralPublicKey::read_from_bytes` correctly rejects all 7 tested small-order Montgomery points.
   - However, at `d5e81757`, `eddsa_25519_sha512::PublicKey::read_from_bytes` accepts small-order Edwards25519 points (`(0, 1)` identity and `(0, -1)` order-2), and `EphemeralSecretKey::diffie_hellman` returns an **all-zero 32-byte shared secret** without an RFC 7748 Section 6.1 contributor check.

## Reproducibility & Quickstart

`Cargo.lock` and `rust-toolchain.toml` (`1.100.0`) are committed for bit-exact reproducibility.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run --release
```

### Verified Release CLI Output (`d5e81757`)

```text
=== miden-pqc-difftest (0xMiden/miden-vm @ d5e81757) ===
[1/4] 4-Way Differential & MASM Soundness: 225 checks (keygen=12, cross_sign=36, masm_accept=36, isolating_hints=60, structural_reject=84, masm_soundness_reject=33, discrepancies=0)
[2/4] NIST ACVP FIPS 204 (3adf0837732e): 36 checks (keyGen=9, sigGen=9, sigVer=18, prepared_pk=9, discrepancies=0)
[3/4] C2SP/Wycheproof Isolating (cb2308fa39a7): 43 checks (discrepancies=0)
[4/4] Miden X25519 Probe: ephemeral_small_order_rejected=7/7, valid_roundtrip=true, static_small_order_all_zero_secrets=2
      - Edwards identity (0, 1): Ed25519PublicKey::read_from_bytes=Ok, diffie_hellman all_zero=true
      - Edwards order-2 (0, -1): Ed25519PublicKey::read_from_bytes=Ok, diffie_hellman all_zero=true
=== TOTAL: 312 ML-DSA & X25519 checks, 0 unexpected ML-DSA discrepancies ===
```

## License

MIT (see `LICENSE`). Committed upstream vectors retain their original provenance and licenses:
- `vectors/nist_acvp_vectors.json`: [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server) (`3adf0837732e`, public domain / NIST).
- `vectors/wycheproof_isolating_vectors.json`: [`C2SP/wycheproof`](https://github.com/C2SP/wycheproof) (`cb2308fa39a7`, Apache-2.0).
