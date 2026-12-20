//! ECDSA P-256 / SHA-256 known-answer tests from Wycheproof
//! (`ecdsa_secp256r1_sha256_p1363_test.json`, see `common/wycheproof.rs`).
//!
//! Each vector runs through the big-endian prehash function and through an
//! ESP ECDSA block assembled from the same values (X, Y, r, s reversed to
//! little-endian as in ESP-IDF `esp32c6/rom/secure_boot.h`).

#![cfg(feature = "ecdsa")]

mod common;

use common::wycheproof::{Case, P256_CASES, P256_X_BE, P256_Y_BE};
use common::{hex, hex_array, reseal};
use embedded_sec_secure_boot_verify::assemble::{assemble_ecdsa_p256_block, EcdsaP256BlockParts};
use embedded_sec_secure_boot_verify::ecdsa_p256::verify_p256_sha256_prehash;
use embedded_sec_secure_boot_verify::{
    image_digest, key_digest, verify_image, verify_prehashed, Error, Scheme, VerifyOptions,
    BLOCK_LEN,
};

fn split_sig(c: &Case) -> ([u8; 32], [u8; 32]) {
    let sig: [u8; 64] = hex_array(c.sig);
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    s.copy_from_slice(&sig[32..]);
    (r, s)
}

fn block_for(c: &Case, stored_digest: &[u8; 32]) -> [u8; BLOCK_LEN] {
    let x: [u8; 32] = hex_array(P256_X_BE);
    let y: [u8; 32] = hex_array(P256_Y_BE);
    let (r, s) = split_sig(c);
    assemble_ecdsa_p256_block(&EcdsaP256BlockParts {
        image_digest: stored_digest,
        x_be: &x,
        y_be: &y,
        r_be: &r,
        s_be: &s,
    })
}

fn raw_options() -> VerifyOptions {
    let mut o = VerifyOptions::default();
    o.require_sector_aligned_image = false;
    o
}

#[test]
fn selection_has_valid_and_invalid_cases() {
    assert_eq!(P256_CASES.iter().filter(|c| c.valid).count(), 3); // tcId 1, 61, 62
    assert_eq!(P256_CASES.iter().filter(|c| !c.valid).count(), 3); // tcId 4, 12, 19
}

#[test]
fn big_endian_prehash_path() {
    let x: [u8; 32] = hex_array(P256_X_BE);
    let y: [u8; 32] = hex_array(P256_Y_BE);
    for c in P256_CASES {
        let digest = image_digest(&hex(c.msg));
        let (r, s) = split_sig(c);
        let res = verify_p256_sha256_prehash(&x, &y, &digest, &r, &s);
        if c.valid {
            assert_eq!(res, Ok(()), "tcId {} ({})", c.tc_id, c.comment);
        } else {
            assert_eq!(res, Err(Error::SignatureInvalid), "tcId {} ({})", c.tc_id, c.comment);
        }
    }
}

#[test]
fn esp_block_path_matches_big_endian_path() {
    for c in P256_CASES {
        let msg = hex(c.msg);
        let digest = image_digest(&msg);
        let block = block_for(c, &digest);
        let res = verify_prehashed(&digest, &block, &raw_options());
        if c.valid {
            let v = res.unwrap_or_else(|e| panic!("tcId {} ({}): {e}", c.tc_id, c.comment));
            assert_eq!(v.scheme, Scheme::EcdsaP256);
            assert_eq!(v.image_digest, digest);
            assert!(verify_image(&msg, &block, &raw_options()).is_ok());
        } else {
            assert_eq!(res, Err(Error::SignatureInvalid), "tcId {} ({})", c.tc_id, c.comment);
        }
    }
}

#[test]
fn key_digest_covers_curve_id_and_point() {
    let c = &P256_CASES[0];
    let block = block_for(c, &image_digest(&hex(c.msg)));
    // SHA-256 over sizeof(ecdsa.key) = 65 bytes at offset 36 (packed ROM struct).
    assert_eq!(key_digest(&block), Ok(image_digest(&block[36..101])));
}

#[test]
fn unsupported_curve_and_byte_order() {
    let c = &P256_CASES[0];
    let digest = image_digest(&hex(c.msg));

    let mut block = block_for(c, &digest);
    block[36] = 1; // P-192
    reseal(&mut block);
    assert_eq!(
        verify_prehashed(&digest, &block, &raw_options()),
        Err(Error::UnsupportedCurve(1))
    );
    // The key digest is still defined for a P-192 block.
    assert!(key_digest(&block).is_ok());

    // X stored big-endian (not reversed): the point (or signature) no longer checks out.
    let x: [u8; 32] = hex_array(P256_X_BE);
    let mut block = block_for(c, &digest);
    block[37..69].copy_from_slice(&x);
    reseal(&mut block);
    assert!(verify_prehashed(&digest, &block, &raw_options()).is_err());
}

#[test]
fn digest_mismatch_before_ecdsa() {
    let c = &P256_CASES[0];
    let block = block_for(c, &[0u8; 32]);
    assert_eq!(
        verify_prehashed(&[1u8; 32], &block, &raw_options()),
        Err(Error::ImageDigestMismatch)
    );
}
