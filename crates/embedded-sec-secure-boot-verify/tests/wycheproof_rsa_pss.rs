//! RSA-3072 PSS known-answer tests from Wycheproof
//! (`rsa_pss_3072_sha256_mgf1_32_test.json`, see `common/wycheproof.rs`).
//!
//! Each vector is run through (1) the big-endian prehash function and (2) an
//! ESP-format block assembled from the same big-endian values (fields reversed
//! to little-endian), so the vectors exercise the code path used for images.
//! The PSS mHash is SHA-256(`msg`), exactly as the image digest is SHA-256(image).

#![cfg(feature = "rsa")]

mod common;

use common::wycheproof::{Case, RSA_CASES, RSA_EXPONENT, RSA_MODULUS_BE};
use common::{hex, hex_array, reseal, sector_with};
use embedded_sec_secure_boot_verify::assemble::{assemble_rsa_block, RsaBlockParts};
use embedded_sec_secure_boot_verify::rsa_pss::{
    montgomery_params, verify_rsa3072_pss_sha256_prehash,
};
use embedded_sec_secure_boot_verify::{
    image_digest, key_digest, verify_against_efuse_digest, verify_image, verify_prehashed,
    verify_sector_prehashed, Error, ImageHasher, Scheme, VerifyOptions, BLOCK_LEN,
};

fn modulus() -> [u8; 384] {
    hex_array(RSA_MODULUS_BE)
}

/// ESP block for `case`, with consistent precomputed parameters.
fn block_for(case: &Case, stored_digest: &[u8; 32]) -> [u8; BLOCK_LEN] {
    let n = modulus();
    let p = montgomery_params(&n).expect("3072-bit odd modulus");
    let sig: [u8; 384] = hex_array(case.sig);
    assemble_rsa_block(&RsaBlockParts {
        image_digest: stored_digest,
        modulus_be: &n,
        exponent: RSA_EXPONENT,
        r_be: &p.r_be,
        m_prime: p.m_prime,
        signature_be: &sig,
    })
}

fn case(tc_id: u32) -> &'static Case {
    RSA_CASES.iter().find(|c| c.tc_id == tc_id).expect("selected tcId")
}

/// Options for raw vectors: messages are not 4096-byte multiples.
fn kat_options() -> VerifyOptions {
    let mut o = VerifyOptions::default();
    o.require_sector_aligned_image = false;
    o.check_rsa_precomputed = true;
    o
}

#[test]
fn selection_has_valid_and_invalid_cases() {
    let valid = RSA_CASES.iter().filter(|c| c.valid).count();
    let invalid = RSA_CASES.iter().filter(|c| !c.valid).count();
    assert_eq!(valid, 5); // tcId 1, 2, 7, 8, 73
    assert_eq!(invalid, 6); // tcId 62, 67, 71, 99, 102, 108
    assert_eq!(RSA_EXPONENT, 65_537);
    assert_eq!(modulus()[0], 0xc6); // top bit set: 3072-bit modulus
}

#[test]
fn big_endian_prehash_path() {
    let n = modulus();
    for c in RSA_CASES {
        let digest = image_digest(&hex(c.msg));
        let sig: [u8; 384] = hex_array(c.sig);
        let r = verify_rsa3072_pss_sha256_prehash(&n, RSA_EXPONENT, &digest, &sig);
        if c.valid {
            assert_eq!(r, Ok(()), "tcId {} ({})", c.tc_id, c.comment);
        } else {
            assert_eq!(r, Err(Error::SignatureInvalid), "tcId {} ({})", c.tc_id, c.comment);
        }
    }
}

#[test]
fn esp_block_path_matches_big_endian_path() {
    let opts = kat_options();
    for c in RSA_CASES {
        let digest = image_digest(&hex(c.msg));
        let block = block_for(c, &digest);
        let r = verify_prehashed(&digest, &block, &opts);
        if c.valid {
            let v = r.unwrap_or_else(|e| panic!("tcId {} ({}): {e}", c.tc_id, c.comment));
            assert_eq!(v.scheme, Scheme::Rsa3072Pss);
            assert_eq!(v.image_digest, digest);
            assert_eq!(Ok(v.key_digest), key_digest(&block));
        } else {
            assert_eq!(r, Err(Error::SignatureInvalid), "tcId {} ({})", c.tc_id, c.comment);
        }
    }
}

#[test]
fn verify_image_hashes_the_message() {
    let opts = kat_options();
    for c in RSA_CASES.iter().filter(|c| c.valid) {
        let msg = hex(c.msg);
        let block = block_for(c, &image_digest(&msg));
        assert!(verify_image(&msg, &block, &opts).is_ok(), "tcId {}", c.tc_id);
        // One modified byte of the image: digest mismatch, before RSA.
        let mut tampered = msg.clone();
        tampered.push(0);
        assert_eq!(
            verify_image(&tampered, &block, &opts),
            Err(Error::ImageDigestMismatch),
            "tcId {}",
            c.tc_id
        );
    }
}

#[test]
fn default_options_accept_empty_aligned_image() {
    // tcId 1 signs the empty message; length 0 is a multiple of 4096 and the
    // exponent is 65537, so the default policy applies unchanged.
    let c = case(1);
    let block = block_for(c, &image_digest(&[]));
    let v = verify_image(&[], &block, &VerifyOptions::default()).expect("tcId 1 verifies");
    assert_eq!(v.scheme, Scheme::Rsa3072Pss);
}

#[test]
fn streaming_hasher_path() {
    let c = case(2);
    let msg = hex(c.msg);
    let block = block_for(c, &image_digest(&msg));
    let mut h = ImageHasher::new();
    for b in &msg {
        h.update(core::slice::from_ref(b));
    }
    assert_eq!(h.bytes_hashed(), msg.len() as u64);
    assert!(h.clone().verify(&block, &kat_options()).is_ok());
    // Default policy: the 20-byte message is not sector aligned.
    assert_eq!(
        h.verify(&block, &VerifyOptions::default()),
        Err(Error::ImageNotSectorAligned { len: msg.len() as u64 })
    );
}

#[test]
fn big_endian_storage_is_rejected() {
    let c = case(7);
    let digest = image_digest(&hex(c.msg));
    let n = modulus();
    let sig: [u8; 384] = hex_array(c.sig);

    // Modulus stored big-endian (not reversed): read back as reverse(n), whose
    // most significant byte is n[383] = 0x03 -> 3072 - 6 = 3066 bits.
    let mut block = block_for(c, &digest);
    block[36..420].copy_from_slice(&n);
    reseal(&mut block);
    assert_eq!(
        verify_prehashed(&digest, &block, &kat_options()),
        Err(Error::RsaModulusSize { bits: 3066 })
    );

    // Signature stored big-endian (not reversed): PSS verification fails.
    let mut block = block_for(c, &digest);
    block[812..1196].copy_from_slice(&sig);
    reseal(&mut block);
    assert_eq!(
        verify_prehashed(&digest, &block, &kat_options()),
        Err(Error::SignatureInvalid)
    );
}

#[test]
fn stored_digest_must_match_even_if_signature_is_valid() {
    // The signature is valid for SHA-256(msg), but the block claims another
    // digest. The ESP-IDF guide requires both to match; this crate rejects.
    let c = case(2);
    let digest = image_digest(&hex(c.msg));
    let block = block_for(c, &[0u8; 32]);
    assert_eq!(
        verify_prehashed(&digest, &block, &kat_options()),
        Err(Error::ImageDigestMismatch)
    );
}

#[test]
fn precomputed_parameter_checks() {
    let c = case(7);
    let digest = image_digest(&hex(c.msg));
    let strict = kat_options();
    let mut lax = kat_options();
    lax.check_rsa_precomputed = false;

    let mut block = block_for(c, &digest);
    let m = u32::from_le_bytes([block[808], block[809], block[810], block[811]]);
    block[808..812].copy_from_slice(&m.wrapping_add(2).to_le_bytes());
    reseal(&mut block);
    assert_eq!(verify_prehashed(&digest, &block, &strict), Err(Error::RsaMPrimeMismatch));
    assert!(verify_prehashed(&digest, &block, &lax).is_ok());

    let mut block = block_for(c, &digest);
    block[424] ^= 0x01;
    reseal(&mut block);
    assert_eq!(verify_prehashed(&digest, &block, &strict), Err(Error::RsaRInverseMismatch));
    assert!(verify_prehashed(&digest, &block, &lax).is_ok());

    // M' definition: N * M' == -1 (mod 2^32).
    let p = montgomery_params(&modulus()).unwrap();
    let n = modulus();
    let n0 = u32::from_be_bytes([n[380], n[381], n[382], n[383]]);
    assert_eq!(n0.wrapping_mul(p.m_prime), u32::MAX);
}

#[test]
fn exponent_policy() {
    let c = case(7);
    let digest = image_digest(&hex(c.msg));
    let mut block = block_for(c, &digest);
    block[420..424].copy_from_slice(&3u32.to_le_bytes());
    reseal(&mut block);
    let mut opts = kat_options();
    opts.check_rsa_precomputed = false;
    assert_eq!(
        verify_prehashed(&digest, &block, &opts),
        Err(Error::RsaExponentNotAllowed(3))
    );
    // Without the policy the key (e = 3) is acceptable to `rsa`, but the
    // signature was made for e = 65537.
    opts.required_rsa_exponent = None;
    assert_eq!(verify_prehashed(&digest, &block, &opts), Err(Error::SignatureInvalid));
    // An even exponent is rejected by the `rsa` crate itself.
    block[420..424].copy_from_slice(&4u32.to_le_bytes());
    reseal(&mut block);
    assert_eq!(verify_prehashed(&digest, &block, &opts), Err(Error::RsaKeyRejected));
}

#[test]
fn key_digest_and_efuse_comparison() {
    let c = case(1);
    let block = block_for(c, &image_digest(&[]));
    let kd = key_digest(&block).unwrap();
    // Independent recomputation over the documented range 36..812.
    assert_eq!(kd, image_digest(&block[36..812]));
    assert_eq!(verify_against_efuse_digest(&block, &kd), Ok(()));
    assert_eq!(verify_against_efuse_digest(&block, &kd[..16]), Ok(())); // ESP32-C2 form
    let mut wrong = kd;
    wrong[31] ^= 1;
    assert_eq!(verify_against_efuse_digest(&block, &wrong), Err(Error::KeyDigestMismatch));
    // A difference after byte 16 is invisible to the truncated form, by design.
    assert_eq!(verify_against_efuse_digest(&block, &wrong[..16]), Ok(()));
    assert_eq!(
        verify_against_efuse_digest(&block, &kd[..31]),
        Err(Error::InvalidEfuseDigestLength(31))
    );
}

#[test]
fn sector_selects_trusted_slot() {
    let c = case(73);
    let digest = image_digest(&hex(c.msg));
    let block = block_for(c, &digest);
    let kd = key_digest(&block).unwrap();
    let opts = kat_options();

    let mut sector = sector_with(2, &block);
    // Slot 0: same block with a broken CRC (skipped as malformed).
    let mut broken = block;
    broken[1196] ^= 0xFF;
    sector[..BLOCK_LEN].copy_from_slice(&broken);

    let other = [0xAAu8; 32];
    let found = verify_sector_prehashed(&digest, &sector, &[other, kd], &opts).unwrap();
    assert_eq!(found.slot, 2);
    assert_eq!(found.verified.key_digest, kd);

    assert_eq!(
        verify_sector_prehashed(&digest, &sector, &[other], &opts),
        Err(Error::NoTrustedBlock)
    );
    // Trusted key, wrong image: the slot's error is reported.
    assert_eq!(
        verify_sector_prehashed(&[0u8; 32], &sector, &[kd], &opts),
        Err(Error::ImageDigestMismatch)
    );
}
