//! Structural and policy checks that are decided before any public-key
//! operation. Field contents are arbitrary patterns, not real keys or
//! signatures; no test here expects a signature to verify.

mod common;

use common::reseal;
use embedded_sec_secure_boot_verify::assemble::{
    assemble_ecdsa_p256_block, assemble_rsa_block, EcdsaP256BlockParts, RsaBlockParts,
};
use embedded_sec_secure_boot_verify::layout::{MAGIC, VERSION_ECDSA, VERSION_RSA};
use embedded_sec_secure_boot_verify::{
    crc32_iso_hdlc, key_digest, verify_against_efuse_digest, verify_image, verify_prehashed,
    verify_sector_prehashed, Error, Scheme, VerifyOptions, BLOCK_LEN, SIGNATURE_AREA_LEN,
};

fn rsa_pattern(stored_digest: &[u8; 32]) -> [u8; BLOCK_LEN] {
    assemble_rsa_block(&RsaBlockParts {
        image_digest: stored_digest,
        modulus_be: &[0xC3u8; 384],
        exponent: 65_537,
        r_be: &[0x11u8; 384],
        m_prime: 0x2233_4455,
        signature_be: &[0x66u8; 384],
    })
}

fn ecdsa_pattern(stored_digest: &[u8; 32]) -> [u8; BLOCK_LEN] {
    assemble_ecdsa_p256_block(&EcdsaP256BlockParts {
        image_digest: stored_digest,
        x_be: &[0x01u8; 32],
        y_be: &[0x02u8; 32],
        r_be: &[0x03u8; 32],
        s_be: &[0x04u8; 32],
    })
}

#[test]
fn assembled_blocks_have_documented_header() {
    let b = rsa_pattern(&[0u8; 32]);
    assert_eq!((b[0], b[1]), (MAGIC, VERSION_RSA));
    let stored = u32::from_le_bytes([b[1196], b[1197], b[1198], b[1199]]);
    assert_eq!(stored, crc32_iso_hdlc(&b[..1196]));
    let e = ecdsa_pattern(&[0u8; 32]);
    assert_eq!((e[0], e[1], e[36]), (MAGIC, VERSION_ECDSA, 2));
}

#[test]
fn bad_magic_and_erased() {
    let opts = VerifyOptions::default();
    let mut b = rsa_pattern(&[0u8; 32]);
    b[0] = 0xE6;
    assert_eq!(verify_prehashed(&[0u8; 32], &b, &opts), Err(Error::BadMagic(0xE6)));
    assert_eq!(key_digest(&b), Err(Error::BadMagic(0xE6)));
    let erased = [0xFFu8; BLOCK_LEN];
    assert_eq!(verify_prehashed(&[0u8; 32], &erased, &opts), Err(Error::BadMagic(0xFF)));
}

#[test]
fn crc_mismatch_on_any_covered_byte() {
    let good = rsa_pattern(&[0u8; 32]);
    for i in [1usize, 2, 4, 35, 36, 419, 420, 808, 812, 1195, 1196, 1199] {
        let mut b = good;
        b[i] ^= 0x80;
        assert!(
            matches!(
                verify_prehashed(&[0u8; 32], &b, &VerifyOptions::default()),
                Err(Error::CrcMismatch { .. })
            ),
            "offset {i}"
        );
    }
    // Trailing padding (1200..1216) is outside the CRC and ignored.
    let mut b = good;
    b[1215] = 0x77;
    assert!(key_digest(&b).is_ok());
}

#[test]
fn unsupported_version() {
    let mut b = rsa_pattern(&[0u8; 32]);
    b[1] = 0x01; // Secure Boot v1 marker in the guide's table
    reseal(&mut b);
    assert_eq!(
        verify_prehashed(&[0u8; 32], &b, &VerifyOptions::default()),
        Err(Error::UnsupportedVersion(1))
    );
    assert_eq!(key_digest(&b), Err(Error::UnsupportedVersion(1)));
}

#[test]
fn ecdsa_curve_checked_before_feature() {
    let mut b = ecdsa_pattern(&[0u8; 32]);
    b[36] = 1;
    reseal(&mut b);
    assert_eq!(
        verify_prehashed(&[0u8; 32], &b, &VerifyOptions::default()),
        Err(Error::UnsupportedCurve(1))
    );
}

#[cfg(not(feature = "ecdsa"))]
#[test]
fn ecdsa_block_without_feature() {
    let b = ecdsa_pattern(&[0u8; 32]);
    assert_eq!(
        verify_prehashed(&[0u8; 32], &b, &VerifyOptions::default()),
        Err(Error::SchemeNotEnabled(Scheme::EcdsaP256))
    );
    // Key digests do not need the feature.
    assert!(key_digest(&b).is_ok());
}

#[cfg(not(feature = "rsa"))]
#[test]
fn rsa_block_without_feature() {
    let b = rsa_pattern(&[0u8; 32]);
    assert_eq!(
        verify_prehashed(&[0u8; 32], &b, &VerifyOptions::default()),
        Err(Error::SchemeNotEnabled(Scheme::Rsa3072Pss))
    );
}

#[cfg(feature = "rsa")]
#[test]
fn rsa_digest_mismatch_precedes_key_checks() {
    // Modulus 0xC3.. is 3072 bits and the exponent passes policy, but the
    // digest check comes first.
    let b = rsa_pattern(&[1u8; 32]);
    assert_eq!(
        verify_prehashed(&[2u8; 32], &b, &VerifyOptions::default()),
        Err(Error::ImageDigestMismatch)
    );
    // Zero modulus with matching digest: modulus size error, still before RSA.
    let z = assemble_rsa_block(&RsaBlockParts {
        image_digest: &[1u8; 32],
        modulus_be: &[0u8; 384],
        exponent: 65_537,
        r_be: &[0u8; 384],
        m_prime: 0,
        signature_be: &[0u8; 384],
    });
    assert_eq!(
        verify_prehashed(&[1u8; 32], &z, &VerifyOptions::default()),
        Err(Error::RsaModulusSize { bits: 0 })
    );
}

#[cfg(feature = "rsa")]
#[test]
fn rsa_wrong_modulus_length_variants() {
    // The field is fixed at 384 bytes, so only shorter moduli are possible:
    // 3071 bits (top bit clear) is the boundary case; 3072 is covered by the
    // Wycheproof tests.
    let mut n = [0xFFu8; 384];
    n[0] = 0x40; // 3071 bits
    let b = assemble_rsa_block(&RsaBlockParts {
        image_digest: &[1u8; 32],
        modulus_be: &n,
        exponent: 65_537,
        r_be: &[0u8; 384],
        m_prime: 0,
        signature_be: &[0u8; 384],
    });
    assert_eq!(
        verify_prehashed(&[1u8; 32], &b, &VerifyOptions::default()),
        Err(Error::RsaModulusSize { bits: 3071 })
    );
}

#[test]
fn image_alignment_policy_runs_first() {
    let mut bad = rsa_pattern(&[0u8; 32]);
    bad[0] = 0;
    let opts = VerifyOptions::default();
    assert_eq!(
        verify_image(&[0u8; 5], &bad, &opts),
        Err(Error::ImageNotSectorAligned { len: 5 })
    );
    assert_eq!(verify_image(&[0u8; 4096], &bad, &opts), Err(Error::BadMagic(0)));
}

#[test]
fn verify_image_detects_digest_mismatch() {
    // Stored digest is zeros; SHA-256 of 4096 zero bytes is not.
    let b = rsa_pattern(&[0u8; 32]);
    let r = verify_image(&[0u8; 4096], &b, &VerifyOptions::default());
    if cfg!(feature = "rsa") {
        assert_eq!(r, Err(Error::ImageDigestMismatch));
    } else {
        assert_eq!(r, Err(Error::SchemeNotEnabled(Scheme::Rsa3072Pss)));
    }
}

#[test]
fn efuse_digest_lengths() {
    let b = rsa_pattern(&[0u8; 32]);
    for len in [0usize, 1, 15, 17, 31, 33, 64] {
        let d = vec![0u8; len];
        assert_eq!(
            verify_against_efuse_digest(&b, &d),
            Err(Error::InvalidEfuseDigestLength(len))
        );
    }
    let kd = key_digest(&b).unwrap();
    assert_eq!(verify_against_efuse_digest(&b, &kd), Ok(()));
    assert_eq!(verify_against_efuse_digest(&b, &[0u8; 32]), Err(Error::KeyDigestMismatch));
    // Length is validated before the block.
    let erased = [0xFFu8; BLOCK_LEN];
    assert_eq!(
        verify_against_efuse_digest(&erased, &[0u8; 3]),
        Err(Error::InvalidEfuseDigestLength(3))
    );
    assert_eq!(verify_against_efuse_digest(&erased, &kd), Err(Error::BadMagic(0xFF)));
}

#[test]
fn sector_boundaries() {
    let opts = VerifyOptions::default();
    for len in [0usize, 1, SIGNATURE_AREA_LEN - 1] {
        let s = vec![0xFFu8; len];
        assert_eq!(
            verify_sector_prehashed(&[0u8; 32], &s, &[[0u8; 32]], &opts),
            Err(Error::Truncated { needed: SIGNATURE_AREA_LEN, available: len })
        );
    }
    // Exactly the three blocks (no trailing padding) is accepted as input.
    let s = vec![0xFFu8; SIGNATURE_AREA_LEN];
    assert_eq!(
        verify_sector_prehashed(&[0u8; 32], &s, &[[0u8; 32]], &opts),
        Err(Error::NoTrustedBlock)
    );
}
