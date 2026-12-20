//! Property tests: arbitrary input never panics; assembled blocks round-trip
//! through the structural checks; any single-byte change in the CRC-covered
//! range is rejected.

mod common;

use common::reseal;
use embedded_sec_secure_boot_verify::assemble::{assemble_rsa_block, RsaBlockParts};
use embedded_sec_secure_boot_verify::{
    image_digest, key_digest, verify_against_efuse_digest, verify_image, verify_prehashed,
    verify_sector_prehashed, Error, ImageHasher, VerifyOptions, BLOCK_LEN,
};
use proptest::prelude::*;

fn block_strategy() -> impl Strategy<Value = [u8; BLOCK_LEN]> {
    proptest::collection::vec(any::<u8>(), BLOCK_LEN).prop_map(|v| {
        let mut b = [0u8; BLOCK_LEN];
        b.copy_from_slice(&v);
        b
    })
}

fn array_strategy<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    proptest::collection::vec(any::<u8>(), N).prop_map(|v| {
        let mut a = [0u8; N];
        a.copy_from_slice(&v);
        a
    })
}

fn options_strategy() -> impl Strategy<Value = VerifyOptions> {
    (any::<bool>(), proptest::option::of(any::<u32>()), any::<bool>()).prop_map(
        |(aligned, exponent, precomputed)| {
            let mut o = VerifyOptions::default();
            o.require_sector_aligned_image = aligned;
            o.required_rsa_exponent = exponent;
            o.check_rsa_precomputed = precomputed;
            o
        },
    )
}

proptest! {
    // Public-key operations are slow; keep the case count modest.
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn arbitrary_block_never_panics(
        block in block_strategy(),
        digest in array_strategy::<32>(),
        opts in options_strategy(),
    ) {
        let _ = verify_prehashed(&digest, &block, &opts);
        let _ = key_digest(&block);
        let _ = verify_against_efuse_digest(&block, &digest);
        let _ = verify_against_efuse_digest(&block, &digest[..16]);
    }

    #[test]
    fn sealed_block_with_any_version_never_panics(
        mut block in block_strategy(),
        version in prop_oneof![Just(2u8), Just(3u8), any::<u8>()],
        curve in prop_oneof![Just(2u8), any::<u8>()],
        digest in array_strategy::<32>(),
        opts in options_strategy(),
    ) {
        // Make it pass magic + CRC so the scheme-specific code runs on random
        // key/signature material; claim the caller's digest so the digest check passes.
        block[0] = 0xE7;
        block[1] = version;
        block[4..36].copy_from_slice(&digest);
        if version == 3 {
            block[36] = curve;
        }
        reseal(&mut block);
        let r = verify_prehashed(&digest, &block, &opts);
        // The structure is valid, so any error must come from a later stage.
        prop_assert!(!matches!(r, Err(Error::BadMagic(_)) | Err(Error::CrcMismatch { .. })));
        prop_assert_ne!(r, Err(Error::ImageDigestMismatch));
    }

    #[test]
    fn arbitrary_sector_never_panics(
        sector in proptest::collection::vec(any::<u8>(), 0..5000),
        digest in array_strategy::<32>(),
        trusted in proptest::collection::vec(array_strategy::<32>(), 0..4),
    ) {
        let _ = verify_sector_prehashed(&digest, &sector, &trusted, &VerifyOptions::default());
    }

    #[test]
    fn arbitrary_image_never_panics(
        image in proptest::collection::vec(any::<u8>(), 0..9000),
        block in block_strategy(),
        opts in options_strategy(),
    ) {
        let _ = verify_image(&image, &block, &opts);
        let mut h = ImageHasher::new();
        for chunk in image.chunks(97) {
            h.update(chunk);
        }
        prop_assert_eq!(h.bytes_hashed(), image.len() as u64);
        prop_assert_eq!(h.finalize(), image_digest(&image));
    }

    #[test]
    fn assembled_block_round_trips_structurally(
        digest in array_strategy::<32>(),
        n in array_strategy::<384>(),
        r in array_strategy::<384>(),
        sig in array_strategy::<384>(),
        e in any::<u32>(),
        m in any::<u32>(),
    ) {
        let block = assemble_rsa_block(&RsaBlockParts {
            image_digest: &digest,
            modulus_be: &n,
            exponent: e,
            r_be: &r,
            m_prime: m,
            signature_be: &sig,
        });
        prop_assert_eq!(&block[4..36], &digest[..]);
        prop_assert_eq!(key_digest(&block), Ok(image_digest(&block[36..812])));
        // Stored little-endian: reversing the stored modulus gives the input back.
        let mut stored_n = [0u8; 384];
        stored_n.copy_from_slice(&block[36..420]);
        stored_n.reverse();
        prop_assert_eq!(stored_n, n);
    }

    #[test]
    fn any_single_byte_change_in_crc_range_is_rejected(
        index in 0usize..1200,
        flip in 1u8..=255,
    ) {
        let block = assemble_rsa_block(&RsaBlockParts {
            image_digest: &[0x5Au8; 32],
            modulus_be: &[0xC3u8; 384],
            exponent: 65_537,
            r_be: &[0u8; 384],
            m_prime: 0,
            signature_be: &[0u8; 384],
        });
        let mut changed = block;
        changed[index] ^= flip;
        let r = key_digest(&changed);
        if index == 0 {
            prop_assert_eq!(r, Err(Error::BadMagic(0xE7 ^ flip)));
        } else {
            // CRC-32 detects every error burst of at most 32 bits, and the CRC
            // field itself (1196..1200) no longer matches either.
            prop_assert!(matches!(r, Err(Error::CrcMismatch { .. })));
        }
    }
}
