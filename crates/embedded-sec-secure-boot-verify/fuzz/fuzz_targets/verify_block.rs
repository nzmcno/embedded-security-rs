#![no_main]

//! Feeds arbitrary bytes to the block parser and verifiers. The first 1216
//! bytes (if present) are the block; the rest is the image. Asserts "no panic"
//! plus cheap invariants of successful results.

use embedded_sec_secure_boot_verify::{
    image_digest, key_digest, verify_against_efuse_digest, verify_prehashed,
    verify_sector_prehashed, VerifyOptions, BLOCK_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut relaxed = VerifyOptions::default();
    relaxed.require_sector_aligned_image = false;
    relaxed.required_rsa_exponent = None;
    relaxed.check_rsa_precomputed = data.first().map_or(false, |b| b & 1 == 1);

    if let Some((block, image)) = data.split_first_chunk::<BLOCK_LEN>() {
        let digest = image_digest(image);
        if let Ok(kd) = key_digest(block) {
            assert!(verify_against_efuse_digest(block, &kd).is_ok());
            assert!(verify_against_efuse_digest(block, &kd[..16]).is_ok());
        }
        if let Ok(v) = verify_prehashed(&digest, block, &relaxed) {
            assert_eq!(v.image_digest, digest);
            assert_eq!(Ok(v.key_digest), key_digest(block));
        }
        // The block's own claimed digest exercises the post-digest stages.
        if let Some(claimed) = block.get(4..36).and_then(|s| <&[u8; 32]>::try_from(s).ok()) {
            let _ = verify_prehashed(claimed, block, &relaxed);
        }
    }
    let _ = verify_sector_prehashed(&[0u8; 32], data, &[[0u8; 32]], &VerifyOptions::default());
});
