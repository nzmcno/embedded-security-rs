//! Classification of the two secrets.

use crate::source::Value;

/// Length of the network key and of the PSKc in bytes.
pub(crate) const SECRET_LEN: usize = 16;

/// Network keys printed in public documentation or built into public software.
///
/// Read on 2026-12-23. "OT" is openthread/openthread at tag v2026.12.0.
pub(crate) const EXAMPLE_NETWORK_KEYS: [u128; 11] = [
    // OT src/cli/README.md:3241, src/cli/README_DATASET.md:581;
    // esp-idf v5.5.1 components/openthread/Kconfig:89 (default);
    // ot-br-posix 9e1af51 src/web/web-service/frontend/res/js/app.js:102 (form
    // default); built into OpenThread at tag thread-reference-20191113,
    // src/core/thread/key_manager.cpp:51-68.
    0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
    // ot-docs f0deaf4 site/en/guides/border-router/external-commissioning/prepare.md:36
    0x1111_2233_4455_6677_8899_dead_1111_dead,
    // OT src/cli/README_DATASET.md:52
    0xf366_cec7_a446_bab9_78d9_0d27_abe3_8f23,
    // OT src/cli/README_DATASET.md:87, src/cli/README_COMMISSIONING.md:24
    0xdfd3_4f0f_05ca_d978_ec4e_32b0_4130_38ff,
    // OT src/cli/README_DATASET.md:163
    0xbe76_8535_bac1_b8d2_2896_0038_311d_6ca2,
    // OT src/cli/README_DATASET.md:384 (inside a dataset)
    0xebb6_f6a4_47c9_6e15_4217_6df3_a834_ac0e,
    // OT src/cli/README_DATASET.md:528 (inside a dataset)
    0x5060_71d8_391b_e671_569e_080d_5287_0fd5,
    // OT src/cli/README_DATASET.md:647
    0xed91_6e45_4d96_fd00_184f_10a6_f5c9_e1d3,
    // OT src/cli/README_DATASET.md:785
    0x9929_154d_bc36_3218_bcd2_2f90_7caf_5c15,
    // esp-idf v5.5.1 examples/openthread/ot_cli/README.md:102 (inside a dataset)
    0xb391_4792_d44f_45b6_c7d7_6eb9_306e_ec94,
    // ot-br-posix 9e1af51 src/rest/openapi.yaml:2337
    0x0827_7229_f21f_b734_2d70_5d3c_efdc_042a,
];

/// PSKc values printed in public documentation. Sources as above.
pub(crate) const EXAMPLE_PSKCS: [u128; 13] = [
    // esp-idf v5.5.1 components/openthread/Kconfig:95 (default)
    0x1048_10e2_3151_00af_d6bc_9215_a6bf_ac53,
    // ot-docs f0deaf4 site/en/guides/border-router/external-commissioning/prepare.md:47
    0x1988_86f5_19a8_fd7c_981f_ee95_d72f_4ba7,
    // OT src/cli/README_DATASET.md:709, src/cli/README.md:3515
    0x67c0_c203_aa0b_042b_fb53_81c4_7aef_4d9e,
    // OT src/cli/README_DATASET.md:55
    0x3ca6_7c96_9efb_0d0c_74a4_d8ee_923b_576c,
    // OT src/cli/README_DATASET.md:166
    0xe79b_274a_b224_14a8_14ed_5cce_6a30_be67,
    // OT src/cli/README_DATASET.md:384 (inside a dataset)
    0x96e9_cdfe_1eb1_363a_3676_e2b9_4df0_271b,
    // OT src/cli/README_DATASET.md:528 (inside a dataset)
    0x8a92_6cf8_b132_75a0_12ce_edee_ae40_910d,
    // OT src/cli/README_DATASET.md:650
    0x264f_7841_4adc_6831_9186_3d96_8f72_d1b7,
    // OT src/cli/README_DATASET.md:788
    0x15b2_c16f_7ba9_2ed4_bc7b_1ee0_54f1_553f,
    // OT src/cli/README_COMMISSIONING.md:27
    0xc23a_76e9_8f1a_6483_639b_1ac1_271e_2e27,
    // esp-idf v5.5.1 examples/openthread/ot_cli/README.md:102 (inside a dataset)
    0xe35c_581a_f502_9b05_4fc9_04a2_4c2b_2770,
    // ot-br-posix 9e1af51 src/rest/openapi.yaml:2474 (inside a dataset with the
    // name, PAN ID, extended PAN ID and network key that the web form presets)
    0x445f_2b5c_a6f2_a93a_55ce_570a_70ef_eecb,
    // ot-br-posix 9e1af51 src/rest/openapi.yaml:2369
    0xfd94_3eca_225a_2897_9b99_1efa_c121_8a72,
];

/// What is known about the network key or the PSKc of a dataset.
///
/// This is everything the crate says about a secret. It does not say which
/// published example was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecretStatus {
    /// The dataset does not contain it.
    Missing,
    /// All 16 bytes are zero.
    AllZero,
    /// It equals a value printed in the documentation of OpenThread or ESP-IDF,
    /// or built into their software.
    DocumentedExample,
    /// It is present and neither of the above. This says nothing about how hard
    /// it is to guess.
    Set,
}

impl SecretStatus {
    /// Classifies a secret without copying it. `None` if its length is wrong.
    ///
    /// Always reads all bytes and all examples. No claim of constant time.
    pub(crate) fn classify<const N: usize>(
        value: &Value<'_>,
        examples: &[u128; N],
    ) -> Option<Self> {
        if value.len() != SECRET_LEN {
            return None;
        }
        let mut any_bit = 0u8;
        let mut differences = [0u8; N];
        for index in 0..SECRET_LEN {
            let byte = value.byte(index)?;
            any_bit |= byte;
            for (difference, example) in differences.iter_mut().zip(examples) {
                // Shift amounts are 120, 112, … 0.
                let expected = (example >> (8 * (SECRET_LEN - 1 - index))) & 0xFF;
                *difference |= byte ^ (expected as u8);
            }
        }
        let is_example = differences
            .iter()
            .fold(false, |found, difference| found | (*difference == 0));
        Some(if any_bit == 0 {
            Self::AllZero
        } else if is_example {
            Self::DocumentedExample
        } else {
            Self::Set
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Source;
    use std::vec::Vec;

    fn classify(secret: &[u8]) -> Option<SecretStatus> {
        let mut bytes = Vec::from([5, u8::try_from(secret.len()).unwrap()]);
        bytes.extend_from_slice(secret);
        let tlv = Source::Bytes(&bytes).tlv(0).unwrap();
        SecretStatus::classify(&tlv.value, &EXAMPLE_NETWORK_KEYS)
    }

    #[test]
    fn zero_is_recognised_and_one_bit_is_enough_to_differ() {
        assert_eq!(classify(&[0; 16]), Some(SecretStatus::AllZero));
        for index in 0..16 {
            let mut key = [0; 16];
            key[index] = 1;
            assert_eq!(classify(&key), Some(SecretStatus::Set));
        }
    }

    #[test]
    fn every_example_is_recognised_and_its_neighbours_are_not() {
        for example in EXAMPLE_NETWORK_KEYS {
            let key = example.to_be_bytes();
            assert_eq!(classify(&key), Some(SecretStatus::DocumentedExample));
            for index in 0..16 {
                let mut changed = key;
                changed[index] ^= 0x80;
                assert_eq!(classify(&changed), Some(SecretStatus::Set));
            }
        }
    }

    #[test]
    fn every_pskc_example_is_recognised() {
        for example in EXAMPLE_PSKCS {
            let mut bytes = Vec::from([4, 16]);
            bytes.extend_from_slice(&example.to_be_bytes());
            let tlv = Source::Bytes(&bytes).tlv(0).unwrap();
            let status = SecretStatus::classify(&tlv.value, &EXAMPLE_PSKCS);
            assert_eq!(status, Some(SecretStatus::DocumentedExample));
        }
    }

    #[test]
    fn byte_order_matches_the_printed_form() {
        let key = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        assert_eq!(classify(&key), Some(SecretStatus::DocumentedExample));
        let mut reversed = key;
        reversed.reverse();
        assert_eq!(classify(&reversed), Some(SecretStatus::Set));
    }

    #[test]
    fn other_lengths_are_refused() {
        for len in [0, 1, 15, 17, 32] {
            assert_eq!(classify(&std::vec![0; len]), None, "{len}");
        }
    }

    #[test]
    fn example_lists_have_no_duplicates_or_zero() {
        let mut keys = EXAMPLE_NETWORK_KEYS.to_vec();
        let mut pskcs = EXAMPLE_PSKCS.to_vec();
        for list in [&mut keys, &mut pskcs] {
            let count = list.len();
            assert!(!list.contains(&0));
            list.sort_unstable();
            list.dedup();
            assert_eq!(list.len(), count);
        }
    }
}
