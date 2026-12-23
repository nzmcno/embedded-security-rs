//! The security policy: key rotation time and flags.
//!
//! Four of the flags are inverted: they enable something when they are 0. Masks
//! and polarity were read from OpenThread v2026.12.0 (commit bc967cb),
//! `src/core/thread/key_manager.hpp:118-131` and `key_manager.cpp:83-110`, and
//! are the same at the tags `thread-reference-20230706` and
//! `thread-reference-20250612`.

use crate::source::Value;

// First flag byte.
const OBTAIN_NETWORK_KEY: u8 = 1 << 7;
const NATIVE_COMMISSIONING: u8 = 1 << 6;
const LEGACY_ROUTERS: u8 = 1 << 5;
const EXTERNAL_COMMISSIONING: u8 = 1 << 4;
// Bit 3 meant "beacons enabled" and is no longer interpreted.
const COMMERCIAL_COMMISSIONING_OFF: u8 = 1 << 2;
const AUTONOMOUS_ENROLLMENT_OFF: u8 = 1 << 1;
const NETWORK_KEY_PROVISIONING_OFF: u8 = 1 << 0;

// Second flag byte.
const TOBLE_LINK: u8 = 1 << 7;
const NON_CCM_ROUTERS_OFF: u8 = 1 << 6;
const RESERVED: u8 = 0b0011_1000;
const VERSION_THRESHOLD: u8 = 0b0000_0111;

/// Used when the second flag byte is absent (Thread 1.1): `ToBLE` link enabled,
/// non-CCM routers disabled, reserved bits set, threshold 0.
const DEFAULT_SECOND_BYTE: u8 = 0xF8;

/// The security policy of a dataset.
///
/// The getters answer whether something is **enabled**. The bits behind them
/// have different polarities, so prefer the getters to
/// [`raw_flags`](Self::raw_flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecurityPolicy {
    rotation_hours: u16,
    flags: [u8; 2],
    extra_flags: bool,
}

impl SecurityPolicy {
    /// `None` if there is not at least one flag byte.
    pub(crate) fn from_value(value: &Value<'_>) -> Option<Self> {
        let [high, low, first] = value.array_at(0)?;
        Some(Self {
            rotation_hours: u16::from_be_bytes([high, low]),
            flags: [first, value.byte(3).unwrap_or(DEFAULT_SECOND_BYTE)],
            extra_flags: value.len() > 4,
        })
    }

    /// Key rotation time in hours.
    #[must_use]
    pub const fn rotation_hours(&self) -> u16 {
        self.rotation_hours
    }

    /// Whether a commissioner may read the network key, to hand it to devices
    /// by other means (`o` in the OpenThread CLI).
    #[must_use]
    pub const fn obtain_network_key_enabled(&self) -> bool {
        self.first_has(OBTAIN_NETWORK_KEY)
    }

    /// Whether native commissioning with the PSKc is allowed (`n`).
    #[must_use]
    pub const fn native_commissioning_enabled(&self) -> bool {
        self.first_has(NATIVE_COMMISSIONING)
    }

    /// Whether Thread 1.0 and 1.1 routers are allowed (`r`). While this is
    /// enabled, [`version_threshold`](Self::version_threshold) is not applied.
    #[must_use]
    pub const fn legacy_routers_enabled(&self) -> bool {
        self.first_has(LEGACY_ROUTERS)
    }

    /// Whether external commissioners may authenticate (`c`).
    #[must_use]
    pub const fn external_commissioning_enabled(&self) -> bool {
        self.first_has(EXTERNAL_COMMISSIONING)
    }

    /// Whether commercial commissioning (CCM) is enabled (`C`). Inverted bit.
    #[must_use]
    pub const fn commercial_commissioning_enabled(&self) -> bool {
        !self.first_has(COMMERCIAL_COMMISSIONING_OFF)
    }

    /// Whether autonomous enrollment is enabled (`e`). Inverted bit.
    #[must_use]
    pub const fn autonomous_enrollment_enabled(&self) -> bool {
        !self.first_has(AUTONOMOUS_ENROLLMENT_OFF)
    }

    /// Whether network key provisioning is enabled (`p`). Inverted bit.
    #[must_use]
    pub const fn network_key_provisioning_enabled(&self) -> bool {
        !self.first_has(NETWORK_KEY_PROVISIONING_OFF)
    }

    /// Whether the `ToBLE` link is enabled.
    #[must_use]
    pub const fn toble_link_enabled(&self) -> bool {
        self.second_has(TOBLE_LINK)
    }

    /// Whether routers without CCM support are allowed (`R`). Inverted bit. It
    /// matters only while commercial commissioning is enabled.
    #[must_use]
    pub const fn non_ccm_routers_enabled(&self) -> bool {
        !self.second_has(NON_CCM_ROUTERS_OFF)
    }

    /// Version threshold for routing, 0 to 7.
    #[must_use]
    pub const fn version_threshold(&self) -> u8 {
        self.second_byte() & VERSION_THRESHOLD
    }

    /// Whether at least one reserved bit is 0. They are 1 by default.
    #[must_use]
    pub const fn has_cleared_reserved_bits(&self) -> bool {
        self.second_byte() & RESERVED != RESERVED
    }

    /// Whether the policy has more flag bytes than this crate knows.
    #[must_use]
    pub const fn has_extra_flags(&self) -> bool {
        self.extra_flags
    }

    /// The first two flag bytes. If the dataset has only one, the second is
    /// the default, 0xF8.
    #[must_use]
    pub const fn raw_flags(&self) -> [u8; 2] {
        self.flags
    }

    const fn first_has(&self, mask: u8) -> bool {
        self.flags[0] & mask != 0
    }

    const fn second_has(&self, mask: u8) -> bool {
        self.flags[1] & mask != 0
    }

    const fn second_byte(&self) -> u8 {
        self.flags[1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Source;
    use std::vec::Vec;

    fn policy(value: &[u8]) -> Option<SecurityPolicy> {
        let mut bytes = Vec::from([12, u8::try_from(value.len()).unwrap()]);
        bytes.extend_from_slice(value);
        let tlv = Source::Bytes(&bytes).tlv(0).unwrap();
        SecurityPolicy::from_value(&tlv.value)
    }

    /// All yes/no answers, in the order of [`NAMES`].
    fn answers(policy: &SecurityPolicy) -> [bool; 10] {
        [
            policy.obtain_network_key_enabled(),
            policy.native_commissioning_enabled(),
            policy.legacy_routers_enabled(),
            policy.external_commissioning_enabled(),
            policy.commercial_commissioning_enabled(),
            policy.autonomous_enrollment_enabled(),
            policy.network_key_provisioning_enabled(),
            policy.toble_link_enabled(),
            policy.non_ccm_routers_enabled(),
            policy.has_cleared_reserved_bits(),
        ]
    }

    const NAMES: [&str; 10] = ["o", "n", "r", "c", "C", "e", "p", "toble", "R", "reserved"];

    fn enabled(first: u8, second: u8) -> Vec<&'static str> {
        let policy = policy(&[0x02, 0xA0, first, second]).unwrap();
        NAMES
            .iter()
            .zip(answers(&policy))
            .filter_map(|(name, answer)| answer.then_some(*name))
            .collect()
    }

    #[test]
    fn openthread_default() {
        // tests/unit/test_dataset.cpp:400 at v2026.12.0: f7 f8 is the encoding
        // of the default policy "672 onrc 0".
        let policy = policy(&[0x02, 0xA0, 0xF7, 0xF8]).unwrap();
        assert_eq!(policy.rotation_hours(), 672);
        assert_eq!(policy.version_threshold(), 0);
        assert_eq!(policy.raw_flags(), [0xF7, 0xF8]);
        assert!(!policy.has_extra_flags());
        assert_eq!(enabled(0xF7, 0xF8), ["o", "n", "r", "c", "toble"]);
    }

    #[test]
    fn every_bit_alone() {
        // Starting from 07 F8, only the ToBLE link is enabled. Flipping one
        // bit changes exactly one answer, for some bits by clearing them.
        assert_eq!(enabled(0x07, 0xF8), ["toble"]);
        for (bit, expected) in [
            (7, &["o", "toble"][..]),
            (6, &["n", "toble"]),
            (5, &["r", "toble"]),
            (4, &["c", "toble"]),
            (3, &["toble"]),
            (2, &["C", "toble"]),
            (1, &["e", "toble"]),
            (0, &["p", "toble"]),
        ] {
            assert_eq!(enabled(0x07 ^ (1 << bit), 0xF8), expected, "first {bit}");
        }
        for (bit, expected) in [
            (7, &[][..]),
            (6, &["toble", "R"]),
            (5, &["toble", "reserved"]),
            (4, &["toble", "reserved"]),
            (3, &["toble", "reserved"]),
            (2, &["toble"]),
            (1, &["toble"]),
            (0, &["toble"]),
        ] {
            assert_eq!(enabled(0x07, 0xF8 ^ (1 << bit)), expected, "second {bit}");
        }
    }

    #[test]
    fn inverted_bits_are_enabled_when_all_flags_are_zero() {
        assert_eq!(enabled(0, 0), ["C", "e", "p", "R", "reserved"]);
    }

    #[test]
    fn version_threshold_uses_the_low_three_bits() {
        // f7 ed and f7 c7: tests/unit/test_dataset.cpp:414 and :419.
        for (second, threshold) in [(0xF8, 0), (0xF9, 1), (0xED, 5), (0xC7, 7)] {
            let policy = policy(&[0, 2, 0xF7, second]).unwrap();
            assert_eq!(policy.version_threshold(), threshold);
        }
    }

    #[test]
    fn number_of_flag_bytes() {
        for len in 0..3 {
            assert_eq!(policy(&[0xF7; 3][..len]), None);
        }
        let one = policy(&[0, 24, 0xFF]).unwrap();
        assert_eq!(one.rotation_hours(), 24);
        assert_eq!(one.raw_flags(), [0xFF, 0xF8]);
        assert!(!one.has_extra_flags());
        assert!(!policy(&[0, 24, 0xFF, 0]).unwrap().has_extra_flags());
        let three = policy(&[0, 24, 0xF7, 0xC0, 0xFF]).unwrap();
        assert_eq!(three.raw_flags(), [0xF7, 0xC0]);
        assert!(three.has_extra_flags());
    }
}
