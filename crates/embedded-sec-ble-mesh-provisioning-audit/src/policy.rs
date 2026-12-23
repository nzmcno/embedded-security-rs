//! What the caller requires and what the caller knows.

/// Settings for [`assess`](crate::assess).
///
/// The settings change findings, never the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Smallest acceptable estimate, in whole bits, for an input or output
    /// OOB value. The default of 40 is this crate's own number, not one of
    /// the Bluetooth SIG. Of the values that v1.1 defines, only eight
    /// alphanumeric characters (41 bits) reach it.
    pub min_oob_bits: u32,
    /// Number of failed attempts from which repetition is reported. The
    /// default of 3 is this crate's own number. 0 acts like 1.
    pub repeat_threshold: u32,
    /// The caller knows that the static OOB value is random, different for
    /// each device, at least 128 bits long, and was never used with the CMAC
    /// algorithm and a public key in band: an active attacker could compute
    /// it then (CVE-2020-26559). Default `false`: the PDUs do not show it.
    pub static_oob_vouched: bool,
}

impl Policy {
    /// Default settings.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            min_oob_bits: 40,
            repeat_threshold: 3,
            static_oob_vouched: false,
        }
    }

    /// Sets [`Policy::min_oob_bits`].
    #[must_use]
    pub const fn with_min_oob_bits(mut self, bits: u32) -> Self {
        self.min_oob_bits = bits;
        self
    }

    /// Sets [`Policy::repeat_threshold`].
    #[must_use]
    pub const fn with_repeat_threshold(mut self, attempts: u32) -> Self {
        self.repeat_threshold = attempts;
        self
    }

    /// Sets [`Policy::static_oob_vouched`].
    #[must_use]
    pub const fn with_static_oob_vouched(mut self, vouched: bool) -> Self {
        self.static_oob_vouched = vouched;
        self
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_builders() {
        let policy = Policy::default();
        assert_eq!(policy, Policy::new());
        assert_eq!(policy.min_oob_bits, 40);
        assert_eq!(policy.repeat_threshold, 3);
        assert!(!policy.static_oob_vouched);
        let policy = policy
            .with_min_oob_bits(20)
            .with_repeat_threshold(5)
            .with_static_oob_vouched(true);
        assert_eq!(policy.min_oob_bits, 20);
        assert_eq!(policy.repeat_threshold, 5);
        assert!(policy.static_oob_vouched);
    }
}
