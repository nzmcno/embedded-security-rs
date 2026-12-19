/// Bus speed at which the descriptors were read, supplied by the caller.
///
/// The descriptors themselves do not state the operating speed; speed-dependent
/// checks (packet sizes, intervals, `bMaxPacketSize0`) run only when the caller
/// provides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Speed {
    /// Low speed, 1.5 Mb/s.
    Low,
    /// Full speed, 12 Mb/s.
    Full,
    /// High speed, 480 Mb/s.
    High,
    /// SuperSpeed, 5 Gb/s.
    Super,
    /// SuperSpeedPlus, 10 Gb/s and above.
    SuperPlus,
}

impl Speed {
    /// `true` for SuperSpeed and SuperSpeedPlus.
    #[must_use]
    pub const fn is_superspeed_family(self) -> bool {
        matches!(self, Self::Super | Self::SuperPlus)
    }
}
