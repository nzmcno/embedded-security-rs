//! The caller's clock readings.

/// The time of a call, as read by the caller. The crate reads no clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Now {
    pub(crate) uptime_ms: u64,
    pub(crate) wall_ms: Option<u64>,
}

impl Now {
    /// Milliseconds since boot, from a monotonic counter that nobody but the
    /// hardware advances.
    ///
    /// Read the counter for every call, while holding the same lock as the
    /// throttle. **An outdated reading can end a wait early**: a value that goes
    /// backwards, for example a 32-bit millisecond counter that wraps after 49.7
    /// days, starts the current waits again from that value, and a later forward
    /// jump cannot be told from time that has passed. Never use a time stamp
    /// from the start of a connection or a request.
    #[must_use]
    pub const fn uptime(uptime_ms: u64) -> Self {
        Self { uptime_ms, wall_ms: None }
    }

    /// Adds the wall-clock time in milliseconds since the Unix epoch. Zero means
    /// unknown.
    ///
    /// It is used for one purpose: to shorten a wait that a reboot has started
    /// again. Pass it only if an attacker cannot influence it, at the attempt
    /// *and* after the reboot. Unauthenticated network time does not qualify. A
    /// clock that was behind at the attempt and has been corrected since gives
    /// too much credit; pass it only once it is set.
    #[must_use]
    pub const fn with_trusted_wall_clock(self, unix_ms: u64) -> Self {
        Self {
            uptime_ms: self.uptime_ms,
            wall_ms: if unix_ms == 0 { None } else { Some(unix_ms) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Now;

    #[test]
    fn wall_clock_is_optional() {
        assert_eq!(Now::uptime(5).wall_ms, None);
        assert_eq!(Now::uptime(5).with_trusted_wall_clock(0), Now::uptime(5));
        let now = Now::uptime(5).with_trusted_wall_clock(7);
        assert_eq!((now.uptime_ms, now.wall_ms), (5, Some(7)));
    }
}
