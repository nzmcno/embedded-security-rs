//! What the caller knows about the router beyond the single file.

use core::fmt;

use crate::text::Text;

/// Facts that the audited file does not contain.
///
/// The defaults fit a router as OpenWrt sets it up: the outside networks are
/// `wan` and `wan6`, the management ports 22, 23, 80 and 443 (TCP).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy<'a> {
    outside: &'a [&'a str],
    management_ports: &'a [u16],
}

impl<'a> Policy<'a> {
    /// The defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            outside: &["wan", "wan6"],
            management_ports: &[22, 23, 80, 443],
        }
    }

    /// Sets the networks that you do not trust: their names in
    /// `/etc/config/network`, or names of devices if a firewall zone uses
    /// `device`. Include tunnels of a VPN provider and mobile modems. The name
    /// `wan` always counts, for networks and for zones.
    #[must_use]
    pub const fn with_outside_networks(mut self, names: &'a [&'a str]) -> Self {
        self.outside = names;
        self
    }

    /// Sets the TCP ports that the router is managed by, instead of 22, 23, 80
    /// and 443.
    #[must_use]
    pub const fn with_management_ports(mut self, ports: &'a [u16]) -> Self {
        self.management_ports = ports;
        self
    }

    pub(crate) const fn management_ports(&self) -> &'a [u16] {
        self.management_ports
    }

    pub(crate) const fn outside_networks(&self) -> &'a [&'a str] {
        self.outside
    }

    pub(crate) fn is_outside(&self, name: Text<'_>) -> bool {
        name.is("wan") || self.outside.iter().any(|outside| name.is(outside))
    }

    /// Like [`is_outside`](Self::is_outside), for a device that may end in the
    /// wildcard `+`.
    pub(crate) fn is_outside_device(&self, pattern: Text<'_>) -> bool {
        let stem = pattern.len().saturating_sub(1);
        self.is_outside(pattern)
            || (pattern.bytes().last() == Some(b'+')
                && core::iter::once(&"wan").chain(self.outside).any(|outside| {
                    outside.len() >= stem
                        && pattern.bytes().take(stem).eq(outside.bytes().take(stem))
                }))
    }
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Policy<'_> {
    /// Leaves out the names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("outside_networks", &self.outside.len())
            .field("management_ports", &self.management_ports)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn text(raw: &str) -> Text<'_> {
        Text::scan(raw.as_bytes()).text
    }

    #[test]
    fn outside_names() {
        let policy = Policy::new().with_outside_networks(&["modem0"]);
        assert!(policy.is_outside(text("wan")) && policy.is_outside(text("modem0")));
        assert!(!policy.is_outside(text("wan6")) && !policy.is_outside(text("Wan")));
        for (pattern, expected) in [
            ("modem+", true),
            ("w+", true),
            ("+", true),
            ("wan", true),
            ("modem0x+", false),
            ("modem", false),
            ("lan+", false),
            ("''", false),
        ] {
            assert_eq!(policy.is_outside_device(text(pattern)), expected, "{pattern}");
        }
    }

    #[test]
    fn debug_has_no_names() {
        let policy = Policy::new().with_outside_networks(&["secretnet"]);
        assert!(!format!("{policy:?}").contains("secret"));
    }
}
