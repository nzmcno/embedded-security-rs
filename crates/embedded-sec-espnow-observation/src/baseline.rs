//! The caller's list of expected devices and links.

use crate::mac::MacAddr;

/// What the owner expects from a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkProtection {
    /// Every frame has to be protected. For a group receiver this cannot be
    /// met, because ESP-NOW does not protect group frames; every frame then
    /// gives a finding.
    Required,
    /// Nothing stated: unprotected frames are reported as such.
    Unspecified,
    /// The owner accepts that this link is unprotected. An unprotected frame
    /// is not reported, unless the link was seen protected before.
    UnprotectedAccepted,
}

/// One expected link, in one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpectedLink {
    /// Sending device.
    pub sender: MacAddr,
    /// Receiving device or group address.
    pub receiver: MacAddr,
    /// Expected protection.
    pub protection: LinkProtection,
}

impl ExpectedLink {
    /// Creates an entry.
    #[must_use]
    pub const fn new(sender: MacAddr, receiver: MacAddr, protection: LinkProtection) -> Self {
        Self {
            sender,
            receiver,
            protection,
        }
    }
}

/// Result of a look into the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListStatus {
    /// In the baseline.
    Listed,
    /// The baseline has entries of this kind, but not this one.
    NotListed,
    /// The baseline has nothing to compare with, or the receiver is a group
    /// address. This says nothing about the device or link.
    NotChecked,
}

/// Expected devices and links, borrowed from the caller.
///
/// A device counts as listed if it is in `devices` or is the sender or the
/// receiver of an entry in `links`. Links are only checked if `links` is not
/// empty. A device has different addresses for its station and its access point
/// interface; list each one it sends from.
#[derive(Debug, Clone, Copy)]
pub struct Baseline<'a> {
    devices: &'a [MacAddr],
    links: &'a [ExpectedLink],
}

impl<'a> Baseline<'a> {
    /// No baseline: nothing can be called known or unknown.
    pub const NONE: Baseline<'static> = Baseline {
        devices: &[],
        links: &[],
    };

    /// Creates a baseline. Either list may be empty.
    #[must_use]
    pub const fn new(devices: &'a [MacAddr], links: &'a [ExpectedLink]) -> Self {
        Self { devices, links }
    }

    /// `true` if both lists are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.links.is_empty()
    }

    /// Looks up a device address. A group address gives
    /// [`ListStatus::NotChecked`].
    #[must_use]
    pub fn device(&self, address: MacAddr) -> ListStatus {
        if self.is_empty() || address.is_group() {
            return ListStatus::NotChecked;
        }
        let listed = self.devices.contains(&address)
            || self
                .links
                .iter()
                .any(|link| link.sender == address || link.receiver == address);
        if listed {
            ListStatus::Listed
        } else {
            ListStatus::NotListed
        }
    }

    /// Looks up a sender. No device has a group address, so a frame that
    /// claims one as its sender is not from a listed device.
    pub(crate) fn sender(&self, address: MacAddr) -> ListStatus {
        if address.is_group() && !self.is_empty() {
            ListStatus::NotListed
        } else {
            self.device(address)
        }
    }

    /// Looks up a link in this direction.
    #[must_use]
    pub fn link(&self, sender: MacAddr, receiver: MacAddr) -> ListStatus {
        if self.links.is_empty() {
            ListStatus::NotChecked
        } else if self.entries(sender, receiver).next().is_some() {
            ListStatus::Listed
        } else {
            ListStatus::NotListed
        }
    }

    /// Expected protection of a link. If the link is listed more than once,
    /// the strictest entry counts: `Required` before `Unspecified` before
    /// `UnprotectedAccepted`. A link that is not listed is `Unspecified`.
    #[must_use]
    pub fn protection(&self, sender: MacAddr, receiver: MacAddr) -> LinkProtection {
        let mut accepted = false;
        let mut unspecified = false;
        for link in self.entries(sender, receiver) {
            match link.protection {
                LinkProtection::Required => return LinkProtection::Required,
                LinkProtection::Unspecified => unspecified = true,
                LinkProtection::UnprotectedAccepted => accepted = true,
            }
        }
        if accepted && !unspecified {
            LinkProtection::UnprotectedAccepted
        } else {
            LinkProtection::Unspecified
        }
    }

    fn entries(
        &self,
        sender: MacAddr,
        receiver: MacAddr,
    ) -> impl Iterator<Item = &'a ExpectedLink> {
        self.links
            .iter()
            .filter(move |link| link.sender == sender && link.receiver == receiver)
    }

    /// `true` if the table should keep this link in preference to others: it
    /// is a listed link, or, without a list of links, both ends are listed or
    /// a listed device sends to broadcast.
    pub(crate) fn keeps(&self, sender: MacAddr, receiver: MacAddr) -> bool {
        match self.link(sender, receiver) {
            ListStatus::Listed => true,
            ListStatus::NotListed => false,
            ListStatus::NotChecked => {
                self.device(sender) == ListStatus::Listed
                    && (receiver.is_broadcast() || self.device(receiver) == ListStatus::Listed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);
    const B: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);
    const C: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 3]);

    #[test]
    fn an_empty_baseline_knows_nothing() {
        let none = Baseline::NONE;
        assert!(none.is_empty());
        assert_eq!(none.device(A), ListStatus::NotChecked);
        assert_eq!(none.sender(MacAddr::BROADCAST), ListStatus::NotChecked);
        assert_eq!(none.link(A, B), ListStatus::NotChecked);
        assert_eq!(none.protection(A, B), LinkProtection::Unspecified);
        assert!(!none.keeps(A, B));
    }

    #[test]
    fn devices_only() {
        let devices = [A, B];
        let baseline = Baseline::new(&devices, &[]);
        assert_eq!(baseline.device(A), ListStatus::Listed);
        assert_eq!(baseline.device(C), ListStatus::NotListed);
        assert_eq!(baseline.device(MacAddr::BROADCAST), ListStatus::NotChecked);
        assert_eq!(baseline.sender(A), ListStatus::Listed);
        assert_eq!(baseline.sender(MacAddr::BROADCAST), ListStatus::NotListed);
        assert_eq!(baseline.link(A, B), ListStatus::NotChecked);
        assert!(baseline.keeps(A, B));
        assert!(baseline.keeps(A, MacAddr::BROADCAST));
        assert!(!baseline.keeps(A, C));
        assert!(!baseline.keeps(C, A));
        // Any other group address could be made up by an attacker.
        assert!(!baseline.keeps(A, MacAddr::new([3, 0, 0, 0, 0, 1])));
    }

    #[test]
    fn links_have_a_direction_and_list_their_devices() {
        let links = [ExpectedLink::new(A, B, LinkProtection::Required)];
        let baseline = Baseline::new(&[], &links);
        assert_eq!(baseline.device(A), ListStatus::Listed);
        assert_eq!(baseline.device(B), ListStatus::Listed);
        assert_eq!(baseline.link(A, B), ListStatus::Listed);
        assert_eq!(baseline.link(B, A), ListStatus::NotListed);
        assert_eq!(baseline.protection(A, B), LinkProtection::Required);
        assert_eq!(baseline.protection(B, A), LinkProtection::Unspecified);
        assert!(baseline.keeps(A, B));
        assert!(!baseline.keeps(B, A));
    }

    #[test]
    fn the_strictest_duplicate_counts() {
        use LinkProtection::{Required, Unspecified, UnprotectedAccepted};
        let cases = [
            ([UnprotectedAccepted, Required], Required),
            ([Required, UnprotectedAccepted], Required),
            ([UnprotectedAccepted, Unspecified], Unspecified),
            ([Unspecified, UnprotectedAccepted], Unspecified),
            ([UnprotectedAccepted, UnprotectedAccepted], UnprotectedAccepted),
        ];
        for ([first, second], expected) in cases {
            let links = [ExpectedLink::new(A, B, first), ExpectedLink::new(A, B, second)];
            assert_eq!(Baseline::new(&[], &links).protection(A, B), expected);
        }
    }
}
