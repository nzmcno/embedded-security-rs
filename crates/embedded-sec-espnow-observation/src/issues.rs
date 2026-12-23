//! Deviations of a frame from the documented format.

use core::fmt;

/// A set of deviations from the documented ESP-NOW frame format.
///
/// How Espressif's receiver reacts to each of them is not documented.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Issues(u16);

impl Issues {
    /// No deviation.
    pub const NONE: Self = Self(0);
    /// ToDS or FromDS is set; ESP-NOW documents both as 0.
    pub const DS_BITS: Self = Self(1);
    /// Subtype is Action No Ack instead of Action.
    pub const ACTION_NO_ACK: Self = Self(1 << 1);
    /// The sender address is a group address or all zero.
    pub const INVALID_SENDER: Self = Self(1 << 2);
    /// More Fragments is set or the fragment number is not 0. The rest of the
    /// content is in other frames.
    pub const FRAGMENTED: Self = Self(1 << 3);
    /// An element announces more octets than the frame has.
    pub const ELEMENT_TRUNCATED: Self = Self(1 << 4);
    /// An element is too short for OUI, type and version.
    pub const ELEMENT_TOO_SHORT: Self = Self(1 << 5);
    /// A vendor element with another OUI or another type.
    pub const FOREIGN_ELEMENT: Self = Self(1 << 6);
    /// Octets after the last vendor element. Exactly 4 usually means that the
    /// FCS was not removed.
    pub const TRAILING_BYTES: Self = Self(1 << 7);
    /// A reserved bit next to the version is set.
    pub const RESERVED_BITS: Self = Self(1 << 8);
    /// The "more data" bit is clear on an element that is followed by another
    /// one, or set on the last one. That the bit works like this is an
    /// assumption; the documentation gives only its name.
    pub const MORE_DATA_MISMATCH: Self = Self(1 << 9);
    /// More than one ESP-NOW element in version 1.
    pub const EXTRA_ELEMENT: Self = Self(1 << 10);
    /// The ESP-NOW elements of one frame carry different versions.
    pub const MIXED_VERSIONS: Self = Self(1 << 11);
    /// More ESP-NOW elements than version 2 allows, or more elements than
    /// this crate walks.
    pub const TOO_MANY_ELEMENTS: Self = Self(1 << 12);
    /// The body is longer than any documented version allows.
    pub const BODY_TOO_LONG: Self = Self(1 << 13);
    /// The Protected bit is set, but the body is readable. Either the capture
    /// tool decrypted the frame or the bit is wrong.
    pub const PROTECTED_BUT_READABLE: Self = Self(1 << 14);

    const NAMES: [(Self, &'static str); 15] = [
        (Self::DS_BITS, "ds bits set"),
        (Self::ACTION_NO_ACK, "action no ack"),
        (Self::INVALID_SENDER, "invalid sender address"),
        (Self::FRAGMENTED, "fragmented"),
        (Self::ELEMENT_TRUNCATED, "element truncated"),
        (Self::ELEMENT_TOO_SHORT, "element too short"),
        (Self::FOREIGN_ELEMENT, "foreign element"),
        (Self::TRAILING_BYTES, "trailing bytes"),
        (Self::RESERVED_BITS, "reserved bits set"),
        (Self::MORE_DATA_MISMATCH, "more data bit does not fit"),
        (Self::EXTRA_ELEMENT, "extra element in version 1"),
        (Self::MIXED_VERSIONS, "mixed versions"),
        (Self::TOO_MANY_ELEMENTS, "too many elements"),
        (Self::BODY_TOO_LONG, "body too long"),
        (Self::PROTECTED_BUT_READABLE, "protected bit on readable body"),
    ];

    /// `true` if no deviation was found.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// `true` if every deviation in `other` is also in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Both sets together.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// Lists the names of the deviations, or prints `none`.
impl fmt::Display for Issues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (issue, name) in Self::NAMES {
            if self.contains(issue) {
                if !first {
                    f.write_str(", ")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        if first {
            f.write_str("none")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Issues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Issues({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::Issues;
    use std::format;

    #[test]
    fn set_operations() {
        let mut set = Issues::NONE;
        assert!(set.is_empty());
        set.insert(Issues::DS_BITS);
        set.insert(Issues::BODY_TOO_LONG);
        assert!(!set.is_empty());
        assert!(set.contains(Issues::DS_BITS));
        assert!(!set.contains(Issues::FRAGMENTED));
        assert!(!set.contains(Issues::DS_BITS.union(Issues::FRAGMENTED)));
        assert!(set.contains(Issues::NONE));
    }

    #[test]
    fn every_issue_has_its_own_bit_and_name() {
        let mut seen = Issues::NONE;
        for (issue, name) in Issues::NAMES {
            assert!(!issue.is_empty());
            assert!(!seen.contains(issue), "{name}");
            seen.insert(issue);
            assert_eq!(format!("{issue}"), name);
        }
    }

    #[test]
    fn display_lists_all() {
        let set = Issues::DS_BITS.union(Issues::TRAILING_BYTES);
        assert_eq!(format!("{set}"), "ds bits set, trailing bytes");
        assert_eq!(format!("{set:?}"), "Issues(ds bits set, trailing bytes)");
        assert_eq!(format!("{}", Issues::NONE), "none");
    }
}
