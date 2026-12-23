//! Partition names: text from the image that is printed only on request.

use core::fmt;

/// Longest partition name that libavb accepts, in bytes. With A/B slots the suffix (`_a`) counts
/// too, so the name in the descriptor must then be shorter.
pub const MAX_PARTITION_NAME: usize = 31;

/// Partition name in a descriptor.
///
/// `Debug` shows only the length. `Display` prints the name if it has 1 to 31 characters of
/// `A-Z a-z 0-9 _ - .`, otherwise only the length. In a damaged image, short text of another
/// kind can end up in this place and would be printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PartitionName<'a>(&'a [u8]);

impl<'a> PartitionName<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The name as in the image. Not checked: it can be empty, long or not UTF-8.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// 1 to 31 characters of `A-Z a-z 0-9 _ - .`.
    #[must_use]
    pub fn is_plain(&self) -> bool {
        (1..=MAX_PARTITION_NAME).contains(&self.0.len())
            && self.0.iter().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(b))
    }

    /// Whether libavb and a partition table can use the name.
    pub(crate) fn is_usable(&self) -> bool {
        (1..=MAX_PARTITION_NAME).contains(&self.0.len())
            && !self.0.iter().any(u8::is_ascii_control)
            && core::str::from_utf8(self.0).is_ok()
    }

    pub(crate) fn has_slot_suffix(&self) -> bool {
        self.0.len() > 2 && (self.0.ends_with(b"_a") || self.0.ends_with(b"_b"))
    }
}

impl fmt::Debug for PartitionName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PartitionName({} bytes)", self.0.len())
    }
}

impl fmt::Display for PartitionName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.0) {
            Ok(text) if self.is_plain() => f.write_str(text),
            _ => write!(f, "<{} bytes>", self.0.len()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    #[test]
    fn prints_only_plain_names() {
        let name = PartitionName::new(b"vendor_boot");
        assert_eq!(name.to_string(), "vendor_boot");
        assert_eq!(format!("{name:?}"), "PartitionName(11 bytes)");
        assert_eq!(PartitionName::new(b"").to_string(), "<0 bytes>");
        assert_eq!(PartitionName::new(b"a b").to_string(), "<3 bytes>");
        assert_eq!(PartitionName::new(&[b'a'; 32]).to_string(), "<32 bytes>");
        assert_eq!(PartitionName::new(b"\x1b[0m").to_string(), "<4 bytes>");
    }

    #[test]
    fn usable_and_suffix() {
        assert!(PartitionName::new(&[b'a'; 31]).is_usable());
        assert!(!PartitionName::new(&[b'a'; 32]).is_usable());
        assert!(PartitionName::new("bôot".as_bytes()).is_usable());
        assert!(!PartitionName::new(b"").is_usable());
        assert!(!PartitionName::new(b"boot\0").is_usable());
        assert!(!PartitionName::new(&[0xFF]).is_usable());
        assert!(PartitionName::new(b"boot_a").has_slot_suffix());
        assert!(!PartitionName::new(b"_a").has_slot_suffix());
        assert!(!PartitionName::new(b"boot_c").has_slot_suffix());
    }
}
