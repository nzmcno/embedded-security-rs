//! GATT metadata supplied by the caller.

use core::fmt;

/// The Bluetooth Base UUID `00000000-0000-1000-8000-00805F9B34FB` (Core Spec
/// Vol 3 Part B §2.5.1).
pub const BLUETOOTH_BASE_UUID: u128 = 0x0000_0000_0000_1000_8000_0080_5F9B_34FB;

/// An attribute type UUID (ATT uses 16-bit and 128-bit forms).
///
/// Comparisons with [`Uuid::same_as`] expand 16-bit values against the
/// Bluetooth Base UUID, so `Uuid16(0x180F)` matches its 128-bit form. The
/// derived `PartialEq` compares representations exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Uuid {
    /// 16-bit alias of the Bluetooth Base UUID.
    Uuid16(u16),
    /// Full 128-bit UUID as a number (most significant bits = first group of
    /// the canonical text form).
    Uuid128(u128),
}

impl Uuid {
    /// Full 128-bit value (`value16 * 2^96 + Base` for 16-bit aliases).
    #[must_use]
    pub const fn to_u128(self) -> u128 {
        match self {
            Self::Uuid16(v) => BLUETOOTH_BASE_UUID | ((v as u128) << 96),
            Self::Uuid128(v) => v,
        }
    }

    /// `true` if both denote the same 128-bit UUID.
    #[must_use]
    pub const fn same_as(self, other: Uuid) -> bool {
        self.to_u128() == other.to_u128()
    }

    /// `true` if `list` contains a UUID equal to `self` after expansion.
    #[must_use]
    pub fn is_in(self, list: &[Uuid]) -> bool {
        list.iter().any(|u| u.same_as(self))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Uuid16(v) => write!(f, "0x{v:04X}"),
            Self::Uuid128(v) => write!(
                f,
                "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
                (v >> 96) as u32,
                (v >> 80) as u16,
                (v >> 64) as u16,
                (v >> 48) as u16,
                (v & 0xFFFF_FFFF_FFFF) as u64
            ),
        }
    }
}

/// Characteristic Properties octet (Core Spec Vol 3 Part G §3.3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Properties(u8);

impl Properties {
    /// 0x01 Broadcast (value may be placed in advertising data).
    pub const BROADCAST: u8 = 0x01;
    /// 0x02 Read.
    pub const READ: u8 = 0x02;
    /// 0x04 Write Without Response.
    pub const WRITE_WITHOUT_RESPONSE: u8 = 0x04;
    /// 0x08 Write.
    pub const WRITE: u8 = 0x08;
    /// 0x10 Notify.
    pub const NOTIFY: u8 = 0x10;
    /// 0x20 Indicate.
    pub const INDICATE: u8 = 0x20;
    /// 0x40 Authenticated Signed Writes.
    pub const AUTHENTICATED_SIGNED_WRITES: u8 = 0x40;
    /// 0x80 Extended Properties.
    pub const EXTENDED_PROPERTIES: u8 = 0x80;

    /// Wraps a raw properties octet.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw octet.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// `true` if every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        self.0 & mask == mask
    }

    /// `true` if any bit in `mask` is set.
    #[must_use]
    pub const fn intersects(self, mask: u8) -> bool {
        self.0 & mask != 0
    }

    /// Value can reach a client: Read, Notify or Indicate.
    #[must_use]
    pub const fn exposes_value(self) -> bool {
        self.intersects(Self::READ | Self::NOTIFY | Self::INDICATE)
    }

    /// Value can be changed by a client: Write, Write Without Response or
    /// Authenticated Signed Writes.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        self.intersects(Self::WRITE | Self::WRITE_WITHOUT_RESPONSE | Self::AUTHENTICATED_SIGNED_WRITES)
    }
}

/// Security the server enforces for one kind of access, as supplied by the
/// caller (from design data, a server definition or observed ATT errors).
/// These are not discoverable through GATT itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct SecurityRequirement {
    /// Encrypted link required.
    pub encryption: bool,
    /// Authenticated (MITM-protected) pairing required. In LE this implies
    /// an encrypted link (Core Spec Vol 3 Part C §10.2, security mode 1
    /// level 3 and above).
    pub authentication: bool,
    /// Application-level authorization required.
    pub authorization: bool,
    /// Minimum encryption key size in octets, if known (valid range 7..=16,
    /// Core Spec Vol 3 Part H §2.3.4).
    pub min_key_size: Option<u8>,
}

impl SecurityRequirement {
    /// No security required.
    pub const NONE: Self = Self {
        encryption: false,
        authentication: false,
        authorization: false,
        min_key_size: None,
    };

    /// Same as [`SecurityRequirement::NONE`].
    #[must_use]
    pub const fn new() -> Self {
        Self::NONE
    }

    /// Sets the encryption requirement.
    #[must_use]
    pub const fn with_encryption(mut self, required: bool) -> Self {
        self.encryption = required;
        self
    }

    /// Sets the authentication requirement.
    #[must_use]
    pub const fn with_authentication(mut self, required: bool) -> Self {
        self.authentication = required;
        self
    }

    /// Sets the authorization requirement.
    #[must_use]
    pub const fn with_authorization(mut self, required: bool) -> Self {
        self.authorization = required;
        self
    }

    /// Sets the minimum key size in octets.
    #[must_use]
    pub const fn with_min_key_size(mut self, octets: u8) -> Self {
        self.min_key_size = Some(octets);
        self
    }

    /// Encryption is effectively required (explicitly, or implied by
    /// authentication).
    #[must_use]
    pub const fn effective_encryption(&self) -> bool {
        self.encryption || self.authentication
    }
}

/// Metadata for one characteristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Characteristic {
    /// UUID of the containing service.
    pub service: Uuid,
    /// Characteristic UUID.
    pub uuid: Uuid,
    /// Value handle, if known (used only to label findings).
    pub handle: Option<u16>,
    /// Properties octet.
    pub properties: Properties,
    /// Requirement for reads and for notification/indication delivery.
    pub read: SecurityRequirement,
    /// Requirement for writes of any kind.
    pub write: SecurityRequirement,
}

impl Characteristic {
    /// Characteristic with no security requirements and no handle.
    #[must_use]
    pub const fn new(service: Uuid, uuid: Uuid, properties: Properties) -> Self {
        Self {
            service,
            uuid,
            handle: None,
            properties,
            read: SecurityRequirement::NONE,
            write: SecurityRequirement::NONE,
        }
    }

    /// Sets the value handle.
    #[must_use]
    pub const fn with_handle(mut self, handle: u16) -> Self {
        self.handle = Some(handle);
        self
    }

    /// Sets the read/notify/indicate requirement.
    #[must_use]
    pub const fn with_read(mut self, req: SecurityRequirement) -> Self {
        self.read = req;
        self
    }

    /// Sets the write requirement.
    #[must_use]
    pub const fn with_write(mut self, req: SecurityRequirement) -> Self {
        self.write = req;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_uuid_matching() {
        let full = Uuid::Uuid128(0x0000_180F_0000_1000_8000_0080_5F9B_34FB);
        assert!(Uuid::Uuid16(0x180F).same_as(full));
        assert_ne!(Uuid::Uuid16(0x180F), full);
        assert!(!Uuid::Uuid16(0x180A).same_as(full));
        assert!(full.is_in(&[Uuid::Uuid16(0x1800), Uuid::Uuid16(0x180F)]));
        assert_eq!(
            std::format!("{}", Uuid::Uuid128(Uuid::Uuid16(0x2A19).to_u128())),
            "00002A19-0000-1000-8000-00805F9B34FB"
        );
    }

    #[test]
    fn property_bits() {
        let p = Properties::from_bits(Properties::READ | Properties::NOTIFY);
        assert!(p.exposes_value());
        assert!(!p.is_writable());
        assert!(p.contains(Properties::READ));
        assert!(!p.contains(Properties::READ | Properties::WRITE));
        assert!(Properties::from_bits(Properties::AUTHENTICATED_SIGNED_WRITES).is_writable());
        assert!(!Properties::from_bits(Properties::BROADCAST).exposes_value());
        assert_eq!(Properties::default().bits(), 0);
    }

    #[test]
    fn requirement_builders() {
        let r = SecurityRequirement::new()
            .with_authentication(true)
            .with_min_key_size(16);
        assert!(r.effective_encryption());
        assert!(!r.encryption);
        assert_eq!(r.min_key_size, Some(16));
        assert!(!SecurityRequirement::NONE.effective_encryption());
    }
}
