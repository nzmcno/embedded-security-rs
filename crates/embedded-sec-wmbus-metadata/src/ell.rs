//! Extended link layer.

use core::fmt;

use crate::address::MeterAddress;
use crate::framing::Cursor;
use crate::Error;

/// Communication control field (OMS Vol. 2 issue 5.0.1 §5.2.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommunicationControl(u8);

impl CommunicationControl {
    /// The raw byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Bit 5: a synchronous transmission. Only these count up the access
    /// number.
    #[must_use]
    pub const fn synchronous(self) -> bool {
        self.0 & 0x20 != 0
    }

    /// Bit 4 (hop) or bit 1 (repeated access): a repeater sent this copy.
    #[must_use]
    pub const fn from_repeater(self) -> bool {
        self.0 & 0x12 != 0
    }
}

/// What the session number says about encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LinkEncryption {
    /// Value 0: not encrypted by this layer.
    None,
    /// Value 1: AES-128 in counter mode, without authentication.
    AesCtr,
    /// Any other value. Not judged.
    Unknown(u8),
}

/// Session number: three bits encryption, then time and session. It grows
/// over time, so `Debug` shows only the encryption.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionNumber(u32);

impl SessionNumber {
    /// The raw value. It can link frames of one meter.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Time and session without the encryption bits.
    pub(crate) const fn progress(self) -> u32 {
        self.0 & 0x1FFF_FFFF
    }

    /// Encryption of everything behind the session number.
    #[must_use]
    pub const fn encryption(self) -> LinkEncryption {
        match self.0 >> 29 {
            0 => LinkEncryption::None,
            1 => LinkEncryption::AesCtr,
            // Three bits, so the conversion keeps the value.
            other => LinkEncryption::Unknown(other as u8),
        }
    }
}

impl fmt::Debug for SessionNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNumber")
            .field("encryption", &self.encryption())
            .finish_non_exhaustive()
    }
}

/// Header of the extended link layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtendedLink {
    /// Communication control.
    pub control: CommunicationControl,
    /// Access number of the link.
    pub access_number: u8,
    /// Address of the receiver (CI 8E and 8F).
    pub receiver: Option<MeterAddress>,
    /// Session number (CI 8D and 8F).
    pub session: Option<SessionNumber>,
}

impl ExtendedLink {
    /// Reads the layer behind its CI field, up to the session number. The
    /// payload CRC is left to the caller, because it can be encrypted.
    pub(crate) fn read(
        has_receiver: bool,
        has_session: bool,
        cursor: &mut Cursor<'_>,
    ) -> Result<Self, Error> {
        let control = CommunicationControl(cursor.u8()?);
        let access_number = cursor.u8()?;
        let receiver =
            if has_receiver { Some(MeterAddress::read_link_order(cursor)?) } else { None };
        let session = if has_session { Some(SessionNumber(cursor.u32_le()?)) } else { None };
        Ok(Self { control, access_number, receiver, session })
    }

    /// Encryption by this layer.
    #[must_use]
    pub fn encryption(&self) -> LinkEncryption {
        self.session.map_or(LinkEncryption::None, SessionNumber::encryption)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::testing::with_cursor;
    use std::format;

    #[test]
    fn short_and_long() {
        let short = with_cursor(&[0x20, 0x07], |mut c| ExtendedLink::read(false, false, &mut c));
        let short = short.unwrap();
        assert!(short.control.synchronous());
        assert!(!short.control.from_repeater());
        assert_eq!(short.access_number, 7);
        assert_eq!(short.encryption(), LinkEncryption::None);

        let long = [0x10, 0x07, 0x21, 0x04, 1, 0, 0, 0, 1, 0x31];
        let long = with_cursor(&long, |mut c| ExtendedLink::read(true, false, &mut c)).unwrap();
        assert!(long.control.from_repeater());
        assert_eq!(long.receiver.unwrap().device_type().raw(), 0x31);
    }

    #[test]
    fn session_number() {
        // 0x2000_0010: encryption 1, progress 0x10.
        let bytes = [0x00, 0x01, 0x10, 0x00, 0x00, 0x20];
        let ell = with_cursor(&bytes, |mut c| ExtendedLink::read(false, true, &mut c)).unwrap();
        assert_eq!(ell.encryption(), LinkEncryption::AesCtr);
        let session = ell.session.unwrap();
        assert_eq!(session.get(), 0x2000_0010);
        assert_eq!(session.progress(), 0x10);
        assert_eq!(format!("{session:?}"), "SessionNumber { encryption: AesCtr, .. }");
        assert_eq!(SessionNumber(0xE000_0000).encryption(), LinkEncryption::Unknown(7));
    }

    #[test]
    fn truncated() {
        let read = with_cursor(&[0, 1, 2, 3, 4], |mut c| ExtendedLink::read(false, true, &mut c));
        assert_eq!(read, Err(Error::HeaderTruncated));
    }
}
