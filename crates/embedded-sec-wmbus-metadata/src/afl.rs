//! Authentication and fragmentation layer (OMS Vol. 2 issue 4.1.2 §6.2).

use crate::address::LinkableNumber;
use crate::framing::Cursor;
use crate::Error;

/// Position of a frame in a fragmented message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FragmentPosition {
    /// The message is in one frame.
    Unfragmented,
    /// First fragment. Only this one holds the transport header.
    First,
    /// Between the first and the last fragment.
    Middle,
    /// Last fragment. Only this one holds the authentication code.
    Last,
    /// Number and "more fragments" bit do not fit together.
    Irregular,
}

/// Type of authentication that the layer declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthenticationType {
    /// Value 0: none.
    None,
    /// AES-CMAC, cut to this number of bytes (values 4 to 7).
    Cmac {
        /// Length of the code.
        bytes: u8,
    },
    /// Any other value. Not judged.
    Unknown(u8),
}

/// Fields of the authentication and fragmentation layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthenticationLayer {
    /// Position in the message.
    pub fragment: FragmentPosition,
    /// Declared type. `None` if this frame has no message control field.
    pub declared: Option<AuthenticationType>,
    /// Length of the authentication code in this frame. The code itself is
    /// neither returned nor checked.
    pub code_length: Option<u8>,
    /// Message counter.
    pub counter: Option<LinkableNumber>,
    /// Key information: key version in the high byte, key number in bits 3 to 0.
    pub key_information: Option<u16>,
    /// Length of the whole message.
    pub message_length: Option<u16>,
    /// Bytes of the layer that no field accounts for.
    pub(crate) unread: usize,
}

impl AuthenticationLayer {
    /// Reads the layer. `cursor` covers exactly the bytes behind its length.
    pub(crate) fn read(mut cursor: Cursor<'_>) -> Result<Self, Error> {
        let flags = cursor.u16_le()?;
        let has = |bit: u16| flags & (1 << bit) != 0;

        let declared = if has(13) { Some(declared_type(cursor.u8()?)) } else { None };
        let key_information = if has(9) { Some(cursor.u16_le()?) } else { None };
        let counter = if has(11) { Some(LinkableNumber::new(cursor.u32_le()?)) } else { None };
        let code_length = if has(10) {
            // The code fills the layer up to the message length field.
            let behind = if has(12) { 2 } else { 0 };
            let length = cursor
                .remaining()
                .checked_sub(behind)
                .filter(|length| *length > 0)
                .ok_or(Error::AuthenticationLayer)?;
            cursor.split(length)?;
            // The layer has at most 255 bytes.
            Some(u8::try_from(length).unwrap_or(u8::MAX))
        } else {
            None
        };
        let message_length = if has(12) { Some(cursor.u16_le()?) } else { None };

        let fragment = match (has(14), flags & 0x00FF) {
            (false, 0) => FragmentPosition::Unfragmented,
            (true, 1) => FragmentPosition::First,
            (true, 2..) => FragmentPosition::Middle,
            (false, 2..) => FragmentPosition::Last,
            (true, 0) | (false, 1) => FragmentPosition::Irregular,
        };
        Ok(Self {
            fragment,
            declared,
            code_length,
            counter,
            key_information,
            message_length,
            unread: cursor.remaining(),
        })
    }

    /// Whether the fields of the layer agree with each other.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        let code_fits = match (self.declared, self.code_length) {
            (Some(AuthenticationType::Cmac { bytes }), Some(length)) => bytes == length,
            (Some(AuthenticationType::None), Some(_)) => false,
            (Some(AuthenticationType::Unknown(_)), Some(_)) => true,
            // The first fragment only announces the code.
            (Some(AuthenticationType::Cmac { .. } | AuthenticationType::Unknown(_)), None) => {
                self.fragment == FragmentPosition::First
            }
            (Some(AuthenticationType::None), None) => true,
            (None, Some(_)) => self.fragment == FragmentPosition::Last,
            (None, None) => true,
        };
        code_fits && self.unread == 0 && self.fragment != FragmentPosition::Irregular
    }
}

const fn declared_type(control: u8) -> AuthenticationType {
    match control & 0x0F {
        0 => AuthenticationType::None,
        4 => AuthenticationType::Cmac { bytes: 4 },
        5 => AuthenticationType::Cmac { bytes: 8 },
        6 => AuthenticationType::Cmac { bytes: 12 },
        7 => AuthenticationType::Cmac { bytes: 16 },
        other => AuthenticationType::Unknown(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::testing::with_cursor;

    fn read(bytes: &[u8]) -> Result<AuthenticationLayer, Error> {
        with_cursor(bytes, AuthenticationLayer::read)
    }

    #[test]
    fn unfragmented_with_code_and_counter() {
        // Flags 0x2C00: control, counter, code. Control 0x25: counter, type 5.
        let mut bytes = [0xC0u8; 15];
        bytes[..7].copy_from_slice(&[0x00, 0x2C, 0x25, 0x04, 0x03, 0x02, 0x01]);
        let afl = read(&bytes).unwrap();
        assert_eq!(afl.fragment, FragmentPosition::Unfragmented);
        assert_eq!(afl.declared, Some(AuthenticationType::Cmac { bytes: 8 }));
        assert_eq!(afl.code_length, Some(8));
        assert_eq!(afl.counter.unwrap().get(), 0x0102_0304);
        assert!(afl.is_consistent());
        // One byte less: the code is shorter than declared.
        assert!(!read(&bytes[..14]).unwrap().is_consistent());
        // No byte of the code left.
        assert_eq!(read(&bytes[..7]), Err(Error::AuthenticationLayer));
    }

    #[test]
    fn fields_in_order() {
        // Flags 0x7A01: more, control, length, counter, key information, no code.
        let bytes = [0x01, 0x7A, 0x75, 0x34, 0x12, 1, 0, 0, 0, 0x00, 0x02];
        let afl = read(&bytes).unwrap();
        assert_eq!(afl.fragment, FragmentPosition::First);
        assert_eq!(afl.key_information, Some(0x1234));
        assert_eq!(afl.counter.unwrap().get(), 1);
        assert_eq!(afl.message_length, Some(0x0200));
        assert_eq!(afl.code_length, None);
        assert!(afl.is_consistent());
    }

    #[test]
    fn fragment_positions() {
        for (low, high, expected) in [
            (0x00, 0x00, FragmentPosition::Unfragmented),
            (0x01, 0x40, FragmentPosition::First),
            (0x02, 0x40, FragmentPosition::Middle),
            (0xFF, 0x40, FragmentPosition::Middle),
            (0x02, 0x00, FragmentPosition::Last),
            (0x00, 0x40, FragmentPosition::Irregular),
            (0x01, 0x00, FragmentPosition::Irregular),
        ] {
            let afl = read(&[low, high]).unwrap();
            assert_eq!(afl.fragment, expected);
            assert_eq!(afl.is_consistent(), expected != FragmentPosition::Irregular);
        }
    }

    #[test]
    fn declared_types() {
        for (raw, expected) in [
            (0x00, AuthenticationType::None),
            (0x04, AuthenticationType::Cmac { bytes: 4 }),
            (0x07, AuthenticationType::Cmac { bytes: 16 }),
            (0x03, AuthenticationType::Unknown(3)),
            (0x0F, AuthenticationType::Unknown(15)),
        ] {
            assert_eq!(declared_type(raw), expected);
        }
    }

    #[test]
    fn contradictions() {
        // Declares a code that is not there.
        assert!(!read(&[0x00, 0x20, 0x05]).unwrap().is_consistent());
        // Declares none, but has one.
        assert!(!read(&[0x00, 0x24, 0x00, 1, 2, 3, 4]).unwrap().is_consistent());
        // A byte that belongs to no field.
        assert!(!read(&[0x00, 0x00, 0xAA]).unwrap().is_consistent());
        // Ends inside the counter.
        assert_eq!(read(&[0x00, 0x08, 1, 2]), Err(Error::HeaderTruncated));
        assert_eq!(read(&[0x00]), Err(Error::HeaderTruncated));
    }
}
