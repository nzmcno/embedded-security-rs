//! Protocol data unit view.

use core::fmt;

use crate::error::{saturate_len, Error};
use crate::function::{ExceptionCode, FunctionCategory, FunctionCode, EXCEPTION_BIT};

/// Maximum PDU size in bytes (function code + data), Application Protocol V1.1b3 §4.1.
pub const MAX_PDU_LEN: usize = 253;

/// Borrowed view of a Modbus PDU: one function code byte followed by data.
///
/// `Debug` prints the function code and the data **length** only; register contents are not
/// printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pdu<'a> {
    function: u8,
    data: &'a [u8],
}

impl<'a> Pdu<'a> {
    /// Parse a PDU from `bytes` (function code first). `bytes` must be 1..=253 bytes long.
    ///
    /// # Errors
    /// [`Error::EmptyPdu`] for empty input, [`Error::TooLong`] above [`MAX_PDU_LEN`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PDU_LEN {
            return Err(Error::TooLong {
                len: saturate_len(bytes.len()),
            });
        }
        let Some((&function, data)) = bytes.split_first() else {
            return Err(Error::EmptyPdu);
        };
        Ok(Self { function, data })
    }

    /// Raw function code byte as observed (exception bit included).
    #[must_use]
    pub const fn raw_function(&self) -> u8 {
        self.function
    }

    /// `true` when the exception bit (0x80) is set.
    #[must_use]
    pub const fn is_exception(&self) -> bool {
        self.function & EXCEPTION_BIT != 0
    }

    /// Function code with the exception bit cleared.
    #[must_use]
    pub const fn function(&self) -> FunctionCode {
        FunctionCode::from_u8(self.function & !EXCEPTION_BIT)
    }

    /// Data following the function code.
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Category of the function code. For FC 43 the first data byte (MEI type) is used.
    #[must_use]
    pub fn category(&self) -> FunctionCategory {
        self.function().category(self.data.first().copied())
    }

    /// Exception code if this is an exception response carrying at least one data byte.
    #[must_use]
    pub fn exception_code(&self) -> Option<ExceptionCode> {
        if self.is_exception() {
            self.data.first().copied().map(ExceptionCode::from_u8)
        } else {
            None
        }
    }
}

impl fmt::Debug for Pdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pdu")
            .field("function", &self.function)
            .field("data_len", &self.data.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn empty_is_error() {
        assert_eq!(Pdu::parse(&[]), Err(Error::EmptyPdu));
    }

    #[test]
    fn single_byte_pdu() {
        let pdu = Pdu::parse(&[0x07]).unwrap();
        assert_eq!(pdu.function(), FunctionCode::ReadExceptionStatus);
        assert!(pdu.data().is_empty());
        assert!(!pdu.is_exception());
    }

    #[test]
    fn max_length_boundaries() {
        let buf = [0x03u8; MAX_PDU_LEN + 1];
        assert!(Pdu::parse(&buf[..MAX_PDU_LEN]).is_ok());
        assert_eq!(
            Pdu::parse(&buf),
            Err(Error::TooLong {
                len: (MAX_PDU_LEN + 1) as u16
            })
        );
    }

    #[test]
    fn exception_view() {
        // 0x83 = exception bit | FC 3; exception code 0x02 Illegal Data Address.
        let pdu = Pdu::parse(&[0x83, 0x02]).unwrap();
        assert!(pdu.is_exception());
        assert_eq!(pdu.function(), FunctionCode::ReadHoldingRegisters);
        assert_eq!(pdu.raw_function(), 0x83);
        assert_eq!(pdu.exception_code(), Some(ExceptionCode::IllegalDataAddress));
    }

    #[test]
    fn exception_without_code_byte() {
        let pdu = Pdu::parse(&[0x83]).unwrap();
        assert_eq!(pdu.exception_code(), None);
    }

    #[test]
    fn mei_category() {
        // FC 43, MEI 14, read device id code 1, object id 0.
        let pdu = Pdu::parse(&[0x2B, 0x0E, 0x01, 0x00]).unwrap();
        assert_eq!(pdu.category(), FunctionCategory::Identification);
    }

    #[test]
    fn debug_hides_data() {
        let pdu = Pdu::parse(&[0x06, 0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        let s = format!("{pdu:?}");
        assert!(s.contains("data_len: 4"), "{s}");
        assert!(!s.contains("222"), "{s}"); // 0xDE = 222 must not appear
        assert!(!s.contains("DE") && !s.contains("de,"), "{s}");
    }
}
