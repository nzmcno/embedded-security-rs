//! Modbus RTU ADU (address + PDU + CRC-16), Modbus over Serial Line V1.02 §2.5.1.
//!
//! Frame delimitation (silent intervals of 3.5 character times) is the caller's job: pass
//! exactly one candidate frame.

use crate::crc::crc16_modbus;
use crate::error::{saturate_len, Error};
use crate::pdu::Pdu;

/// Smallest RTU ADU: address + function code + 2 CRC bytes.
pub const MIN_RTU_ADU_LEN: usize = 4;

/// Largest RTU ADU (serial line spec): 1 address + 253 PDU + 2 CRC.
pub const MAX_RTU_ADU_LEN: usize = 256;

/// Broadcast address on a serial line.
pub const BROADCAST_ADDRESS: u8 = 0;

/// `true` for addresses 248..=255, reserved on a serial line (§2.2).
#[must_use]
pub const fn is_reserved_address(address: u8) -> bool {
    address >= 248
}

/// Borrowed view of one RTU ADU whose CRC has been verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtuAdu<'a> {
    address: u8,
    pdu: Pdu<'a>,
    crc: u16,
}

impl<'a> RtuAdu<'a> {
    /// Server address (0 = broadcast).
    #[must_use]
    pub const fn address(&self) -> u8 {
        self.address
    }

    /// The PDU.
    #[must_use]
    pub const fn pdu(&self) -> &Pdu<'a> {
        &self.pdu
    }

    /// The verified CRC value.
    #[must_use]
    pub const fn crc(&self) -> u16 {
        self.crc
    }
}

/// Parse and CRC-check one RTU ADU. `bytes` must contain exactly one frame.
///
/// # Errors
/// - [`Error::Truncated`] below 4 bytes, [`Error::TooLong`] above 256 bytes.
/// - [`Error::CrcMismatch`] if the trailing CRC (low byte first) does not match.
pub fn parse_rtu_adu(bytes: &[u8]) -> Result<RtuAdu<'_>, Error> {
    if bytes.len() < MIN_RTU_ADU_LEN {
        return Err(Error::Truncated);
    }
    if bytes.len() > MAX_RTU_ADU_LEN {
        return Err(Error::TooLong {
            len: saturate_len(bytes.len()),
        });
    }
    let Some((body, crc_bytes)) = bytes.split_last_chunk::<2>() else {
        return Err(Error::Truncated);
    };
    let received = u16::from_le_bytes(*crc_bytes);
    let computed = crc16_modbus(body);
    if received != computed {
        return Err(Error::CrcMismatch { computed, received });
    }
    let Some((&address, pdu_bytes)) = body.split_first() else {
        return Err(Error::Truncated);
    };
    let pdu = Pdu::parse(pdu_bytes)?;
    Ok(RtuAdu {
        address,
        pdu,
        crc: received,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function::FunctionCode;

    /// Build `address || pdu || crc_le` into `buf` and return the used length.
    /// The CRC is computed with this crate's `crc16_modbus`, which is checked separately
    /// against the catalogue value 0x4B37.
    fn frame(buf: &mut [u8; MAX_RTU_ADU_LEN + 1], address: u8, pdu: &[u8]) -> usize {
        buf[0] = address;
        buf[1..=pdu.len()].copy_from_slice(pdu);
        let n = 1 + pdu.len();
        let crc = crc16_modbus(&buf[..n]);
        buf[n..n + 2].copy_from_slice(&crc.to_le_bytes());
        n + 2
    }

    #[test]
    fn parses_valid_frame() {
        let mut buf = [0u8; MAX_RTU_ADU_LEN + 1];
        // Address 0x11, FC 3, start 0x006B, quantity 3.
        let n = frame(&mut buf, 0x11, &[0x03, 0x00, 0x6B, 0x00, 0x03]);
        let adu = parse_rtu_adu(&buf[..n]).unwrap();
        assert_eq!(adu.address(), 0x11);
        assert_eq!(adu.pdu().function(), FunctionCode::ReadHoldingRegisters);
        assert_eq!(adu.pdu().data().len(), 4);
    }

    #[test]
    fn crc_mismatch_detected() {
        let mut buf = [0u8; MAX_RTU_ADU_LEN + 1];
        let n = frame(&mut buf, 0x01, &[0x03, 0x00, 0x00, 0x00, 0x01]);
        buf[n - 1] ^= 0xFF;
        assert!(matches!(
            parse_rtu_adu(&buf[..n]),
            Err(Error::CrcMismatch { .. })
        ));
    }

    #[test]
    fn single_bit_flip_in_body_detected() {
        let mut buf = [0u8; MAX_RTU_ADU_LEN + 1];
        let n = frame(&mut buf, 0x01, &[0x06, 0x00, 0x01, 0x00, 0x03]);
        for i in 0..n - 2 {
            for bit in 0..8 {
                let mut copy = buf;
                copy[i] ^= 1 << bit;
                assert!(parse_rtu_adu(&copy[..n]).is_err(), "byte {i} bit {bit}");
            }
        }
    }

    #[test]
    fn length_boundaries() {
        let mut buf = [0u8; MAX_RTU_ADU_LEN + 1];
        for n in 0..MIN_RTU_ADU_LEN {
            assert_eq!(parse_rtu_adu(&buf[..n]), Err(Error::Truncated));
        }
        // Minimum: address + FC 7 + CRC.
        let n = frame(&mut buf, 0x01, &[0x07]);
        assert_eq!(n, MIN_RTU_ADU_LEN);
        assert!(parse_rtu_adu(&buf[..n]).is_ok());
        // Maximum: 1 + 253 + 2 = 256.
        let pdu = [0x41u8; 253];
        let n = frame(&mut buf, 0x01, &pdu);
        assert_eq!(n, MAX_RTU_ADU_LEN);
        assert!(parse_rtu_adu(&buf[..n]).is_ok());
        assert_eq!(
            parse_rtu_adu(&buf[..MAX_RTU_ADU_LEN + 1]),
            Err(Error::TooLong { len: 257 })
        );
    }

    #[test]
    fn reserved_addresses() {
        assert!(!is_reserved_address(0));
        assert!(!is_reserved_address(247));
        assert!(is_reserved_address(248));
        assert!(is_reserved_address(255));
    }
}
