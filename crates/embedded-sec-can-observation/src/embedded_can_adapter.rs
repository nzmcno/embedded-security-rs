//! Adapter from `embedded-can` 0.4 types (feature `embedded-can`).
//!
//! API used (verified against the `embedded-can-v0.4.1` tag of rust-embedded/embedded-hal):
//! `Frame::{id, is_remote_frame, dlc, data}`, `Id::{Standard, Extended}`,
//! `StandardId::as_raw -> u16`, `ExtendedId::as_raw -> u32`, `ErrorKind` (non-exhaustive).
//! `embedded-can` models classic CAN only, so frames are converted with
//! [`FrameMeta::classic`] / [`FrameMeta::classic_remote`].

use embedded_can::{ErrorKind, Frame, Id};

use crate::bus_error::BusErrorKind;
use crate::error::Error;
use crate::frame::FrameMeta;
use crate::id::CanId;

impl From<Id> for CanId {
    fn from(id: Id) -> Self {
        match id {
            Id::Standard(s) => CanId::from_masked(u32::from(s.as_raw()), false),
            Id::Extended(e) => CanId::from_masked(e.as_raw(), true),
        }
    }
}

impl From<ErrorKind> for BusErrorKind {
    fn from(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::Bit => Self::Bit,
            ErrorKind::Stuff => Self::Stuff,
            ErrorKind::Crc => Self::Crc,
            ErrorKind::Form => Self::Form,
            ErrorKind::Acknowledge => Self::Acknowledge,
            ErrorKind::Overrun => Self::Overrun,
            // `ErrorKind` is `#[non_exhaustive]`; future variants map to `Other`.
            _ => Self::Other,
        }
    }
}

impl FrameMeta {
    /// Convert an `embedded_can::Frame` received at `timestamp_us`.
    ///
    /// For data frames `embedded-can` defines `dlc()` as the payload length, so it must be
    /// 0..=8 and match `data().len()`.
    ///
    /// # Errors
    /// [`Error::InvalidDlc`] (saturated at 255) or [`Error::DataLengthMismatch`] when the
    /// frame implementation reports inconsistent values.
    pub fn from_embedded_can<F: Frame>(frame: &F, timestamp_us: u64) -> Result<Self, Error> {
        let id = CanId::from(frame.id());
        let dlc = u8::try_from(frame.dlc()).map_err(|_| Error::InvalidDlc(u8::MAX))?;
        if frame.is_remote_frame() {
            Self::classic_remote(id, dlc, timestamp_us)
        } else {
            Self::classic(id, dlc, frame.data(), timestamp_us)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_can::{ExtendedId, StandardId};

    /// Minimal classic frame for adapter tests.
    struct MockFrame {
        id: Id,
        remote: bool,
        dlc: usize,
        data: [u8; 8],
    }

    impl Frame for MockFrame {
        fn new(id: impl Into<Id>, data: &[u8]) -> Option<Self> {
            if data.len() > 8 {
                return None;
            }
            let mut buf = [0u8; 8];
            buf[..data.len()].copy_from_slice(data);
            Some(Self {
                id: id.into(),
                remote: false,
                dlc: data.len(),
                data: buf,
            })
        }

        fn new_remote(id: impl Into<Id>, dlc: usize) -> Option<Self> {
            if dlc > 8 {
                return None;
            }
            Some(Self {
                id: id.into(),
                remote: true,
                dlc,
                data: [0; 8],
            })
        }

        fn is_extended(&self) -> bool {
            matches!(self.id, Id::Extended(_))
        }

        fn is_remote_frame(&self) -> bool {
            self.remote
        }

        fn id(&self) -> Id {
            self.id
        }

        fn dlc(&self) -> usize {
            self.dlc
        }

        fn data(&self) -> &[u8] {
            if self.remote {
                &[]
            } else {
                &self.data[..self.dlc]
            }
        }
    }

    #[test]
    fn converts_data_frame() {
        let id = StandardId::new(0x123).unwrap();
        let f = MockFrame::new(id, &[1, 2, 3]).unwrap();
        let m = FrameMeta::from_embedded_can(&f, 42).unwrap();
        assert_eq!(m.id(), CanId::standard(0x123).unwrap());
        assert_eq!(m.dlc(), 3);
        assert_eq!(m.data_len(), 3);
        assert_eq!(m.timestamp_us(), 42);
    }

    #[test]
    fn converts_remote_extended_frame() {
        let id = ExtendedId::new(0x18DA_F110).unwrap();
        let f = MockFrame::new_remote(id, 8).unwrap();
        let m = FrameMeta::from_embedded_can(&f, 0).unwrap();
        assert!(m.is_remote());
        assert!(m.id().is_extended());
        assert_eq!(m.id().raw(), 0x18DA_F110);
    }

    #[test]
    fn maps_error_kinds() {
        assert_eq!(BusErrorKind::from(ErrorKind::Crc), BusErrorKind::Crc);
        assert_eq!(BusErrorKind::from(ErrorKind::Other), BusErrorKind::Other);
    }
}
