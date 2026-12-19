//! SSID value type.
//!
//! IEEE Std 802.11-2020 clause 9.4.2.2 (SSID element, paraphrased): the SSID
//! is 0 to 32 octets of arbitrary data; it is not required to be UTF-8.
//! Access points configured as "hidden" commonly advertise a zero-length SSID
//! or an SSID of the right length filled with zero octets.

use core::fmt;

use crate::Error;

/// Maximum SSID length in octets.
pub const SSID_MAX_LEN: usize = 32;

/// An SSID of 0–32 octets stored inline.
///
/// SSIDs can contain personal data (for example a person's name on a phone
/// hotspot), so `Debug` prints only the length and the hidden flag.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ssid {
    // Bytes beyond `len` are always zero, so derived comparisons are
    // consistent with comparing `as_bytes()` plus length.
    bytes: [u8; SSID_MAX_LEN],
    len: u8,
}

impl Default for Ssid {
    fn default() -> Self {
        Self::empty()
    }
}

impl Ssid {
    /// The zero-length SSID (as advertised by many hidden networks).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: [0; SSID_MAX_LEN],
            len: 0,
        }
    }

    /// Copies an SSID.
    ///
    /// # Errors
    ///
    /// [`Error::SsidTooLong`] if `bytes` is longer than [`SSID_MAX_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        let too_long = Error::SsidTooLong { len: bytes.len() };
        if bytes.len() > SSID_MAX_LEN {
            return Err(too_long);
        }
        let len = u8::try_from(bytes.len()).map_err(|_| too_long)?;
        let mut out = Self::empty();
        let dst = out.bytes.get_mut(..bytes.len()).ok_or(too_long)?;
        dst.copy_from_slice(bytes);
        out.len = len;
        Ok(out)
    }

    /// The SSID octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Length in octets (0–32).
    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// `true` for a zero-length SSID.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` when the SSID is empty or consists only of zero octets, the two
    /// common encodings of a hidden network.
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.as_bytes().iter().all(|&b| b == 0)
    }

    /// The SSID as UTF-8 text, if it is valid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_bytes()).ok()
    }
}

impl fmt::Debug for Ssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssid")
            .field("len", &self.len)
            .field("hidden", &self.is_hidden())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn length_boundaries() {
        assert!(Ssid::new(&[]).is_ok());
        assert_eq!(Ssid::new(b"a").map(|s| s.len()), Ok(1));
        assert_eq!(Ssid::new(&[b'x'; 31]).map(|s| s.len()), Ok(31));
        assert_eq!(Ssid::new(&[b'x'; 32]).map(|s| s.len()), Ok(32));
        assert_eq!(
            Ssid::new(&[b'x'; 33]),
            Err(Error::SsidTooLong { len: 33 })
        );
        assert_eq!(
            Ssid::new(&[0u8; 255]),
            Err(Error::SsidTooLong { len: 255 })
        );
    }

    #[test]
    fn hidden_detection() {
        assert!(Ssid::empty().is_hidden());
        assert!(Ssid::new(&[0, 0, 0, 0]).unwrap().is_hidden());
        assert!(!Ssid::new(b"lab-ap-1").unwrap().is_hidden());
        assert!(!Ssid::new(&[0, 0, 1]).unwrap().is_hidden());
    }

    #[test]
    fn bytes_and_text() {
        let s = Ssid::new(b"lab-ap-1").unwrap();
        assert_eq!(s.as_bytes(), b"lab-ap-1");
        assert_eq!(s.as_str(), Some("lab-ap-1"));
        let raw = Ssid::new(&[0xff, 0xfe]).unwrap();
        assert_eq!(raw.as_str(), None);
        assert_eq!(raw.as_bytes(), &[0xff, 0xfe]);
    }

    #[test]
    fn equality_respects_length() {
        // "ab" and "ab\0" differ even though stored buffers share a prefix.
        assert_ne!(Ssid::new(b"ab").unwrap(), Ssid::new(b"ab\0").unwrap());
        assert_eq!(Ssid::new(b"ab").unwrap(), Ssid::new(b"ab").unwrap());
    }

    #[test]
    fn debug_does_not_reveal_content() {
        let s = Ssid::new(b"lab-ap-1").unwrap();
        let d = format!("{s:?}");
        assert!(!d.contains("lab"));
        assert!(d.contains("len: 8"));
        assert!(d.contains("hidden: false"));
    }
}
