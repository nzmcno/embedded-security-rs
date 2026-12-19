//! Minimal CBOR (RFC 8949) encoder into a caller-provided buffer.
//!
//! Supported: major types 0 (unsigned), 1 (negative), 2 (byte string),
//! 3 (text string), 4 (array, definite length), 5 (map, definite length) and
//! the simple values false/true/null/undefined of major type 7. Argument
//! encoding is always the shortest form ("preferred serialization",
//! RFC 8949 §4.1). Not supported: tags (major type 6), floats, indefinite
//! lengths, other simple values.

use core::fmt;

use crate::{Error, Scalar};

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_SIMPLE: u8 = 7;

const SIMPLE_FALSE: u64 = 20;
const SIMPLE_TRUE: u64 = 21;
const SIMPLE_NULL: u64 = 22;
const SIMPLE_UNDEFINED: u64 = 23;

/// Maximum encoded size of a data item head (initial byte + 8-byte argument).
pub const MAX_HEAD_LEN: usize = 9;

/// Encodes a CBOR head (RFC 8949 §3) with the shortest argument form.
///
/// Returns the head bytes and the number of valid bytes (1, 2, 3, 5 or 9).
#[must_use]
pub fn encode_head(major: u8, arg: u64) -> ([u8; MAX_HEAD_LEN], usize) {
    let mut h = [0u8; MAX_HEAD_LEN];
    let mt = (major & 0x07) << 5;
    let n = if arg < 24 {
        h[0] = mt | (arg as u8);
        1
    } else if arg <= 0xff {
        h[0] = mt | 24;
        h[1] = arg as u8;
        2
    } else if arg <= 0xffff {
        h[0] = mt | 25;
        h[1..3].copy_from_slice(&(arg as u16).to_be_bytes());
        3
    } else if arg <= 0xffff_ffff {
        h[0] = mt | 26;
        h[1..5].copy_from_slice(&(arg as u32).to_be_bytes());
        5
    } else {
        h[0] = mt | 27;
        h[1..9].copy_from_slice(&arg.to_be_bytes());
        9
    };
    (h, n)
}

/// Allocation-free CBOR encoder writing into `&mut [u8]`.
///
/// Every data item is written completely or not at all: on
/// [`Error::BufferFull`] the buffer and the encoder state are unchanged.
/// Definite-length containers are tracked (up to `DEPTH` open at once) so
/// [`CborEncoder::finish`] can reject incomplete output. Several top-level
/// items may be written (a CBOR sequence, RFC 8742).
///
/// Map keys are not checked for type, order or uniqueness.
///
/// ```rust
/// use embedded_sec_report_export::CborEncoder;
///
/// let mut buf = [0u8; 16];
/// let mut c = CborEncoder::<4>::new(&mut buf);
/// c.array(3)?;
/// c.u64(1)?;
/// c.u64(2)?;
/// c.u64(3)?;
/// // RFC 8949 Appendix A: [1, 2, 3] -> 0x83010203
/// assert_eq!(c.finish()?, &[0x83, 0x01, 0x02, 0x03]);
/// # Ok::<(), embedded_sec_report_export::Error>(())
/// ```
pub struct CborEncoder<'a, const DEPTH: usize> {
    buf: &'a mut [u8],
    len: usize,
    /// Items still expected by each open container (always > 0).
    remaining: [u64; DEPTH],
    depth: usize,
}

impl<'a, const DEPTH: usize> CborEncoder<'a, DEPTH> {
    /// Creates an encoder writing from the start of `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            remaining: [0; DEPTH],
            depth: 0,
        }
    }

    /// Bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The encoded bytes so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Number of open containers.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// `true` if no container is open.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.depth == 0
    }

    /// Encodes an unsigned integer (major type 0).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`].
    pub fn u64(&mut self, v: u64) -> Result<(), Error> {
        self.put(MAJOR_UNSIGNED, v, &[])?;
        self.complete_item();
        Ok(())
    }

    /// Encodes a signed integer (major type 0 for `v >= 0`, else major type 1
    /// with argument `-1 - v`).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`].
    pub fn i64(&mut self, v: i64) -> Result<(), Error> {
        if v >= 0 {
            self.put(MAJOR_UNSIGNED, v.unsigned_abs(), &[])?;
        } else {
            // For negative v, -1 - v == !v (two's complement), which is >= 0.
            self.put(MAJOR_NEGATIVE, (!v).unsigned_abs(), &[])?;
        }
        self.complete_item();
        Ok(())
    }

    /// Encodes `false` (0xf4) or `true` (0xf5).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`].
    pub fn bool(&mut self, v: bool) -> Result<(), Error> {
        self.simple(if v { SIMPLE_TRUE } else { SIMPLE_FALSE })
    }

    /// Encodes `null` (0xf6).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`].
    pub fn null(&mut self) -> Result<(), Error> {
        self.simple(SIMPLE_NULL)
    }

    /// Encodes `undefined` (0xf7).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`].
    pub fn undefined(&mut self) -> Result<(), Error> {
        self.simple(SIMPLE_UNDEFINED)
    }

    /// Encodes a definite-length byte string (major type 2).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] or [`Error::LengthOverflow`].
    pub fn bytes(&mut self, b: &[u8]) -> Result<(), Error> {
        let n = u64::try_from(b.len()).map_err(|_| Error::LengthOverflow)?;
        self.put(MAJOR_BYTES, n, b)?;
        self.complete_item();
        Ok(())
    }

    /// Encodes a definite-length UTF-8 text string (major type 3).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] or [`Error::LengthOverflow`].
    pub fn str(&mut self, s: &str) -> Result<(), Error> {
        let n = u64::try_from(s.len()).map_err(|_| Error::LengthOverflow)?;
        self.put(MAJOR_TEXT, n, s.as_bytes())?;
        self.complete_item();
        Ok(())
    }

    /// Encodes any [`Scalar`] (`Bytes` as a byte string).
    ///
    /// # Errors
    ///
    /// As the specific methods.
    pub fn value(&mut self, v: Scalar<'_>) -> Result<(), Error> {
        match v {
            Scalar::Null => self.null(),
            Scalar::Bool(b) => self.bool(b),
            Scalar::U64(n) => self.u64(n),
            Scalar::I64(n) => self.i64(n),
            Scalar::Str(s) => self.str(s),
            Scalar::Bytes(b) => self.bytes(b),
        }
    }

    /// Starts a definite-length array of `len` items (major type 4).
    ///
    /// The next `len` data items (each possibly a nested container) fill it.
    /// `len == 0` produces a complete empty array.
    ///
    /// # Errors
    ///
    /// [`Error::DepthExceeded`] (for `len > 0` with `DEPTH` containers open)
    /// or [`Error::BufferFull`].
    pub fn array(&mut self, len: u64) -> Result<(), Error> {
        self.container(MAJOR_ARRAY, len, len)
    }

    /// Starts a definite-length map of `pairs` key/value pairs (major type 5).
    ///
    /// The next `2 × pairs` data items fill it (key, value, key, value, …).
    ///
    /// # Errors
    ///
    /// [`Error::LengthOverflow`] if `2 × pairs` overflows `u64`, otherwise as
    /// [`CborEncoder::array`].
    pub fn map(&mut self, pairs: u64) -> Result<(), Error> {
        let items = pairs.checked_mul(2).ok_or(Error::LengthOverflow)?;
        self.container(MAJOR_MAP, pairs, items)
    }

    /// Checks that no container is open and returns the encoded bytes.
    ///
    /// An encoder with nothing written finishes successfully with an empty
    /// slice (an empty CBOR sequence).
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] if a container still expects items.
    pub fn finish(self) -> Result<&'a [u8], Error> {
        if self.depth != 0 {
            return Err(Error::Incomplete);
        }
        let Self { buf, len, .. } = self;
        let buf: &'a [u8] = buf;
        buf.get(..len).ok_or(Error::Incomplete)
    }

    fn simple(&mut self, value: u64) -> Result<(), Error> {
        self.put(MAJOR_SIMPLE, value, &[])?;
        self.complete_item();
        Ok(())
    }

    fn container(&mut self, major: u8, arg: u64, items: u64) -> Result<(), Error> {
        if items == 0 {
            self.put(major, arg, &[])?;
            self.complete_item();
            return Ok(());
        }
        if self.depth >= DEPTH {
            return Err(Error::DepthExceeded);
        }
        self.put(major, arg, &[])?;
        match self.remaining.get_mut(self.depth) {
            Some(slot) => *slot = items,
            // Unreachable: depth < DEPTH was checked above.
            None => return Err(Error::DepthExceeded),
        }
        self.depth += 1;
        Ok(())
    }

    /// Writes head + payload atomically.
    fn put(&mut self, major: u8, arg: u64, payload: &[u8]) -> Result<(), Error> {
        let (head, head_len) = encode_head(major, arg);
        let head = head.get(..head_len).ok_or(Error::BufferFull)?;
        let total = head_len
            .checked_add(payload.len())
            .ok_or(Error::BufferFull)?;
        let end = self.len.checked_add(total).ok_or(Error::BufferFull)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(Error::BufferFull)?;
        let (dst_head, dst_payload) = dst
            .split_at_mut_checked(head_len)
            .ok_or(Error::BufferFull)?;
        dst_head.copy_from_slice(head);
        dst_payload.copy_from_slice(payload);
        self.len = end;
        Ok(())
    }

    /// Records that one data item finished at the current level and closes
    /// every container that thereby became full.
    fn complete_item(&mut self) {
        while let Some(top) = self.depth.checked_sub(1) {
            let Some(slot) = self.remaining.get_mut(top) else {
                break;
            };
            *slot = slot.saturating_sub(1);
            if *slot > 0 {
                break;
            }
            // The container is complete and counts as one item of its parent.
            self.depth = top;
        }
    }
}

impl<const DEPTH: usize> fmt::Debug for CborEncoder<'_, DEPTH> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CborEncoder")
            .field("len", &self.len)
            .field("capacity", &self.buf.len())
            .field("depth", &self.depth)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_boundaries() {
        // Hand-derived from RFC 8949 §3: thresholds 24, 0x100, 0x1_0000, 0x1_0000_0000.
        let cases: [(u64, &[u8]); 9] = [
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (0xff, &[0x18, 0xff]),
            (0x100, &[0x19, 0x01, 0x00]),
            (0xffff, &[0x19, 0xff, 0xff]),
            (0x1_0000, &[0x1a, 0x00, 0x01, 0x00, 0x00]),
            (0xffff_ffff, &[0x1a, 0xff, 0xff, 0xff, 0xff]),
            (0x1_0000_0000, &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        ];
        for (arg, want) in cases {
            let (h, n) = encode_head(0, arg);
            assert_eq!(&h[..n], want, "arg {arg}");
        }
        let (h, n) = encode_head(7, 22);
        assert_eq!(&h[..n], &[0xf6]);
    }

    #[test]
    fn buffer_full_is_atomic() {
        let mut buf = [0u8; 3];
        let mut c = CborEncoder::<2>::new(&mut buf);
        c.u64(1).unwrap();
        // "abc" needs 4 bytes; only 2 remain.
        assert_eq!(c.str("abc"), Err(Error::BufferFull));
        assert_eq!(c.len(), 1);
        assert_eq!(c.array(1000), Err(Error::BufferFull)); // 3-byte head
        assert_eq!(c.depth(), 0);
        c.u64(24).unwrap(); // 2 bytes fit exactly
        assert_eq!(c.finish().unwrap(), &[0x01, 0x18, 0x18]);
    }

    #[test]
    fn nested_containers_close_automatically() {
        let mut buf = [0u8; 16];
        let mut c = CborEncoder::<2>::new(&mut buf);
        c.array(2).unwrap();
        c.array(1).unwrap();
        assert_eq!(c.depth(), 2);
        c.u64(5).unwrap(); // closes inner, outer still needs one
        assert_eq!(c.depth(), 1);
        c.array(0).unwrap(); // empty array is a complete item -> closes outer
        assert_eq!(c.depth(), 0);
        assert!(c.is_complete());
        assert_eq!(c.finish().unwrap(), &[0x82, 0x81, 0x05, 0x80]);
    }

    #[test]
    fn depth_limit() {
        let mut buf = [0u8; 8];
        let mut c = CborEncoder::<1>::new(&mut buf);
        c.array(1).unwrap();
        assert_eq!(c.array(1), Err(Error::DepthExceeded));
        assert_eq!(c.len(), 1);
        c.map(0).unwrap(); // empty containers need no slot
        assert_eq!(c.finish().unwrap(), &[0x81, 0xa0]);
    }

    #[test]
    fn map_length_overflow() {
        let mut buf = [0u8; 16];
        let mut c = CborEncoder::<1>::new(&mut buf);
        assert_eq!(c.map(u64::MAX), Err(Error::LengthOverflow));
        assert_eq!(c.map(u64::MAX / 2 + 1), Err(Error::LengthOverflow));
        assert!(c.is_empty());
    }

    #[test]
    fn incomplete_finish() {
        let mut buf = [0u8; 8];
        let mut c = CborEncoder::<1>::new(&mut buf);
        c.map(1).unwrap();
        c.str("k").unwrap();
        assert_eq!(c.finish(), Err(Error::Incomplete));
    }

    #[test]
    fn i64_extremes() {
        // Hand-derived: i64::MIN = -2^63 -> argument 2^63 - 1 = 0x7fff_ffff_ffff_ffff.
        let mut buf = [0u8; 18];
        let mut c = CborEncoder::<0>::new(&mut buf);
        c.i64(i64::MIN).unwrap();
        c.i64(i64::MAX).unwrap();
        assert_eq!(
            c.finish().unwrap(),
            &[
                0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
                0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ]
        );
    }
}
