//! The fixed BOOTP/DHCP header (RFC 2131 §2, Figure 1) and magic cookie.
//!
//! ```text
//! off  len  field
//!   0    1  op        1 = BOOTREQUEST, 2 = BOOTREPLY
//!   1    1  htype     hardware address type (1 = Ethernet)
//!   2    1  hlen      hardware address length
//!   3    1  hops      relay hop count
//!   4    4  xid       transaction id
//!   8    2  secs      seconds since the client began
//!  10    2  flags     bit 15 = broadcast, others must be zero
//!  12    4  ciaddr    client address
//!  16    4  yiaddr    "your" (offered) address
//!  20    4  siaddr    next server address
//!  24    4  giaddr    relay agent address
//!  28   16  chaddr    client hardware address
//!  44   64  sname     server host name (or options, if overloaded)
//! 108  128  file      boot file name (or options, if overloaded)
//! 236    4  cookie    99.130.83.99
//! 240    -  options
//! ```

use core::fmt;
use core::net::Ipv4Addr;

use crate::options::{OptionSummary, Options};
use crate::wire::{ipv4_at, u16_at, u32_at};
use crate::Error;

/// Length of the fixed header before the magic cookie.
pub const FIXED_HEADER_LEN: usize = 236;
/// Magic cookie 99.130.83.99 (RFC 2131 §3, RFC 1497).
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Minimum accepted message length: fixed header plus cookie.
pub const MIN_MESSAGE_LEN: usize = FIXED_HEADER_LEN + 4;
/// Broadcast flag bit (RFC 2131 §2).
pub const FLAG_BROADCAST: u16 = 0x8000;

/// Reader limits. Construct with [`Limits::default`] and adjust fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Longest accepted message (default 4096 octets).
    pub max_message_len: usize,
    /// Most options read across all fields (default 255).
    pub max_options: u16,
}

impl Limits {
    /// Default limits.
    pub const DEFAULT: Self = Self {
        max_message_len: 4096,
        max_options: 255,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// BOOTP operation code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Op {
    /// 1: client to server.
    BootRequest,
    /// 2: server to client.
    BootReply,
    /// Any other value.
    Unknown(u8),
}

impl Op {
    /// Maps a numeric op.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::BootRequest,
            2 => Self::BootReply,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric code point.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::BootRequest => 1,
            Self::BootReply => 2,
            Self::Unknown(v) => v,
        }
    }
}

/// A DHCPv4 message with a validated fixed header and magic cookie.
///
/// `Debug` redacts the client hardware address.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    op: Op,
    htype: u8,
    hlen: u8,
    hops: u8,
    xid: u32,
    secs: u16,
    flags: u16,
    ciaddr: Ipv4Addr,
    yiaddr: Ipv4Addr,
    siaddr: Ipv4Addr,
    giaddr: Ipv4Addr,
    chaddr: &'a [u8],
    sname: &'a [u8],
    file: &'a [u8],
    options: &'a [u8],
    limits: Limits,
}

impl<'a> Message<'a> {
    /// Validates length, fixed header and magic cookie.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`], [`Error::Truncated`], [`Error::BadMagicCookie`].
    pub fn parse(bytes: &'a [u8], limits: Limits) -> Result<Self, Error> {
        if bytes.len() > limits.max_message_len {
            return Err(Error::TooLong);
        }
        if bytes.len() < MIN_MESSAGE_LEN {
            return Err(Error::Truncated);
        }
        let cookie = bytes.get(FIXED_HEADER_LEN..MIN_MESSAGE_LEN).ok_or(Error::Truncated)?;
        if cookie != MAGIC_COOKIE {
            return Err(Error::BadMagicCookie);
        }
        let octet = |off: usize| bytes.get(off).copied().ok_or(Error::Truncated);
        let addr = |off: usize| ipv4_at(bytes, off).ok_or(Error::Truncated);
        let slice = |from: usize, to: usize| bytes.get(from..to).ok_or(Error::Truncated);
        Ok(Self {
            op: Op::from_u8(octet(0)?),
            htype: octet(1)?,
            hlen: octet(2)?,
            hops: octet(3)?,
            xid: u32_at(bytes, 4).ok_or(Error::Truncated)?,
            secs: u16_at(bytes, 8).ok_or(Error::Truncated)?,
            flags: u16_at(bytes, 10).ok_or(Error::Truncated)?,
            ciaddr: addr(12)?,
            yiaddr: addr(16)?,
            siaddr: addr(20)?,
            giaddr: addr(24)?,
            chaddr: slice(28, 44)?,
            sname: slice(44, 108)?,
            file: slice(108, FIXED_HEADER_LEN)?,
            options: slice(MIN_MESSAGE_LEN, bytes.len())?,
            limits,
        })
    }

    /// Operation code.
    #[must_use]
    pub const fn op(&self) -> Op {
        self.op
    }

    /// Hardware address type (1 = Ethernet).
    #[must_use]
    pub const fn htype(&self) -> u8 {
        self.htype
    }

    /// Hardware address length as sent (may exceed 16 in malformed input).
    #[must_use]
    pub const fn hlen(&self) -> u8 {
        self.hlen
    }

    /// Relay hop count.
    #[must_use]
    pub const fn hops(&self) -> u8 {
        self.hops
    }

    /// Transaction id.
    #[must_use]
    pub const fn xid(&self) -> u32 {
        self.xid
    }

    /// Seconds elapsed since the client began acquisition.
    #[must_use]
    pub const fn secs(&self) -> u16 {
        self.secs
    }

    /// Raw flags word.
    #[must_use]
    pub const fn flags(&self) -> u16 {
        self.flags
    }

    /// Broadcast flag.
    #[must_use]
    pub const fn broadcast(&self) -> bool {
        self.flags & FLAG_BROADCAST != 0
    }

    /// Client IP address.
    #[must_use]
    pub const fn ciaddr(&self) -> Ipv4Addr {
        self.ciaddr
    }

    /// Offered ("your") IP address.
    #[must_use]
    pub const fn yiaddr(&self) -> Ipv4Addr {
        self.yiaddr
    }

    /// Next-server IP address.
    #[must_use]
    pub const fn siaddr(&self) -> Ipv4Addr {
        self.siaddr
    }

    /// Relay agent IP address.
    #[must_use]
    pub const fn giaddr(&self) -> Ipv4Addr {
        self.giaddr
    }

    /// Client hardware address: the first `min(hlen, 16)` octets of `chaddr`.
    /// This is an identifier; treat it as personal data when exporting.
    #[must_use]
    pub fn client_hw_addr(&self) -> &'a [u8] {
        let n = usize::from(self.hlen).min(self.chaddr.len());
        self.chaddr.get(..n).unwrap_or(&[])
    }

    /// Raw 64-octet `sname` field.
    #[must_use]
    pub const fn sname(&self) -> &'a [u8] {
        self.sname
    }

    /// Raw 128-octet `file` field.
    #[must_use]
    pub const fn file(&self) -> &'a [u8] {
        self.file
    }

    /// Raw `options` field (after the magic cookie).
    #[must_use]
    pub const fn options_field(&self) -> &'a [u8] {
        self.options
    }

    /// Iterates over all options, honouring option overload.
    #[must_use]
    pub fn options(&self) -> Options<'a> {
        Options::new(self.options, self.file, self.sname, self.limits.max_options)
    }

    /// Collects the first valid instance of each analyzed option. Options
    /// with invalid lengths are skipped (use [`crate::analyze`] to see them).
    ///
    /// # Errors
    ///
    /// [`Error::OptionTruncated`] or [`Error::TooManyOptions`].
    pub fn summary(&self) -> Result<OptionSummary<'a>, Error> {
        let mut summary = OptionSummary::default();
        for raw in self.options() {
            let raw = raw?;
            summary.option_count = summary.option_count.saturating_add(1);
            if let Ok(view) = raw.view() {
                summary.absorb(view);
            }
        }
        Ok(summary)
    }
}

impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("op", &self.op)
            .field("htype", &self.htype)
            .field("hlen", &self.hlen)
            .field("hops", &self.hops)
            .field("xid", &self.xid)
            .field("secs", &self.secs)
            .field("flags", &self.flags)
            .field("ciaddr", &self.ciaddr)
            .field("yiaddr", &self.yiaddr)
            .field("siaddr", &self.siaddr)
            .field("giaddr", &self.giaddr)
            .field("chaddr", &"<redacted>")
            .field("options_len", &self.options.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// 240-octet BOOTREPLY skeleton with cookie and no options.
    fn skeleton() -> Vec<u8> {
        let mut m = std::vec![0u8; MIN_MESSAGE_LEN];
        m[0] = 2; // BOOTREPLY
        m[1] = 1; // Ethernet
        m[2] = 6; // hlen
        m[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes()); // xid
        m[10] = 0x80; // broadcast flag
        m[16..20].copy_from_slice(&[192, 0, 2, 10]); // yiaddr
        m[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]); // chaddr (locally administered)
        m[236..240].copy_from_slice(&MAGIC_COOKIE);
        m
    }

    #[test]
    fn parses_fixed_header() {
        let m = skeleton();
        let msg = Message::parse(&m, Limits::default()).unwrap();
        assert_eq!(msg.op(), Op::BootReply);
        assert_eq!(msg.htype(), 1);
        assert_eq!(msg.xid(), 0x0102_0304);
        assert!(msg.broadcast());
        assert_eq!(msg.yiaddr(), Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(msg.client_hw_addr(), &[0x02, 0, 0, 0, 0, 0x01]);
        assert_eq!(msg.sname().len(), 64);
        assert_eq!(msg.file().len(), 128);
        assert!(msg.options_field().is_empty());
        assert_eq!(msg.options().count(), 0);
    }

    #[test]
    fn length_boundaries() {
        let m = skeleton();
        assert!(Message::parse(&m[..MIN_MESSAGE_LEN], Limits::default()).is_ok());
        assert_eq!(
            Message::parse(&m[..MIN_MESSAGE_LEN - 1], Limits::default()).unwrap_err(),
            Error::Truncated
        );
        assert_eq!(Message::parse(&[], Limits::default()).unwrap_err(), Error::Truncated);
        let mut limits = Limits::default();
        limits.max_message_len = MIN_MESSAGE_LEN - 1;
        assert_eq!(Message::parse(&m, limits).unwrap_err(), Error::TooLong);
    }

    #[test]
    fn bad_cookie() {
        let mut m = skeleton();
        m[239] = 0x62;
        assert_eq!(Message::parse(&m, Limits::default()).unwrap_err(), Error::BadMagicCookie);
    }

    #[test]
    fn hlen_is_clamped() {
        let mut m = skeleton();
        m[2] = 200;
        let msg = Message::parse(&m, Limits::default()).unwrap();
        assert_eq!(msg.hlen(), 200);
        assert_eq!(msg.client_hw_addr().len(), 16);
    }

    #[test]
    fn debug_redacts_chaddr() {
        let m = skeleton();
        let msg = Message::parse(&m, Limits::default()).unwrap();
        let s = std::format!("{msg:?}");
        assert!(s.contains("<redacted>"));
    }

    #[test]
    fn op_round_trip() {
        for v in 0u8..=255 {
            assert_eq!(Op::from_u8(v).to_u8(), v);
        }
    }
}
