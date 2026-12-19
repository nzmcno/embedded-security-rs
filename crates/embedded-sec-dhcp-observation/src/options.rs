//! DHCP options (RFC 2132): TLV iteration across the `options`, `file` and
//! `sname` fields with option overload (RFC 2131 §4.1, RFC 2132 §9.3), and
//! typed views of the options this crate analyzes.

use core::fmt;
use core::net::Ipv4Addr;

use crate::wire::exact_u32;
use crate::Error;

/// Option code: Pad (RFC 2132 §3.1).
pub const OPT_PAD: u8 = 0;
/// Option code: Subnet Mask (RFC 2132 §3.3).
pub const OPT_SUBNET_MASK: u8 = 1;
/// Option code: Router (RFC 2132 §3.5).
pub const OPT_ROUTER: u8 = 3;
/// Option code: Domain Name Server (RFC 2132 §3.8).
pub const OPT_DNS_SERVERS: u8 = 6;
/// Option code: Domain Name (RFC 2132 §3.17).
pub const OPT_DOMAIN_NAME: u8 = 15;
/// Option code: Requested IP Address (RFC 2132 §9.1).
pub const OPT_REQUESTED_IP: u8 = 50;
/// Option code: IP Address Lease Time (RFC 2132 §9.2).
pub const OPT_LEASE_TIME: u8 = 51;
/// Option code: Option Overload (RFC 2132 §9.3).
pub const OPT_OVERLOAD: u8 = 52;
/// Option code: DHCP Message Type (RFC 2132 §9.6).
pub const OPT_MESSAGE_TYPE: u8 = 53;
/// Option code: Server Identifier (RFC 2132 §9.7).
pub const OPT_SERVER_ID: u8 = 54;
/// Option code: Parameter Request List (RFC 2132 §9.8).
pub const OPT_PARAMETER_REQUEST_LIST: u8 = 55;
/// Option code: Renewal (T1) Time Value (RFC 2132 §9.11).
pub const OPT_RENEWAL_T1: u8 = 58;
/// Option code: Rebinding (T2) Time Value (RFC 2132 §9.12).
pub const OPT_REBINDING_T2: u8 = 59;
/// Option code: Client Identifier (RFC 2132 §9.14).
pub const OPT_CLIENT_ID: u8 = 61;
/// Option code: End (RFC 2132 §3.2).
pub const OPT_END: u8 = 255;

/// Infinite lease time (RFC 2131 §3.3).
pub const INFINITE_LEASE: u32 = 0xFFFF_FFFF;

/// Message field an option was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// The variable-length `options` field after the magic cookie.
    Options,
    /// The 128-octet `file` field (overload value 1 or 3).
    File,
    /// The 64-octet `sname` field (overload value 2 or 3).
    Sname,
}

const FIELDS: [Field; 3] = [Field::Options, Field::File, Field::Sname];

/// DHCP message type (option 53, RFC 2132 §9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MessageType {
    /// 1
    Discover,
    /// 2
    Offer,
    /// 3
    Request,
    /// 4
    Decline,
    /// 5
    Ack,
    /// 6
    Nak,
    /// 7
    Release,
    /// 8
    Inform,
    /// Any other value (e.g. RFC 3203 FORCERENEW, RFC 4388 lease query).
    Unknown(u8),
}

impl MessageType {
    /// Maps a numeric message type.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric code point.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Discover => 1,
            Self::Offer => 2,
            Self::Request => 3,
            Self::Decline => 4,
            Self::Ack => 5,
            Self::Nak => 6,
            Self::Release => 7,
            Self::Inform => 8,
            Self::Unknown(v) => v,
        }
    }

    /// `true` for types sent by servers (OFFER, ACK, NAK).
    #[must_use]
    pub const fn is_from_server(self) -> bool {
        matches!(self, Self::Offer | Self::Ack | Self::Nak)
    }

    /// `true` for types sent by clients (DISCOVER, REQUEST, DECLINE,
    /// RELEASE, INFORM).
    #[must_use]
    pub const fn is_from_client(self) -> bool {
        matches!(
            self,
            Self::Discover | Self::Request | Self::Decline | Self::Release | Self::Inform
        )
    }
}

/// Bytes whose content may identify a client or carry opaque data. `Debug`
/// prints only the length.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpaqueBytes<'a>(&'a [u8]);

impl<'a> OpaqueBytes<'a> {
    /// The raw bytes. Treat as personal data when exporting.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Length in octets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for OpaqueBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes redacted>", self.0.len())
    }
}

/// A validated list of IPv4 addresses (non-empty, length a multiple of 4).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddrList<'a>(&'a [u8]);

impl<'a> AddrList<'a> {
    fn new(data: &'a [u8]) -> Result<Self, Error> {
        if data.is_empty() || data.len() % 4 != 0 {
            return Err(Error::InvalidOptionLength);
        }
        Ok(Self(data))
    }

    /// Number of addresses.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len() / 4
    }

    /// Always `false` for a validated list; provided for API symmetry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.len() < 4
    }

    /// First address.
    #[must_use]
    pub fn first(&self) -> Option<Ipv4Addr> {
        self.iter().next()
    }

    /// Iterates over the addresses in order.
    #[must_use]
    pub fn iter(&self) -> AddrIter<'a> {
        AddrIter(self.0)
    }

    /// `true` if `addr` is in the list.
    #[must_use]
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        self.iter().any(|a| a == addr)
    }
}

impl fmt::Debug for AddrList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for AddrList<'a> {
    type Item = Ipv4Addr;
    type IntoIter = AddrIter<'a>;

    fn into_iter(self) -> AddrIter<'a> {
        self.iter()
    }
}

/// Iterator over an [`AddrList`].
#[derive(Debug, Clone)]
pub struct AddrIter<'a>(&'a [u8]);

impl Iterator for AddrIter<'_> {
    type Item = Ipv4Addr;

    fn next(&mut self) -> Option<Ipv4Addr> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(Ipv4Addr::from(*head))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.0.len() / 4;
        (n, Some(n))
    }
}

/// An option as found on the wire (never Pad or End).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawOption<'a> {
    /// Option code.
    pub code: u8,
    /// Option data (length octet excluded).
    pub data: &'a [u8],
    /// Field the option was read from.
    pub field: Field,
}

impl fmt::Debug for RawOption<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawOption")
            .field("code", &self.code)
            .field("len", &self.data.len())
            .field("field", &self.field)
            .finish()
    }
}

impl<'a> RawOption<'a> {
    /// Decodes the option into a typed view, validating its length.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOptionLength`] when the length does not match
    /// RFC 2132 for this code; [`Error::InvalidOverload`] for an option 52
    /// value other than 1, 2 or 3.
    pub fn view(&self) -> Result<OptionView<'a>, Error> {
        let d = self.data;
        let addr = || -> Result<Ipv4Addr, Error> {
            <[u8; 4]>::try_from(d)
                .map(Ipv4Addr::from)
                .map_err(|_| Error::InvalidOptionLength)
        };
        let secs = || exact_u32(d).ok_or(Error::InvalidOptionLength);
        let non_empty = |min: usize| {
            if d.len() >= min {
                Ok(d)
            } else {
                Err(Error::InvalidOptionLength)
            }
        };
        let single = || match d {
            [v] => Ok(*v),
            _ => Err(Error::InvalidOptionLength),
        };
        Ok(match self.code {
            OPT_SUBNET_MASK => OptionView::SubnetMask(addr()?),
            OPT_ROUTER => OptionView::Router(AddrList::new(d)?),
            OPT_DNS_SERVERS => OptionView::DnsServers(AddrList::new(d)?),
            OPT_DOMAIN_NAME => OptionView::DomainName(non_empty(1)?),
            OPT_REQUESTED_IP => OptionView::RequestedIp(addr()?),
            OPT_LEASE_TIME => OptionView::LeaseTime(secs()?),
            OPT_OVERLOAD => {
                let v = single()?;
                if !(1..=3).contains(&v) {
                    return Err(Error::InvalidOverload);
                }
                OptionView::Overload(v)
            }
            OPT_MESSAGE_TYPE => OptionView::MessageType(MessageType::from_u8(single()?)),
            OPT_SERVER_ID => OptionView::ServerId(addr()?),
            OPT_PARAMETER_REQUEST_LIST => OptionView::ParameterRequestList(non_empty(1)?),
            OPT_RENEWAL_T1 => OptionView::RenewalT1(secs()?),
            OPT_REBINDING_T2 => OptionView::RebindingT2(secs()?),
            OPT_CLIENT_ID => OptionView::ClientId(OpaqueBytes(non_empty(2)?)),
            code => OptionView::Unknown {
                code,
                data: OpaqueBytes(d),
            },
        })
    }
}

/// Typed option view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OptionView<'a> {
    /// 1: subnet mask.
    SubnetMask(Ipv4Addr),
    /// 3: routers, in order of preference.
    Router(AddrList<'a>),
    /// 6: DNS servers, in order of preference.
    DnsServers(AddrList<'a>),
    /// 15: domain name (not validated as a DNS name).
    DomainName(&'a [u8]),
    /// 50: requested IP address.
    RequestedIp(Ipv4Addr),
    /// 51: lease time in seconds ([`INFINITE_LEASE`] = infinite).
    LeaseTime(u32),
    /// 52: option overload (1 = file, 2 = sname, 3 = both).
    Overload(u8),
    /// 53: DHCP message type.
    MessageType(MessageType),
    /// 54: server identifier.
    ServerId(Ipv4Addr),
    /// 55: parameter request list (option codes).
    ParameterRequestList(&'a [u8]),
    /// 58: renewal (T1) time in seconds.
    RenewalT1(u32),
    /// 59: rebinding (T2) time in seconds.
    RebindingT2(u32),
    /// 61: client identifier (type octet + identifier). Redacted in `Debug`.
    ClientId(OpaqueBytes<'a>),
    /// Any other option. Data redacted in `Debug`.
    Unknown {
        /// Option code.
        code: u8,
        /// Option data.
        data: OpaqueBytes<'a>,
    },
}

/// End-of-field status, available after a field was fully iterated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FieldStatus {
    /// The field was iterated (always for `options`; for `file`/`sname`
    /// only when overloaded).
    pub visited: bool,
    /// An End option was found.
    pub end_seen: bool,
    /// A non-Pad octet follows the End option.
    pub data_after_end: bool,
}

/// Iterator over all options of a message, in RFC 2131 §4.1 order:
/// `options`, then `file` (overload bit 1), then `sname` (overload bit 2).
///
/// Only an overload option found in the `options` field with a valid value
/// (1..=3) is honoured. The iterator yields `Err` once and then stops. Work is
/// bounded by the field lengths and [`Limits::max_options`](crate::Limits).
#[derive(Clone)]
pub struct Options<'a> {
    fields: [&'a [u8]; 3],
    field: usize,
    pos: usize,
    overload: u8,
    yielded: u16,
    max_options: u16,
    status: [FieldStatus; 3],
    done: bool,
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("field", &FIELDS.get(self.field))
            .field("pos", &self.pos)
            .field("overload", &self.overload)
            .field("yielded", &self.yielded)
            .field("done", &self.done)
            .finish()
    }
}

impl<'a> Options<'a> {
    pub(crate) fn new(options: &'a [u8], file: &'a [u8], sname: &'a [u8], max_options: u16) -> Self {
        // The `options` field is always iterated; file/sname only on overload.
        let status = [
            FieldStatus {
                visited: true,
                ..FieldStatus::default()
            },
            FieldStatus::default(),
            FieldStatus::default(),
        ];
        Self {
            fields: [options, file, sname],
            field: 0,
            pos: 0,
            overload: 0,
            yielded: 0,
            max_options,
            status,
            done: false,
        }
    }

    /// Valid overload value seen in the `options` field so far (0 = none).
    #[must_use]
    pub const fn overload(&self) -> u8 {
        self.overload
    }

    /// End-of-field status for `field`. Complete once the iterator returned
    /// `None` (or an error, for fields up to the failing one).
    #[must_use]
    pub fn status(&self, field: Field) -> FieldStatus {
        let idx = match field {
            Field::Options => 0,
            Field::File => 1,
            Field::Sname => 2,
        };
        self.status.get(idx).copied().unwrap_or_default()
    }

    /// Fields to iterate after the current one, per the overload value.
    fn advance_field(&mut self) {
        let next = match self.field {
            0 if self.overload & 1 != 0 => 1,
            0 | 1 if self.overload & 2 != 0 => 2,
            _ => 3,
        };
        self.field = next;
        self.pos = 0;
        if let Some(s) = self.status.get_mut(next) {
            s.visited = true;
        }
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<RawOption<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let (Some(&data), Some(&field)) = (self.fields.get(self.field), FIELDS.get(self.field))
            else {
                self.done = true;
                return None;
            };
            let Some(&code) = data.get(self.pos) else {
                // Field ended without an End option.
                self.advance_field();
                continue;
            };
            match code {
                OPT_PAD => {
                    self.pos = self.pos.saturating_add(1);
                }
                OPT_END => {
                    let after = data.get(self.pos.saturating_add(1)..).unwrap_or(&[]);
                    if let Some(s) = self.status.get_mut(self.field) {
                        s.end_seen = true;
                        s.data_after_end = after.iter().any(|&b| b != OPT_PAD);
                    }
                    self.advance_field();
                }
                _ => {
                    if self.yielded >= self.max_options {
                        self.done = true;
                        return Some(Err(Error::TooManyOptions));
                    }
                    let len_pos = self.pos.saturating_add(1);
                    let Some(&len) = data.get(len_pos) else {
                        self.done = true;
                        return Some(Err(Error::OptionTruncated));
                    };
                    let start = len_pos.saturating_add(1);
                    let end = start.saturating_add(usize::from(len));
                    let Some(value) = data.get(start..end) else {
                        self.done = true;
                        return Some(Err(Error::OptionTruncated));
                    };
                    self.pos = end;
                    self.yielded = self.yielded.saturating_add(1);
                    if self.field == 0 && code == OPT_OVERLOAD {
                        if let [v @ 1..=3] = value {
                            self.overload = *v;
                        }
                    }
                    return Some(Ok(RawOption {
                        code,
                        data: value,
                        field,
                    }));
                }
            }
        }
    }
}

impl core::iter::FusedIterator for Options<'_> {}

/// First valid instance of each analyzed option.
///
/// Invalid instances (wrong length) are skipped; duplicates keep the first
/// value (RFC 3396 concatenation is not performed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct OptionSummary<'a> {
    /// Option 53.
    pub message_type: Option<MessageType>,
    /// Option 54.
    pub server_id: Option<Ipv4Addr>,
    /// Option 51.
    pub lease_time: Option<u32>,
    /// Option 58.
    pub renewal_t1: Option<u32>,
    /// Option 59.
    pub rebinding_t2: Option<u32>,
    /// Option 1.
    pub subnet_mask: Option<Ipv4Addr>,
    /// Option 3.
    pub routers: Option<AddrList<'a>>,
    /// Option 6.
    pub dns_servers: Option<AddrList<'a>>,
    /// Option 15.
    pub domain_name: Option<&'a [u8]>,
    /// Option 50.
    pub requested_ip: Option<Ipv4Addr>,
    /// Option 61.
    pub client_id: Option<OpaqueBytes<'a>>,
    /// Option 55.
    pub parameter_requests: Option<&'a [u8]>,
    /// Option 52.
    pub overload: Option<u8>,
    /// Number of options read (Pad/End excluded, invalid ones included).
    pub option_count: u16,
}

impl<'a> OptionSummary<'a> {
    /// Records one typed option, keeping the first instance of each.
    pub fn absorb(&mut self, view: OptionView<'a>) {
        fn keep<T>(slot: &mut Option<T>, v: T) {
            if slot.is_none() {
                *slot = Some(v);
            }
        }
        match view {
            OptionView::SubnetMask(v) => keep(&mut self.subnet_mask, v),
            OptionView::Router(v) => keep(&mut self.routers, v),
            OptionView::DnsServers(v) => keep(&mut self.dns_servers, v),
            OptionView::DomainName(v) => keep(&mut self.domain_name, v),
            OptionView::RequestedIp(v) => keep(&mut self.requested_ip, v),
            OptionView::LeaseTime(v) => keep(&mut self.lease_time, v),
            OptionView::Overload(v) => keep(&mut self.overload, v),
            OptionView::MessageType(v) => keep(&mut self.message_type, v),
            OptionView::ServerId(v) => keep(&mut self.server_id, v),
            OptionView::ParameterRequestList(v) => keep(&mut self.parameter_requests, v),
            OptionView::RenewalT1(v) => keep(&mut self.renewal_t1, v),
            OptionView::RebindingT2(v) => keep(&mut self.rebinding_t2, v),
            OptionView::ClientId(v) => keep(&mut self.client_id, v),
            OptionView::Unknown { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn collect<'a>(it: Options<'a>) -> Vec<Result<RawOption<'a>, Error>> {
        it.collect()
    }

    #[test]
    fn pad_and_end_are_skipped() {
        // Pad, msg type (53,1,1), Pad, End, Pad
        let opts = [0, 53, 1, 1, 0, 255, 0];
        let mut it = Options::new(&opts, &[], &[], 255);
        let o = it.next().unwrap().unwrap();
        assert_eq!((o.code, o.data, o.field), (53, &[1u8][..], Field::Options));
        assert!(it.next().is_none());
        let s = it.status(Field::Options);
        assert!(s.visited && s.end_seen && !s.data_after_end);
        assert!(!it.status(Field::File).visited);
    }

    #[test]
    fn missing_end_and_data_after_end() {
        let no_end = [53, 1, 1];
        let mut it = Options::new(&no_end, &[], &[], 255);
        assert_eq!(collect(it.clone()).len(), 1);
        while it.next().is_some() {}
        assert!(!it.status(Field::Options).end_seen);

        let junk = [255, 0, 7];
        let mut it = Options::new(&junk, &[], &[], 255);
        assert!(it.next().is_none());
        assert!(it.status(Field::Options).data_after_end);
    }

    #[test]
    fn truncated_option() {
        // length octet missing
        assert_eq!(
            collect(Options::new(&[53], &[], &[], 255)),
            std::vec![Err(Error::OptionTruncated)]
        );
        // data shorter than length
        assert_eq!(
            collect(Options::new(&[54, 4, 192, 0], &[], &[], 255)),
            std::vec![Err(Error::OptionTruncated)]
        );
    }

    #[test]
    fn overload_order_options_file_sname() {
        // options: overload=3, End ; file: code 200 len 0, End ; sname: code 201 len 0, End
        let opts = [52, 1, 3, 255];
        let file = [200, 0, 255, 0, 0];
        let sname = [201, 0, 255];
        let got: Vec<(u8, Field)> = Options::new(&opts, &file, &sname, 255)
            .map(|r| r.map(|o| (o.code, o.field)).unwrap())
            .collect();
        assert_eq!(got, std::vec![(52, Field::Options), (200, Field::File), (201, Field::Sname)]);
    }

    #[test]
    fn overload_only_sname_and_invalid_values() {
        let file = [200, 0, 255];
        let sname = [201, 0, 255];
        let codes = |opts: &[u8]| -> Vec<u8> {
            Options::new(opts, &file, &sname, 255)
                .map(|r| r.unwrap().code)
                .collect()
        };
        assert_eq!(codes(&[52, 1, 2, 255]), std::vec![52, 201]);
        assert_eq!(codes(&[52, 1, 1, 255]), std::vec![52, 200]);
        // Value 4 is invalid: not honoured.
        assert_eq!(codes(&[52, 1, 4, 255]), std::vec![52]);
        // Wrong length: not honoured.
        assert_eq!(codes(&[52, 2, 3, 0, 255]), std::vec![52]);
    }

    #[test]
    fn overload_inside_file_is_ignored() {
        // options: overload=1 ; file: overload=2 (must not enable sname)
        let opts = [52, 1, 1, 255];
        let file = [52, 1, 2, 255];
        let sname = [201, 0, 255];
        let n = Options::new(&opts, &file, &sname, 255).count();
        assert_eq!(n, 2);
    }

    #[test]
    fn option_limit() {
        let opts = [200, 0, 201, 0, 202, 0, 255];
        let r = collect(Options::new(&opts, &[], &[], 2));
        assert_eq!(r.len(), 3);
        assert_eq!(r[2], Err(Error::TooManyOptions));
        assert_eq!(collect(Options::new(&opts, &[], &[], 3)).len(), 3);
    }

    fn raw(code: u8, data: &[u8]) -> RawOption<'_> {
        RawOption {
            code,
            data,
            field: Field::Options,
        }
    }

    #[test]
    fn typed_view_lengths() {
        assert_eq!(
            raw(1, &[255, 255, 255, 0]).view(),
            Ok(OptionView::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)))
        );
        assert_eq!(raw(1, &[255, 255, 255]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(3, &[]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(3, &[1, 2, 3, 4, 5]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(51, &[0, 0, 0x0E, 0x10]).view(), Ok(OptionView::LeaseTime(3600)));
        assert_eq!(raw(51, &[0, 0, 0x0E]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(53, &[2]).view(), Ok(OptionView::MessageType(MessageType::Offer)));
        assert_eq!(raw(53, &[]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(53, &[2, 2]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(52, &[0]).view(), Err(Error::InvalidOverload));
        assert_eq!(raw(52, &[3]).view(), Ok(OptionView::Overload(3)));
        assert_eq!(raw(61, &[1]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(15, &[]).view(), Err(Error::InvalidOptionLength));
        assert_eq!(raw(55, &[1, 3, 6]).view(), Ok(OptionView::ParameterRequestList(&[1, 3, 6])));
        assert!(matches!(raw(250, &[9]).view(), Ok(OptionView::Unknown { code: 250, .. })));
    }

    #[test]
    fn addr_list_iteration() {
        let data = [192, 0, 2, 1, 192, 0, 2, 2];
        let OptionView::DnsServers(list) = raw(6, &data).view().unwrap() else {
            panic!("expected DNS servers");
        };
        assert_eq!(list.len(), 2);
        assert_eq!(list.first(), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(list.contains(Ipv4Addr::new(192, 0, 2, 2)));
        assert!(!list.contains(Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(list.iter().count(), 2);
    }

    #[test]
    fn client_id_debug_is_redacted() {
        let v = raw(61, &[1, 0x02, 0, 0, 0, 0, 0x01]).view().unwrap();
        let s = std::format!("{v:?}");
        assert!(s.contains("7 bytes redacted"));
        assert!(!s.contains("0x02") && !s.contains(", 2,"));
    }

    #[test]
    fn summary_keeps_first_instance() {
        let mut s = OptionSummary::default();
        s.absorb(OptionView::LeaseTime(100));
        s.absorb(OptionView::LeaseTime(200));
        assert_eq!(s.lease_time, Some(100));
    }

    #[test]
    fn message_type_round_trip() {
        for v in 0u8..=255 {
            assert_eq!(MessageType::from_u8(v).to_u8(), v);
        }
        assert!(MessageType::Offer.is_from_server());
        assert!(MessageType::Inform.is_from_client());
        assert!(!MessageType::Unknown(9).is_from_server());
    }
}
