//! Optional `serde::Serialize` implementations (feature `serde`).
//!
//! The impls are hand-written, with no derive macro dependency. Deserialization is not
//! offered, because inventories should only be built from validated observations.
//! `BoundedText` serializes as bytes (`serialize_bytes`). How bytes appear depends on the
//! serializer, for example a JSON array of numbers.
//!
//! # Raw vs. redacted output
//!
//! `Serialize for ServiceRecord` (and `ServiceKey`) emits **raw values**: the full host
//! address and the complete stored banner bytes. Treat that output as personal and possibly
//! sensitive data (standards: identifiers are personal data, and banners may carry host names
//! or tokens). For export, wrap the record in [`RedactedRecord`]. It applies the same
//! [`ExportOptions`] as the JSON Lines exporter ([`crate::write_record`]): address prefix
//! truncation per [`AddressRedaction`](crate::AddressRedaction). Banner bytes are dropped
//! when `include_banner` is `false`. The banner length and truncation flag are always kept.

use core::fmt;
use core::net::IpAddr;

use serde::ser::{Serialize, SerializeStruct, Serializer};

use crate::export::{redact_addr, ExportOptions};
use crate::record::{ChangeSet, PortState, ServiceKey, ServiceRecord, SourceId, Transport};
use crate::text::{AuthorizationRef, BoundedText, Label};

impl<const N: usize> Serialize for Label<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for AuthorizationRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<const N: usize> Serialize for BoundedText<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl Serialize for Transport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for PortState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for SourceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.0)
    }
}

impl Serialize for ChangeSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.bits())
    }
}

// Raw: serializes the full address. See `RedactedKey` for the redacted form.
impl Serialize for ServiceKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("ServiceKey", 3)?;
        st.serialize_field("addr", &self.addr())?;
        st.serialize_field("transport", &self.transport())?;
        st.serialize_field("port", &self.port())?;
        st.end()
    }
}

// Raw: full address and full stored banner bytes. Use `RedactedRecord` for export.
impl Serialize for ServiceRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("ServiceRecord", 12)?;
        st.serialize_field("key", self.key())?;
        st.serialize_field("state", &self.state())?;
        st.serialize_field("protocol", &self.protocol())?;
        st.serialize_field("tls", &self.tls())?;
        st.serialize_field("product", &self.product())?;
        st.serialize_field("version", &self.version())?;
        st.serialize_field("banner", &self.banner())?;
        st.serialize_field("first_seen", &self.first_seen())?;
        st.serialize_field("last_seen", &self.last_seen())?;
        st.serialize_field("source", &self.source())?;
        st.serialize_field("authorization", self.authorization())?;
        st.serialize_field("change_count", &self.change_count())?;
        st.end()
    }
}

/// Opt-in redacted [`Serialize`] view of a [`ServiceRecord`] (feature `serde`).
///
/// `Serialize for ServiceRecord` emits raw values. This wrapper applies an [`ExportOptions`]
/// policy instead, using the same rules as [`crate::write_record`]:
///
/// - **Address**: masked with [`redact_addr`] under [`ExportOptions::address`]. The output
///   key holds the masked `addr` and the kept `prefix_len`. `prefix_len` is `None` when the
///   mode is [`AddressRedaction::None`](crate::AddressRedaction::None).
/// - **Banner**: `banner_len` (stored length in bytes) and `banner_truncated` are always
///   emitted. They carry the length and flag only, with no digest or other content-derived
///   value. When [`ExportOptions::include_banner`] is `false`, `banner` is `None`. When it is
///   `true`, the raw banner bytes are included as in the raw impl.
/// - All other fields (`state`, `protocol`, `tls`, `product`, `version`, `first_seen`,
///   `last_seen`, `source`, `authorization`, `change_count`) are emitted as in the raw impl.
///
/// Field order: `key { addr, prefix_len, transport, port }, state, protocol, tls, product,
/// version, banner, banner_len, banner_truncated, first_seen, last_seen, source,
/// authorization, change_count`.
///
/// [`RedactedRecord::new`] uses exactly the options it is given. With
/// [`ExportOptions::new()`] that means **no** address redaction and banners included.
/// [`RedactedRecord::preset`] uses [`ExportOptions::redacted()`] (IPv4 `/24`, IPv6 `/48`,
/// banners omitted).
///
/// `Debug` shows only the options, never record contents.
///
/// ```rust,ignore
/// use embedded_sec_service_inventory::{AddressRedaction, ExportOptions, RedactedRecord};
///
/// let opts = ExportOptions::redacted()
///     .with_address(AddressRedaction::Prefix { v4_bits: 16, v6_bits: 32 });
/// let json = serde_json::to_string(&RedactedRecord::new(record, opts))?;
/// ```
#[derive(Clone, Copy)]
pub struct RedactedRecord<'a> {
    record: &'a ServiceRecord,
    options: ExportOptions,
}

impl<'a> RedactedRecord<'a> {
    /// Wraps `record` with the caller's redaction `options`.
    #[must_use]
    pub const fn new(record: &'a ServiceRecord, options: ExportOptions) -> Self {
        Self { record, options }
    }

    /// Wraps `record` with the privacy-preserving preset [`ExportOptions::redacted()`].
    #[must_use]
    pub const fn preset(record: &'a ServiceRecord) -> Self {
        Self::new(record, ExportOptions::redacted())
    }

    /// The wrapped record.
    #[must_use]
    pub const fn record(&self) -> &'a ServiceRecord {
        self.record
    }

    /// The redaction options applied on serialization.
    #[must_use]
    pub const fn options(&self) -> ExportOptions {
        self.options
    }
}

impl fmt::Debug for RedactedRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedRecord")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// Service key with the address already masked (private helper of [`RedactedRecord`]).
struct RedactedKey {
    addr: IpAddr,
    prefix_len: Option<u8>,
    transport: Transport,
    port: u16,
}

impl Serialize for RedactedKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("RedactedServiceKey", 4)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("prefix_len", &self.prefix_len)?;
        st.serialize_field("transport", &self.transport)?;
        st.serialize_field("port", &self.port)?;
        st.end()
    }
}

impl Serialize for RedactedRecord<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let rec = self.record;
        let key = rec.key();
        let (addr, prefix_len) = redact_addr(key.addr(), self.options.address);
        let redacted_key = RedactedKey {
            addr,
            prefix_len,
            transport: key.transport(),
            port: key.port(),
        };
        let banner = if self.options.include_banner {
            rec.banner()
        } else {
            None
        };
        let mut st = serializer.serialize_struct("RedactedRecord", 14)?;
        st.serialize_field("key", &redacted_key)?;
        st.serialize_field("state", &rec.state())?;
        st.serialize_field("protocol", &rec.protocol())?;
        st.serialize_field("tls", &rec.tls())?;
        st.serialize_field("product", &rec.product())?;
        st.serialize_field("version", &rec.version())?;
        st.serialize_field("banner", &banner)?;
        st.serialize_field("banner_len", &rec.banner().map(|b| b.len()))?;
        st.serialize_field("banner_truncated", &rec.banner().map(|b| b.is_truncated()))?;
        st.serialize_field("first_seen", &rec.first_seen())?;
        st.serialize_field("last_seen", &rec.last_seen())?;
        st.serialize_field("source", &rec.source())?;
        st.serialize_field("authorization", rec.authorization())?;
        st.serialize_field("change_count", &rec.change_count())?;
        st.end()
    }
}
