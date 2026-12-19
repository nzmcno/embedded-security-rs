//! Bounded SSDP device inventory keyed by `USN`, with `max-age` expiry.

use core::fmt;

use crate::fields::{parse_decimal_u32, parse_max_age, parse_nts, Nts};
use crate::message::{KnownHeader, MessageKind, SsdpMessage};

/// Capacity of a stored `USN` (longer USNs are refused).
pub const USN_CAP: usize = 128;
/// Capacity of a stored `LOCATION` (longer values are truncated and flagged).
pub const LOCATION_CAP: usize = 160;
/// Capacity of a stored `SERVER` (longer values are truncated and flagged).
pub const SERVER_CAP: usize = 64;
/// Capacity of a stored `NT`/`ST` (longer values are truncated and flagged).
pub const TYPE_CAP: usize = 96;

/// Fixed-capacity byte copy. `Debug` shows only the length.
#[derive(Clone)]
pub struct BoundedBytes<const L: usize> {
    buf: [u8; L],
    len: usize,
    truncated: bool,
}

impl<const L: usize> BoundedBytes<L> {
    /// Empty value.
    pub const fn new() -> Self {
        Self {
            buf: [0; L],
            len: 0,
            truncated: false,
        }
    }

    /// Copies up to `L` octets, marking the value truncated if `src` is longer.
    pub fn copy_truncating(src: &[u8]) -> Self {
        let mut out = Self::new();
        let n = src.len().min(L);
        if let (Some(dst), Some(s)) = (out.buf.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(s);
            out.len = n;
        }
        out.truncated = src.len() > L;
        out
    }

    /// Copies `src` exactly, or returns `None` if it does not fit.
    pub fn copy_exact(src: &[u8]) -> Option<Self> {
        if src.len() > L {
            return None;
        }
        Some(Self::copy_truncating(src))
    }

    /// Stored octets.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// `true` if the source was longer than `L`.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// `true` if nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const L: usize> Default for BoundedBytes<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const L: usize> fmt::Debug for BoundedBytes<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedBytes")
            .field("len", &self.len)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// One advertised `USN`. A physical device usually announces several USNs
/// (root device, UUID, each device and service type), so it appears as
/// several entries.
#[derive(Debug, Clone)]
pub struct Device {
    usn: BoundedBytes<USN_CAP>,
    location: BoundedBytes<LOCATION_CAP>,
    server: BoundedBytes<SERVER_CAP>,
    device_type: BoundedBytes<TYPE_CAP>,
    boot_id: Option<u32>,
    config_id: Option<u32>,
    max_age_s: u32,
    first_seen_ms: u64,
    last_seen_ms: u64,
    expires_ms: u64,
}

impl Device {
    /// The `USN` key.
    pub fn usn(&self) -> &[u8] {
        self.usn.as_bytes()
    }

    /// Last `LOCATION` (bounded copy; never fetched).
    pub fn location(&self) -> &BoundedBytes<LOCATION_CAP> {
        &self.location
    }

    /// Last `SERVER` (bounded copy).
    pub fn server(&self) -> &BoundedBytes<SERVER_CAP> {
        &self.server
    }

    /// Last `NT` (NOTIFY) or `ST` (search response).
    pub fn device_type(&self) -> &BoundedBytes<TYPE_CAP> {
        &self.device_type
    }

    /// Last parsable `BOOTID.UPNP.ORG` (or `NEXTBOOTID` from `ssdp:update`).
    pub fn boot_id(&self) -> Option<u32> {
        self.boot_id
    }

    /// Last parsable `CONFIGID.UPNP.ORG`.
    pub fn config_id(&self) -> Option<u32> {
        self.config_id
    }

    /// Last `max-age` in seconds.
    pub fn max_age_s(&self) -> u32 {
        self.max_age_s
    }

    /// Caller time of first observation.
    pub fn first_seen_ms(&self) -> u64 {
        self.first_seen_ms
    }

    /// Caller time of last observation.
    pub fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms
    }

    /// Caller time at which the entry expires.
    pub fn expires_ms(&self) -> u64 {
        self.expires_ms
    }
}

/// What [`DeviceInventory::observe`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObserveOutcome {
    /// A new entry was created.
    Inserted,
    /// An existing entry was refreshed.
    Refreshed {
        /// The boot id differs from the stored one (device rebooted).
        boot_id_changed: bool,
    },
    /// `ssdp:byebye` removed an entry.
    Removed,
    /// Nothing to do (M-SEARCH, non-200 response, unknown NTS, byebye or
    /// update for an unknown USN).
    Ignored,
    /// No `USN` header.
    MissingUsn,
    /// `USN` longer than [`USN_CAP`].
    UsnTooLong,
    /// Alive/response without a parsable `max-age`.
    InvalidMaxAge,
    /// No free slot after removing expired entries.
    TableFull,
}

/// Bounded inventory of advertised USNs.
///
/// RAM estimate (not measured): `N * size_of::<Option<Device>>()`, about
/// 480 B per entry.
pub struct DeviceInventory<const N: usize> {
    entries: [Option<Device>; N],
}

impl<const N: usize> Default for DeviceInventory<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for DeviceInventory<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceInventory")
            .field("capacity", &N)
            .field("len", &self.len())
            .finish()
    }
}

fn expiry(now_ms: u64, max_age_s: u32) -> u64 {
    now_ms.saturating_add(u64::from(max_age_s).saturating_mul(1000))
}

impl<const N: usize> DeviceInventory<N> {
    /// Empty inventory.
    pub const fn new() -> Self {
        const EMPTY: Option<Device> = None;
        Self {
            entries: [EMPTY; N],
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stored entries in slot order.
    pub fn iter(&self) -> impl Iterator<Item = &Device> + '_ {
        self.entries.iter().filter_map(Option::as_ref)
    }

    /// Entry for a `USN` (exact, case-sensitive match).
    pub fn get(&self, usn: &[u8]) -> Option<&Device> {
        self.iter().find(|d| d.usn() == usn)
    }

    /// Removes entries whose expiry is at or before `now_ms`; returns the count.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let mut removed = 0;
        for slot in self.entries.iter_mut() {
            if slot.as_ref().is_some_and(|d| d.expires_ms <= now_ms) {
                *slot = None;
                removed += 1;
            }
        }
        removed
    }

    fn position(&self, usn: &[u8]) -> Option<usize> {
        self.entries
            .iter()
            .position(|s| s.as_ref().is_some_and(|d| d.usn() == usn))
    }

    /// Applies one parsed message.
    ///
    /// `ssdp:alive` and 200 search responses insert or refresh (expiry =
    /// `now_ms + max-age`); `ssdp:byebye` removes; `ssdp:update` refreshes
    /// `LOCATION`, `NEXTBOOTID` and `CONFIGID` of a known entry without
    /// changing its expiry. Run [`validate`](crate::validate) separately for
    /// findings; this method does not judge the message.
    pub fn observe<const H: usize>(&mut self, msg: &SsdpMessage<'_, H>, now_ms: u64) -> ObserveOutcome {
        enum Action {
            Upsert,
            Update,
            Remove,
        }
        let action = match msg.kind() {
            MessageKind::Notify => match msg.get(KnownHeader::Nts).map(parse_nts) {
                Some(Nts::Alive) => Action::Upsert,
                Some(Nts::ByeBye) => Action::Remove,
                Some(Nts::Update) => Action::Update,
                _ => return ObserveOutcome::Ignored,
            },
            MessageKind::Response { status: 200 } => Action::Upsert,
            _ => return ObserveOutcome::Ignored,
        };
        let Some(usn) = msg.get(KnownHeader::Usn) else {
            return ObserveOutcome::MissingUsn;
        };
        let Some(key) = BoundedBytes::<USN_CAP>::copy_exact(usn) else {
            return ObserveOutcome::UsnTooLong;
        };
        let idx = self.position(usn);
        let number = |h: KnownHeader| msg.get(h).and_then(|v| parse_decimal_u32(v).ok());

        match action {
            Action::Remove => match idx.and_then(|i| self.entries.get_mut(i)) {
                Some(slot) => {
                    *slot = None;
                    ObserveOutcome::Removed
                }
                None => ObserveOutcome::Ignored,
            },
            Action::Update => {
                let Some(d) = idx.and_then(|i| self.entries.get_mut(i)).and_then(Option::as_mut) else {
                    return ObserveOutcome::Ignored;
                };
                if let Some(loc) = msg.get(KnownHeader::Location) {
                    d.location = BoundedBytes::copy_truncating(loc);
                }
                let next = number(KnownHeader::NextBootId);
                let changed = matches!((d.boot_id, next), (Some(a), Some(b)) if a != b);
                if next.is_some() {
                    d.boot_id = next;
                }
                if let Some(c) = number(KnownHeader::ConfigId) {
                    d.config_id = Some(c);
                }
                d.last_seen_ms = now_ms;
                ObserveOutcome::Refreshed {
                    boot_id_changed: changed,
                }
            }
            Action::Upsert => {
                let Some(max_age) = msg
                    .get(KnownHeader::CacheControl)
                    .and_then(|v| parse_max_age(v).ok())
                else {
                    return ObserveOutcome::InvalidMaxAge;
                };
                let type_value = match msg.kind() {
                    MessageKind::Notify => msg.get(KnownHeader::Nt),
                    _ => msg.get(KnownHeader::St),
                };
                let boot_id = number(KnownHeader::BootId);
                let config_id = number(KnownHeader::ConfigId);
                let location = msg.get(KnownHeader::Location).map(BoundedBytes::copy_truncating);
                let server = msg.get(KnownHeader::Server).map(BoundedBytes::copy_truncating);
                let device_type = type_value.map(BoundedBytes::copy_truncating);

                if let Some(d) = idx.and_then(|i| self.entries.get_mut(i)).and_then(Option::as_mut) {
                    let changed = matches!((d.boot_id, boot_id), (Some(a), Some(b)) if a != b);
                    if let Some(l) = location {
                        d.location = l;
                    }
                    if let Some(s) = server {
                        d.server = s;
                    }
                    if let Some(t) = device_type {
                        d.device_type = t;
                    }
                    if boot_id.is_some() {
                        d.boot_id = boot_id;
                    }
                    if config_id.is_some() {
                        d.config_id = config_id;
                    }
                    d.max_age_s = max_age;
                    d.last_seen_ms = now_ms;
                    d.expires_ms = expiry(now_ms, max_age);
                    return ObserveOutcome::Refreshed {
                        boot_id_changed: changed,
                    };
                }

                if self.entries.iter().all(Option::is_some) {
                    self.expire(now_ms);
                }
                let Some(slot) = self.entries.iter_mut().find(|s| s.is_none()) else {
                    return ObserveOutcome::TableFull;
                };
                *slot = Some(Device {
                    usn: key,
                    location: location.unwrap_or_default(),
                    server: server.unwrap_or_default(),
                    device_type: device_type.unwrap_or_default(),
                    boot_id,
                    config_id,
                    max_age_s: max_age,
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    expires_ms: expiry(now_ms, max_age),
                });
                ObserveOutcome::Inserted
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_bytes_truncation() {
        let b = BoundedBytes::<4>::copy_truncating(b"abcdef");
        assert_eq!(b.as_bytes(), b"abcd");
        assert!(b.is_truncated());
        let b = BoundedBytes::<4>::copy_truncating(b"abcd");
        assert!(!b.is_truncated());
        assert!(BoundedBytes::<4>::copy_exact(b"abcde").is_none());
        assert!(BoundedBytes::<4>::copy_exact(b"").is_some_and(|b| b.is_empty()));
    }

    #[test]
    fn expiry_saturates() {
        assert_eq!(expiry(u64::MAX, 1), u64::MAX);
        assert_eq!(expiry(0, 1800), 1_800_000);
    }
}
