//! Bounded DNS-SD service-instance inventory (RFC 6763 §4, §5, §7, §9).

use core::fmt;

use crate::finding::{Finding, FindingKind, Location};
use crate::message::{Message, RData, Record, Srv};
use crate::name::{Name, NameBuf};
use crate::policy::MdnsPolicy;
use crate::txt::{fnv1a64, Txt};

/// Capacity (octets, uncompressed wire form) of a stored instance name.
pub const INSTANCE_NAME_CAP: usize = 128;
/// Capacity of a stored service type name (e.g. `_ipp._tcp.local`).
pub const SERVICE_TYPE_CAP: usize = 64;
/// Capacity of a stored SRV target host name.
pub const HOST_NAME_CAP: usize = 96;
/// Addresses kept per instance.
pub const MAX_ADDRESSES: usize = 4;
/// Service types kept from `_services._dns-sd._udp.local` enumeration.
pub const MAX_SERVICE_TYPES: usize = 16;

/// An address announced for an instance's SRV target host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostAddress {
    /// IPv4.
    V4([u8; 4]),
    /// IPv6.
    V6([u8; 16]),
}

/// SRV fields (RFC 2782) without the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SrvInfo {
    /// Priority.
    pub priority: u16,
    /// Weight.
    pub weight: u16,
    /// Port.
    pub port: u16,
}

/// One service instance. `Debug` is redacted (names and addresses omitted).
#[derive(Clone)]
pub struct ServiceInstance {
    instance: NameBuf<INSTANCE_NAME_CAP>,
    service_type: NameBuf<SERVICE_TYPE_CAP>,
    target: NameBuf<HOST_NAME_CAP>,
    srv: Option<SrvInfo>,
    addresses: [HostAddress; MAX_ADDRESSES],
    address_count: u8,
    txt_hash: Option<u64>,
    txt_watch_hits: u32,
    first_seen_ms: u64,
    last_seen_ms: u64,
    expires_ms: u64,
    goodbye: bool,
}

impl ServiceInstance {
    fn new(
        instance: NameBuf<INSTANCE_NAME_CAP>,
        service_type: NameBuf<SERVICE_TYPE_CAP>,
        now_ms: u64,
    ) -> Self {
        Self {
            instance,
            service_type,
            target: NameBuf::new(),
            srv: None,
            addresses: [HostAddress::V4([0; 4]); MAX_ADDRESSES],
            address_count: 0,
            txt_hash: None,
            txt_watch_hits: 0,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            expires_ms: now_ms,
            goodbye: false,
        }
    }

    /// Full instance name, e.g. `Printer._ipp._tcp.local`.
    pub fn instance_name(&self) -> &NameBuf<INSTANCE_NAME_CAP> {
        &self.instance
    }

    /// Service type (`_app._proto.domain`); empty if it could not be derived.
    pub fn service_type(&self) -> &NameBuf<SERVICE_TYPE_CAP> {
        &self.service_type
    }

    /// SRV target host; empty until an SRV record was seen.
    pub fn target(&self) -> &NameBuf<HOST_NAME_CAP> {
        &self.target
    }

    /// SRV priority/weight/port, if seen.
    pub fn srv(&self) -> Option<SrvInfo> {
        self.srv
    }

    /// SRV port, if seen.
    pub fn port(&self) -> Option<u16> {
        self.srv.map(|s| s.port)
    }

    /// Addresses announced for the target host (at most [`MAX_ADDRESSES`]).
    pub fn addresses(&self) -> &[HostAddress] {
        self.addresses
            .get(..usize::from(self.address_count))
            .unwrap_or(&[])
    }

    /// FNV-1a 64 of the last TXT RDATA (change detection only).
    pub fn txt_hash(&self) -> Option<u64> {
        self.txt_hash
    }

    /// Bit `i` set when the last TXT record contained watchlist key `i`.
    pub fn txt_watch_hits(&self) -> u32 {
        self.txt_watch_hits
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

    /// `true` after a goodbye (TTL 0) while waiting for the grace period.
    pub fn is_goodbye(&self) -> bool {
        self.goodbye
    }

    fn refresh(&mut self, now_ms: u64, expires_ms: u64) {
        if self.goodbye {
            self.goodbye = false;
            self.expires_ms = expires_ms;
        } else {
            self.expires_ms = self.expires_ms.max(expires_ms);
        }
        self.last_seen_ms = now_ms;
    }

    fn is_live(&self, now_ms: u64) -> bool {
        !self.goodbye && self.expires_ms > now_ms
    }

    /// Returns `false` if the address list is full.
    fn add_address(&mut self, addr: HostAddress) -> bool {
        if self.addresses().contains(&addr) {
            return true;
        }
        match self.addresses.get_mut(usize::from(self.address_count)) {
            Some(slot) => {
                *slot = addr;
                self.address_count += 1;
                true
            }
            None => false,
        }
    }

    fn remove_address(&mut self, addr: HostAddress) {
        let count = usize::from(self.address_count);
        let Some(pos) = self.addresses().iter().position(|a| *a == addr) else {
            return;
        };
        // pos < count <= MAX_ADDRESSES, so count >= 1.
        self.addresses.swap(pos, count - 1);
        self.address_count -= 1;
    }

    fn clear_addresses(&mut self) {
        self.address_count = 0;
    }
}

impl fmt::Debug for ServiceInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceInstance")
            .field("port", &self.port())
            .field("addresses", &self.address_count)
            .field("has_txt", &self.txt_hash.is_some())
            .field("first_seen_ms", &self.first_seen_ms)
            .field("last_seen_ms", &self.last_seen_ms)
            .field("expires_ms", &self.expires_ms)
            .field("goodbye", &self.goodbye)
            .finish_non_exhaustive()
    }
}

/// A service type learned from `_services._dns-sd._udp.local` (RFC 6763 §9).
#[derive(Debug, Clone)]
pub struct ServiceTypeEntry {
    name: NameBuf<SERVICE_TYPE_CAP>,
    first_seen_ms: u64,
    last_seen_ms: u64,
    expires_ms: u64,
}

impl ServiceTypeEntry {
    /// Service type name.
    pub fn name(&self) -> &NameBuf<SERVICE_TYPE_CAP> {
        &self.name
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

/// Saturating counters kept by the inventory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryStats {
    /// Instances inserted.
    pub inserted: u32,
    /// Instances and service types removed by expiry (including goodbyes).
    pub expired: u32,
    /// Goodbye records applied to existing entries.
    pub goodbyes: u32,
    /// Insertions refused because the table was full.
    pub table_full: u32,
    /// Names refused because they exceeded a capacity.
    pub names_too_long: u32,
    /// Addresses not stored because an instance already had [`MAX_ADDRESSES`].
    pub addresses_dropped: u32,
    /// PTR records whose owner was neither a service type nor the
    /// enumeration name (e.g. reverse-mapping PTRs).
    pub ignored_records: u32,
}

/// Result of one [`Inventory::observe`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ObserveSummary {
    /// Questions in the message.
    pub questions: u16,
    /// Questions with the unicast-response (QU) bit set.
    pub unicast_response_questions: u16,
    /// Records in the answer, authority and additional sections.
    pub records: u32,
    /// Records with the cache-flush bit set, counted only in responses
    /// (QR = 1), over the answer, authority and additional sections.
    ///
    /// RFC 6762 §10.2 defines the cache-flush bit only for resource records
    /// in Multicast DNS responses; in a query the top bit of the rrclass of a
    /// known-answer or probe record is not a cache-flush instruction, so such
    /// records are not counted here (they still appear in [`Self::records`]).
    pub cache_flush_records: u32,
    /// `true` if the message was ignored (non-zero opcode/rcode).
    pub ignored: bool,
    /// `true` if the message was a response and was applied to the inventory.
    pub applied: bool,
}

enum PtrOwner {
    ServiceEnumeration,
    ServiceType { skip: usize },
    Other,
}

fn is_service_pair(app: &[u8], proto: &[u8]) -> bool {
    app.len() > 1
        && app.first() == Some(&b'_')
        && (proto.eq_ignore_ascii_case(b"_tcp") || proto.eq_ignore_ascii_case(b"_udp"))
}

/// The first `K` labels (missing ones are empty) and the total label count.
fn first_labels<'x, const K: usize>(
    labels: impl Iterator<Item = &'x [u8]>,
) -> ([&'x [u8]; K], usize) {
    let empty: &'x [u8] = &[];
    let mut out = [empty; K];
    let mut n = 0usize;
    for (i, label) in labels.enumerate() {
        if let Some(slot) = out.get_mut(i) {
            *slot = label;
        }
        n = i + 1;
    }
    (out, n)
}

fn classify_ptr_owner(owner: &Name<'_>) -> PtrOwner {
    if owner.eq_dotted(b"_services._dns-sd._udp.local") {
        return PtrOwner::ServiceEnumeration;
    }
    let ([l0, l1, l2, l3], n) = first_labels::<4>(owner.labels());
    if n >= 3 && is_service_pair(l0, l1) {
        PtrOwner::ServiceType { skip: 0 }
    } else if n >= 5 && l1.eq_ignore_ascii_case(b"_sub") && is_service_pair(l2, l3) {
        // `<subtype>._sub._app._proto.domain` (RFC 6763 §7.1)
        PtrOwner::ServiceType { skip: 2 }
    } else {
        PtrOwner::Other
    }
}

/// Service type of an instance name (`<Instance>.<_app>.<_proto>.<domain>`).
fn derive_service_type(instance: &Name<'_>) -> Option<NameBuf<SERVICE_TYPE_CAP>> {
    let ([_, l1, l2], n) = first_labels::<3>(instance.labels());
    if n >= 4 && is_service_pair(l1, l2) {
        NameBuf::from_labels(instance.labels().skip(1))
    } else {
        None
    }
}

const TAIL: usize = 5;

/// `k`-th label from the end (0 = last) of a name with `n` labels whose
/// last labels were written into `ring` at index `i % TAIL`.
fn nth_from_end<'x>(ring: &[&'x [u8]; TAIL], n: usize, k: usize) -> &'x [u8] {
    if k >= n || k >= TAIL {
        return &[];
    }
    ring.get((n - 1 - k) % TAIL).copied().unwrap_or(&[])
}

/// `true` for names in the mDNS link-local scopes (RFC 6762 §3, §4):
/// `.local`, `254.169.in-addr.arpa` and `8.e.f.ip6.arpa` through
/// `b.e.f.ip6.arpa`.
pub fn is_local_scope(name: &Name<'_>) -> bool {
    let empty: &[u8] = &[];
    let mut ring = [empty; TAIL];
    let mut n = 0usize;
    for label in name.labels() {
        if let Some(slot) = ring.get_mut(n % TAIL) {
            *slot = label;
        }
        n += 1;
    }
    let from_end = |k: usize| nth_from_end(&ring, n, k);
    if from_end(0).eq_ignore_ascii_case(b"local") {
        return true;
    }
    if from_end(0).eq_ignore_ascii_case(b"arpa") {
        if from_end(1).eq_ignore_ascii_case(b"in-addr")
            && from_end(2) == b"169"
            && from_end(3) == b"254"
        {
            return true;
        }
        if from_end(1).eq_ignore_ascii_case(b"ip6")
            && from_end(2).eq_ignore_ascii_case(b"f")
            && from_end(3).eq_ignore_ascii_case(b"e")
        {
            let x = from_end(4);
            return x.len() == 1
                && matches!(x.first(), Some(b'8' | b'9' | b'a' | b'b' | b'A' | b'B'));
        }
    }
    false
}

fn expiry(now_ms: u64, ttl_s: u32) -> u64 {
    now_ms.saturating_add(u64::from(ttl_s).saturating_mul(1000))
}

fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

fn txt_watch_mask(txt: &Txt<'_>, policy: &MdnsPolicy<'_>) -> u32 {
    let mut mask = 0u32;
    for entry in txt.entries() {
        if let Some(i) = policy.watch_index(entry.key) {
            mask |= 1u32 << (u32::from(i) & 31);
        }
    }
    mask
}

/// Bounded inventory of DNS-SD service instances.
///
/// `N` is the instance capacity. RAM estimate (not measured):
/// `N * size_of::<Option<ServiceInstance>>()` (≈ 420 B each on 32-bit
/// targets) plus `MAX_SERVICE_TYPES * ≈ 96 B` plus counters.
pub struct Inventory<const N: usize> {
    entries: [Option<ServiceInstance>; N],
    types: [Option<ServiceTypeEntry>; MAX_SERVICE_TYPES],
    stats: InventoryStats,
}

impl<const N: usize> Default for Inventory<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for Inventory<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inventory")
            .field("capacity", &N)
            .field("len", &self.len())
            .field("service_types", &self.service_types().count())
            .field("stats", &self.stats)
            .finish()
    }
}

impl<const N: usize> Inventory<N> {
    /// Empty inventory.
    pub const fn new() -> Self {
        const EMPTY_INSTANCE: Option<ServiceInstance> = None;
        const EMPTY_TYPE: Option<ServiceTypeEntry> = None;
        Self {
            entries: [EMPTY_INSTANCE; N],
            types: [EMPTY_TYPE; MAX_SERVICE_TYPES],
            stats: InventoryStats {
                inserted: 0,
                expired: 0,
                goodbyes: 0,
                table_full: 0,
                names_too_long: 0,
                addresses_dropped: 0,
                ignored_records: 0,
            },
        }
    }

    /// Instance capacity `N`.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of stored instances.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// `true` if no instance is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Counters.
    pub fn stats(&self) -> InventoryStats {
        self.stats
    }

    /// Stored instances, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = &ServiceInstance> + '_ {
        self.entries.iter().filter_map(Option::as_ref)
    }

    /// Stored service types from enumeration.
    pub fn service_types(&self) -> impl Iterator<Item = &ServiceTypeEntry> + '_ {
        self.types.iter().filter_map(Option::as_ref)
    }

    /// Looks up an instance by dotted name (case-insensitive, no escapes).
    pub fn get_dotted(&self, dotted: &[u8]) -> Option<&ServiceInstance> {
        self.iter().find(|e| e.instance.eq_dotted(dotted))
    }

    /// Removes entries whose expiry is at or before `now_ms`. Returns the
    /// number of removed instances and service types.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in self.entries.iter_mut() {
            if slot.as_ref().is_some_and(|e| e.expires_ms <= now_ms) {
                *slot = None;
                removed += 1;
                bump(&mut self.stats.expired);
            }
        }
        for slot in self.types.iter_mut() {
            if slot.as_ref().is_some_and(|e| e.expires_ms <= now_ms) {
                *slot = None;
                removed += 1;
                bump(&mut self.stats.expired);
            }
        }
        removed
    }

    /// Applies one parsed message.
    ///
    /// Record-level findings (size, scope, TXT checks) are produced for
    /// queries and responses. Only responses (QR = 1) update the inventory;
    /// known-answer records in queries are not treated as announcements.
    /// Processing order: PTR/SRV/TXT first, then A/AAAA, so addresses in the
    /// same message attach to SRV targets regardless of record order.
    pub fn observe<F: FnMut(Finding)>(
        &mut self,
        message: &Message<'_>,
        now_ms: u64,
        policy: &MdnsPolicy<'_>,
        mut on_finding: F,
    ) -> ObserveSummary {
        let sink: &mut dyn FnMut(Finding) = &mut on_finding;
        let header = message.header();
        let mut summary = ObserveSummary::default();

        if message.len() > crate::message::MDNS_MAX_MESSAGE_LEN {
            sink(Finding::new(FindingKind::OversizedMessage, Location::Message));
        }
        if header.opcode() != 0 {
            sink(Finding::new(FindingKind::NonZeroOpcode(header.opcode()), Location::Message));
            summary.ignored = true;
            return summary;
        }
        if header.rcode() != 0 {
            sink(Finding::new(FindingKind::NonZeroRcode(header.rcode()), Location::Message));
            summary.ignored = true;
            return summary;
        }

        for q in message.questions() {
            summary.questions = summary.questions.saturating_add(1);
            if q.unicast_response {
                summary.unicast_response_questions =
                    summary.unicast_response_questions.saturating_add(1);
            }
            if policy.require_local_names && !is_local_scope(&q.name) {
                sink(Finding::new(FindingKind::NameNotLocal, Location::Question(q.index)));
            }
        }

        let apply = header.is_response();
        summary.applied = apply;
        for rec in message.records() {
            summary.records = summary.records.saturating_add(1);
            // RFC 6762 §10.2: the cache-flush bit only has that meaning in
            // the record sections of responses. `records()` yields only the
            // answer, authority and additional sections (never questions).
            if apply && rec.cache_flush {
                summary.cache_flush_records = summary.cache_flush_records.saturating_add(1);
            }
            check_record(&rec, policy, sink);
            if !apply {
                continue;
            }
            match rec.data {
                RData::Ptr(target) => self.on_ptr(&rec, &target, now_ms, policy, sink),
                RData::Srv(srv) => self.on_srv(&rec, &srv, now_ms, policy, sink),
                RData::Txt(txt) => self.on_txt(&rec, &txt, now_ms, policy, sink),
                _ => {}
            }
        }
        if apply {
            for rec in message.records() {
                match rec.data {
                    RData::A(a) => self.on_address(&rec, HostAddress::V4(a)),
                    RData::Aaaa(a) => self.on_address(&rec, HostAddress::V6(a)),
                    _ => {}
                }
            }
        }
        summary
    }

    fn find_index(&self, name: &Name<'_>) -> Option<usize> {
        self.entries
            .iter()
            .position(|s| s.as_ref().is_some_and(|e| e.instance.matches(name)))
    }

    fn entry_mut(&mut self, idx: usize) -> Option<&mut ServiceInstance> {
        self.entries.get_mut(idx).and_then(Option::as_mut)
    }

    /// Finds or inserts an instance. Emits findings on capacity problems.
    fn upsert_instance(
        &mut self,
        name: &Name<'_>,
        location: Location,
        now_ms: u64,
        sink: &mut dyn FnMut(Finding),
    ) -> Option<usize> {
        if let Some(i) = self.find_index(name) {
            return Some(i);
        }
        let Some(instance) = NameBuf::<INSTANCE_NAME_CAP>::from_labels(name.labels()) else {
            bump(&mut self.stats.names_too_long);
            sink(Finding::new(FindingKind::NameExceedsCapacity, location));
            return None;
        };
        if self.entries.iter().all(Option::is_some) {
            self.expire(now_ms);
        }
        let Some(free) = self.entries.iter().position(Option::is_none) else {
            bump(&mut self.stats.table_full);
            sink(Finding::new(FindingKind::InventoryFull, location));
            return None;
        };
        let service_type = derive_service_type(name).unwrap_or_default();
        let slot = self.entries.get_mut(free)?;
        *slot = Some(ServiceInstance::new(instance, service_type, now_ms));
        bump(&mut self.stats.inserted);
        Some(free)
    }

    fn goodbye_instance(&mut self, name: &Name<'_>, now_ms: u64, policy: &MdnsPolicy<'_>) {
        let Some(idx) = self.find_index(name) else {
            return;
        };
        bump(&mut self.stats.goodbyes);
        if policy.goodbye_grace_ms == 0 {
            if let Some(slot) = self.entries.get_mut(idx) {
                *slot = None;
                bump(&mut self.stats.expired);
            }
        } else if let Some(entry) = self.entry_mut(idx) {
            entry.goodbye = true;
            entry.expires_ms = now_ms.saturating_add(policy.goodbye_grace_ms);
        }
    }

    fn on_ptr(
        &mut self,
        rec: &Record<'_>,
        target: &Name<'_>,
        now_ms: u64,
        policy: &MdnsPolicy<'_>,
        sink: &mut dyn FnMut(Finding),
    ) {
        let location = Location::Record(rec.index);
        match classify_ptr_owner(&rec.name) {
            PtrOwner::ServiceEnumeration => {
                self.on_service_type(target, rec.ttl, location, now_ms, policy, sink);
            }
            PtrOwner::ServiceType { skip } => {
                if rec.ttl == 0 {
                    self.goodbye_instance(target, now_ms, policy);
                    return;
                }
                let Some(idx) = self.upsert_instance(target, location, now_ms, sink) else {
                    return;
                };
                let base_type = NameBuf::<SERVICE_TYPE_CAP>::from_labels(rec.name.labels().skip(skip));
                let mut type_too_long = false;
                if let Some(entry) = self.entry_mut(idx) {
                    entry.refresh(now_ms, expiry(now_ms, rec.ttl));
                    if entry.service_type.is_empty() {
                        match base_type {
                            Some(t) => entry.service_type = t,
                            None => type_too_long = true,
                        }
                    }
                }
                if type_too_long {
                    bump(&mut self.stats.names_too_long);
                    sink(Finding::new(FindingKind::NameExceedsCapacity, location));
                }
            }
            PtrOwner::Other => bump(&mut self.stats.ignored_records),
        }
    }

    fn on_service_type(
        &mut self,
        name: &Name<'_>,
        ttl: u32,
        location: Location,
        now_ms: u64,
        policy: &MdnsPolicy<'_>,
        sink: &mut dyn FnMut(Finding),
    ) {
        let existing = self
            .types
            .iter()
            .position(|s| s.as_ref().is_some_and(|e| e.name.matches(name)));
        if ttl == 0 {
            if let Some(slot) = existing.and_then(|i| self.types.get_mut(i)) {
                bump(&mut self.stats.goodbyes);
                if policy.goodbye_grace_ms == 0 {
                    *slot = None;
                    bump(&mut self.stats.expired);
                } else if let Some(e) = slot.as_mut() {
                    e.expires_ms = now_ms.saturating_add(policy.goodbye_grace_ms);
                }
            }
            return;
        }
        let exp = expiry(now_ms, ttl);
        if let Some(e) = existing.and_then(|i| self.types.get_mut(i)).and_then(Option::as_mut) {
            e.last_seen_ms = now_ms;
            e.expires_ms = exp;
            return;
        }
        let Some(buf) = NameBuf::<SERVICE_TYPE_CAP>::from_labels(name.labels()) else {
            bump(&mut self.stats.names_too_long);
            sink(Finding::new(FindingKind::NameExceedsCapacity, location));
            return;
        };
        match self.types.iter_mut().find(|s| s.is_none()) {
            Some(slot) => {
                *slot = Some(ServiceTypeEntry {
                    name: buf,
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    expires_ms: exp,
                });
            }
            None => {
                bump(&mut self.stats.table_full);
                sink(Finding::new(FindingKind::InventoryFull, location));
            }
        }
    }

    fn on_srv(
        &mut self,
        rec: &Record<'_>,
        srv: &Srv<'_>,
        now_ms: u64,
        policy: &MdnsPolicy<'_>,
        sink: &mut dyn FnMut(Finding),
    ) {
        let location = Location::Record(rec.index);
        if rec.ttl == 0 {
            self.goodbye_instance(&rec.name, now_ms, policy);
            return;
        }
        let Some(idx) = self.upsert_instance(&rec.name, location, now_ms, sink) else {
            return;
        };
        let new_target = NameBuf::<HOST_NAME_CAP>::from_labels(srv.target.labels());
        let new_info = SrvInfo {
            priority: srv.priority,
            weight: srv.weight,
            port: srv.port,
        };
        let Some(entry) = self.entry_mut(idx) else {
            return;
        };
        if let Some(old) = entry.srv {
            let same_target = new_target
                .as_ref()
                .is_some_and(|t| t.eq_ignore_ascii_case(&entry.target));
            if entry.is_live(now_ms) && (old.port != new_info.port || !same_target) {
                sink(Finding::new(
                    FindingKind::ConflictingSrv {
                        cache_flush: rec.cache_flush,
                    },
                    location,
                ));
            }
        }
        let target_too_long = new_target.is_none();
        match new_target {
            Some(t) => {
                if !t.eq_ignore_ascii_case(&entry.target) {
                    entry.clear_addresses();
                }
                entry.target = t;
            }
            None => {
                entry.target = NameBuf::new();
                entry.clear_addresses();
            }
        }
        entry.srv = Some(new_info);
        entry.refresh(now_ms, expiry(now_ms, rec.ttl));
        if target_too_long {
            bump(&mut self.stats.names_too_long);
            sink(Finding::new(FindingKind::NameExceedsCapacity, location));
        }
    }

    fn on_txt(
        &mut self,
        rec: &Record<'_>,
        txt: &Txt<'_>,
        now_ms: u64,
        policy: &MdnsPolicy<'_>,
        sink: &mut dyn FnMut(Finding),
    ) {
        if rec.ttl == 0 {
            if let Some(entry) = self.find_index(&rec.name).and_then(|i| self.entry_mut(i)) {
                entry.txt_hash = None;
                entry.txt_watch_hits = 0;
            }
            return;
        }
        let location = Location::Record(rec.index);
        let Some(idx) = self.upsert_instance(&rec.name, location, now_ms, sink) else {
            return;
        };
        let hash = fnv1a64(txt.as_bytes());
        let mask = txt_watch_mask(txt, policy);
        if let Some(entry) = self.entry_mut(idx) {
            entry.txt_hash = Some(hash);
            entry.txt_watch_hits = mask;
            entry.refresh(now_ms, expiry(now_ms, rec.ttl));
        }
    }

    fn on_address(&mut self, rec: &Record<'_>, addr: HostAddress) {
        for entry in self.entries.iter_mut().flatten() {
            if entry.target.is_empty() || !entry.target.matches(&rec.name) {
                continue;
            }
            if rec.ttl == 0 {
                entry.remove_address(addr);
            } else if !entry.add_address(addr) {
                bump(&mut self.stats.addresses_dropped);
            }
        }
    }
}

/// Record-level checks independent of inventory state.
fn check_record(rec: &Record<'_>, policy: &MdnsPolicy<'_>, sink: &mut dyn FnMut(Finding)) {
    let location = Location::Record(rec.index);
    if rec.rdata_len > policy.max_rdata_len {
        sink(Finding::new(
            FindingKind::OversizedRecord {
                rtype: rec.rtype.to_u16(),
                rdata_len: rec.rdata_len,
            },
            location,
        ));
    }
    if policy.require_local_names {
        let target_not_local = match rec.data {
            RData::Ptr(t) => !is_local_scope(&t),
            RData::Srv(s) => !is_local_scope(&s.target),
            _ => false,
        };
        if !is_local_scope(&rec.name) || target_not_local {
            sink(Finding::new(FindingKind::NameNotLocal, location));
        }
    }
    if let RData::Txt(txt) = rec.data {
        if !txt.is_well_formed() {
            sink(Finding::new(FindingKind::MalformedTxt, location));
        }
        let mut invalid_reported = false;
        let mut reported = 0u32;
        for entry in txt.entries() {
            if !invalid_reported && !entry.key_is_valid() {
                invalid_reported = true;
                sink(Finding::new(FindingKind::InvalidTxtKey, location));
            }
            if let Some(i) = policy.watch_index(entry.key) {
                let bit = 1u32 << (u32::from(i) & 31);
                if reported & bit == 0 {
                    reported |= bit;
                    sink(Finding::new(
                        FindingKind::WatchlistedTxtKey { watch_index: i },
                        location,
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn wire(dotted: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in dotted.split('.').filter(|l| !l.is_empty()) {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn with_name<R>(dotted: &str, f: impl FnOnce(&Name<'_>) -> R) -> R {
        let w = wire(dotted);
        let (n, _) = crate::name::read_name(&w, 0).unwrap();
        f(&n)
    }

    #[test]
    fn local_scope_rules() {
        assert!(with_name("printer.local", |n| is_local_scope(n)));
        assert!(with_name("Printer.LOCAL.", |n| is_local_scope(n)));
        assert!(with_name("10.1.254.169.in-addr.arpa", |n| is_local_scope(n)));
        assert!(with_name("1.0.0.0.8.e.f.ip6.arpa", |n| is_local_scope(n)));
        assert!(with_name("0.b.e.f.ip6.arpa", |n| is_local_scope(n)));
        assert!(!with_name("0.c.e.f.ip6.arpa", |n| is_local_scope(n)));
        assert!(!with_name("10.1.168.192.in-addr.arpa", |n| is_local_scope(n)));
        assert!(!with_name("printer.example.com", |n| is_local_scope(n)));
        assert!(!with_name("", |n| is_local_scope(n)));
        assert!(!with_name("local.example", |n| is_local_scope(n)));
    }

    #[test]
    fn ptr_owner_classification() {
        assert!(matches!(
            with_name("_services._dns-sd._udp.local", |n| classify_ptr_owner(n)),
            PtrOwner::ServiceEnumeration
        ));
        assert!(matches!(
            with_name("_ipp._tcp.local", |n| classify_ptr_owner(n)),
            PtrOwner::ServiceType { skip: 0 }
        ));
        assert!(matches!(
            with_name("_printer._sub._http._tcp.local", |n| classify_ptr_owner(n)),
            PtrOwner::ServiceType { skip: 2 }
        ));
        assert!(matches!(
            with_name("10.1.254.169.in-addr.arpa", |n| classify_ptr_owner(n)),
            PtrOwner::Other
        ));
        assert!(matches!(
            with_name("_tcp.local", |n| classify_ptr_owner(n)),
            PtrOwner::Other
        ));
    }

    #[test]
    fn service_type_derivation() {
        let t = with_name("My Printer._ipp._tcp.local", |n| derive_service_type(n)).unwrap();
        assert!(t.eq_dotted(b"_ipp._tcp.local"));
        assert!(with_name("host.local", |n| derive_service_type(n)).is_none());
    }

    #[test]
    fn address_list_is_bounded_and_removable() {
        let mut e = ServiceInstance::new(NameBuf::new(), NameBuf::new(), 0);
        for i in 0..MAX_ADDRESSES as u8 {
            assert!(e.add_address(HostAddress::V4([192, 0, 2, i])));
        }
        assert!(e.add_address(HostAddress::V4([192, 0, 2, 0])), "duplicate is not an overflow");
        assert!(!e.add_address(HostAddress::V4([192, 0, 2, 200])));
        e.remove_address(HostAddress::V4([192, 0, 2, 0]));
        assert_eq!(e.addresses().len(), MAX_ADDRESSES - 1);
        assert!(!e.addresses().contains(&HostAddress::V4([192, 0, 2, 0])));
        e.remove_address(HostAddress::V4([198, 51, 100, 1]));
        assert_eq!(e.addresses().len(), MAX_ADDRESSES - 1);
    }

    #[test]
    fn expiry_saturates() {
        assert_eq!(expiry(u64::MAX - 5, 10), u64::MAX);
        assert_eq!(expiry(1_000, 120), 121_000);
    }
}
