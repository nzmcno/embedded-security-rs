//! Policy-driven analysis of DHCPv4 messages, producing typed findings.
//!
//! Analysis never fails: reader errors become [`FindingKind::Malformed`] or
//! [`FindingKind::InvalidOption`]. Thresholds and allowlists are explicit
//! [`Policy`] fields; defaults are conservative starting points chosen by this
//! crate, not RFC requirements.

use core::net::Ipv4Addr;

use crate::message::{Limits, Message, Op};
use crate::options::{Field, MessageType, OptionSummary, INFINITE_LEASE};
use crate::servers::ServerTable;
use crate::Error;

/// Caller-supplied analysis policy. Construct with [`Policy::default`] and
/// adjust fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy<'p> {
    /// Reader limits.
    pub limits: Limits,
    /// Authorized DHCP server identifiers. Empty disables
    /// [`FindingKind::UnexpectedServer`].
    pub allowed_servers: &'p [Ipv4Addr],
    /// Authorized DNS servers. Empty disables
    /// [`FindingKind::DnsServerNotAllowed`].
    pub allowed_dns: &'p [Ipv4Addr],
    /// Leases shorter than this produce [`FindingKind::LeaseTooShort`]
    /// (default 300 s).
    pub min_lease_secs: u32,
    /// Leases longer than this, including infinite leases, produce
    /// [`FindingKind::LeaseTooLong`] (default 604 800 s = 7 days).
    pub max_lease_secs: u32,
    /// Window within which two servers answering the same transaction id
    /// are reported (default 10 000 ms). Used by [`analyze_segment`].
    pub conflict_window_ms: u64,
}

impl Policy<'static> {
    /// Default policy (empty allowlists).
    pub const DEFAULT: Self = Self {
        limits: Limits::DEFAULT,
        allowed_servers: &[],
        allowed_dns: &[],
        min_lease_secs: 300,
        max_lease_secs: 604_800,
        conflict_window_ms: 10_000,
    };
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Policy::DEFAULT
    }
}

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational.
    Info,
    /// Unusual but often legitimate.
    Low,
    /// Protocol violation or likely misconfiguration.
    Medium,
    /// Malformed input or policy violation needing attention.
    High,
}

/// What was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The message or its option list could not be read further.
    Malformed(Error),
    /// An option has an invalid length or value; analysis continued.
    InvalidOption {
        /// Option code.
        code: u8,
        /// Reason.
        error: Error,
    },
    /// The same option code appears more than once (RFC 3396 split options
    /// are not concatenated by this crate).
    DuplicateOption {
        /// Option code.
        code: u8,
    },
    /// A field holding options has no End option.
    MissingEnd {
        /// Field concerned.
        field: Field,
    },
    /// Non-Pad octets follow the End option.
    DataAfterEnd {
        /// Field concerned.
        field: Field,
    },
    /// No DHCP message type (option 53): a plain BOOTP message, or broken
    /// DHCP (RFC 2131 §3 requires option 53 in every DHCP message).
    MissingMessageType,
    /// Message type does not match the BOOTP op (server types need
    /// BOOTREPLY, client types BOOTREQUEST).
    OpMismatch {
        /// BOOTP op.
        op: Op,
        /// DHCP message type.
        message_type: MessageType,
    },
    /// `hlen` exceeds the 16-octet `chaddr` field.
    HardwareAddressLength(u8),
    /// Flag bits other than broadcast are set (RFC 2131 §2: must be zero).
    ReservedFlags(u16),
    /// OFFER, ACK or NAK without a server identifier (RFC 2131 §4.3.1, Table 3).
    MissingServerId,
    /// OFFER without a lease time (RFC 2131 Table 3).
    MissingLeaseTime,
    /// T1 is not smaller than T2.
    RenewalNotBeforeRebinding {
        /// T1 seconds.
        t1: u32,
        /// T2 seconds.
        t2: u32,
    },
    /// T2 is not smaller than the (finite) lease time.
    RebindingNotBeforeLease {
        /// T2 seconds.
        t2: u32,
        /// Lease seconds.
        lease: u32,
    },
    /// T1 is not smaller than the (finite) lease time; reported when T2 is
    /// absent.
    RenewalNotBeforeLease {
        /// T1 seconds.
        t1: u32,
        /// Lease seconds.
        lease: u32,
    },
    /// Lease shorter than [`Policy::min_lease_secs`].
    LeaseTooShort {
        /// Lease seconds.
        secs: u32,
    },
    /// Lease longer than [`Policy::max_lease_secs`] (infinite included).
    LeaseTooLong {
        /// Lease seconds ([`INFINITE_LEASE`] = infinite).
        secs: u32,
    },
    /// Subnet mask bits are not contiguous.
    NonContiguousSubnetMask(Ipv4Addr),
    /// A router is outside the client's subnet.
    RouterOutsideSubnet(Ipv4Addr),
    /// The assigned address is the subnet's network address.
    OfferedNetworkAddress(Ipv4Addr),
    /// The assigned address is the subnet's broadcast address.
    OfferedBroadcastAddress(Ipv4Addr),
    /// A server-originated message carries a server identifier that is not
    /// in [`Policy::allowed_servers`] (possible rogue DHCP server).
    UnexpectedServer(Ipv4Addr),
    /// A DNS server is not in [`Policy::allowed_dns`].
    DnsServerNotAllowed(Ipv4Addr),
    /// A previously unseen server appeared while others are known
    /// ([`analyze_segment`] only).
    MultipleServers {
        /// Distinct servers now known.
        count: usize,
    },
    /// Two different servers answered the same transaction id within
    /// [`Policy::conflict_window_ms`] ([`analyze_segment`] only).
    ConflictingServersForTransaction {
        /// Transaction id.
        xid: u32,
        /// Server seen earlier.
        first: Ipv4Addr,
        /// Server of this message.
        second: Ipv4Addr,
    },
    /// The server table is full; this server was not recorded
    /// ([`analyze_segment`] only).
    ServerTableFull,
}

impl FindingKind {
    /// Severity assigned by this crate.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Malformed(_) | Self::UnexpectedServer(_) => Severity::High,
            Self::InvalidOption { .. }
            | Self::MissingMessageType
            | Self::OpMismatch { .. }
            | Self::HardwareAddressLength(_)
            | Self::MissingServerId
            | Self::RenewalNotBeforeRebinding { .. }
            | Self::RebindingNotBeforeLease { .. }
            | Self::RenewalNotBeforeLease { .. }
            | Self::NonContiguousSubnetMask(_)
            | Self::RouterOutsideSubnet(_)
            | Self::OfferedNetworkAddress(_)
            | Self::OfferedBroadcastAddress(_)
            | Self::DnsServerNotAllowed(_)
            | Self::MultipleServers { .. }
            | Self::ConflictingServersForTransaction { .. } => Severity::Medium,
            Self::MissingEnd { .. }
            | Self::DataAfterEnd { .. }
            | Self::ReservedFlags(_)
            | Self::MissingLeaseTime
            | Self::LeaseTooShort { .. }
            | Self::LeaseTooLong { .. }
            | Self::ServerTableFull => Severity::Low,
            Self::DuplicateOption { .. } => Severity::Info,
        }
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Finding {
    /// What was observed.
    pub kind: FindingKind,
    /// Severity (from [`FindingKind::severity`]).
    pub severity: Severity,
}

/// Result of [`analyze`] / [`analyze_segment`]: message context and up to `N`
/// findings. Findings beyond `N` are counted in [`Report::dropped`].
/// Memory: about `N × 20` bytes plus a few words (estimate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<const N: usize> {
    findings: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    malformed: bool,
    xid: Option<u32>,
    message_type: Option<MessageType>,
    server_id: Option<Ipv4Addr>,
}

impl<const N: usize> Report<N> {
    const fn new() -> Self {
        Self {
            findings: [None; N],
            len: 0,
            dropped: 0,
            malformed: false,
            xid: None,
            message_type: None,
            server_id: None,
        }
    }

    fn push(&mut self, kind: FindingKind) {
        if matches!(kind, FindingKind::Malformed(_) | FindingKind::InvalidOption { .. }) {
            self.malformed = true;
        }
        match self.findings.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(Finding {
                    kind,
                    severity: kind.severity(),
                });
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Stored findings in discovery order.
    pub fn findings(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.findings.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when no finding was stored or dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// `false` if a [`FindingKind::Malformed`] or
    /// [`FindingKind::InvalidOption`] finding occurred (stored or dropped).
    #[must_use]
    pub const fn is_well_formed(&self) -> bool {
        !self.malformed
    }

    /// Highest stored severity.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings().map(|f| f.severity).max()
    }

    /// `true` if a stored finding satisfies `pred`.
    pub fn any(&self, pred: impl Fn(&FindingKind) -> bool) -> bool {
        self.findings().any(|f| pred(&f.kind))
    }

    /// Transaction id, if the fixed header was readable.
    #[must_use]
    pub const fn xid(&self) -> Option<u32> {
        self.xid
    }

    /// DHCP message type (first valid option 53), if present.
    #[must_use]
    pub const fn message_type(&self) -> Option<MessageType> {
        self.message_type
    }

    /// Server identifier (first valid option 54), if present.
    #[must_use]
    pub const fn server_id(&self) -> Option<Ipv4Addr> {
        self.server_id
    }
}

/// Analyzes one DHCPv4 message against `policy`, storing up to `N` findings.
#[must_use]
pub fn analyze<const N: usize>(bytes: &[u8], policy: &Policy<'_>) -> Report<N> {
    let mut report = Report::<N>::new();
    let msg = match Message::parse(bytes, policy.limits) {
        Ok(m) => m,
        Err(e) => {
            report.push(FindingKind::Malformed(e));
            return report;
        }
    };
    report.xid = Some(msg.xid());

    if msg.hlen() > 16 {
        report.push(FindingKind::HardwareAddressLength(msg.hlen()));
    }
    let reserved = msg.flags() & !crate::message::FLAG_BROADCAST;
    if reserved != 0 {
        report.push(FindingKind::ReservedFlags(msg.flags()));
    }

    let summary = read_options(&msg, &mut report);
    report.message_type = summary.message_type;
    report.server_id = summary.server_id;

    let Some(message_type) = summary.message_type else {
        report.push(FindingKind::MissingMessageType);
        return report;
    };
    let op_ok = match msg.op() {
        Op::BootReply => !message_type.is_from_client(),
        Op::BootRequest => !message_type.is_from_server(),
        Op::Unknown(_) => false,
    };
    if !op_ok {
        report.push(FindingKind::OpMismatch {
            op: msg.op(),
            message_type,
        });
    }

    if message_type.is_from_server() {
        match summary.server_id {
            None => report.push(FindingKind::MissingServerId),
            Some(id) => {
                if !policy.allowed_servers.is_empty() && !policy.allowed_servers.contains(&id) {
                    report.push(FindingKind::UnexpectedServer(id));
                }
            }
        }
    }
    if message_type == MessageType::Offer && summary.lease_time.is_none() {
        report.push(FindingKind::MissingLeaseTime);
    }
    if matches!(message_type, MessageType::Offer | MessageType::Ack) {
        check_lease_timers(&summary, policy, &mut report);
        check_addressing(&msg, &summary, &mut report);
        check_dns(&summary, policy, &mut report);
    }
    report
}

/// Like [`analyze`], and additionally records server-originated messages in
/// `table` to detect multiple servers on the segment and different servers
/// answering the same transaction id. `now_ms` is the caller's monotonic time.
#[must_use]
pub fn analyze_segment<const N: usize, const S: usize>(
    bytes: &[u8],
    policy: &Policy<'_>,
    table: &mut ServerTable<S>,
    now_ms: u64,
) -> Report<N> {
    let mut report = analyze::<N>(bytes, policy);
    let (Some(message_type), Some(server_id), Some(xid)) =
        (report.message_type, report.server_id, report.xid)
    else {
        return report;
    };
    if !message_type.is_from_server() {
        return report;
    }
    let obs = table.observe(server_id, message_type, xid, now_ms, policy.conflict_window_ms);
    if let Some(first) = obs.conflicting_server {
        report.push(FindingKind::ConflictingServersForTransaction {
            xid,
            first,
            second: server_id,
        });
    }
    if obs.new_server && obs.distinct_servers > 1 {
        report.push(FindingKind::MultipleServers {
            count: obs.distinct_servers,
        });
    }
    if obs.table_full {
        report.push(FindingKind::ServerTableFull);
    }
    report
}

/// Iterates all options once: records duplicates, invalid options, field
/// termination problems, and returns the summary.
fn read_options<'a, const N: usize>(msg: &Message<'a>, report: &mut Report<N>) -> OptionSummary<'a> {
    let mut summary = OptionSummary::default();
    let mut seen = [0u64; 4];
    let mut options = msg.options();
    let mut structural_error = false;
    while let Some(item) = options.next() {
        let raw = match item {
            Ok(raw) => raw,
            Err(e) => {
                structural_error = true;
                report.push(FindingKind::Malformed(e));
                continue; // the iterator is fused after an error
            }
        };
        summary.option_count = summary.option_count.saturating_add(1);
        if let Some(word) = seen.get_mut(usize::from(raw.code >> 6)) {
            let bit = 1u64 << (raw.code & 0x3F);
            if *word & bit != 0 {
                report.push(FindingKind::DuplicateOption { code: raw.code });
            }
            *word |= bit;
        }
        match raw.view() {
            Ok(view) => summary.absorb(view),
            Err(error) => report.push(FindingKind::InvalidOption {
                code: raw.code,
                error,
            }),
        }
    }
    if !structural_error {
        for field in [Field::Options, Field::File, Field::Sname] {
            let status = options.status(field);
            if status.visited && !status.end_seen {
                report.push(FindingKind::MissingEnd { field });
            }
            if status.data_after_end {
                report.push(FindingKind::DataAfterEnd { field });
            }
        }
    }
    summary
}

fn check_lease_timers<const N: usize>(s: &OptionSummary<'_>, policy: &Policy<'_>, report: &mut Report<N>) {
    if let Some(lease) = s.lease_time {
        if lease < policy.min_lease_secs {
            report.push(FindingKind::LeaseTooShort { secs: lease });
        }
        if lease > policy.max_lease_secs {
            report.push(FindingKind::LeaseTooLong { secs: lease });
        }
    }
    let finite_lease = s.lease_time.filter(|&l| l != INFINITE_LEASE);
    if let (Some(t1), Some(t2)) = (s.renewal_t1, s.rebinding_t2) {
        if t1 >= t2 {
            report.push(FindingKind::RenewalNotBeforeRebinding { t1, t2 });
        }
    }
    if let (Some(t2), Some(lease)) = (s.rebinding_t2, finite_lease) {
        if t2 >= lease {
            report.push(FindingKind::RebindingNotBeforeLease { t2, lease });
        }
    }
    if let (Some(t1), None, Some(lease)) = (s.renewal_t1, s.rebinding_t2, finite_lease) {
        if t1 >= lease {
            report.push(FindingKind::RenewalNotBeforeLease { t1, lease });
        }
    }
}

/// `true` if the mask's one bits are contiguous from the top (including /0
/// and /32).
#[must_use]
pub fn is_contiguous_mask(mask: Ipv4Addr) -> bool {
    let inv = !u32::from(mask);
    inv & inv.wrapping_add(1) == 0
}

fn check_addressing<const N: usize>(msg: &Message<'_>, s: &OptionSummary<'_>, report: &mut Report<N>) {
    let Some(mask) = s.subnet_mask else {
        return;
    };
    if !is_contiguous_mask(mask) {
        report.push(FindingKind::NonContiguousSubnetMask(mask));
        return;
    }
    let addr = if !msg.yiaddr().is_unspecified() {
        msg.yiaddr()
    } else if !msg.ciaddr().is_unspecified() {
        msg.ciaddr()
    } else {
        return;
    };
    let m = u32::from(mask);
    let a = u32::from(addr);
    // Network/broadcast checks only make sense with at least two host bits
    // (/31 point-to-point links use both addresses, RFC 3021).
    if m.leading_ones() <= 30 {
        let host = a & !m;
        if host == 0 {
            report.push(FindingKind::OfferedNetworkAddress(addr));
        } else if host == !m {
            report.push(FindingKind::OfferedBroadcastAddress(addr));
        }
    }
    if let Some(routers) = s.routers {
        for r in routers.iter() {
            if u32::from(r) & m != a & m {
                report.push(FindingKind::RouterOutsideSubnet(r));
            }
        }
    }
}

fn check_dns<const N: usize>(s: &OptionSummary<'_>, policy: &Policy<'_>, report: &mut Report<N>) {
    if policy.allowed_dns.is_empty() {
        return;
    }
    if let Some(list) = s.dns_servers {
        for d in list.iter() {
            if !policy.allowed_dns.contains(&d) {
                report.push(FindingKind::DnsServerNotAllowed(d));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_contiguity() {
        assert!(is_contiguous_mask(Ipv4Addr::new(255, 255, 255, 0)));
        assert!(is_contiguous_mask(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(is_contiguous_mask(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(is_contiguous_mask(Ipv4Addr::new(255, 255, 255, 254)));
        assert!(!is_contiguous_mask(Ipv4Addr::new(255, 0, 255, 0)));
        assert!(!is_contiguous_mask(Ipv4Addr::new(0, 255, 255, 255)));
        assert!(!is_contiguous_mask(Ipv4Addr::new(255, 255, 255, 1)));
    }

    #[test]
    fn report_capacity() {
        let mut r = Report::<1>::new();
        r.push(FindingKind::MissingEnd { field: Field::Options });
        r.push(FindingKind::Malformed(Error::OptionTruncated));
        assert_eq!((r.len(), r.dropped()), (1, 1));
        assert!(!r.is_well_formed());
        assert_eq!(r.max_severity(), Some(Severity::Low));
    }

    #[test]
    fn lease_timer_rules() {
        let p = Policy::default();
        let mut s = OptionSummary::default();
        s.lease_time = Some(3600);
        s.renewal_t1 = Some(1800);
        s.rebinding_t2 = Some(3150);
        let mut r = Report::<8>::new();
        check_lease_timers(&s, &p, &mut r);
        assert!(r.is_empty());

        s.renewal_t1 = Some(3150); // T1 == T2
        s.rebinding_t2 = Some(3150);
        let mut r = Report::<8>::new();
        check_lease_timers(&s, &p, &mut r);
        assert!(r.any(|k| *k == FindingKind::RenewalNotBeforeRebinding { t1: 3150, t2: 3150 }));

        s.renewal_t1 = Some(1800);
        s.rebinding_t2 = Some(3600); // T2 == lease
        let mut r = Report::<8>::new();
        check_lease_timers(&s, &p, &mut r);
        assert!(r.any(|k| *k == FindingKind::RebindingNotBeforeLease { t2: 3600, lease: 3600 }));

        s.rebinding_t2 = None;
        s.renewal_t1 = Some(4000);
        let mut r = Report::<8>::new();
        check_lease_timers(&s, &p, &mut r);
        assert!(r.any(|k| *k == FindingKind::RenewalNotBeforeLease { t1: 4000, lease: 3600 }));

        // Infinite lease: no T2-vs-lease finding, but too long for policy.
        s.lease_time = Some(INFINITE_LEASE);
        s.rebinding_t2 = Some(u32::MAX - 1);
        s.renewal_t1 = Some(1);
        let mut r = Report::<8>::new();
        check_lease_timers(&s, &p, &mut r);
        assert!(r.any(|k| *k == FindingKind::LeaseTooLong { secs: INFINITE_LEASE }));
        assert!(!r.any(|k| matches!(k, FindingKind::RebindingNotBeforeLease { .. })));
    }

    #[test]
    fn lease_policy_boundaries() {
        let p = Policy::default(); // 300 ..= 604800 accepted
        for (lease, short, long) in [
            (299u32, true, false),
            (300, false, false),
            (604_800, false, false),
            (604_801, false, true),
        ] {
            let mut s = OptionSummary::default();
            s.lease_time = Some(lease);
            let mut r = Report::<4>::new();
            check_lease_timers(&s, &p, &mut r);
            assert_eq!(r.any(|k| matches!(k, FindingKind::LeaseTooShort { .. })), short);
            assert_eq!(r.any(|k| matches!(k, FindingKind::LeaseTooLong { .. })), long);
        }
    }

    #[test]
    fn severities() {
        assert_eq!(FindingKind::UnexpectedServer(Ipv4Addr::LOCALHOST).severity(), Severity::High);
        assert_eq!(FindingKind::DuplicateOption { code: 1 }.severity(), Severity::Info);
        assert!(Severity::High > Severity::Info);
    }
}
