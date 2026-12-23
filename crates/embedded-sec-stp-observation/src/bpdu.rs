//! BPDU decoding, starting at the protocol identifier.
//!
//! Layout and acceptance rules: IEEE 802.1Q clause 14 (numbers of the public
//! 2009 draft that merged 802.1D clause 9 into it).

use core::fmt;

use crate::deviation::{Deviation, Deviations};
use crate::error::Error;
use crate::id::{BridgeId, PortId, Timer};

/// Length of the header shared by all BPDUs, and of a whole TCN BPDU.
pub const TCN_BPDU_LEN: usize = 4;
/// Length of a configuration BPDU.
pub const CONFIGURATION_BPDU_LEN: usize = 35;
/// Length of an RST BPDU.
pub const RST_BPDU_LEN: usize = 36;
/// Length of an MST BPDU without MSTI records.
pub const MST_BPDU_MIN_LEN: usize = 102;
/// Length of one MSTI record.
pub const MSTI_RECORD_LEN: usize = 16;
/// Largest number of MSTI records in one BPDU.
pub const MAX_MSTI_RECORDS: usize = 64;

/// Value of the version 3 length field without any MSTI record.
const VERSION_3_FIXED_LEN: usize = 64;

/// Spanning tree variant, from oldest to newest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProtocolVariant {
    /// Original spanning tree: configuration and TCN BPDUs.
    Stp,
    /// Rapid spanning tree: RST BPDUs.
    Rstp,
    /// Multiple spanning tree: MST BPDUs.
    Mstp,
}

/// Kind of BPDU, as a bridge would decode it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BpduKind {
    /// Configuration BPDU (type 0x00).
    Configuration,
    /// Topology change notification (type 0x80).
    TopologyChangeNotification,
    /// RST BPDU (type 0x02), also for damaged MST BPDUs.
    Rst,
    /// MST BPDU (type 0x02, version 3 or higher).
    Mst,
}

impl BpduKind {
    /// Spanning tree variant that uses this kind.
    #[must_use]
    pub const fn variant(self) -> ProtocolVariant {
        match self {
            Self::Configuration | Self::TopologyChangeNotification => ProtocolVariant::Stp,
            Self::Rst => ProtocolVariant::Rstp,
            Self::Mst => ProtocolVariant::Mstp,
        }
    }
}

/// Port role from the flags octet (802.1Q clause 14.2.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortRole {
    /// Value 0: master port in an MSTI record. Not used for the common tree.
    MasterOrUnknown,
    /// Value 1.
    AlternateOrBackup,
    /// Value 2.
    Root,
    /// Value 3.
    Designated,
}

/// Flags octet. Only the two topology change bits mean something in a
/// configuration BPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flags(pub u8);

impl Flags {
    /// Topology change.
    #[must_use]
    pub const fn topology_change(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// Proposal (RST and MST).
    #[must_use]
    pub const fn proposal(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Port role (RST and MST).
    #[must_use]
    pub const fn port_role(self) -> PortRole {
        match (self.0 >> 2) & 0x03 {
            0 => PortRole::MasterOrUnknown,
            1 => PortRole::AlternateOrBackup,
            2 => PortRole::Root,
            _ => PortRole::Designated,
        }
    }

    /// Learning (RST and MST).
    #[must_use]
    pub const fn learning(self) -> bool {
        self.0 & 0x10 != 0
    }

    /// Forwarding (RST and MST).
    #[must_use]
    pub const fn forwarding(self) -> bool {
        self.0 & 0x20 != 0
    }

    /// Agreement (RST and MST).
    #[must_use]
    pub const fn agreement(self) -> bool {
        self.0 & 0x40 != 0
    }

    /// Upper bit: topology change acknowledgment in a configuration BPDU,
    /// master flag in an MSTI record, unused in RST and MST BPDUs.
    #[must_use]
    pub const fn acknowledgment_or_master(self) -> bool {
        self.0 & 0x80 != 0
    }
}

/// Parameters shared by configuration, RST and MST BPDUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreeParameters {
    /// Flags.
    pub flags: Flags,
    /// Root bridge.
    pub root: BridgeId,
    /// Root path cost; the external cost in MSTP.
    pub root_path_cost: u32,
    /// Sending bridge. In an MST BPDU, and in an RST BPDU sent by an MST
    /// bridge, this is the regional root instead.
    pub designated: BridgeId,
    /// Sending port.
    pub port: PortId,
    /// Message age.
    pub message_age: Timer,
    /// Max age.
    pub max_age: Timer,
    /// Hello time.
    pub hello_time: Timer,
    /// Forward delay.
    pub forward_delay: Timer,
}

impl TreeParameters {
    fn read(b: &[u8; CONFIGURATION_BPDU_LEN]) -> Self {
        let timer = |high: u8, low: u8| Timer(u16::from_be_bytes([high, low]));
        Self {
            flags: Flags(b[4]),
            root: BridgeId::from_octets([b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12]]),
            root_path_cost: u32::from_be_bytes([b[13], b[14], b[15], b[16]]),
            designated: BridgeId::from_octets([
                b[17], b[18], b[19], b[20], b[21], b[22], b[23], b[24],
            ]),
            port: PortId(u16::from_be_bytes([b[25], b[26]])),
            message_age: timer(b[27], b[28]),
            max_age: timer(b[29], b[30]),
            hello_time: timer(b[31], b[32]),
            forward_delay: timer(b[33], b[34]),
        }
    }

    /// Message age at or above max age: a bridge does not use such
    /// information.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.message_age >= self.max_age
    }
}

/// MST part of an MST BPDU.
///
/// `Debug` does not print the configuration name, because owners often put a
/// site or company name there.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MstParameters<'a> {
    /// Format selector of the configuration identifier, 0 in MSTP.
    pub format_selector: u8,
    /// Revision level.
    pub revision: u16,
    /// Configuration digest.
    pub digest: [u8; 16],
    /// Internal root path cost.
    pub internal_root_path_cost: u32,
    /// Sending bridge.
    pub bridge: BridgeId,
    /// Remaining hops.
    pub remaining_hops: u8,
    /// Number of MSTI records that the version 3 length announces, 0 to 64.
    pub declared_mstis: u8,
    name: &'a [u8; 32],
    records: &'a [u8],
}

impl<'a> MstParameters<'a> {
    /// The 32 octets of the configuration name, zero-padded by the sender.
    #[must_use]
    pub const fn config_name(&self) -> &'a [u8; 32] {
        self.name
    }

    /// MSTI records that are completely present.
    #[must_use]
    pub const fn mstis(&self) -> Mstis<'a> {
        Mstis {
            records: self.records,
        }
    }
}

impl fmt::Debug for MstParameters<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MstParameters")
            .field("format_selector", &self.format_selector)
            .field("revision", &self.revision)
            .field("internal_root_path_cost", &self.internal_root_path_cost)
            .field("bridge", &self.bridge)
            .field("remaining_hops", &self.remaining_hops)
            .field("declared_mstis", &self.declared_mstis)
            .finish_non_exhaustive()
    }
}

/// One MSTI record (802.1Q clause 14.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MstiRecord {
    /// Flags; the upper bit is the master flag.
    pub flags: Flags,
    /// Regional root of this instance. Its extension is the MSTID.
    pub regional_root: BridgeId,
    /// Internal root path cost.
    pub internal_root_path_cost: u32,
    /// Priority of the sending bridge, a multiple of 4096.
    pub bridge_priority: u16,
    /// Priority of the sending port, a multiple of 16.
    pub port_priority: u8,
    /// Remaining hops.
    pub remaining_hops: u8,
}

impl MstiRecord {
    fn read(b: &[u8; MSTI_RECORD_LEN]) -> Self {
        Self {
            flags: Flags(b[0]),
            regional_root: BridgeId::from_octets([b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8]]),
            internal_root_path_cost: u32::from_be_bytes([b[9], b[10], b[11], b[12]]),
            bridge_priority: u16::from_be_bytes([b[13] & 0xF0, 0]),
            port_priority: b[14] & 0xF0,
            remaining_hops: b[15],
        }
    }

    /// Instance number.
    #[must_use]
    pub const fn mstid(&self) -> u16 {
        self.regional_root.system_id_extension()
    }
}

/// Iterator over complete MSTI records.
#[derive(Debug, Clone)]
pub struct Mstis<'a> {
    records: &'a [u8],
}

impl Iterator for Mstis<'_> {
    type Item = MstiRecord;

    fn next(&mut self) -> Option<Self::Item> {
        let (record, rest) = self.records.split_first_chunk::<MSTI_RECORD_LEN>()?;
        self.records = rest;
        Some(MstiRecord::read(record))
    }
}

/// Type-dependent part of a BPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpduBody<'a> {
    /// Topology change notification; it carries no parameters.
    TopologyChangeNotification,
    /// Configuration BPDU.
    Configuration(TreeParameters),
    /// RST BPDU.
    Rst(TreeParameters),
    /// MST BPDU.
    Mst(TreeParameters, MstParameters<'a>),
}

/// A decoded BPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Bpdu<'a> {
    /// Protocol version octet as received.
    pub version: u8,
    /// Contents.
    pub body: BpduBody<'a>,
    /// Departures from the format that a bridge tolerates.
    pub deviations: Deviations,
    /// Octets after the decoded part. With [`parse_bpdu`] this can be
    /// Ethernet padding, so only [`parse_frame`](crate::parse_frame) turns it
    /// into [`Deviation::TrailingOctets`].
    pub trailing_octets: usize,
}

impl<'a> Bpdu<'a> {
    /// Kind of BPDU.
    #[must_use]
    pub const fn kind(&self) -> BpduKind {
        match self.body {
            BpduBody::TopologyChangeNotification => BpduKind::TopologyChangeNotification,
            BpduBody::Configuration(_) => BpduKind::Configuration,
            BpduBody::Rst(_) => BpduKind::Rst,
            BpduBody::Mst(..) => BpduKind::Mst,
        }
    }

    /// Tree parameters; `None` for a topology change notification.
    #[must_use]
    pub const fn parameters(&self) -> Option<TreeParameters> {
        match self.body {
            BpduBody::TopologyChangeNotification => None,
            BpduBody::Configuration(p) | BpduBody::Rst(p) | BpduBody::Mst(p, _) => Some(p),
        }
    }

    /// MST part, if this is an MST BPDU.
    #[must_use]
    pub const fn mst(&self) -> Option<MstParameters<'a>> {
        match self.body {
            BpduBody::Mst(_, m) => Some(m),
            _ => None,
        }
    }

    /// `true` if a bridge takes root information from this BPDU: every
    /// configuration BPDU, and RST or MST BPDUs with port role designated or 0
    /// (which counts as a configuration BPDU). Root, alternate and backup
    /// ports send BPDUs too, but only as an answer.
    #[must_use]
    pub const fn is_designated(&self) -> bool {
        match self.body {
            BpduBody::TopologyChangeNotification => false,
            BpduBody::Configuration(_) => true,
            BpduBody::Rst(p) | BpduBody::Mst(p, _) => matches!(
                p.flags.port_role(),
                PortRole::Designated | PortRole::MasterOrUnknown
            ),
        }
    }

    /// Bridge that claims to have sent the BPDU.
    #[must_use]
    pub const fn sender(&self) -> Option<BridgeId> {
        match self.body {
            BpduBody::TopologyChangeNotification => None,
            BpduBody::Configuration(p) | BpduBody::Rst(p) => Some(p.designated),
            BpduBody::Mst(_, m) => Some(m.bridge),
        }
    }
}

/// Decodes a BPDU that starts at the protocol identifier (after the LLC or
/// SNAP header).
///
/// Accepts what an MST bridge accepts. Tolerated departures are listed in
/// [`Bpdu::deviations`].
///
/// # Errors
///
/// * [`Error::Truncated`] if fewer than 4 octets are present, or fewer than
///   the type needs (35 for configuration, 36 for RST, 35 for version 3 and
///   above, where a bridge falls back to RST).
/// * [`Error::UnknownProtocolId`], [`Error::UnknownBpduType`] and
///   [`Error::UnsupportedVersion`] for input that a bridge discards.
pub fn parse_bpdu(bytes: &[u8]) -> Result<Bpdu<'_>, Error> {
    let available = bytes.len();
    let truncated = |needed: usize| Error::Truncated { needed, available };
    let Some(&[p0, p1, version, bpdu_type]) = bytes.first_chunk::<TCN_BPDU_LEN>() else {
        return Err(truncated(TCN_BPDU_LEN));
    };
    let protocol = u16::from_be_bytes([p0, p1]);
    if protocol != 0 {
        return Err(Error::UnknownProtocolId(protocol));
    }
    let needed = match (bpdu_type, version) {
        (0x80, _) => TCN_BPDU_LEN,
        (0x00, _) => CONFIGURATION_BPDU_LEN,
        (0x02, 0 | 1) => return Err(Error::UnsupportedVersion(version)),
        (0x02, 2) => RST_BPDU_LEN,
        // 802.1Q clause 14.5 d): read as an RST BPDU from 35 octets on.
        (0x02, _) => CONFIGURATION_BPDU_LEN,
        _ => return Err(Error::UnknownBpduType { version, bpdu_type }),
    };
    if available < needed {
        return Err(truncated(needed));
    }

    let mut deviations = Deviations::NONE;
    if bpdu_type == 0x80 {
        if version != 0 {
            deviations.insert(Deviation::UnexpectedVersion);
        }
        return Ok(Bpdu {
            version,
            body: BpduBody::TopologyChangeNotification,
            deviations,
            trailing_octets: available.saturating_sub(TCN_BPDU_LEN),
        });
    }

    let Some(fixed) = bytes.first_chunk::<CONFIGURATION_BPDU_LEN>() else {
        return Err(truncated(CONFIGURATION_BPDU_LEN));
    };
    let parameters = TreeParameters::read(fixed);

    if bpdu_type == 0x00 {
        if version != 0 {
            deviations.insert(Deviation::UnexpectedVersion);
        }
        if parameters.flags.0 & 0x7E != 0 {
            deviations.insert(Deviation::UnusedFlags);
        }
        return Ok(Bpdu {
            version,
            body: BpduBody::Configuration(parameters),
            deviations,
            trailing_octets: available.saturating_sub(CONFIGURATION_BPDU_LEN),
        });
    }

    if parameters.flags.0 & 0x80 != 0 {
        deviations.insert(Deviation::UnusedFlags);
    }
    if parameters.flags.port_role() == PortRole::MasterOrUnknown {
        deviations.insert(Deviation::PortRoleZero);
    }
    if version > 3 {
        deviations.insert(Deviation::NewerVersion);
    }
    if version >= 3 {
        match read_mst(bytes) {
            Ok((mst, trailing_octets)) => {
                if mst.records.len() < usize::from(mst.declared_mstis) * MSTI_RECORD_LEN {
                    deviations.insert(Deviation::MstiRecordsTruncated);
                }
                if version == 3 && mst.format_selector != 0 {
                    deviations.insert(Deviation::MstFormatSelector);
                }
                return Ok(Bpdu {
                    version,
                    body: BpduBody::Mst(parameters, mst),
                    deviations,
                    trailing_octets,
                });
            }
            Err(reason) => deviations.insert(reason),
        }
    } else if bytes.get(CONFIGURATION_BPDU_LEN).is_some_and(|&v1| v1 != 0) {
        deviations.insert(Deviation::Version1Length);
    }
    Ok(Bpdu {
        version,
        body: BpduBody::Rst(parameters),
        deviations,
        trailing_octets: available.saturating_sub(RST_BPDU_LEN),
    })
}

/// Reads the MST part and counts the octets after it. The error says why a
/// bridge would treat the BPDU as an RST BPDU.
fn read_mst(bytes: &[u8]) -> Result<(MstParameters<'_>, usize), Deviation> {
    let Some((fixed, rest)) = bytes.split_first_chunk::<MST_BPDU_MIN_LEN>() else {
        return Err(Deviation::MstTooShort);
    };
    if fixed[35] != 0 {
        return Err(Deviation::Version1Length);
    }
    let version_3_len = usize::from(u16::from_be_bytes([fixed[36], fixed[37]]));
    let declared_len = match version_3_len.checked_sub(VERSION_3_FIXED_LEN) {
        Some(n) if n % MSTI_RECORD_LEN == 0 && n / MSTI_RECORD_LEN <= MAX_MSTI_RECORDS => n,
        _ => return Err(Deviation::Version3Length),
    };
    let Ok(declared_mstis) = u8::try_from(declared_len / MSTI_RECORD_LEN) else {
        return Err(Deviation::Version3Length);
    };
    let (Some(name), Some(digest)) = (chunk_at::<32>(fixed, 39), chunk_at::<16>(fixed, 73)) else {
        return Err(Deviation::MstTooShort);
    };
    let mst = MstParameters {
        format_selector: fixed[38],
        revision: u16::from_be_bytes([fixed[71], fixed[72]]),
        digest: *digest,
        internal_root_path_cost: u32::from_be_bytes([fixed[89], fixed[90], fixed[91], fixed[92]]),
        bridge: BridgeId::from_octets([
            fixed[93], fixed[94], fixed[95], fixed[96], fixed[97], fixed[98], fixed[99], fixed[100],
        ]),
        remaining_hops: fixed[101],
        declared_mstis,
        name,
        records: rest.get(..declared_len).unwrap_or(rest),
    };
    Ok((mst, rest.len().saturating_sub(declared_len)))
}

fn chunk_at<const N: usize>(bytes: &[u8], at: usize) -> Option<&[u8; N]> {
    bytes.get(at..)?.first_chunk::<N>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::MacAddr;
    use std::format;
    use std::vec::Vec;

    /// Configuration BPDU of a root bridge, written out by hand.
    const CONFIGURATION: [u8; 35] = [
        0x00, 0x00, 0x00, 0x00, // protocol 0, version 0, type 0x00
        0x01, // topology change
        0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // root 4096/02:..:01
        0x00, 0x00, 0x4E, 0x20, // cost 20000
        0x80, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // bridge 32768/02:..:02
        0x80, 0x03, // port priority 128, number 3
        0x01, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0F, 0x00, // 1 s, 20 s, 2 s, 15 s
    ];

    fn rst(version: u8, flags: u8, tail: &[u8]) -> Vec<u8> {
        let mut v = CONFIGURATION.to_vec();
        v[2] = version;
        v[3] = 0x02;
        v[4] = flags;
        v.extend_from_slice(tail);
        v
    }

    /// Octets 35 to 101 of an MST BPDU with the given version 3 length.
    fn mst_tail(version_3_len: u16) -> Vec<u8> {
        let mut v = std::vec![0_u8; MST_BPDU_MIN_LEN - CONFIGURATION_BPDU_LEN];
        v[1..3].copy_from_slice(&version_3_len.to_be_bytes());
        v[4..11].copy_from_slice(b"example"); // name, offset 39
        v[37] = 7; // revision, offset 72
        v[38] = 0xAB; // digest, offset 73
        v[57] = 5; // internal cost, offset 92
        v[58..66].copy_from_slice(&[0x60, 0x00, 0x02, 0, 0, 0, 0, 0x03]); // bridge, offset 93
        v[66] = 20; // hops, offset 101
        v
    }

    #[test]
    fn configuration_fields() {
        let b = parse_bpdu(&CONFIGURATION).unwrap();
        let p = b.parameters().unwrap();
        assert_eq!(b.kind(), BpduKind::Configuration);
        assert!(p.flags.topology_change() && !p.flags.acknowledgment_or_master());
        assert_eq!(p.root, BridgeId::new(4096, MacAddr([2, 0, 0, 0, 0, 1])));
        assert_eq!(p.root_path_cost, 20_000);
        assert_eq!(p.designated, BridgeId::new(32768, MacAddr([2, 0, 0, 0, 0, 2])));
        assert_eq!(b.sender(), Some(p.designated));
        assert_eq!((p.port.priority(), p.port.number()), (128, 3));
        assert_eq!(p.message_age, Timer::from_secs(1));
        assert_eq!(p.max_age, Timer::from_secs(20));
        assert_eq!(p.hello_time, Timer::from_secs(2));
        assert_eq!(p.forward_delay, Timer::from_secs(15));
        assert!(b.deviations.is_empty() && !p.is_stale());
    }

    #[test]
    fn version_is_not_a_reason_to_reject_types_0_and_0x80() {
        let mut c = CONFIGURATION;
        c[2] = 9;
        let b = parse_bpdu(&c).unwrap();
        assert_eq!(b.kind(), BpduKind::Configuration);
        assert!(b.deviations.contains(Deviation::UnexpectedVersion));
        let tcn = parse_bpdu(&[0, 0, 2, 0x80]).unwrap();
        assert_eq!(tcn.kind(), BpduKind::TopologyChangeNotification);
        assert!(tcn.deviations.contains(Deviation::UnexpectedVersion));
        assert!(tcn.parameters().is_none() && tcn.sender().is_none());
    }

    #[test]
    fn rst_flags_and_lengths() {
        // 0x7C: agreement, forwarding, learning, role 3.
        let bytes = rst(2, 0x7C, &[0]);
        let b = parse_bpdu(&bytes).unwrap();
        let f = b.parameters().unwrap().flags;
        assert_eq!(b.kind(), BpduKind::Rst);
        assert_eq!(f.port_role(), PortRole::Designated);
        assert!(f.learning() && f.forwarding() && f.agreement() && !f.proposal());
        assert!(b.deviations.is_empty());
        let short = rst(2, 0x7C, &[]);
        assert_eq!(
            parse_bpdu(&short),
            Err(Error::Truncated {
                needed: 36,
                available: 35
            })
        );
        let odd = rst(2, 0x80, &[1]);
        let d = parse_bpdu(&odd).unwrap().deviations;
        assert!(d.contains(Deviation::Version1Length));
        assert!(d.contains(Deviation::UnusedFlags));
        assert!(d.contains(Deviation::PortRoleZero));
    }

    #[test]
    fn only_designated_ports_carry_root_information() {
        // Port role in bits 2 and 3: 0, 1 alternate, 2 root, 3 designated.
        for (flags, expected) in [(0x00, true), (0x04, false), (0x08, false), (0x0C, true)] {
            let bytes = rst(2, flags, &[0]);
            assert_eq!(parse_bpdu(&bytes).unwrap().is_designated(), expected);
            let mut configuration = CONFIGURATION;
            configuration[4] = flags; // unused bits there
            assert!(parse_bpdu(&configuration).unwrap().is_designated());
        }
        assert!(!parse_bpdu(&[0, 0, 0, 0x80]).unwrap().is_designated());
    }

    #[test]
    fn mst_fields_and_debug_redaction() {
        let mut tail = mst_tail(80); // one record
        tail.extend_from_slice(&[
            0x0D, // topology change, role 3
            0x10, 0x05, 0x02, 0, 0, 0, 0, 0x01, // root 4096, MSTID 5
            0, 0, 0, 9, // cost
            0x8F, 0x4F, 19, // bridge priority 32768, port priority 64, hops
        ]);
        let bytes = rst(3, 0x3C, &tail);
        let b = parse_bpdu(&bytes).unwrap();
        let m = b.mst().unwrap();
        assert_eq!(b.kind(), BpduKind::Mst);
        assert!(b.deviations.is_empty());
        assert_eq!(b.trailing_octets, 0);
        assert_eq!(m.config_name()[..8], *b"example\0");
        assert_eq!((m.revision, m.digest[0], m.remaining_hops), (7, 0xAB, 20));
        assert_eq!(m.internal_root_path_cost, 5);
        let sender = BridgeId::new(0x6000, MacAddr([2, 0, 0, 0, 0, 3]));
        assert_eq!(b.sender(), Some(sender));
        let records: Vec<MstiRecord> = m.mstis().collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].mstid(), 5);
        assert_eq!(records[0].internal_root_path_cost, 9);
        assert_eq!(records[0].bridge_priority, 32768);
        assert_eq!((records[0].port_priority, records[0].remaining_hops), (64, 19));
        assert!(records[0].flags.topology_change());
        let text = format!("{b:?}");
        assert!(!text.contains("example") && !text.contains("101, 120, 97")); // "exa"
    }

    #[test]
    fn version_3_length_decides_between_mst_and_rst() {
        // 64 + 16 n for n = 0..=64; 1088 = 64 + 1024.
        for (len, ok) in [
            (0, false),
            (63, false),
            (64, true),
            (65, false),
            (80, true),
            (1088, true),
            (1104, false),
            (u16::MAX, false),
        ] {
            let bytes = rst(3, 0x3C, &mst_tail(len));
            let b = parse_bpdu(&bytes).unwrap();
            assert_eq!(b.kind() == BpduKind::Mst, ok, "length {len}");
            assert_eq!(b.deviations.contains(Deviation::Version3Length), !ok);
        }
    }

    #[test]
    fn missing_msti_records_are_flagged_and_partial_ones_skipped() {
        let mut tail = mst_tail(64 + 32);
        tail.extend_from_slice(&[0; 20]);
        let bytes = rst(3, 0x3C, &tail);
        let b = parse_bpdu(&bytes).unwrap();
        let m = b.mst().unwrap();
        assert_eq!(m.declared_mstis, 2);
        assert_eq!(m.mstis().count(), 1);
        assert!(b.deviations.contains(Deviation::MstiRecordsTruncated));
    }

    #[test]
    fn mst_length_boundaries() {
        let whole = rst(3, 0x3C, &mst_tail(64));
        assert_eq!(whole.len(), 102);
        let at = |n: usize| parse_bpdu(&whole[..n]);
        assert_eq!(at(102).unwrap().kind(), BpduKind::Mst);
        for n in [35, 36, 101] {
            let b = at(n).unwrap();
            assert_eq!(b.kind(), BpduKind::Rst);
            assert!(b.deviations.contains(Deviation::MstTooShort));
        }
        assert!(at(34).is_err());
        let mut longer = whole.clone();
        longer.push(0);
        assert_eq!(parse_bpdu(&longer).unwrap().trailing_octets, 1);
    }

    #[test]
    fn newer_version_and_format_selector() {
        let mut bytes = rst(4, 0x3C, &mst_tail(64));
        bytes[38] = 1;
        let d = parse_bpdu(&bytes).unwrap().deviations;
        assert!(d.contains(Deviation::NewerVersion));
        assert!(!d.contains(Deviation::MstFormatSelector));
        bytes[2] = 3;
        let d = parse_bpdu(&bytes).unwrap().deviations;
        assert!(d.contains(Deviation::MstFormatSelector));
    }

    #[test]
    fn rejected_input() {
        for n in 0..4 {
            assert!(matches!(
                parse_bpdu(&CONFIGURATION[..n]),
                Err(Error::Truncated { needed: 4, .. })
            ));
        }
        for n in 4..35 {
            assert_eq!(
                parse_bpdu(&CONFIGURATION[..n]),
                Err(Error::Truncated {
                    needed: 35,
                    available: n
                })
            );
        }
        assert_eq!(
            parse_bpdu(&[0, 1, 0, 0]),
            Err(Error::UnknownProtocolId(1))
        );
        assert_eq!(
            parse_bpdu(&[0, 0, 2, 3]),
            Err(Error::UnknownBpduType {
                version: 2,
                bpdu_type: 3
            })
        );
        assert_eq!(
            parse_bpdu(&rst(1, 0, &[0])),
            Err(Error::UnsupportedVersion(1))
        );
    }

    #[test]
    fn stale_boundary() {
        let mut c = CONFIGURATION;
        c[27..29].copy_from_slice(&[0x13, 0xFF]);
        assert!(!parse_bpdu(&c).unwrap().parameters().unwrap().is_stale());
        c[27..29].copy_from_slice(&[0x14, 0x00]);
        assert!(parse_bpdu(&c).unwrap().parameters().unwrap().is_stale());
    }
}
