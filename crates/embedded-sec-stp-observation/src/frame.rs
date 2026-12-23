//! Ethernet, LLC and SNAP framing in front of a BPDU.

use crate::bpdu::{parse_bpdu, Bpdu, BpduKind};
use crate::deviation::Deviation;
use crate::error::Error;
use crate::mac::MacAddr;

/// Bridge group address, destination of standard BPDUs.
pub const BRIDGE_GROUP_ADDRESS: MacAddr = MacAddr([0x01, 0x80, 0xC2, 0x00, 0x00, 0x00]);
/// Provider bridge group address.
pub const PROVIDER_BRIDGE_GROUP_ADDRESS: MacAddr = MacAddr([0x01, 0x80, 0xC2, 0x00, 0x00, 0x08]);
/// Destination of PVST+ and Rapid PVST+ BPDUs.
pub const PVST_ADDRESS: MacAddr = MacAddr([0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCD]);
/// Destination that Extreme (Brocade) switches use for their own PVST+
/// variant. Frames to it are reported, not decoded.
pub const EXTREME_PVST_ADDRESS: MacAddr = MacAddr([0x03, 0x04, 0x08, 0x00, 0x07, 0x00]);

const LLC_BPDU: [u8; 3] = [0x42, 0x42, 0x03];
const LLC_SNAP: [u8; 3] = [0xAA, 0xAA, 0x03];
const SNAP_PVST: [u8; 5] = [0x00, 0x00, 0x0C, 0x01, 0x0B];
const TPID_CUSTOMER: u16 = 0x8100;
const TPID_SERVICE: u16 = 0x88A8;
const MAX_LENGTH_FIELD: u16 = 1500;
const MAX_TAGS: usize = 2;
/// Offset of the VLAN record of a PVST+ BPDU (see the specification: inferred
/// from vendor documentation).
const PVST_RECORD_OFFSET: usize = 36;
const PVST_RECORD_LEN: usize = 6;

/// Spanning tree that a BPDU belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TreeId {
    /// Standard BPDUs: the only tree of STP and RSTP, the CIST of MSTP.
    Common,
    /// BPDUs to the provider bridge group address.
    Provider,
    /// PVST+ or Rapid PVST+ tree of one VLAN.
    Vlan(u16),
    /// PVST+ BPDU whose VLAN could not be determined.
    VlanUnknown,
}

/// A BPDU with its Ethernet framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BpduFrame<'a> {
    /// Source address of the frame: the sending port, not the bridge address.
    pub source: MacAddr,
    /// VLAN of the innermost tag, if tagged with a VLAN from 1 to 4094.
    pub vlan_tag: Option<u16>,
    /// Tree. For PVST+ the VLAN record wins over the tag.
    pub tree: TreeId,
    /// The BPDU, with framing departures added to its deviations.
    pub bpdu: Bpdu<'a>,
}

struct Link<'a> {
    source: MacAddr,
    vlan_tag: Option<u16>,
    tagged: bool,
    payload: &'a [u8],
}

/// Decodes an Ethernet frame that starts at the destination address. A frame
/// check sequence or padding after the 802.3 length is ignored.
///
/// # Errors
///
/// * [`Error::NotBpdu`] for other traffic. This includes every EtherType
///   frame, also to a BPDU address (LLDP may use one).
/// * [`Error::UnexpectedDestination`] for a BPDU header in a frame to another
///   address: bridges forward such a frame like data.
/// * [`Error::UnexpectedLlc`], [`Error::UnexpectedSnap`],
///   [`Error::InvalidLength`], [`Error::TooManyTags`] and
///   [`Error::Truncated`] for damaged frames to a BPDU address.
/// * [`Error::UnsupportedEncapsulation`] for [`EXTREME_PVST_ADDRESS`].
/// * Any error of [`parse_bpdu`].
pub fn parse_frame(frame: &[u8]) -> Result<BpduFrame<'_>, Error> {
    let Some((destination, rest)) = frame.split_first_chunk::<6>() else {
        return Err(Error::Truncated {
            needed: 6,
            available: frame.len(),
        });
    };
    let destination = MacAddr(*destination);
    if destination == EXTREME_PVST_ADDRESS {
        return Err(Error::UnsupportedEncapsulation(destination));
    }
    let standard_tree = match destination {
        BRIDGE_GROUP_ADDRESS => Some(TreeId::Common),
        PROVIDER_BRIDGE_GROUP_ADDRESS => Some(TreeId::Provider),
        _ => None,
    };
    let is_pvst = destination == PVST_ADDRESS;
    let is_bpdu_address = standard_tree.is_some() || is_pvst;
    // Damage in other traffic is not this crate's business.
    let or_ignore = |e: Error| if is_bpdu_address { e } else { Error::NotBpdu };

    let link = read_link(rest, frame.len()).map_err(or_ignore)?;
    let Some((llc, after_llc)) = link.payload.split_first_chunk::<3>() else {
        return Err(or_ignore(Error::Truncated {
            needed: 3,
            available: link.payload.len(),
        }));
    };
    match *llc {
        LLC_BPDU => match standard_tree {
            Some(tree) => standard_frame(&link, tree, after_llc),
            None => Err(Error::UnexpectedDestination(destination)),
        },
        LLC_SNAP => {
            let Some((snap, body)) = after_llc.split_first_chunk::<5>() else {
                return Err(or_ignore(Error::Truncated {
                    needed: 8,
                    available: link.payload.len(),
                }));
            };
            if *snap != SNAP_PVST {
                let [a, b, c, p0, p1] = *snap;
                return Err(or_ignore(Error::UnexpectedSnap {
                    oui: [a, b, c],
                    protocol: u16::from_be_bytes([p0, p1]),
                }));
            }
            if !is_pvst {
                return Err(Error::UnexpectedDestination(destination));
            }
            pvst_frame(&link, body)
        }
        other => Err(or_ignore(Error::UnexpectedLlc(other))),
    }
}

/// Reads source address, tags and length field. `total` is the frame length.
fn read_link(rest: &[u8], total: usize) -> Result<Link<'_>, Error> {
    let truncated = |needed: usize| Error::Truncated {
        needed,
        available: total,
    };
    let Some((source, mut rest)) = rest.split_first_chunk::<6>() else {
        return Err(truncated(12));
    };
    let mut vlan_tag = None;
    let mut tagged = false;
    for _ in 0..=MAX_TAGS {
        // `rest` is a tail of the frame, so this is its offset.
        let offset = total.saturating_sub(rest.len());
        let Some((field, after)) = rest.split_first_chunk::<2>() else {
            return Err(truncated(offset.saturating_add(2)));
        };
        match u16::from_be_bytes(*field) {
            TPID_CUSTOMER | TPID_SERVICE => {
                let Some((tci, after_tag)) = after.split_first_chunk::<2>() else {
                    return Err(truncated(offset.saturating_add(4)));
                };
                let vid = u16::from_be_bytes(*tci) & 0x0FFF;
                vlan_tag = is_vlan(vid).then_some(vid);
                tagged = true;
                rest = after_tag;
            }
            length if length <= MAX_LENGTH_FIELD => {
                let length = usize::from(length);
                let Some(payload) = after.get(..length) else {
                    return Err(truncated(offset.saturating_add(2).saturating_add(length)));
                };
                return Ok(Link {
                    source: MacAddr(*source),
                    vlan_tag,
                    tagged,
                    payload,
                });
            }
            length if length < 1536 => return Err(Error::InvalidLength(length)),
            _ => return Err(Error::NotBpdu),
        }
    }
    Err(Error::TooManyTags)
}

const fn is_vlan(vid: u16) -> bool {
    vid >= 1 && vid <= 4094
}

fn standard_frame<'a>(
    link: &Link<'a>,
    tree: TreeId,
    body: &'a [u8],
) -> Result<BpduFrame<'a>, Error> {
    let mut bpdu = parse_bpdu(body)?;
    // What follows a version 4 BPDU is its own part, not a surplus.
    if bpdu.trailing_octets != 0 && !bpdu.deviations.contains(Deviation::NewerVersion) {
        bpdu.deviations.insert(Deviation::TrailingOctets);
    }
    if link.tagged {
        bpdu.deviations.insert(Deviation::VlanTag);
    }
    Ok(BpduFrame {
        source: link.source,
        vlan_tag: link.vlan_tag,
        tree,
        bpdu,
    })
}

fn pvst_frame<'a>(link: &Link<'a>, body: &'a [u8]) -> Result<BpduFrame<'a>, Error> {
    let mut bpdu = parse_bpdu(body)?;
    let record = match bpdu.kind() {
        BpduKind::Configuration | BpduKind::Rst => {
            let vlan = pvst_vlan(body);
            if vlan.is_some() {
                bpdu.trailing_octets = body
                    .len()
                    .saturating_sub(PVST_RECORD_OFFSET + PVST_RECORD_LEN);
            } else {
                bpdu.deviations.insert(Deviation::PvstVlanMissing);
            }
            if bpdu.trailing_octets != 0 {
                bpdu.deviations.insert(Deviation::TrailingOctets);
            }
            vlan
        }
        // PVST+ has no MST BPDUs; the VLAN record cannot be there.
        BpduKind::Mst => {
            bpdu.deviations.insert(Deviation::PvstVlanMissing);
            None
        }
        // No public description of a VLAN record in a TCN BPDU was found.
        BpduKind::TopologyChangeNotification => None,
    };
    if let (Some(a), Some(b)) = (record, link.vlan_tag) {
        if a != b {
            bpdu.deviations.insert(Deviation::PvstVlanMismatch);
        }
    }
    Ok(BpduFrame {
        source: link.source,
        vlan_tag: link.vlan_tag,
        tree: record
            .or(link.vlan_tag)
            .map_or(TreeId::VlanUnknown, TreeId::Vlan),
        bpdu,
    })
}

fn pvst_vlan(body: &[u8]) -> Option<u16> {
    let record = body
        .get(PVST_RECORD_OFFSET..)?
        .first_chunk::<PVST_RECORD_LEN>()?;
    match *record {
        [0, 0, 0, 2, high, low] => {
            let vid = u16::from_be_bytes([high, low]);
            is_vlan(vid).then_some(vid)
        }
        _ => None,
    }
}
