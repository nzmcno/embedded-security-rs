//! Synthetic BPDUs for the tests. MAC addresses are locally administered.
//! These builders exist only in test code; the library has none.
#![allow(dead_code)]

use embedded_sec_stp_observation::{BridgeId, MacAddr, BRIDGE_GROUP_ADDRESS, PVST_ADDRESS};

pub const fn mac(last: u8) -> MacAddr {
    MacAddr([0x02, 0, 0, 0, 0, last])
}

pub const fn bridge(priority_field: u16, last: u8) -> BridgeId {
    BridgeId::new(priority_field, mac(last))
}

/// Planned root, backup root and an ordinary access switch.
pub const CORE: BridgeId = bridge(0x1000, 1);
pub const BACKUP: BridgeId = bridge(0x2000, 2);
pub const ACCESS: BridgeId = bridge(0x8000, 3);
pub const STRANGER: BridgeId = bridge(0x0000, 0x66);

/// Learning, forwarding, designated port.
pub const DESIGNATED: u8 = 0x3C;
pub const TC: u8 = 0x01;

/// Fields of a BPDU with the usual defaults.
#[derive(Clone, Copy)]
pub struct Spec {
    pub version: u8,
    pub bpdu_type: u8,
    pub flags: u8,
    pub root: BridgeId,
    pub cost: u32,
    pub sender: BridgeId,
    pub port: u16,
    /// Message age, max age, hello time, forward delay in 1/256 s.
    pub timers: [u16; 4],
}

impl Spec {
    /// RST BPDU of `sender`; the cost is 0 exactly if it is the root.
    pub fn rst(root: BridgeId, sender: BridgeId) -> Self {
        Self {
            version: 2,
            bpdu_type: 2,
            flags: DESIGNATED,
            root,
            cost: if root == sender { 0 } else { 20_000 },
            sender,
            port: 0x8001,
            timers: [0x0000, 0x1400, 0x0200, 0x0F00],
        }
    }

    /// Configuration BPDU.
    pub fn configuration(root: BridgeId, sender: BridgeId) -> Self {
        Self {
            version: 0,
            bpdu_type: 0,
            flags: 0,
            ..Self::rst(root, sender)
        }
    }

    pub fn with_tc(self) -> Self {
        Self {
            flags: self.flags | TC,
            ..self
        }
    }

    /// 35 octets for a configuration BPDU, else 36.
    pub fn bytes(&self) -> Vec<u8> {
        let mut v = vec![0, 0, self.version, self.bpdu_type, self.flags];
        push_bridge(&mut v, self.root);
        v.extend_from_slice(&self.cost.to_be_bytes());
        push_bridge(&mut v, self.sender);
        v.extend_from_slice(&self.port.to_be_bytes());
        for t in self.timers {
            v.extend_from_slice(&t.to_be_bytes());
        }
        if self.bpdu_type != 0 {
            v.push(0); // version 1 length
        }
        v
    }

    /// Standard frame from port address `02:00:00:00:01:xx`.
    pub fn frame(&self) -> Vec<u8> {
        standard_frame(&self.bytes())
    }
}

pub fn push_bridge(v: &mut Vec<u8>, id: BridgeId) {
    v.extend_from_slice(&id.priority_field.to_be_bytes());
    v.extend_from_slice(&id.mac.octets());
}

/// MST BPDU of `sender` in the region of `regional_root`, with one record per
/// entry of `msti_flags` (instances 1, 2, ...).
pub fn mst(
    root: BridgeId,
    regional_root: BridgeId,
    sender: BridgeId,
    msti_flags: &[u8],
) -> Vec<u8> {
    let head = Spec {
        version: 3,
        ..Spec::rst(root, regional_root)
    };
    let mut v = head.bytes(); // 36 octets
    let length = 64 + 16 * u16::try_from(msti_flags.len()).unwrap();
    v.extend_from_slice(&length.to_be_bytes());
    v.push(0); // format selector
    v.extend_from_slice(&[0; 32 + 2 + 16]); // name, revision, digest
    let internal_cost: u32 = if regional_root == sender { 0 } else { 20_000 };
    v.extend_from_slice(&internal_cost.to_be_bytes());
    push_bridge(&mut v, sender);
    v.push(20); // hops
    for (i, flags) in msti_flags.iter().enumerate() {
        v.push(*flags);
        let extension = u16::try_from(i + 1).unwrap();
        push_bridge(&mut v, BridgeId::new(0x1000 | extension, regional_root.mac));
        v.extend_from_slice(&[0, 0, 0, 0, 0x80, 0x80, 20]);
    }
    v
}

pub const SOURCE: MacAddr = MacAddr([0x02, 0, 0, 0, 1, 1]);

/// Destination, source, optional tag, length, then `llc_and_body`; padded to
/// 60 octets.
pub fn ethernet(destination: MacAddr, tag: Option<u16>, llc_and_body: &[u8]) -> Vec<u8> {
    let mut v = destination.octets().to_vec();
    v.extend_from_slice(&SOURCE.octets());
    if let Some(vid) = tag {
        v.extend_from_slice(&[0x81, 0x00]);
        v.extend_from_slice(&vid.to_be_bytes());
    }
    v.extend_from_slice(&u16::try_from(llc_and_body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(llc_and_body);
    while v.len() < 60 {
        v.push(0);
    }
    v
}

pub fn llc(body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x42, 0x42, 0x03];
    v.extend_from_slice(body);
    v
}

pub fn standard_frame(body: &[u8]) -> Vec<u8> {
    ethernet(BRIDGE_GROUP_ADDRESS, None, &llc(body))
}

/// LLC, SNAP, BPDU, padding to offset 36 and the VLAN record.
pub fn snap(body: &[u8], record_vlan: Option<u16>) -> Vec<u8> {
    let mut v = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x01, 0x0B];
    v.extend_from_slice(body);
    if let Some(vlan) = record_vlan {
        v.resize(8 + 36, 0);
        v.extend_from_slice(&[0, 0, 0, 2]);
        v.extend_from_slice(&vlan.to_be_bytes());
    }
    v
}

pub fn pvst_frame(body: &[u8], tag: Option<u16>, record_vlan: Option<u16>) -> Vec<u8> {
    ethernet(PVST_ADDRESS, tag, &snap(body, record_vlan))
}
