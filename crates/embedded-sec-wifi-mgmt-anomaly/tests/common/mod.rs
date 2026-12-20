//! Shared synthetic fixtures. Every frame is a plain byte array with
//! per-field offset comments; addresses are locally administered
//! (`02:00:00:00:00:xx`) and SSIDs are made up. Helpers only copy and patch
//! arrays for variants; the library itself has no frame-construction API.
#![allow(dead_code)]

use embedded_sec_wifi_mgmt_anomaly::{MacAddr, RxMeta};

pub const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
pub const STA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
pub const ROGUE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x66];

pub const AP_MAC: MacAddr = MacAddr::new(AP);
pub const STA_MAC: MacAddr = MacAddr::new(STA);
pub const ROGUE_MAC: MacAddr = MacAddr::new(ROGUE);

/// Offsets inside the management header.
pub const OFF_ADDR1: usize = 4;
pub const OFF_ADDR2: usize = 10;
pub const OFF_ADDR3: usize = 16;
/// Offsets inside Beacon / Probe Response fixtures.
pub const OFF_TSF: usize = 24;
pub const OFF_BEACON_INTERVAL: usize = 32;
pub const OFF_CAPABILITY: usize = 34;
pub const OFF_SSID_BODY: usize = 38;
pub const OFF_DS_CHANNEL: usize = 47;
pub const OFF_RSN_CAPS: usize = 68;

/// Individually addressed Deauthentication AP -> STA, reason 7, unprotected.
pub const DEAUTH_UNICAST: [u8; 26] = [
    0xc0, 0x00, // [0..2]   FC 0x00c0: version 0, type 0, subtype 12 (deauth), no flags
    0x00, 0x00, // [2..4]   Duration 0
    0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [4..10]  A1 receiver = STA
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 transmitter = AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 BSSID = AP
    0x20, 0x00, // [22..24] Sequence Control 0x0020: seq 2, frag 0
    0x07, 0x00, // [24..26] Reason Code 7 (class 3 frame from non-associated STA)
];

/// Group-addressed (broadcast) Deauthentication from the AP, reason 3, no
/// Management MIC element.
pub const DEAUTH_BROADCAST: [u8; 26] = [
    0xc0, 0x00, // [0..2]   FC: subtype 12, no flags
    0x00, 0x00, // [2..4]   Duration 0
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // [4..10]  A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 BSSID = AP
    0x30, 0x00, // [22..24] seq 3
    0x03, 0x00, // [24..26] Reason Code 3 (leaving)
];

/// Broadcast Deauthentication with a Management MIC element (BIP-CMAC-128
/// layout: Key ID 2, IPN 6, MIC 8 = 16 octets). MIC bytes are zero: presence
/// is all this crate checks.
pub const DEAUTH_BROADCAST_MMIE: [u8; 44] = [
    0xc0, 0x00, // [0..2]   FC: subtype 12, no flags
    0x00, 0x00, // [2..4]   Duration 0
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // [4..10]  A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 AP
    0x40, 0x00, // [22..24] seq 4
    0x03, 0x00, // [24..26] Reason Code 3
    0x4c, 0x10, // [26..28] Element 76 (Management MIC), length 16
    0x04, 0x00, // [28..30] Key ID 4
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // [30..36] IPN 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // [36..44] MIC (synthetic zeros)
];

/// Individually addressed Deauthentication with the Protected bit set: the
/// body is a synthetic CCMP header (8), encrypted reason (2) and MIC (8).
pub const DEAUTH_PROTECTED: [u8; 42] = [
    0xc0, 0x40, // [0..2]   FC 0x40c0: subtype 12, Protected Frame
    0x00, 0x00, // [2..4]   Duration 0
    0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [4..10]  A1 STA
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 AP
    0x50, 0x00, // [22..24] seq 5
    0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, // [24..32] CCMP header (synthetic)
    0xaa, 0xbb, // [32..34] encrypted Reason Code (opaque)
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // [34..42] MIC (synthetic)
];

/// Disassociation STA -> AP, reason 8.
pub const DISASSOC: [u8; 26] = [
    0xa0, 0x00, // [0..2]   FC 0x00a0: subtype 10 (disassociation)
    0x00, 0x00, // [2..4]   Duration 0
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [4..10]  A1 AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [10..16] A2 STA
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 BSSID = AP
    0x60, 0x00, // [22..24] seq 6
    0x08, 0x00, // [24..26] Reason Code 8 (leaving BSS)
];

/// Beacon, SSID "lab-net", DS channel 6, RSN with MFPR + MFPC.
pub const BEACON_RSN_PMF: [u8; 70] = [
    0x80, 0x00, // [0..2]   FC 0x0080: subtype 8 (beacon)
    0x00, 0x00, // [2..4]   Duration 0
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // [4..10]  A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 SA = AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 BSSID = AP
    0x10, 0x00, // [22..24] seq 1
    0x40, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, // [24..32] TSF 0x0f4240 = 1_000_000 us
    0x64, 0x00, // [32..34] Beacon Interval 100 TU
    0x11, 0x00, // [34..36] Capability: ESS | Privacy
    0x00, 0x07, b'l', b'a', b'b', b'-', b'n', b'e', b't', // [36..45] SSID "lab-net"
    0x03, 0x01, 0x06, // [45..48] DS Parameter Set: channel 6 (byte 47)
    0x30, 0x14, // [48..50] RSN element, length 20
    0x01, 0x00, // [50..52] Version 1
    0x00, 0x0f, 0xac, 0x04, // [52..56] Group cipher CCMP-128
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // [56..62] 1 pairwise: CCMP-128
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, // [62..68] 1 AKM: SAE
    0xc0, 0x00, // [68..70] RSN Capabilities 0x00c0: MFPR | MFPC
];

/// Open Beacon, SSID "lab-net", DS channel 6, no RSN. `BEACON_OPEN[..45]` is
/// the same beacon without the DS Parameter Set.
pub const BEACON_OPEN: [u8; 48] = [
    0x80, 0x00, // [0..2]   FC: beacon
    0x00, 0x00, // [2..4]   Duration 0
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // [4..10]  A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 AP
    0x10, 0x00, // [22..24] seq 1
    0x40, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, // [24..32] TSF 1_000_000 us
    0x64, 0x00, // [32..34] Beacon Interval 100 TU
    0x01, 0x00, // [34..36] Capability: ESS only (Privacy clear)
    0x00, 0x07, b'l', b'a', b'b', b'-', b'n', b'e', b't', // [36..45] SSID "lab-net"
    0x03, 0x01, 0x06, // [45..48] DS Parameter Set: channel 6
];

/// Action frame (category 4, public), not analysed.
pub const ACTION: [u8; 26] = [
    0xd0, 0x00, // [0..2]   FC 0x00d0: subtype 13 (action)
    0x00, 0x00, // [2..4]   Duration 0
    0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [4..10]  A1 STA
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 AP
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 AP
    0x00, 0x00, // [22..24] seq 0
    0x04, 0x00, // [24..26] Category 4, Action 0 (synthetic)
];

/// Management frame with reserved subtype 7 and an empty body.
pub const RESERVED_SUBTYPE_7: [u8; 24] = [
    0x70, 0x00, // [0..2]   FC 0x0070: subtype 7 (reserved)
    0x00, 0x00, // [2..4]   Duration 0
    0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [4..10]  A1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3
    0x00, 0x00, // [22..24] seq 0
];

/// Data frame header (type 2), rejected by the management parser.
pub const DATA_NULL: [u8; 24] = [
    0x48, 0x01, // [0..2]   FC 0x0148: type 2, subtype 4 (null), To DS
    0x00, 0x00, // [2..4]   Duration 0
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [4..10]  A1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [10..16] A2
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3
    0x00, 0x00, // [22..24] seq 0
];

/// Copy of `frame` with `frame[index] = value`.
pub fn patched<const N: usize>(mut frame: [u8; N], index: usize, value: u8) -> [u8; N] {
    frame[index] = value;
    frame
}

/// Copy of `frame` with six octets at `offset` replaced.
pub fn with_addr<const N: usize>(mut frame: [u8; N], offset: usize, addr: [u8; 6]) -> [u8; N] {
    frame[offset..offset + 6].copy_from_slice(&addr);
    frame
}

/// Copy of a beacon fixture with A2 and A3 set to `bssid`.
pub fn with_bssid<const N: usize>(frame: [u8; N], bssid: [u8; 6]) -> [u8; N] {
    with_addr(with_addr(frame, OFF_ADDR2, bssid), OFF_ADDR3, bssid)
}

/// Copy of a beacon fixture with a different TSF.
pub fn with_tsf<const N: usize>(mut frame: [u8; N], tsf: u64) -> [u8; N] {
    frame[OFF_TSF..OFF_TSF + 8].copy_from_slice(&tsf.to_le_bytes());
    frame
}

/// Metadata on channel 6 with RSSI -50 dBm.
pub fn meta(t: u64) -> RxMeta {
    RxMeta::new(t, 6, -50)
}

/// Metadata on another channel.
pub fn meta_ch(t: u64, channel: u8) -> RxMeta {
    RxMeta::new(t, channel, -50)
}
