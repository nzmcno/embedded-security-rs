//! Cleartext MAC commands carried in FOpts (LoRaWAN 1.0.x).
//!
//! Source (paraphrased): LoRaWAN L2 1.0.4 Specification §5 (MAC command table:
//! CID, name, transmitter, payload length). The meaning of a CID depends on
//! the direction: an uplink carries device-sent commands (`*Req` initiated by
//! the device or `*Ans` answers), a downlink carries network-sent commands.
//!
//! | CID | Uplink (len) | Downlink (len) |
//! |---|---|---|
//! | 0x02 | LinkCheckReq (0) | LinkCheckAns (2) |
//! | 0x03 | LinkADRAns (1) | LinkADRReq (4) |
//! | 0x04 | DutyCycleAns (0) | DutyCycleReq (1) |
//! | 0x05 | RXParamSetupAns (1) | RXParamSetupReq (4) |
//! | 0x06 | DevStatusAns (2) | DevStatusReq (0) |
//! | 0x07 | NewChannelAns (1) | NewChannelReq (5) |
//! | 0x08 | RXTimingSetupAns (0) | RXTimingSetupReq (1) |
//! | 0x09 | TxParamSetupAns (0) | TxParamSetupReq (1) |
//! | 0x0A | DlChannelAns (1) | DlChannelReq (4) |
//! | 0x0D | DeviceTimeReq (0) | DeviceTimeAns (5) |
//! | 0x80..=0xFF | proprietary (length unknown) | proprietary |
//!
//! Other CIDs (LoRaWAN 1.1 commands, Class B commands) are `Unknown`: their
//! payload length is not modelled, so iteration stops with
//! [`Error::UnknownMacCommand`](crate::Error::UnknownMacCommand).

use crate::phy::Direction;
use crate::Error;

/// Direction-resolved MAC command name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacCommandKind {
    /// 0x02 uplink.
    LinkCheckReq,
    /// 0x02 downlink.
    LinkCheckAns,
    /// 0x03 downlink.
    LinkAdrReq,
    /// 0x03 uplink.
    LinkAdrAns,
    /// 0x04 downlink.
    DutyCycleReq,
    /// 0x04 uplink.
    DutyCycleAns,
    /// 0x05 downlink.
    RxParamSetupReq,
    /// 0x05 uplink.
    RxParamSetupAns,
    /// 0x06 downlink.
    DevStatusReq,
    /// 0x06 uplink.
    DevStatusAns,
    /// 0x07 downlink.
    NewChannelReq,
    /// 0x07 uplink.
    NewChannelAns,
    /// 0x08 downlink.
    RxTimingSetupReq,
    /// 0x08 uplink.
    RxTimingSetupAns,
    /// 0x09 downlink.
    TxParamSetupReq,
    /// 0x09 uplink.
    TxParamSetupAns,
    /// 0x0A downlink.
    DlChannelReq,
    /// 0x0A uplink.
    DlChannelAns,
    /// 0x0D uplink.
    DeviceTimeReq,
    /// 0x0D downlink.
    DeviceTimeAns,
    /// 0x80..=0xFF proprietary.
    Proprietary(u8),
    /// Any other CID.
    Unknown(u8),
}

impl MacCommandKind {
    /// Resolve a CID for a direction.
    #[must_use]
    pub const fn from_cid(cid: u8, direction: Direction) -> Self {
        let up = matches!(direction, Direction::Uplink);
        match (cid, up) {
            (0x02, true) => Self::LinkCheckReq,
            (0x02, false) => Self::LinkCheckAns,
            (0x03, true) => Self::LinkAdrAns,
            (0x03, false) => Self::LinkAdrReq,
            (0x04, true) => Self::DutyCycleAns,
            (0x04, false) => Self::DutyCycleReq,
            (0x05, true) => Self::RxParamSetupAns,
            (0x05, false) => Self::RxParamSetupReq,
            (0x06, true) => Self::DevStatusAns,
            (0x06, false) => Self::DevStatusReq,
            (0x07, true) => Self::NewChannelAns,
            (0x07, false) => Self::NewChannelReq,
            (0x08, true) => Self::RxTimingSetupAns,
            (0x08, false) => Self::RxTimingSetupReq,
            (0x09, true) => Self::TxParamSetupAns,
            (0x09, false) => Self::TxParamSetupReq,
            (0x0A, true) => Self::DlChannelAns,
            (0x0A, false) => Self::DlChannelReq,
            (0x0D, true) => Self::DeviceTimeReq,
            (0x0D, false) => Self::DeviceTimeAns,
            (0x80..=0xFF, _) => Self::Proprietary(cid),
            _ => Self::Unknown(cid),
        }
    }

    /// Payload length after the CID; `None` when not defined (proprietary, unknown).
    #[must_use]
    pub const fn payload_len(self) -> Option<usize> {
        match self {
            Self::LinkCheckReq
            | Self::DutyCycleAns
            | Self::DevStatusReq
            | Self::RxTimingSetupAns
            | Self::TxParamSetupAns
            | Self::DeviceTimeReq => Some(0),
            Self::LinkAdrAns
            | Self::DutyCycleReq
            | Self::RxParamSetupAns
            | Self::NewChannelAns
            | Self::RxTimingSetupReq
            | Self::TxParamSetupReq
            | Self::DlChannelAns => Some(1),
            Self::LinkCheckAns | Self::DevStatusAns => Some(2),
            Self::LinkAdrReq | Self::RxParamSetupReq | Self::DlChannelReq => Some(4),
            Self::NewChannelReq | Self::DeviceTimeAns => Some(5),
            Self::Proprietary(_) | Self::Unknown(_) => None,
        }
    }
}

/// One MAC command (payload not interpreted beyond its length).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacCommand<'a> {
    /// Command identifier.
    pub cid: u8,
    /// Direction-resolved kind.
    pub kind: MacCommandKind,
    /// Command payload. For proprietary commands, all remaining FOpts octets.
    pub payload: &'a [u8],
}

/// Iterator over MAC commands; yields `Err` once and then stops when a
/// command is truncated or its CID is unknown. At most 15 items (FOpts ≤ 15).
#[derive(Debug, Clone)]
pub struct MacCommandIter<'a> {
    rest: &'a [u8],
    direction: Direction,
    done: bool,
}

/// Iterate over the MAC commands in `bytes` (FOpts, or a decrypted FRMPayload
/// supplied by an authorized caller) sent in `direction`.
#[must_use]
pub fn mac_commands(bytes: &[u8], direction: Direction) -> MacCommandIter<'_> {
    MacCommandIter {
        rest: bytes,
        direction,
        done: false,
    }
}

impl<'a> Iterator for MacCommandIter<'a> {
    type Item = Result<MacCommand<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let Some((&cid, after_cid)) = self.rest.split_first() else {
            self.done = true;
            return None;
        };
        let kind = MacCommandKind::from_cid(cid, self.direction);
        let len = match kind {
            MacCommandKind::Proprietary(_) => after_cid.len(),
            MacCommandKind::Unknown(_) => {
                self.done = true;
                return Some(Err(Error::UnknownMacCommand(cid)));
            }
            known => match known.payload_len() {
                Some(n) => n,
                None => {
                    self.done = true;
                    return Some(Err(Error::UnknownMacCommand(cid)));
                }
            },
        };
        let Some((payload, rest)) = after_cid.split_at_checked(len) else {
            self.done = true;
            return Some(Err(Error::Truncated));
        };
        self.rest = rest;
        Some(Ok(MacCommand { cid, kind, payload }))
    }
}

impl core::iter::FusedIterator for MacCommandIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn uplink_commands() {
        // LinkCheckReq (02) | LinkADRAns (03 07) | DevStatusAns (06 FF 0A)
        let fopts = [0x02, 0x03, 0x07, 0x06, 0xFF, 0x0A];
        let mut it = mac_commands(&fopts, Direction::Uplink);
        let c = it.next().unwrap().unwrap();
        assert_eq!(c.kind, MacCommandKind::LinkCheckReq);
        assert!(c.payload.is_empty());
        let c = it.next().unwrap().unwrap();
        assert_eq!(c.kind, MacCommandKind::LinkAdrAns);
        assert_eq!(c.payload, &[0x07]);
        let c = it.next().unwrap().unwrap();
        assert_eq!(c.kind, MacCommandKind::DevStatusAns);
        assert_eq!(c.payload, &[0xFF, 0x0A]);
        assert!(it.next().is_none());
        assert!(it.next().is_none());
    }

    #[test]
    fn downlink_lengths() {
        // LinkADRReq needs 4 octets; DeviceTimeAns needs 5.
        let fopts = [0x03, 0x50, 0xFF, 0x00, 0x01, 0x0D, 1, 2, 3, 4, 5];
        let kinds: Vec<_> = mac_commands(&fopts, Direction::Downlink)
            .map(|c| c.unwrap().kind)
            .collect();
        assert_eq!(kinds, [MacCommandKind::LinkAdrReq, MacCommandKind::DeviceTimeAns]);
    }

    #[test]
    fn truncated_command_stops() {
        // NewChannelReq needs 5 octets, only 2 present.
        let fopts = [0x07, 0x00, 0x01];
        let mut it = mac_commands(&fopts, Direction::Downlink);
        assert_eq!(it.next(), Some(Err(Error::Truncated)));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn unknown_cid_stops() {
        // 0x0B (RekeyInd/Conf in 1.1) is not modelled.
        let fopts = [0x02, 0x0B, 0x01];
        let mut it = mac_commands(&fopts, Direction::Uplink);
        assert!(it.next().unwrap().is_ok());
        assert_eq!(it.next(), Some(Err(Error::UnknownMacCommand(0x0B))));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn proprietary_consumes_rest() {
        let fopts = [0x80, 0x01, 0x02];
        let c = mac_commands(&fopts, Direction::Uplink).next().unwrap().unwrap();
        assert_eq!(c.kind, MacCommandKind::Proprietary(0x80));
        assert_eq!(c.payload, &[0x01, 0x02]);
    }

    #[test]
    fn every_cid_resolves_without_panic() {
        for cid in 0u8..=255 {
            for dir in [Direction::Uplink, Direction::Downlink] {
                let k = MacCommandKind::from_cid(cid, dir);
                let _ = k.payload_len();
            }
        }
    }
}
