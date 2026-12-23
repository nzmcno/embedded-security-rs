//! One walk over the attributes that keeps presence, counts and form.

use core::mem;

use crate::identity::{is_anonymised, Identity};
use crate::packet::{AttributeId, Frames, Raw};
use crate::Packet;

const USER_NAME: u8 = 1;
const USER_PASSWORD: u8 = 2;
const CHAP_PASSWORD: u8 = 3;
const VENDOR_SPECIFIC: u8 = 26;
const PROXY_STATE: u8 = 33;
const EVENT_TIMESTAMP: u8 = 55;
const TUNNEL_PASSWORD: u8 = 69;
const ARAP_PASSWORD: u8 = 70;
const EAP_MESSAGE: u8 = 79;
const MESSAGE_AUTHENTICATOR: u8 = 80;
const DIGEST_HA1: u8 = 121;
const PKM_AUTH_KEY: u8 = 143;

/// Vendor number of Microsoft (RFC 2548 section 2).
const MICROSOFT: u32 = 311;

/// Value length of a Message-Authenticator (RFC 3579 section 3.2).
const MESSAGE_AUTHENTICATOR_LEN: usize = 16;

/// Extended type that carries a vendor attribute (RFC 6929 section 2.4).
const EXTENDED_VENDOR_SPECIFIC: u8 = 26;

/// Longest value of an attribute.
const MAX_VALUE_LEN: usize = 253;

/// Message-Authenticator attributes (type 80) of a packet.
///
/// Presence only. Whether the value is right cannot be told without the shared
/// secret, and this crate does not take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MessageAuthenticator {
    /// All attributes of type 80.
    pub count: u16,
    /// Those with a length other than 18. A receiver rejects them.
    pub wrong_length: u16,
    /// The first attribute of the packet is one of the right length.
    pub is_first: bool,
}

impl MessageAuthenticator {
    /// True if at least one has the right length.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        self.count > self.wrong_length
    }
}

/// Authentication methods whose attributes are in the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Methods {
    /// User-Password (2): PAP, and also MAC authentication and prompts.
    pub user_password: bool,
    /// CHAP-Password (3).
    pub chap: bool,
    /// ARAP-Password (70), or its Microsoft attributes 19 and 20.
    pub arap: bool,
    /// Any Digest attribute, types 103 to 122 (RFC 5090).
    pub digest: bool,
    /// Any MS-CHAP attribute of Microsoft: 1 to 6, 10, 11, 25, 26, 27
    /// (RFC 2548 sections 2.1 to 2.3).
    pub ms_chap: bool,
    /// EAP-Message (79). Which EAP method is not looked at.
    pub eap: bool,
}

impl Methods {
    /// Kinds of User-Password, CHAP-Password, ARAP-Password and EAP-Message, of
    /// which RFC 3579 section 3.3 allows one per Access-Request.
    pub(crate) const fn exclusive(&self) -> u8 {
        self.user_password as u8 + self.chap as u8 + self.arap as u8 + self.eap as u8
    }

    /// Any method that sends the identity itself, without an inner one.
    const fn without_inner_identity(&self) -> bool {
        self.user_password || self.chap || self.arap || self.digest || self.ms_chap
    }

    pub(crate) const fn any(&self) -> bool {
        self.eap || self.without_inner_identity()
    }
}

/// Attributes that carry keys or tunnel passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Keys {
    /// Tunnel-Password (69).
    pub tunnel_password: bool,
    /// MS-CHAP-MPPE-Keys, MS-MPPE-Send-Key or MS-MPPE-Recv-Key (Microsoft 12,
    /// 16, 17). In 802.1X they carry the master key of the Wi-Fi session.
    pub mppe: bool,
    /// Digest-HA1 (121).
    pub digest_ha1: bool,
    /// PKM-Auth-Key (143).
    pub pkm_auth_key: bool,
}

/// Attributes, other than User-Name, that identify somebody or something.
/// Presence only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Identifiers {
    /// The user or account: 19, 20, 89, 115, 122, 175.
    pub user: bool,
    /// The user's device: Calling-Station-Id (31), Mobile-Node-Identifier (145).
    pub device: bool,
    /// The network equipment: 4, 30, 32, 87, 95, 174, 181, 241.8.
    pub equipment: bool,
    /// Addresses given to the user: 8, 96, 97, 123, 168.
    pub address: bool,
    /// Operator or place: 126, 127, 128, 184.
    pub location: bool,
}

impl Identifiers {
    /// True if there is one of any kind.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.user || self.device || self.equipment || self.address || self.location
    }
}

/// Number of attributes with a property, and the first of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Tally {
    /// How many.
    pub count: u16,
    /// The first one in the packet.
    pub first: Option<AttributeId>,
}

impl Tally {
    fn add(&mut self, id: AttributeId) {
        self.count = self.count.saturating_add(1);
        self.first.get_or_insert(id);
    }
}

/// Number of vendor attributes with a property, and the vendor of the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct VendorTally {
    /// How many.
    pub count: u16,
    /// Vendor number (IANA enterprise number) of the first one in the packet.
    pub first_vendor: Option<u32>,
}

impl VendorTally {
    fn add(&mut self, vendor: u32) {
        self.count = self.count.saturating_add(1);
        self.first_vendor.get_or_insert(vendor);
    }
}

/// What the attributes of a packet show, without any value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Summary {
    /// Message-Authenticator attributes.
    pub message_authenticator: MessageAuthenticator,
    /// Authentication methods.
    pub methods: Methods,
    /// Key attributes.
    pub keys: Keys,
    /// Form of User-Name.
    pub identity: Identity,
    /// Other identifying attributes.
    pub identifiers: Identifiers,
    /// Number of User-Name attributes.
    pub user_names: u16,
    /// Number of User-Password attributes.
    pub user_passwords: u16,
    /// Number of CHAP-Password attributes.
    pub chap_passwords: u16,
    /// Number of Proxy-State attributes.
    pub proxy_states: u16,
    /// An Event-Timestamp of the right length is present. Whether it is current
    /// is not judged.
    pub event_timestamp: bool,
    /// Attributes whose own format is wrong, of those this crate looks into:
    /// 1, 3, 26, 55 and 241 to 246. One attribute can count twice.
    pub invalid: Tally,
    /// Types and extended types without an IANA assignment, with the
    /// experimental and implementation specific ones (192 to 240).
    pub unassigned: Tally,
    /// Vendor attributes this crate has no table for. They can carry anything,
    /// passwords and keys included.
    pub vendor_not_assessed: VendorTally,
}

impl Summary {
    /// Reads the attributes of a packet.
    #[must_use]
    pub fn of(packet: &Packet<'_>) -> Self {
        let mut scan = Scan::default();
        // `Packet::parse` has seen every frame, so there is no error here.
        for raw in packet.raw_attributes().flatten() {
            scan.attribute(&raw);
        }
        scan.finish()
    }
}

/// State of the walk.
#[derive(Default)]
struct Scan {
    summary: Summary,
    /// At least one attribute was seen.
    started: bool,
    /// A User-Name that is not anonymised was seen.
    visible_name: bool,
    /// Extended type of an unfinished fragmented attribute, for types 245
    /// and 246.
    pending_245: Option<u8>,
    pending_246: Option<u8>,
}

impl Scan {
    fn attribute(&mut self, raw: &Raw<'_>) {
        let is_first = !mem::replace(&mut self.started, true);
        let summary = &mut self.summary;
        match raw.kind {
            USER_NAME => {
                summary.user_names = summary.user_names.saturating_add(1);
                self.visible_name |= !is_anonymised(raw.value);
                if raw.value.is_empty() {
                    summary.invalid.add(raw.id());
                }
            }
            USER_PASSWORD => {
                summary.user_passwords = summary.user_passwords.saturating_add(1);
                summary.methods.user_password = true;
            }
            CHAP_PASSWORD => {
                summary.chap_passwords = summary.chap_passwords.saturating_add(1);
                summary.methods.chap = true;
                // RFC 2865 section 5.3: one byte of identifier, 16 of response.
                if raw.value.len() != 17 {
                    summary.invalid.add(raw.id());
                }
            }
            VENDOR_SPECIFIC => self.vendor(raw),
            PROXY_STATE => {
                summary.proxy_states = summary.proxy_states.saturating_add(1);
            }
            EVENT_TIMESTAMP => {
                if raw.value.len() == 4 {
                    summary.event_timestamp = true;
                } else {
                    summary.invalid.add(raw.id());
                }
            }
            TUNNEL_PASSWORD => summary.keys.tunnel_password = true,
            ARAP_PASSWORD => summary.methods.arap = true,
            EAP_MESSAGE => summary.methods.eap = true,
            MESSAGE_AUTHENTICATOR => {
                let found = &mut summary.message_authenticator;
                found.count = found.count.saturating_add(1);
                if raw.value.len() == MESSAGE_AUTHENTICATOR_LEN {
                    found.is_first |= is_first;
                } else {
                    found.wrong_length = found.wrong_length.saturating_add(1);
                }
            }
            PKM_AUTH_KEY => summary.keys.pkm_auth_key = true,
            241..=244 => self.extended(raw),
            245 | 246 => self.long_extended(raw),
            _ => {}
        }

        let id = raw.id();
        if matches!(raw.kind, 103..=122) {
            self.summary.methods.digest = true;
            self.summary.keys.digest_ha1 |= raw.kind == DIGEST_HA1;
        }
        mark_identifier(&mut self.summary.identifiers, id);
        if !is_assigned(id) {
            self.summary.unassigned.add(id);
        }
    }

    /// Vendor-Specific (RFC 2865 section 5.26, RFC 8044 section 3.14).
    fn vendor(&mut self, raw: &Raw<'_>) {
        match raw.value.split_first_chunk::<4>() {
            Some((vendor, data)) if !data.is_empty() => {
                let vendor = u32::from_be_bytes(*vendor);
                if vendor == MICROSOFT {
                    self.microsoft(raw.id(), data);
                } else {
                    self.summary.vendor_not_assessed.add(vendor);
                }
            }
            _ => self.summary.invalid.add(raw.id()),
        }
    }

    /// Sub-attributes of Microsoft (RFC 2548). All in one Vendor-Specific are
    /// read, up to the first with a broken length.
    fn microsoft(&mut self, id: AttributeId, data: &[u8]) {
        let summary = &mut self.summary;
        for frame in Frames::new(data, 0) {
            let Ok(sub) = frame else {
                summary.invalid.add(id);
                return;
            };
            match sub.kind {
                1..=6 | 10 | 11 | 25 | 26 | 27 => summary.methods.ms_chap = true,
                12 | 16 | 17 => summary.keys.mppe = true,
                19 | 20 => summary.methods.arap = true,
                // Policies, version numbers, name servers, ARAP details.
                7..=9 | 13..=15 | 18 | 21..=24 | 28..=31 | 33 => {}
                _ => summary.vendor_not_assessed.add(MICROSOFT),
            }
        }
    }

    /// Types 241 to 244: extended type, then at least one byte (RFC 6929
    /// section 2.1).
    fn extended(&mut self, raw: &Raw<'_>) {
        match raw.value {
            [extended, data @ ..] if !data.is_empty() => {
                if *extended == EXTENDED_VENDOR_SPECIFIC {
                    self.extended_vendor(raw.id(), data);
                }
            }
            _ => self.summary.invalid.add(raw.id()),
        }
    }

    /// Types 245 and 246: extended type, flags, then at least one byte
    /// (RFC 6929 section 2.2).
    fn long_extended(&mut self, raw: &Raw<'_>) {
        let id = raw.id();
        let (extended, flags, data) = match raw.value {
            [extended, flags, data @ ..] if !data.is_empty() => (*extended, *flags, data),
            _ => {
                self.summary.invalid.add(id);
                return;
            }
        };
        let more = flags & 0x80 != 0;
        let pending = if raw.kind == 245 {
            &mut self.pending_245
        } else {
            &mut self.pending_246
        };
        let previous = mem::replace(pending, more.then_some(extended));

        if let Some(unfinished) = previous.filter(|&unfinished| unfinished != extended) {
            let unfinished = AttributeId::new(raw.kind, Some(unfinished));
            self.summary.invalid.add(unfinished);
        }
        if more && raw.value.len() != MAX_VALUE_LEN {
            self.summary.invalid.add(id);
        }
        // Later fragments have no vendor number.
        if extended == EXTENDED_VENDOR_SPECIFIC && previous != Some(extended) {
            self.extended_vendor(id, data);
        }
    }

    /// Vendor number, vendor type and at least one byte (RFC 6929 section 2.4).
    /// No table exists for these attributes, not even for Microsoft.
    fn extended_vendor(&mut self, id: AttributeId, data: &[u8]) {
        match data.split_first_chunk::<4>() {
            Some((vendor, rest)) if rest.len() >= 2 => {
                let vendor = u32::from_be_bytes(*vendor);
                self.summary.vendor_not_assessed.add(vendor);
            }
            _ => self.summary.invalid.add(id),
        }
    }

    fn finish(mut self) -> Summary {
        for (kind, pending) in [(245, self.pending_245), (246, self.pending_246)] {
            if pending.is_some() {
                self.summary.invalid.add(AttributeId::new(kind, pending));
            }
        }
        self.summary.identity = if self.summary.user_names == 0 {
            Identity::Absent
        } else if !self.visible_name {
            Identity::Anonymised
        } else if self.summary.methods.without_inner_identity() {
            Identity::NotAnonymised
        } else {
            Identity::Unknown
        };
        self.summary
    }
}

fn mark_identifier(found: &mut Identifiers, id: AttributeId) {
    match (id.kind(), id.extended()) {
        (19 | 20 | 89 | 115 | 122 | 175, _) => found.user = true,
        (31 | 145, _) => found.device = true,
        (4 | 30 | 32 | 87 | 95 | 174 | 181, _) | (241, Some(8)) => found.equipment = true,
        (8 | 96 | 97 | 123 | 168, _) => found.address = true,
        (126 | 127 | 128 | 184, _) => found.location = true,
        _ => {}
    }
}

/// IANA registry "RADIUS Types", updated 2026-10-09.
fn is_assigned(id: AttributeId) -> bool {
    match (id.kind(), id.extended()) {
        (17 | 21 | 54 | 93, _) => false,
        (1..=190, _) => true,
        (241, Some(1..=12 | 26)) => true,
        (242..=244 | 246, Some(26)) => true,
        (245, Some(1..=4 | 26)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assigned_types() {
        for kind in [1, 26, 80, 190] {
            assert!(is_assigned(AttributeId::new(kind, None)), "{kind}");
        }
        for kind in [0, 17, 21, 54, 93, 191, 192, 240, 241, 247, 255] {
            assert!(!is_assigned(AttributeId::new(kind, None)), "{kind}");
        }
        for (kind, extended) in [(241, 1), (241, 12), (241, 26), (243, 26), (245, 4), (246, 26)] {
            let id = AttributeId::new(kind, Some(extended));
            assert!(is_assigned(id), "{id}");
        }
        for (kind, extended) in [(241, 0), (241, 13), (242, 1), (245, 5), (246, 241)] {
            let id = AttributeId::new(kind, Some(extended));
            assert!(!is_assigned(id), "{id}");
        }
    }

    #[test]
    fn a_tally_keeps_the_first() {
        let mut tally = Tally::default();
        tally.add(AttributeId::new(200, None));
        tally.add(AttributeId::new(201, None));
        assert_eq!(tally.count, 2);
        assert_eq!(tally.first, Some(AttributeId::new(200, None)));
    }

    #[test]
    fn tallies_do_not_overflow() {
        let mut tally = VendorTally {
            count: u16::MAX,
            first_vendor: Some(1),
        };
        tally.add(2);
        assert_eq!(tally.count, u16::MAX);
        assert_eq!(tally.first_vendor, Some(1));
    }
}
