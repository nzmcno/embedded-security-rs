//! Decoding of the TLV sequence.

use crate::channel::{Channel, ChannelMask};
use crate::name::NetworkName;
use crate::secret::{SecretStatus, EXAMPLE_NETWORK_KEYS, EXAMPLE_PSKCS};
use crate::security_policy::SecurityPolicy;
use crate::source::{Source, Tlv};
use crate::timestamp::Timestamp;
use crate::{Element, Error};

/// Longest dataset in bytes (OpenThread v2026.12.0,
/// `include/openthread/dataset.h:256`).
pub const MAX_DATASET_LEN: usize = 254;

/// How many TLVs of unknown type [`Dataset`] describes. Further ones are only
/// counted.
pub const MAX_UNKNOWN_TLVS: usize = 8;

/// TLV types (OpenThread v2026.12.0, `include/openthread/dataset.h:272-319`).
mod tlv_type {
    pub(super) const CHANNEL: u8 = 0;
    pub(super) const PAN_ID: u8 = 1;
    pub(super) const EXTENDED_PAN_ID: u8 = 2;
    pub(super) const NETWORK_NAME: u8 = 3;
    pub(super) const PSKC: u8 = 4;
    pub(super) const NETWORK_KEY: u8 = 5;
    pub(super) const MESH_LOCAL_PREFIX: u8 = 7;
    pub(super) const SECURITY_POLICY: u8 = 12;
    pub(super) const ACTIVE_TIMESTAMP: u8 = 14;
    pub(super) const PENDING_TIMESTAMP: u8 = 51;
    pub(super) const DELAY_TIMER: u8 = 52;
    pub(super) const CHANNEL_MASK: u8 = 53;
    /// Defined at tag `thread-reference-20250612`, `dataset.h:306`, and removed
    /// again by commit 0a2cad1.
    pub(super) const WAKE_UP_CHANNEL: u8 = 74;
}

/// A TLV whose type is not an element of an operational dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct UnknownTlv {
    /// TLV type.
    pub tlv_type: u8,
    /// Offset of the type byte in the dataset.
    pub offset: usize,
    /// Length of the value. The value itself is not kept.
    pub len: usize,
}

/// A decoded operational dataset, without its secrets.
///
/// For the network key and the PSKc it holds a [`SecretStatus`] and nothing
/// else, so it can be printed or stored, provided that the framing of the input
/// was intact (see the crate documentation). It does identify the network: PAN
/// ID, extended PAN ID, name and prefix are included.
///
/// It does not implement `PartialEq`, because two datasets that differ only in
/// their secrets would compare equal.
#[derive(Debug, Clone)]
pub struct Dataset {
    active_timestamp: Option<Timestamp>,
    pending_timestamp: Option<Timestamp>,
    delay_timer_ms: Option<u32>,
    channel: Option<Channel>,
    wake_up_channel: Option<Channel>,
    channel_mask: Option<ChannelMask>,
    pan_id: Option<u16>,
    extended_pan_id: Option<[u8; 8]>,
    network_name: Option<NetworkName>,
    mesh_local_prefix: Option<[u8; 8]>,
    network_key: SecretStatus,
    pskc: SecretStatus,
    security_policy: Option<SecurityPolicy>,
    unknown: [Option<UnknownTlv>; MAX_UNKNOWN_TLVS],
    unknown_count: usize,
    extended_length_offset: Option<usize>,
}

/// Decodes a dataset supplied as bytes.
///
/// The bytes contain the network key and the PSKc. They are read, not copied,
/// and remain the caller's to protect.
///
/// # Errors
///
/// Any [`Error`] except [`Error::InvalidHexDigit`] and [`Error::OddHexLength`].
/// Unusual or refused *values* are not errors; see
/// [`audit_dataset`](crate::audit_dataset).
pub fn parse_dataset(bytes: &[u8]) -> Result<Dataset, Error> {
    parse(Source::Bytes(bytes))
}

/// Decodes a dataset supplied as hexadecimal text, the form that
/// `ot-ctl dataset active -x` prints.
///
/// Upper and lower case are accepted, and so is ASCII whitespace before and
/// after the digits. Pass only the line with the digits, without the `Done`
/// that `ot-ctl` prints after it.
///
/// # Errors
///
/// Any [`Error`].
pub fn parse_dataset_hex(text: &str) -> Result<Dataset, Error> {
    let from_first_digit = text.as_bytes().trim_ascii_start();
    let skipped = text.len() - from_first_digit.len();
    let digits = from_first_digit.trim_ascii_end();

    if digits.len() > 2 * MAX_DATASET_LEN {
        return Err(Error::TooLong);
    }
    if let Some(index) = digits.iter().position(|digit| !digit.is_ascii_hexdigit()) {
        return Err(Error::InvalidHexDigit {
            position: skipped + index,
        });
    }
    if digits.len() % 2 != 0 {
        return Err(Error::OddHexLength);
    }
    parse(Source::Hex(digits))
}

fn parse(source: Source<'_>) -> Result<Dataset, Error> {
    if source.len() == 0 {
        return Err(Error::Empty);
    }
    if source.len() > MAX_DATASET_LEN {
        return Err(Error::TooLong);
    }

    let mut dataset = Dataset::EMPTY;
    let mut seen = SeenTypes::default();
    let mut offset = 0;
    // Every TLV has at least two bytes, so this ends after at most 127 rounds.
    while offset < source.len() {
        let tlv = source.tlv(offset).ok_or(Error::Truncated { offset })?;
        if !seen.insert(tlv.tlv_type) {
            return Err(Error::DuplicateTlv { offset });
        }
        dataset.record(&tlv)?;
        offset = tlv.end;
    }
    Ok(dataset)
}

/// The set of TLV types that have occurred, one bit per type.
#[derive(Default)]
struct SeenTypes([u32; 8]);

impl SeenTypes {
    /// Adds a type. `false` if it was in the set already.
    fn insert(&mut self, tlv_type: u8) -> bool {
        // The index is at most 255 / 32 = 7.
        let word = &mut self.0[usize::from(tlv_type / 32)];
        let bit = 1u32 << (tlv_type % 32);
        let is_new = *word & bit == 0;
        *word |= bit;
        is_new
    }
}

impl Dataset {
    const EMPTY: Self = Self {
        active_timestamp: None,
        pending_timestamp: None,
        delay_timer_ms: None,
        channel: None,
        wake_up_channel: None,
        channel_mask: None,
        pan_id: None,
        extended_pan_id: None,
        network_name: None,
        mesh_local_prefix: None,
        network_key: SecretStatus::Missing,
        pskc: SecretStatus::Missing,
        security_policy: None,
        unknown: [None; MAX_UNKNOWN_TLVS],
        unknown_count: 0,
        extended_length_offset: None,
    };

    /// Stores what one TLV says.
    fn record(&mut self, tlv: &Tlv<'_>) -> Result<(), Error> {
        let offset = tlv.offset;
        let value = &tlv.value;
        let wrong_length = |element| Error::WrongLength { element, offset };

        if tlv.extended && self.extended_length_offset.is_none() {
            self.extended_length_offset = Some(offset);
        }

        match tlv.tlv_type {
            tlv_type::ACTIVE_TIMESTAMP => {
                let timestamp = Timestamp::from_value(value)
                    .ok_or_else(|| wrong_length(Element::ActiveTimestamp))?;
                self.active_timestamp = Some(timestamp);
            }
            tlv_type::PENDING_TIMESTAMP => {
                let timestamp = Timestamp::from_value(value)
                    .ok_or_else(|| wrong_length(Element::PendingTimestamp))?;
                self.pending_timestamp = Some(timestamp);
            }
            tlv_type::DELAY_TIMER => {
                let bytes = value
                    .array()
                    .ok_or_else(|| wrong_length(Element::DelayTimer))?;
                self.delay_timer_ms = Some(u32::from_be_bytes(bytes));
            }
            tlv_type::CHANNEL => {
                let channel =
                    Channel::from_value(value).ok_or_else(|| wrong_length(Element::Channel))?;
                self.channel = Some(channel);
            }
            tlv_type::CHANNEL_MASK => {
                let mask = ChannelMask::from_value(value)
                    .ok_or(Error::MalformedChannelMask { offset })?;
                self.channel_mask = Some(mask);
            }
            tlv_type::PAN_ID => {
                let bytes = value.array().ok_or_else(|| wrong_length(Element::PanId))?;
                self.pan_id = Some(u16::from_be_bytes(bytes));
            }
            tlv_type::EXTENDED_PAN_ID => {
                let bytes = value
                    .array()
                    .ok_or_else(|| wrong_length(Element::ExtendedPanId))?;
                self.extended_pan_id = Some(bytes);
            }
            tlv_type::NETWORK_NAME => {
                let name = NetworkName::from_value(value)
                    .ok_or_else(|| wrong_length(Element::NetworkName))?;
                self.network_name = Some(name);
            }
            tlv_type::MESH_LOCAL_PREFIX => {
                let bytes = value
                    .array()
                    .ok_or_else(|| wrong_length(Element::MeshLocalPrefix))?;
                self.mesh_local_prefix = Some(bytes);
            }
            tlv_type::NETWORK_KEY => {
                self.network_key = SecretStatus::classify(value, &EXAMPLE_NETWORK_KEYS)
                    .ok_or_else(|| wrong_length(Element::NetworkKey))?;
            }
            tlv_type::PSKC => {
                self.pskc = SecretStatus::classify(value, &EXAMPLE_PSKCS)
                    .ok_or_else(|| wrong_length(Element::Pskc))?;
            }
            tlv_type::SECURITY_POLICY => {
                let policy = SecurityPolicy::from_value(value)
                    .ok_or_else(|| wrong_length(Element::SecurityPolicy))?;
                self.security_policy = Some(policy);
            }
            other => {
                // The type of the former wake-up channel is no longer defined
                // and may be reused. With another length it is unknown.
                if other == tlv_type::WAKE_UP_CHANNEL {
                    if let Some(channel) = Channel::from_value(value) {
                        self.wake_up_channel = Some(channel);
                        return Ok(());
                    }
                }
                self.record_unknown(UnknownTlv {
                    tlv_type: other,
                    offset,
                    len: value.len(),
                });
            }
        }
        Ok(())
    }

    fn record_unknown(&mut self, tlv: UnknownTlv) {
        if let Some(slot) = self.unknown.get_mut(self.unknown_count) {
            *slot = Some(tlv);
        }
        self.unknown_count = self.unknown_count.saturating_add(1);
    }

    /// The active timestamp.
    #[must_use]
    pub const fn active_timestamp(&self) -> Option<Timestamp> {
        self.active_timestamp
    }

    /// The pending timestamp.
    #[must_use]
    pub const fn pending_timestamp(&self) -> Option<Timestamp> {
        self.pending_timestamp
    }

    /// The delay timer in milliseconds. A dataset read from a running network
    /// contains the time that is left.
    #[must_use]
    pub const fn delay_timer_ms(&self) -> Option<u32> {
        self.delay_timer_ms
    }

    /// The channel.
    #[must_use]
    pub const fn channel(&self) -> Option<Channel> {
        self.channel
    }

    /// The former wake-up channel element, which OpenThread had for a time as
    /// an experiment.
    #[must_use]
    pub const fn wake_up_channel(&self) -> Option<Channel> {
        self.wake_up_channel
    }

    /// The channel mask.
    #[must_use]
    pub const fn channel_mask(&self) -> Option<ChannelMask> {
        self.channel_mask
    }

    /// The PAN ID.
    #[must_use]
    pub const fn pan_id(&self) -> Option<u16> {
        self.pan_id
    }

    /// The extended PAN ID.
    #[must_use]
    pub const fn extended_pan_id(&self) -> Option<[u8; 8]> {
        self.extended_pan_id
    }

    /// The network name.
    #[must_use]
    pub const fn network_name(&self) -> Option<NetworkName> {
        self.network_name
    }

    /// The first 8 bytes of the mesh-local addresses.
    #[must_use]
    pub const fn mesh_local_prefix(&self) -> Option<[u8; 8]> {
        self.mesh_local_prefix
    }

    /// What is known about the network key.
    #[must_use]
    pub const fn network_key(&self) -> SecretStatus {
        self.network_key
    }

    /// What is known about the PSKc.
    #[must_use]
    pub const fn pskc(&self) -> SecretStatus {
        self.pskc
    }

    /// The security policy.
    #[must_use]
    pub const fn security_policy(&self) -> Option<SecurityPolicy> {
        self.security_policy
    }

    /// The first [`MAX_UNKNOWN_TLVS`] TLVs of unknown type, in the order of the
    /// dataset.
    pub fn unknown_tlvs(&self) -> impl Iterator<Item = &UnknownTlv> + '_ {
        self.unknown.iter().flatten()
    }

    /// Number of TLVs of unknown type, including those that
    /// [`unknown_tlvs`](Self::unknown_tlvs) leaves out.
    #[must_use]
    pub const fn unknown_tlv_count(&self) -> usize {
        self.unknown_count
    }

    /// Offset of the first TLV that uses the extended length form. OpenThread
    /// refuses datasets with one.
    #[must_use]
    pub const fn extended_length_offset(&self) -> Option<usize> {
        self.extended_length_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Fields;

    #[test]
    fn seen_types_covers_all_values() {
        let mut seen = SeenTypes::default();
        for tlv_type in 0..=u8::MAX {
            assert!(seen.insert(tlv_type));
        }
        for tlv_type in 0..=u8::MAX {
            assert!(!seen.insert(tlv_type));
        }
    }

    #[test]
    fn known_types_are_not_reported_as_unknown() {
        let dataset = parse_dataset(&Fields::PENDING.encode()).unwrap();
        assert_eq!(dataset.unknown_tlv_count(), 0);
        assert_eq!(dataset.network_key(), SecretStatus::Set);
        assert_eq!(dataset.pskc(), SecretStatus::Set);
    }

    #[test]
    fn unknown_tlvs_beyond_the_capacity_are_counted() {
        let mut bytes = std::vec::Vec::new();
        for tlv_type in 100..110 {
            bytes.extend_from_slice(&[tlv_type, 1, 0]);
        }
        let dataset = parse_dataset(&bytes).unwrap();
        assert_eq!(dataset.unknown_tlv_count(), 10);
        assert_eq!(dataset.unknown_tlvs().count(), MAX_UNKNOWN_TLVS);
        let last = dataset.unknown_tlvs().last().unwrap();
        assert_eq!((last.tlv_type, last.offset, last.len), (107, 21, 1));
    }
}
