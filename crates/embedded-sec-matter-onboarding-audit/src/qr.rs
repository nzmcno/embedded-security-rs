//! QR code payload (Matter Core 1.0 §5.1.3.1 and §5.1.6).

use core::fmt;
use core::iter::FusedIterator;

use crate::base38;
use crate::passcode::Passcode;
use crate::Error;

/// Longest accepted QR text in bytes: the alphanumeric capacity of the largest
/// QR code (version 40, error correction level L).
pub const MAX_QR_TEXT_LEN: usize = 4296;

const PREFIX: &[u8] = b"MT:";
const SEPARATOR: u8 = b'*';
/// Bytes of the fixed packed structure (88 bits).
const FIXED_LEN: usize = 11;

/// First byte of the TLV data: control byte of an anonymous structure (§5.1.5).
const TLV_STRUCTURE: u8 = 0x15;
/// Last byte of the TLV data: end of container.
const TLV_END: u8 = 0x18;

/// Commissioning flow of the device ("Custom Flow", §5.1.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CommissioningFlow {
    /// 0: the device enters commissioning mode when powered.
    Standard,
    /// 1: the user must act on the device first.
    UserIntent,
    /// 2: a step defined by the manufacturer comes first.
    Custom,
    /// A value the specification reserves (3).
    Reserved(u8),
}

impl CommissioningFlow {
    const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Standard,
            1 => Self::UserIntent,
            2 => Self::Custom,
            other => Self::Reserved(other),
        }
    }
}

/// Discovery capabilities bitmask (§5.1.1.4 and Table 36).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiscoveryCapabilities(u8);

impl DiscoveryCapabilities {
    /// Bit 0: Wi-Fi Soft-AP.
    pub const SOFT_AP: Self = Self(1 << 0);
    /// Bit 1: Bluetooth LE.
    pub const BLE: Self = Self(1 << 1);
    /// Bit 2: already on the IP network.
    pub const ON_NETWORK: Self = Self(1 << 2);
    /// Bit 3: Wi-Fi Public Action Frames (SDK v1.4.0.0 and later).
    pub const WIFI_PAF: Self = Self(1 << 3);
    /// Bit 4: NFC-based commissioning (SDK v1.5.0.0 and later).
    pub const NFC: Self = Self(1 << 4);
    /// Bit 5: Thread (SDK v1.6.0.0 and later).
    pub const THREAD: Self = Self(1 << 5);

    /// Bits defined by the Matter 1.0 specification.
    pub const MATTER_1_0: Self = Self(0x07);
    /// Bits defined by connectedhomeip v1.6.1.0
    /// (`src/setup_payload/SetupPayload.h:99-108`).
    pub const SDK_1_6_1: Self = Self(0x3F);

    /// Wraps a raw bitmask. Every value is accepted.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether every bit of `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// A decoded QR payload.
///
/// The passcode is held but cannot be read, compared or printed. The type has
/// no `PartialEq` or `Hash`, because either would allow guessing it.
///
/// The payload version is always 0, the only one defined. Other versions are
/// rejected with [`Error::UnsupportedQrVersion`], because a different layout
/// could place passcode bits where this one has a public field.
#[derive(Debug)]
pub struct QrPayload {
    vendor_id: u16,
    product_id: u16,
    flow: CommissioningFlow,
    discovery: DiscoveryCapabilities,
    discriminator: u16,
    pub(crate) passcode: Passcode,
    padding: u8,
    tlv_len: usize,
    tlv_framed: bool,
}

impl QrPayload {
    /// Vendor ID.
    #[must_use]
    pub const fn vendor_id(&self) -> u16 {
        self.vendor_id
    }

    /// Product ID.
    #[must_use]
    pub const fn product_id(&self) -> u16 {
        self.product_id
    }

    /// Commissioning flow.
    #[must_use]
    pub const fn commissioning_flow(&self) -> CommissioningFlow {
        self.flow
    }

    /// Discovery capabilities bitmask.
    #[must_use]
    pub const fn discovery(&self) -> DiscoveryCapabilities {
        self.discovery
    }

    /// Discriminator, 0–4095. The device also advertises it, so it is no secret.
    #[must_use]
    pub const fn discriminator(&self) -> u16 {
        self.discriminator
    }

    /// The four padding bits, which must be 0.
    #[must_use]
    pub const fn padding(&self) -> u8 {
        self.padding
    }

    /// Length in bytes of the optional TLV data; 0 if there is none.
    ///
    /// The data itself is not kept. It may contain a serial number.
    #[must_use]
    pub const fn tlv_len(&self) -> usize {
        self.tlv_len
    }

    /// Whether the TLV data starts as an anonymous structure and ends with an
    /// end-of-container byte. The elements in between are not checked. `false`
    /// if there is no TLV data.
    #[must_use]
    pub const fn tlv_is_framed(&self) -> bool {
        self.tlv_framed
    }

    /// Whether the passcode is in the specification's list of invalid
    /// passcodes (§5.1.7.1).
    #[must_use]
    pub fn passcode_is_disallowed(&self) -> bool {
        self.passcode.is_disallowed()
    }

    /// Whether the passcode is outside 1–99999998 (§5.1.1.6).
    #[must_use]
    pub const fn passcode_is_out_of_range(&self) -> bool {
        self.passcode.is_out_of_range()
    }

    /// Whether the passcode is the Matter SDK's documented test default.
    #[must_use]
    pub const fn passcode_is_sdk_test_default(&self) -> bool {
        self.passcode.is_sdk_test_default()
    }
}

/// Decodes a QR text that holds exactly one payload.
///
/// The text is taken literally: it is case-sensitive, and surrounding
/// whitespace is not removed. Reserved and invalid field *values* are not
/// errors; use [`audit_qr`](crate::audit_qr) to have them reported.
///
/// # Errors
///
/// Returns an [`Error`] if the text is not `MT:` followed by valid Base-38 for
/// at least 11 bytes, [`Error::Concatenated`] if it contains `*`, or
/// [`Error::UnsupportedQrVersion`] if the payload version is not 0.
pub fn parse_qr(text: &str) -> Result<QrPayload, Error> {
    let content = strip_prefix(text)?;
    if content.contains(&SEPARATOR) {
        return Err(Error::Concatenated);
    }
    parse_content(content, PREFIX.len())
}

/// Splits a QR text into its `*`-separated payloads (§5.1.6) and decodes them
/// one by one. A text with a single payload is fine too.
///
/// # Errors
///
/// Returns an [`Error`] if the text is empty, too long, lacks the `MT:` prefix
/// or has nothing after it. Errors in a single payload are returned by the
/// iterator, which then goes on with the next payload.
pub fn parse_qr_payloads(text: &str) -> Result<QrPayloads<'_>, Error> {
    Ok(QrPayloads {
        rest: Some(strip_prefix(text)?),
        offset: PREFIX.len(),
    })
}

/// Iterator over the payloads of a QR text. See [`parse_qr_payloads`].
pub struct QrPayloads<'a> {
    rest: Option<&'a [u8]>,
    offset: usize,
}

impl QrPayloads<'_> {
    /// Whether more than one payload is left.
    pub(crate) fn is_concatenated(&self) -> bool {
        self.rest.is_some_and(|rest| rest.contains(&SEPARATOR))
    }
}

impl Iterator for QrPayloads<'_> {
    type Item = Result<QrPayload, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.rest?;
        let offset = self.offset;
        let mut parts = rest.splitn(2, |&byte| byte == SEPARATOR);
        let content = parts.next().unwrap_or_default();
        self.rest = parts.next();
        self.offset = offset.saturating_add(content.len()).saturating_add(1);
        Some(parse_content(content, offset))
    }
}

impl FusedIterator for QrPayloads<'_> {}

impl fmt::Debug for QrPayloads<'_> {
    /// Leaves out the remaining text, which contains passcodes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrPayloads")
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

/// Checks length and prefix, and returns the non-empty Base-38 part.
fn strip_prefix(text: &str) -> Result<&[u8], Error> {
    if text.is_empty() {
        return Err(Error::Empty);
    }
    if text.len() > MAX_QR_TEXT_LEN {
        return Err(Error::TooLong);
    }
    let content = text
        .as_bytes()
        .strip_prefix(PREFIX)
        .ok_or(Error::MissingPrefix)?;
    if content.is_empty() {
        return Err(Error::EmptyPayload);
    }
    Ok(content)
}

/// Decodes the Base-38 text of one payload. `offset` is its position in the
/// caller's input.
fn parse_content(content: &[u8], offset: usize) -> Result<QrPayload, Error> {
    if content.is_empty() {
        return Err(Error::EmptyPayload);
    }

    // Only the fixed structure and the outer TLV bytes are kept.
    let mut fixed = [0u8; FIXED_LEN];
    let mut decoded = 0usize;
    let mut tlv_first = 0u8;
    let mut last = 0u8;
    base38::decode(content, offset, |byte| {
        if let Some(slot) = fixed.get_mut(decoded) {
            *slot = byte;
        } else if decoded == FIXED_LEN {
            tlv_first = byte;
        }
        last = byte;
        decoded = decoded.saturating_add(1);
    })?;
    let tlv_len = decoded
        .checked_sub(FIXED_LEN)
        .ok_or(Error::QrPayloadTooShort { decoded })?;

    // Fields are packed from the least significant bit of the first byte, so the
    // structure is one little-endian number consumed from its low end.
    let mut packed = fixed
        .iter()
        .rev()
        .fold(0u128, |number, &byte| (number << 8) | u128::from(byte));
    // The layout of the remaining fields is only known for version 0.
    if take_bits(&mut packed, 3) != 0 {
        return Err(Error::UnsupportedQrVersion);
    }
    let vendor_id = take_bits(&mut packed, 16) as u16;
    let product_id = take_bits(&mut packed, 16) as u16;
    let flow = CommissioningFlow::from_bits(take_bits(&mut packed, 2) as u8);
    let discovery = DiscoveryCapabilities(take_bits(&mut packed, 8) as u8);
    let discriminator = take_bits(&mut packed, 12) as u16;
    let passcode = Passcode::new(take_bits(&mut packed, 27));
    let padding = take_bits(&mut packed, 4) as u8;

    Ok(QrPayload {
        vendor_id,
        product_id,
        flow,
        discovery,
        discriminator,
        passcode,
        padding,
        tlv_len,
        // A single byte cannot be both the start and the end.
        tlv_framed: tlv_len >= 2 && tlv_first == TLV_STRUCTURE && last == TLV_END,
    })
}

/// Removes the lowest `count` (at most 32) bits from `packed`.
fn take_bits(packed: &mut u128, count: u32) -> u32 {
    let bits = (*packed & ((1u128 << count) - 1)) as u32;
    *packed >>= count;
    bits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Fields;

    fn assert_matches(payload: &QrPayload, fields: &Fields) {
        assert_eq!(payload.vendor_id(), fields.vendor_id);
        assert_eq!(payload.product_id(), fields.product_id);
        assert_eq!(
            payload.commissioning_flow(),
            CommissioningFlow::from_bits(fields.flow)
        );
        assert_eq!(payload.discovery().bits(), fields.discovery);
        assert_eq!(payload.discriminator(), fields.discriminator);
        assert_eq!(payload.passcode.value_for_test(), fields.passcode);
        assert_eq!(payload.padding(), fields.padding);
    }

    const ALL_CLEAR: Fields = Fields {
        version: 0,
        vendor_id: 0,
        product_id: 0,
        flow: 0,
        discovery: 0,
        discriminator: 0,
        passcode: 0,
        padding: 0,
    };

    const ALL_SET: Fields = Fields {
        version: 0,
        vendor_id: 0xFFFF,
        product_id: 0xFFFF,
        flow: 3,
        discovery: 0xFF,
        discriminator: 0xFFF,
        passcode: 0x7FF_FFFF,
        padding: 0xF,
    };

    #[test]
    fn known_answer_sdk_default_payload() {
        // connectedhomeip v1.6.1.0, src/setup_payload/tests/TestHelpers.h:44
        // and 53-59. By hand, with the 24-bit value of each group:
        //   M5L90 = 22 + 5*38 + 21*1444 + 9*54872            = 524384
        //     bits 0-2 = 0 (version), 524384 >> 3 = 65548 = 0x1000C:
        //     VID = 0x000C = 12, PID bit 0 = 1
        //   MP500 = 22 + 25*38 + 5*1444                      = 8192
        //     low 11 bits = 0 (PID = 1), next 2 = 0 (flow), 8192 >> 13 = 1
        //     (Soft-AP)
        //   K64J0 = 20 + 6*38 + 4*1444 + 19*54872            = 1048592
        //     low 9 bits = 16, discriminator = 16 << 3 = 128;
        //     1048592 >> 9 = 2048 = low 15 passcode bits
        //   0000  = 0: rest of the passcode and padding
        let payload = parse_qr("MT:M5L90MP500K64J00000").unwrap();
        assert_matches(
            &payload,
            &Fields {
                vendor_id: 12,
                product_id: 1,
                discovery: 0x01,
                discriminator: 128,
                passcode: 2048,
                ..ALL_CLEAR
            },
        );
        assert_eq!(payload.tlv_len(), 0);
        assert!(!payload.tlv_is_framed());
    }

    #[test]
    fn known_answer_sdk_example_app() {
        // connectedhomeip v1.6.1.0, docs/getting_started/first_example.md:104.
        //   -24J0 = 36 + 2*38 + 4*1444 + 19*54872            = 1048456
        //     >> 3 = 131057 = 0x1FFF1: VID = 0xFFF1, PID bit 0 = 1
        //   AFN00 = 10 + 15*38 + 23*1444                     = 33792 = 0x8400
        //     low 11 bits = 0x400: PID = 1 | 0x400 << 5 = 0x8001; flow 0;
        //     0x8400 >> 13 = 4 (on network)
        //   KA064 = 20 + 10*38 + 6*54872 + 4*2085136         = 8670176
        //     low 9 bits = 480, discriminator = 480 << 3 = 3840;
        //     >> 9 = 16933
        //   8G00  = 8 + 16*38                                = 616
        //     passcode = 616 << 15 | 16933 = 20202021; padding 616 >> 12 = 0
        let payload = parse_qr("MT:-24J0AFN00KA0648G00").unwrap();
        assert_matches(
            &payload,
            &Fields {
                vendor_id: 0xFFF1,
                product_id: 0x8001,
                discovery: 0x04,
                discriminator: 3840,
                passcode: 20_202_021,
                ..ALL_CLEAR
            },
        );
    }

    #[test]
    fn known_answer_out_of_range_passcode() {
        // TestQRCode.cpp:520, which states a passcode of nine ones.
        //   W-GT6 = 32 + 36*38 + 16*1444 + 29*54872 + 6*2085136 = 14126608
        //     low 9 bits = 16 (discriminator 128), >> 9 = 27591
        //   8D20  = 8 + 13*38 + 2*1444                          = 3390
        //     3390 << 15 | 27591 = 111111111; padding 3390 >> 12 = 0
        let payload = parse_qr("MT:M5L90MP500W-GT68D20").unwrap();
        assert_eq!(payload.passcode.value_for_test(), 111_111_111);
        assert!(payload.passcode_is_out_of_range());
        assert!(!payload.passcode_is_disallowed());
    }

    #[test]
    fn known_answer_concatenated_payloads() {
        // TestHelpers.h:47: discriminator and passcode grow by one each time.
        let text = "MT:M5L90MP500K64J00000*M5L90U.D010K4J00000\
                    *M5L900CM02IX4J00000*M5L908OU03-85J00000";
        let mut count = 0u16;
        for payload in parse_qr_payloads(text).unwrap() {
            assert_matches(
                &payload.unwrap(),
                &Fields {
                    vendor_id: 12,
                    product_id: 1,
                    discovery: 0x01,
                    discriminator: 128 + count,
                    passcode: 2048 + u32::from(count),
                    ..ALL_CLEAR
                },
            );
            count += 1;
        }
        assert_eq!(count, 4);
    }

    #[test]
    fn field_boundaries_do_not_bleed_into_neighbours() {
        // Every field takes its boundary values while all other fields are
        // first clear and then set.
        for base in [ALL_CLEAR, ALL_SET] {
            let check = |fields: Fields| {
                let payload = parse_qr(&fields.qr_text(&[])).unwrap();
                assert_matches(&payload, &fields);
            };
            for version in 1..=7 {
                let text = Fields { version, ..base }.qr_text(&[]);
                assert_eq!(parse_qr(&text).unwrap_err(), Error::UnsupportedQrVersion);
            }
            for id in [0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF] {
                check(Fields { vendor_id: id, ..base });
                check(Fields { product_id: id, ..base });
            }
            for flow in 0..=3 {
                check(Fields { flow, ..base });
            }
            for discovery in 0..=u8::MAX {
                check(Fields { discovery, ..base });
            }
            for discriminator in [0, 1, 0x7FF, 0x800, 0xFFE, 0xFFF] {
                check(Fields { discriminator, ..base });
            }
            for passcode in [0, 1, 0x3FF_FFFF, 0x400_0000, 99_999_998, 0x7FF_FFFE, 0x7FF_FFFF] {
                check(Fields { passcode, ..base });
            }
            for padding in 0..=0xF {
                check(Fields { padding, ..base });
            }
        }
    }

    #[test]
    fn take_bits_consumes_from_the_low_end() {
        let mut packed = 0b1101_0110u128;
        assert_eq!(take_bits(&mut packed, 3), 0b110);
        assert_eq!(take_bits(&mut packed, 4), 0b1010);
        assert_eq!(packed, 0b1);
    }
}
