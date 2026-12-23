//! Reads the layers of one frame and judges the protection.

use core::fmt;

use crate::address::{LinkableNumber, MeterAddress};
use crate::afl::{AuthenticationLayer, AuthenticationType, FragmentPosition};
use crate::ell::{ExtendedLink, LinkEncryption};
use crate::finding::{Evidence, FindingCode, Findings};
use crate::framing::{open, CrcStatus, Cursor, Framing};
use crate::link::{Direction, LinkHeader};
use crate::tpl::{
    CiField, CiKind, ConfigurationField, Content, HeaderKind, MeterStatus, SecurityMode,
    TransportHeader,
};
use crate::Error;

/// Filler byte, and the byte that clear text of modes 5 and 7 starts with.
const FILLER: u8 = 0x2F;
/// Block length of AES-CBC.
const BLOCK: usize = 16;
/// Length of the tag in the one variant of mode 10 that is judged.
const CCM_TAG: u8 = 8;
/// TLS record type "application data" (RFC 5246 §6.2.1).
const TLS_APPLICATION_DATA: u8 = 23;
/// Major version byte of all TLS records.
const TLS_MAJOR: u8 = 3;
/// Length of a TLS record header: type, version, length.
const TLS_HEADER: usize = 5;
/// Protocol type of mode 13 for TLS records (OMS Vol. 2 Annex F Table F.5).
const TLS_PROTOCOL: u8 = 1;
/// Stands for "no key number in the frame". Real numbers here have four bits.
const NO_KEY_ID: u8 = u8::MAX;

/// How well the data of a frame is protected, as far as the headers say.
///
/// The headers can be forged, and this crate checks no code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protection {
    /// The frame holds no data that would need protection.
    NoApplicationData,
    /// An error, alarm, selection or similar, in clear. This is the rule for
    /// application errors and allowed for alarms, but not for all of these.
    ClearServiceData,
    /// Application data in clear.
    Clear,
    /// Only part of the application data is encrypted.
    Partial,
    /// Encrypted with an obsolete mode.
    Obsolete,
    /// Encrypted. Nothing in the frame shows changes to the data.
    EncryptedOnly,
    /// Encrypted. Whether there is authentication cannot be seen here.
    EncryptedAuthenticationNotVisible,
    /// Encrypted, and an authentication code is present. It was not checked.
    EncryptedWithAuthentication,
    /// Cannot be judged.
    Unknown(UnknownReason),
}

/// Why the protection cannot be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnknownReason {
    /// The frame could not be read, or a CRC is wrong.
    Malformed,
    /// The caller did not state the framing.
    Framing,
    /// Unknown or manufacturer specific CI field.
    CiField,
    /// Security mode that this crate does not know well enough.
    SecurityMode,
    /// Unknown encryption in the extended link layer.
    LinkEncryption,
    /// Later fragment without a transport header.
    Fragment,
    /// The data claims to be encrypted, but looks like clear text or has a
    /// length that this encryption cannot give.
    Contradiction,
    /// The transport layer encrypts nothing, but the application protocol (DLMS,
    /// SML, security transfer) can protect its data itself.
    ApplicationProtocol,
}

impl Protection {
    /// Lowest and highest level that this value can mean, in this crate's own
    /// order. `None` if there is nothing to compare.
    pub(crate) const fn level(self) -> Option<(u8, u8)> {
        match self {
            Self::Clear => Some((0, 0)),
            Self::Partial => Some((1, 1)),
            Self::Obsolete => Some((2, 2)),
            Self::EncryptedOnly => Some((3, 3)),
            Self::EncryptedAuthenticationNotVisible => Some((3, 4)),
            Self::EncryptedWithAuthentication => Some((4, 4)),
            Self::NoApplicationData | Self::ClearServiceData | Self::Unknown(_) => None,
        }
    }
}

/// Message authentication, as far as this frame shows it. Codes are never
/// checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Authentication {
    /// None in this frame.
    Absent,
    /// A code in the authentication layer.
    CodePresent {
        /// Its length.
        bytes: u8,
    },
    /// A tag behind the data (mode 10).
    TagPresent {
        /// Its length.
        bytes: u8,
    },
    /// A TLS record of application data. Its cipher suite is not visible.
    Tls,
    /// Announced for the last fragment of the message.
    InLastFragment,
    /// Cannot be told from this frame.
    NotVisible,
}

/// How much of the data in this frame is encrypted, as the headers state it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncryptedPart {
    /// Nothing.
    Nothing,
    /// The first bytes. The rest is in clear.
    Part {
        /// Encrypted bytes.
        encrypted: usize,
        /// Bytes in clear behind them.
        clear: usize,
    },
    /// Everything.
    All,
    /// Not known.
    Unknown,
}

/// Fingerprint of the data, to notice an exact repetition. Not cryptographic.
/// `Debug` hides it, because guesses about clear data could be tested with it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint(u64);

impl Fingerprint {
    /// FNV-1a with 64 bits.
    fn of(cursor: Cursor<'_>) -> Self {
        Self(cursor.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
        }))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fingerprint(<redacted>)")
    }
}

/// Result of [`analyze`]. It holds no data bytes. `Debug` hides addresses,
/// session numbers and message counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// State of the CRCs.
    pub crc: CrcStatus,
    /// Link header. `None` if the frame could not be read or a CRC is wrong.
    pub link: Option<LinkHeader>,
    /// Extended link layer, if present.
    pub extended_link: Option<ExtendedLink>,
    /// Authentication and fragmentation layer, if present and visible.
    pub authentication_layer: Option<AuthenticationLayer>,
    /// CI field behind these layers, if visible.
    pub ci: Option<CiField>,
    /// Transport header, if present and visible.
    pub transport: Option<TransportHeader>,
    /// Extent of the encryption.
    pub encrypted: EncryptedPart,
    /// Message authentication.
    pub authentication: Authentication,
    /// The judgement.
    pub protection: Protection,
    /// Findings.
    pub findings: Findings,
    pub(crate) fingerprint: Option<Fingerprint>,
}

impl Report {
    const fn new() -> Self {
        Self {
            crc: CrcStatus::NotChecked,
            link: None,
            extended_link: None,
            authentication_layer: None,
            ci: None,
            transport: None,
            encrypted: EncryptedPart::Unknown,
            authentication: Authentication::NotVisible,
            protection: Protection::Unknown(UnknownReason::Malformed),
            findings: Findings::new(),
            fingerprint: None,
        }
    }

    /// Who sent the frame. If the C field does not tell, the CI field decides.
    /// If they contradict each other, it is unknown.
    #[must_use]
    pub fn direction(&self) -> Direction {
        let by_control =
            self.link.map_or(Direction::Unknown, |link| link.control.direction());
        let by_ci = match self.ci.map(CiField::kind) {
            Some(CiKind::Transport { direction, .. }) => direction,
            _ => Direction::Unknown,
        };
        match (by_control, by_ci) {
            (known, Direction::Unknown) | (Direction::Unknown, known) => known,
            (a, b) if a == b => a,
            _ => Direction::Unknown,
        }
    }

    /// Address of the meter whose data this is: the one in the transport
    /// header, otherwise the sender. `None` unless a meter sent the frame.
    #[must_use]
    pub fn meter_address(&self) -> Option<MeterAddress> {
        if self.direction() != Direction::FromMeter {
            return None;
        }
        let in_header = self.transport.and_then(|transport| transport.address);
        in_header.or(self.link.map(|link| link.sender))
    }

    /// Security mode. `None` if there is no transport header, or none is
    /// visible. That does not mean "mode 0".
    #[must_use]
    pub fn security_mode(&self) -> Option<SecurityMode> {
        self.transport.map(|transport| transport.configuration.mode())
    }

    /// Status byte, if a meter sent the frame. In the other direction the byte
    /// has another meaning.
    #[must_use]
    pub fn meter_status(&self) -> Option<MeterStatus> {
        if self.direction() != Direction::FromMeter {
            return None;
        }
        self.transport.map(|transport| MeterStatus::new(transport.status))
    }

    /// Message counter of mode 10 or of the authentication layer.
    #[must_use]
    pub fn message_counter(&self) -> Option<LinkableNumber> {
        let in_header = self.transport.and_then(|transport| transport.counter);
        in_header.or(self.authentication_layer.and_then(|layer| layer.counter))
    }

    /// Number of the key that the message counter belongs to. A meter keeps one
    /// counter per key (OMS Vol. 2 issue 5.0.1 §9.3.1).
    pub(crate) fn counter_key(&self) -> u8 {
        let in_header = self.transport.and_then(|transport| transport.key_id);
        let in_layer = self
            .authentication_layer
            .and_then(|layer| layer.key_information)
            // Four bits, so the conversion keeps the value.
            .map(|information| (information & 0x0F) as u8);
        in_header.or(in_layer).unwrap_or(NO_KEY_ID)
    }

    /// Whether this is a synchronous transmission. `None` if no field says it.
    #[must_use]
    pub fn synchronous(&self) -> Option<bool> {
        match self.extended_link {
            Some(link) => Some(link.control.synchronous()),
            None => self.transport.and_then(|t| t.configuration.synchronous()),
        }
    }

    /// Whether a repeater sent this copy. `None` if no field says it.
    #[must_use]
    pub fn from_repeater(&self) -> Option<bool> {
        match self.extended_link {
            Some(link) => Some(link.control.from_repeater()),
            None => self.transport.and_then(|t| t.configuration.from_repeater()),
        }
    }

    fn note(&mut self, code: FindingCode, evidence: Evidence) {
        self.findings.push(code, evidence);
    }

    fn unknown(&mut self, reason: UnknownReason, code: FindingCode, evidence: Evidence) {
        self.protection = Protection::Unknown(reason);
        self.note(code, evidence);
    }
}

/// Reads one frame and judges how well its data is protected.
///
/// `frame` starts with the length byte. Every problem becomes a finding, and
/// [`Report::protection`] always has a value.
#[must_use]
pub fn analyze(frame: &[u8], framing: Framing) -> Report {
    let mut report = Report::new();
    let opened = match open(frame, framing) {
        Ok(opened) => opened,
        Err(error) => {
            let code = match error {
                Error::CrcMismatch { .. } => FindingCode::CrcMismatch,
                Error::FramingContradicted => FindingCode::FramingContradicted,
                _ => FindingCode::FrameMalformed,
            };
            report.unknown(UnknownReason::Malformed, code, Evidence::Error(error));
            return report;
        }
    };
    report.crc = opened.crc;
    if opened.trailing > 0 {
        report.note(FindingCode::TrailingBytes, Evidence::Count(opened.trailing));
    }
    let result = if framing == Framing::Unknown {
        read_first_block(&mut report, opened.cursor)
    } else {
        read_layers(&mut report, opened.cursor)
    };
    if let Err(error) = result {
        report.encrypted = EncryptedPart::Unknown;
        report.authentication = Authentication::NotVisible;
        report.unknown(
            UnknownReason::Malformed,
            FindingCode::FrameMalformed,
            Evidence::Error(error),
        );
    }
    note_direction_and_address(&mut report);
    note_status(&mut report);
    report
}

fn read_first_block(report: &mut Report, mut cursor: Cursor<'_>) -> Result<(), Error> {
    report.link = Some(LinkHeader::read(&mut cursor)?);
    report.unknown(UnknownReason::Framing, FindingCode::FramingUnknown, Evidence::None);
    Ok(())
}

fn read_layers(report: &mut Report, mut cursor: Cursor<'_>) -> Result<(), Error> {
    report.link = Some(LinkHeader::read(&mut cursor)?);
    let mut ci = CiField::new(cursor.u8()?);

    if let CiKind::ExtendedLink { receiver, session } = ci.kind() {
        let link = ExtendedLink::read(receiver, session, &mut cursor)?;
        report.extended_link = Some(link);
        match link.encryption() {
            LinkEncryption::None => {
                if session {
                    // Payload CRC. It is not checked; the link CRCs cover it.
                    cursor.u16_le()?;
                }
            }
            LinkEncryption::AesCtr => {
                report.fingerprint = Some(Fingerprint::of(cursor));
                return judge_link_encryption(report, cursor);
            }
            LinkEncryption::Unknown(value) => {
                report.unknown(
                    UnknownReason::LinkEncryption,
                    FindingCode::LinkEncryptionNotJudged,
                    Evidence::Value(value),
                );
                return Ok(());
            }
        }
        if cursor.remaining() == 0 {
            no_data(report, cursor);
            return Ok(());
        }
        ci = CiField::new(cursor.u8()?);
    }

    if ci.kind() == CiKind::Authentication {
        let length = usize::from(cursor.u8()?);
        let layer = AuthenticationLayer::read(cursor.split(length)?)?;
        report.authentication_layer = Some(layer);
        report.authentication = visible_authentication(&layer);
        note_authentication_layer(report, &layer);
        if !matches!(layer.fragment, FragmentPosition::Unfragmented | FragmentPosition::First) {
            report.fingerprint = Some(Fingerprint::of(cursor));
            report.unknown(
                UnknownReason::Fragment,
                FindingCode::FragmentNotJudged,
                Evidence::None,
            );
            return Ok(());
        }
        ci = CiField::new(cursor.u8()?);
    } else {
        report.authentication = Authentication::Absent;
    }

    read_transport(report, ci, cursor)
}

/// Everything behind the session number, including the payload CRC, is
/// encrypted.
fn judge_link_encryption(report: &mut Report, cursor: Cursor<'_>) -> Result<(), Error> {
    match cursor.remaining() {
        0 | 1 => Err(Error::HeaderTruncated),
        2 => {
            no_data(report, cursor);
            Ok(())
        }
        _ => {
            report.encrypted = EncryptedPart::All;
            report.authentication = Authentication::NotVisible;
            report.protection = Protection::EncryptedAuthenticationNotVisible;
            report.note(FindingCode::LinkEncryptionWithoutAuthentication, Evidence::None);
            Ok(())
        }
    }
}

fn no_data(report: &mut Report, cursor: Cursor<'_>) {
    report.fingerprint = Some(Fingerprint::of(cursor));
    report.encrypted = EncryptedPart::Nothing;
    report.protection = Protection::NoApplicationData;
    if report.authentication_layer.is_none() {
        report.authentication = Authentication::Absent;
    }
}

fn visible_authentication(layer: &AuthenticationLayer) -> Authentication {
    match (layer.declared, layer.code_length) {
        (Some(AuthenticationType::Unknown(_)), _) => Authentication::NotVisible,
        (_, Some(bytes)) => Authentication::CodePresent { bytes },
        (declared, None) => match (layer.fragment, declared) {
            (FragmentPosition::Unfragmented, _)
            | (FragmentPosition::First, Some(AuthenticationType::None)) => Authentication::Absent,
            (FragmentPosition::First, Some(_)) => Authentication::InLastFragment,
            // The end of a later fragment can be the tag of mode 10, which
            // this layer does not announce.
            _ => Authentication::NotVisible,
        },
    }
}

fn note_authentication_layer(report: &mut Report, layer: &AuthenticationLayer) {
    if !layer.is_consistent() {
        report.note(FindingCode::AuthenticationLayerInconsistent, Evidence::None);
    }
    if let Some(AuthenticationType::Unknown(value)) = layer.declared {
        report.note(FindingCode::AuthenticationTypeNotJudged, Evidence::Value(value));
    } else {
        // The length in this frame, or the one announced for the last fragment.
        let bytes = match (layer.code_length, layer.declared) {
            (Some(bytes), _) | (None, Some(AuthenticationType::Cmac { bytes })) => bytes,
            _ => return,
        };
        if bytes < 8 {
            report.note(FindingCode::ShortAuthenticationCode, Evidence::Value(bytes));
        }
    }
}

fn read_transport(report: &mut Report, ci: CiField, mut cursor: Cursor<'_>) -> Result<(), Error> {
    report.ci = Some(ci);
    let CiKind::Transport { header, content, .. } = ci.kind() else {
        report.fingerprint = Some(Fingerprint::of(cursor));
        report.unknown(
            UnknownReason::CiField,
            FindingCode::CiNotJudged,
            Evidence::Value(ci.raw()),
        );
        return Ok(());
    };
    if header == HeaderKind::None {
        // No header, so nothing claims an encryption.
        report.fingerprint = Some(Fingerprint::of(cursor));
        judge_clear(report, content, cursor);
        return Ok(());
    }
    let mut transport = TransportHeader::read(header == HeaderKind::Long, &mut cursor)?;
    let configuration = transport.configuration;
    // Set before the mode specific fields: the fixed part is complete.
    report.transport = Some(transport);

    match configuration.mode() {
        SecurityMode::None => {
            if configuration.blocks() != 0 {
                report.note(FindingCode::ConfigurationInconsistent, Evidence::None);
            }
            report.fingerprint = Some(Fingerprint::of(cursor));
            judge_clear(report, content, cursor);
        }
        SecurityMode::Des(mode) => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            // The extent is not known here, but DES is obsolete in any case.
            judge_obsolete(report, content, cursor, mode, None);
        }
        SecurityMode::AesCbcStaticIv => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            let extent = block_extent(report, configuration, cursor);
            judge_obsolete(report, content, cursor, 4, Some(extent));
        }
        SecurityMode::AesCbc => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            let extent = block_extent(report, configuration, cursor);
            judge_encrypted(report, content, cursor, extent);
        }
        SecurityMode::AesCbcEphemeralKey => {
            // Extension of the configuration field.
            transport.key_id = Some(cursor.u8()? & 0x0F);
            report.transport = Some(transport);
            report.fingerprint = Some(Fingerprint::of(cursor));
            let extent = block_extent(report, configuration, cursor);
            judge_encrypted(report, content, cursor, extent);
            note_missing_for_mode_7(report, extent);
        }
        SecurityMode::AesCcm => {
            let extension = cursor.u16_le()?;
            // Only the variant that OMS requires has a known layout: a counter
            // of four bytes (bit 13) and a tag of eight bytes (OO = 01).
            if configuration.raw() & 0x2000 == 0 || (extension >> 8) & 0x03 != 1 {
                report.fingerprint = Some(Fingerprint::of(cursor));
                mode_not_judged(report, 10);
                return Ok(());
            }
            if extension & 0x0040 != 0 {
                // Key version.
                cursor.u8()?;
            }
            transport.counter = Some(LinkableNumber::new(cursor.u32_le()?));
            // Four bits, so the conversion keeps the value.
            transport.key_id = Some((extension & 0x0F) as u8);
            report.transport = Some(transport);
            report.fingerprint = Some(Fingerprint::of(cursor));
            if is_first_fragment(report) {
                report.authentication = Authentication::InLastFragment;
            } else {
                if !cursor.drop_tail(usize::from(CCM_TAG)) {
                    return Err(Error::HeaderTruncated);
                }
                report.authentication = Authentication::TagPresent { bytes: CCM_TAG };
            }
            let extent = byte_extent(report, configuration, cursor);
            judge_encrypted(report, content, cursor, extent);
        }
        SecurityMode::Tls => {
            // Extension of the configuration field.
            let protocol = cursor.u8()? & 0x0F;
            report.fingerprint = Some(Fingerprint::of(cursor));
            judge_tls(report, configuration, protocol, content, cursor);
        }
        SecurityMode::ManufacturerSpecific => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            mode_not_judged(report, 1);
        }
        SecurityMode::AesCtr => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            mode_not_judged(report, 8);
        }
        SecurityMode::AesGcm => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            mode_not_judged(report, 9);
        }
        SecurityMode::Other(mode) => {
            report.fingerprint = Some(Fingerprint::of(cursor));
            mode_not_judged(report, mode);
        }
    }
    Ok(())
}

fn mode_not_judged(report: &mut Report, mode: u8) {
    if !matches!(report.authentication, Authentication::CodePresent { .. }) {
        report.authentication = Authentication::NotVisible;
    }
    report.unknown(
        UnknownReason::SecurityMode,
        FindingCode::ModeNotJudged,
        Evidence::Value(mode),
    );
}

fn is_first_fragment(report: &Report) -> bool {
    report
        .authentication_layer
        .is_some_and(|layer| layer.fragment == FragmentPosition::First)
}

/// Modes 4, 5 and 7: the configuration field counts blocks.
fn block_extent(
    report: &mut Report,
    configuration: ConfigurationField,
    data: Cursor<'_>,
) -> EncryptedPart {
    let blocks = configuration.blocks();
    if blocks == 0x0F {
        // A fragment can end inside a block.
        if !is_first_fragment(report) && data.remaining() % BLOCK != 0 {
            report.note(FindingCode::ConfigurationInconsistent, Evidence::Count(data.remaining()));
        }
        return EncryptedPart::All;
    }
    extent(report, usize::from(blocks) * BLOCK, data)
}

/// Mode 10: the configuration field counts bytes.
fn byte_extent(
    report: &mut Report,
    configuration: ConfigurationField,
    data: Cursor<'_>,
) -> EncryptedPart {
    if configuration.count() == 0xFF {
        return EncryptedPart::All;
    }
    extent(report, usize::from(configuration.count()), data)
}

fn extent(report: &mut Report, stated: usize, data: Cursor<'_>) -> EncryptedPart {
    let present = data.remaining();
    if stated == 0 {
        return EncryptedPart::Nothing;
    }
    if stated < present {
        return EncryptedPart::Part { encrypted: stated, clear: present - stated };
    }
    // More than is there: normal for the first fragment only.
    if stated > present && !is_first_fragment(report) {
        report.note(FindingCode::ConfigurationInconsistent, Evidence::Count(stated));
    }
    EncryptedPart::All
}

/// The data claims no encryption.
fn judge_clear(report: &mut Report, content: Content, data: Cursor<'_>) {
    report.encrypted = EncryptedPart::Nothing;
    if data.remaining() == 0 {
        report.protection = Protection::NoApplicationData;
    } else if content == Content::Service {
        report.protection = Protection::ClearServiceData;
        report.note(FindingCode::ServiceDataNotEncrypted, Evidence::Count(data.remaining()));
    } else if report.ci.is_some_and(CiField::can_protect_itself) {
        report.encrypted = EncryptedPart::Unknown;
        if report.authentication == Authentication::Absent {
            report.authentication = Authentication::NotVisible;
        }
        report.unknown(
            UnknownReason::ApplicationProtocol,
            FindingCode::ApplicationProtectionNotJudged,
            Evidence::Count(data.remaining()),
        );
    } else {
        // Also data behind a CI field that announces none.
        report.protection = Protection::Clear;
        report.note(FindingCode::ApplicationDataNotEncrypted, Evidence::Count(data.remaining()));
    }
}

fn judge_obsolete(
    report: &mut Report,
    content: Content,
    data: Cursor<'_>,
    mode: u8,
    extent: Option<EncryptedPart>,
) {
    if data.remaining() == 0 || extent == Some(EncryptedPart::Nothing) {
        judge_clear(report, content, data);
        return;
    }
    report.encrypted = extent.unwrap_or(EncryptedPart::Unknown);
    report.protection = Protection::Obsolete;
    report.note(FindingCode::ObsoleteMode, Evidence::Value(mode));
    if report.authentication == Authentication::Absent {
        report.note(FindingCode::NoMessageAuthentication, Evidence::Value(mode));
    }
    if has_clear_data(report.encrypted, data) {
        report.protection = Protection::Partial;
        note_partial(report);
    }
}

/// Modes 5, 7 and 10. `report.authentication` is already set.
fn judge_encrypted(
    report: &mut Report,
    content: Content,
    data: Cursor<'_>,
    extent: EncryptedPart,
) {
    if data.remaining() == 0 || extent == EncryptedPart::Nothing {
        judge_clear(report, content, data);
        return;
    }
    report.encrypted = extent;
    let mode = report.security_mode();
    report.protection = match report.authentication {
        Authentication::Absent => Protection::EncryptedOnly,
        Authentication::CodePresent { .. } | Authentication::TagPresent { .. } => {
            Protection::EncryptedWithAuthentication
        }
        _ => Protection::EncryptedAuthenticationNotVisible,
    };
    // Mode 7 has a finding of its own for this.
    if report.authentication == Authentication::Absent && mode == Some(SecurityMode::AesCbc) {
        report.note(FindingCode::NoMessageAuthentication, Evidence::Value(5));
    }
    if has_clear_data(extent, data) {
        report.protection = Protection::Partial;
        note_partial(report);
    }
    // CBC gives whole blocks only. With another length, not everything is
    // encrypted as stated; `block_extent` has noted it.
    if mode != Some(SecurityMode::AesCcm)
        && extent == EncryptedPart::All
        && !is_first_fragment(report)
        && data.remaining() % BLOCK != 0
    {
        report.protection = Protection::Unknown(UnknownReason::Contradiction);
    }
    // Clear text of modes 5 and 7 starts with this marker. Mode 10 has none.
    let marker = data.peek(0) == Some(FILLER) && data.peek(1) == Some(FILLER);
    if marker && mode != Some(SecurityMode::AesCcm) {
        report.unknown(
            UnknownReason::Contradiction,
            FindingCode::PlaintextMarkerVisible,
            Evidence::None,
        );
    }
}

fn judge_tls(
    report: &mut Report,
    configuration: ConfigurationField,
    protocol: u8,
    content: Content,
    data: Cursor<'_>,
) {
    if data.remaining() == 0 {
        judge_clear(report, content, data);
        return;
    }
    let records = if protocol == TLS_PROTOCOL {
        tls_application_data(data, is_first_fragment(report))
    } else {
        None
    };
    let Some(complete) = records else {
        // A handshake, or not TLS at all.
        mode_not_judged(report, 13);
        return;
    };
    let extent = byte_extent(report, configuration, data);
    if extent == EncryptedPart::Nothing {
        // A TLS record, but the field says that nothing is encrypted.
        report.note(FindingCode::ConfigurationInconsistent, Evidence::None);
        mode_not_judged(report, 13);
        return;
    }
    report.encrypted = extent;
    if complete {
        report.authentication = Authentication::Tls;
        report.protection = Protection::EncryptedWithAuthentication;
    } else {
        report.authentication = Authentication::NotVisible;
        report.protection = Protection::EncryptedAuthenticationNotVisible;
    }
    if has_clear_data(extent, data) {
        report.protection = Protection::Partial;
        note_partial(report);
    }
}

/// Follows the TLS records in the data. `Some(true)` if all of them are
/// complete application data, `Some(false)` if the last one `goes_on` in
/// another fragment, and `None` for anything else.
fn tls_application_data(data: Cursor<'_>, goes_on: bool) -> Option<bool> {
    let mut at = 0usize;
    // Every record moves at least one header forward.
    while at < data.remaining() {
        if data.peek(at)? != TLS_APPLICATION_DATA || data.peek(at + 1)? != TLS_MAJOR {
            return None;
        }
        let length = u16::from_be_bytes([data.peek(at + 3)?, data.peek(at + 4)?]);
        at += TLS_HEADER + usize::from(length);
    }
    if at == data.remaining() {
        Some(true)
    } else if goes_on {
        Some(false)
    } else {
        None
    }
}

/// Whether there is anything but filler behind the encrypted part.
fn has_clear_data(extent: EncryptedPart, data: Cursor<'_>) -> bool {
    match extent {
        EncryptedPart::Part { encrypted, .. } => {
            data.bytes().skip(encrypted).any(|byte| byte != FILLER)
        }
        _ => false,
    }
}

fn note_partial(report: &mut Report) {
    if let EncryptedPart::Part { clear, .. } = report.encrypted {
        report.note(FindingCode::PartlyEncrypted, Evidence::Count(clear));
    }
}

/// The key of mode 7 is derived from the message counter, and the code is the
/// only protection against changes.
fn note_missing_for_mode_7(report: &mut Report, extent: EncryptedPart) {
    // `judge_encrypted` found nothing encrypted, or no data at all.
    if extent == EncryptedPart::Nothing || report.protection == Protection::NoApplicationData {
        return;
    }
    let counter = report.authentication_layer.is_some_and(|layer| layer.counter.is_some());
    if !counter || report.authentication == Authentication::Absent {
        report.note(FindingCode::AuthenticationLayerIncomplete, Evidence::None);
    }
}

fn note_direction_and_address(report: &mut Report) {
    let Some(link) = report.link else {
        return;
    };
    let by_control = link.control.direction();
    if by_control != Direction::Unknown && report.direction() == Direction::Unknown {
        report.note(FindingCode::DirectionConflict, Evidence::Value(link.control.raw()));
    }
    if !link.sender.manufacturer().claims_unique_address() {
        report.note(FindingCode::AddressNotUnique, Evidence::None);
    }
    if !link.sender.is_regular() {
        report.note(FindingCode::AddressUnusual, Evidence::None);
    }
    if report.meter_address().is_some_and(|meter| meter != link.sender) {
        report.note(FindingCode::DataFromAnotherDevice, Evidence::None);
    }
}

fn note_status(report: &mut Report) {
    let Some(status) = report.meter_status() else {
        return;
    };
    let value = Evidence::Value(status.raw());
    for (set, code) in [
        (status.low_power(), FindingCode::MeterReportsLowPower),
        (status.permanent_error(), FindingCode::MeterReportsPermanentError),
        (status.temporary_error(), FindingCode::MeterReportsTemporaryError),
        (status.alarm(), FindingCode::MeterReportsAlarm),
        (status.application_error(), FindingCode::MeterReportsApplicationError),
        (status.manufacturer_bits() != 0, FindingCode::MeterReportsManufacturerStatus),
    ] {
        if set {
            report.note(code, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::testing::with_cursor;
    use std::format;

    #[test]
    fn fingerprint_known_answer() {
        // Published FNV-1a value for "a".
        let of = |bytes: &[u8]| with_cursor(bytes, Fingerprint::of).0;
        assert_eq!(of(b"a"), 0xAF63_DC4C_8601_EC8C);
        assert_ne!(of(b"ab"), of(b"ba"));
        let debug = format!("{:?}", with_cursor(b"a", Fingerprint::of));
        assert_eq!(debug, "Fingerprint(<redacted>)");
    }

    #[test]
    fn levels_are_ordered() {
        let order = [
            Protection::Clear,
            Protection::Partial,
            Protection::Obsolete,
            Protection::EncryptedOnly,
            Protection::EncryptedWithAuthentication,
        ];
        for pair in order.windows(2) {
            assert!(pair[0].level().unwrap().1 < pair[1].level().unwrap().0);
        }
        assert_eq!(Protection::Unknown(UnknownReason::CiField).level(), None);
        assert_eq!(Protection::ClearServiceData.level(), None);
    }

    #[test]
    fn new_report_is_not_a_good_one() {
        let report = analyze(&[], Framing::FormatA);
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::Malformed));
        assert!(report.findings.contains(FindingCode::FrameMalformed));
    }
}
