//! Policy checks over a decoded dataset.

use core::fmt;

use crate::secret::SecretStatus;
use crate::security_policy::SecurityPolicy;
use crate::{parse_dataset, parse_dataset_hex, Dataset, Element, Error};

/// Most findings that one dataset can yield. `Findings<MAX_FINDINGS>` never
/// drops one.
pub const MAX_FINDINGS: usize = 26;

/// PAN ID that addresses every network.
const BROADCAST_PAN_ID: u16 = 0xFFFF;

const DEFAULT_PAN_IDS: [u16; 2] = [
    // esp-idf v5.5.1, components/openthread/Kconfig, and the web form of
    // ot-br-posix 9e1af51, src/web/web-service/frontend/res/js/app.js:100.
    0x1234,
    // Zephyr v4.3.0, modules/openthread/Kconfig.thread:8 (43981).
    0xABCD,
];

const DEFAULT_EXTENDED_PAN_IDS: [[u8; 8]; 3] = [
    // OpenThread v2026.12.0, src/core/meshcop/network_identity.cpp:41-43, and
    // esp-idf v5.5.1, components/openthread/Kconfig:83.
    [0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x00, 0xCA, 0xFE],
    // ot-br-posix 9e1af51, app.js:99.
    [0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22],
    // ot-docs f0deaf4, external-commissioning/prepare.md:26.
    [0xDE, 0xAD, 0x11, 0x11, 0xDE, 0xAD, 0x22, 0x22],
];

const DEFAULT_NETWORK_NAMES: [&[u8]; 5] = [
    // OpenThread v2026.12.0, src/core/meshcop/network_identity.cpp:45.
    b"OpenThread",
    // esp-idf v5.5.1, components/openthread/Kconfig.
    b"OpenThread-ESP",
    // ot-br-posix 9e1af51, app.js:98.
    b"OpenThreadDemo",
    // ot-docs f0deaf4, external-commissioning/prepare.md:31.
    b"OpenThreadGuide",
    // Zephyr v4.3.0, modules/openthread/Kconfig.thread:16.
    b"ot_zephyr",
];

const DEFAULT_MESH_LOCAL_PREFIXES: [[u8; 8]; 2] = [
    // fdde:ad00:beef:0::/64: OpenThread v2026.12.0, src/core/thread/mle.cpp:46-48.
    [0xFD, 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x00, 0x00],
    // fd00:db8:a0:0::/64: esp-idf v5.5.1, components/openthread/Kconfig.
    [0xFD, 0x00, 0x0D, 0xB8, 0x00, 0xA0, 0x00, 0x00],
];

/// Default key rotation time (OpenThread v2026.12.0,
/// `src/core/thread/key_manager.hpp:81`).
const DEFAULT_ROTATION_HOURS: u16 = 672;
/// Shortest key rotation time; OpenThread raises smaller values to it (`:86`).
const MIN_ROTATION_HOURS: u16 = 2;

/// Shortest delay a leader accepts (`src/core/config/tmf.h:137-139`).
const MIN_DELAY_MS: u32 = 30_000;
/// Longest delay, 72 hours (`src/core/meshcop/meshcop_tlvs.hpp:595`).
const MAX_DELAY_MS: u32 = 72 * 60 * 60 * 1000;

/// Which of its two datasets a network returned. The bytes do not say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatasetKind {
    /// The dataset in use.
    Active,
    /// The dataset that replaces the active one when its delay timer expires.
    Pending,
}

/// Rules that depend on the case rather than on the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Which dataset is audited.
    pub kind: DatasetKind,
    /// Longest key rotation time in hours that is not reported.
    pub max_rotation_hours: u16,
}

impl Policy {
    /// Policy for an active dataset. Key rotation times up to 672 hours, the
    /// default of OpenThread, are accepted.
    #[must_use]
    pub const fn active() -> Self {
        Self {
            kind: DatasetKind::Active,
            max_rotation_hours: DEFAULT_ROTATION_HOURS,
        }
    }

    /// Like [`active`](Self::active), for a pending dataset.
    #[must_use]
    pub const fn pending() -> Self {
        Self {
            kind: DatasetKind::Pending,
            max_rotation_hours: DEFAULT_ROTATION_HOURS,
        }
    }

    /// Replaces the longest accepted key rotation time.
    #[must_use]
    pub const fn with_max_rotation_hours(mut self, hours: u16) -> Self {
        self.max_rotation_hours = hours;
        self
    }
}

/// How serious a finding is, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, often a default.
    Info,
    /// Unusual; check that it is intended.
    Low,
    /// OpenThread refuses, ignores or changes the value, or the setting weakens
    /// the network. Delay timers that OpenThread changes are only `Low`.
    Medium,
    /// A secret is publicly known, there is no network key, or the dataset
    /// cannot be read.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found.
///
/// No variant carries a value from the dataset. If the framing is damaged, an
/// offset can still depend on a byte of a secret; see the crate documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The network key is all zero.
    NetworkKeyZero,
    /// The network key is a published example. Anyone can join and read the
    /// network.
    NetworkKeyExample,
    /// The PSKc is all zero.
    PskcZero,
    /// The PSKc is a published example. Anyone can act as commissioner.
    PskcExample,
    /// An element of a complete dataset is absent.
    Missing(Element),
    /// The PAN ID is 0xFFFF, the broadcast PAN ID.
    PanIdBroadcast,
    /// The PAN ID is a default of ESP-IDF, the OpenThread border router or
    /// Zephyr.
    PanIdDefault,
    /// The extended PAN ID is all zeros or all ones.
    ExtendedPanIdInvalid,
    /// The extended PAN ID is a default or a documentation example.
    ExtendedPanIdDefault,
    /// The network name is empty, not UTF-8, or has a control character. See
    /// [`NetworkName::is_valid`](crate::NetworkName::is_valid) for names that
    /// OpenThread accepts nevertheless.
    NetworkNameInvalid,
    /// The network name is a default or a documentation example.
    NetworkNameDefault,
    /// The mesh-local prefix is not in fd00::/8.
    MeshLocalPrefixInvalid,
    /// The mesh-local prefix is a default, not a random one.
    MeshLocalPrefixDefault,
    /// The channel is on page 0 but not one of 11 to 26.
    ChannelOutOfRange,
    /// The channel is on a page that this crate does not evaluate.
    ChannelPageNotEvaluated,
    /// The channel mask does not contain the channel. If the mask has entries
    /// for other pages only, OpenThread built for 2.4 GHz refuses the dataset.
    ChannelNotInMask,
    /// The channel mask contains no usable channel, and no entry for another
    /// page.
    ChannelMaskEmpty,
    /// The former, experimental wake-up channel element is present.
    WakeUpChannelPresent,
    /// The active timestamp has all bits set, which means "no timestamp".
    ActiveTimestampInvalid,
    /// The pending timestamp has all bits set, which means "no timestamp".
    PendingTimestampInvalid,
    /// The delay timer is below 30 seconds. In a dataset read from a running
    /// network it may simply have nearly expired.
    DelayTimerShort,
    /// The delay timer exceeds 72 hours.
    DelayTimerLong,
    /// An active dataset has a pending timestamp or a delay timer.
    PendingElementsInActive,
    /// A commissioner may read the network key.
    ObtainNetworkKeyEnabled,
    /// Native commissioning with the PSKc is allowed.
    NativeCommissioningEnabled,
    /// External commissioners may authenticate.
    ExternalCommissioningEnabled,
    /// Thread 1.0 and 1.1 routers are allowed.
    LegacyRoutersEnabled,
    /// Commercial commissioning is enabled. The bit is inverted, so software
    /// that writes 0 for "off" enables it by mistake. Unless
    /// [`NonCcmRoutersEnabled`](Self::NonCcmRoutersEnabled) is found as well,
    /// devices without CCM support may then not become routers.
    CommercialCommissioningEnabled,
    /// Autonomous enrollment is enabled. The bit is inverted.
    AutonomousEnrollmentEnabled,
    /// Network key provisioning is enabled. The bit is inverted.
    NetworkKeyProvisioningEnabled,
    /// Routers without CCM support are allowed. The bit is inverted. It has no
    /// effect while commercial commissioning is disabled.
    NonCcmRoutersEnabled,
    /// A version threshold is set but not applied, because Thread 1.0 and 1.1
    /// routers are allowed.
    VersionThresholdUnused,
    /// A reserved policy bit is 0.
    PolicyReservedBits,
    /// The security policy has more flags than this crate knows.
    PolicyExtraFlags,
    /// The key rotation time is below 2 hours.
    KeyRotationTooShort,
    /// The key rotation time exceeds [`Policy::max_rotation_hours`].
    KeyRotationTooLong,
    /// A TLV uses the extended length form, which OpenThread refuses here.
    ExtendedLengthUsed {
        /// Offset of the first such TLV.
        offset: usize,
    },
    /// The dataset has TLVs of a type that is not a dataset element.
    UnknownTlv {
        /// Offset of the first such TLV.
        offset: usize,
    },
    /// The dataset could not be decoded.
    Undecodable(Error),
}

impl FindingKind {
    /// Returns the stable identifier of this kind. For
    /// [`Undecodable`](Self::Undecodable) it is [`Error::code`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NetworkKeyZero => "TDA-KEY-ZERO",
            Self::NetworkKeyExample => "TDA-KEY-EXAMPLE",
            Self::PskcZero => "TDA-PSKC-ZERO",
            Self::PskcExample => "TDA-PSKC-EXAMPLE",
            Self::Missing(element) => missing_code(*element),
            Self::PanIdBroadcast => "TDA-PAN-BROADCAST",
            Self::PanIdDefault => "TDA-PAN-DEFAULT",
            Self::ExtendedPanIdInvalid => "TDA-XPAN-INVALID",
            Self::ExtendedPanIdDefault => "TDA-XPAN-DEFAULT",
            Self::NetworkNameInvalid => "TDA-NAME-INVALID",
            Self::NetworkNameDefault => "TDA-NAME-DEFAULT",
            Self::MeshLocalPrefixInvalid => "TDA-PREFIX-INVALID",
            Self::MeshLocalPrefixDefault => "TDA-PREFIX-DEFAULT",
            Self::ChannelOutOfRange => "TDA-CHANNEL-RANGE",
            Self::ChannelPageNotEvaluated => "TDA-CHANNEL-PAGE",
            Self::ChannelNotInMask => "TDA-CHANNEL-NOT-IN-MASK",
            Self::ChannelMaskEmpty => "TDA-MASK-EMPTY",
            Self::WakeUpChannelPresent => "TDA-WAKE-UP-CHANNEL",
            Self::ActiveTimestampInvalid => "TDA-ACTIVE-TS-INVALID",
            Self::PendingTimestampInvalid => "TDA-PENDING-TS-INVALID",
            Self::DelayTimerShort => "TDA-DELAY-SHORT",
            Self::DelayTimerLong => "TDA-DELAY-LONG",
            Self::PendingElementsInActive => "TDA-ACTIVE-HAS-PENDING",
            Self::ObtainNetworkKeyEnabled => "TDA-SP-OBTAIN-KEY",
            Self::NativeCommissioningEnabled => "TDA-SP-NATIVE",
            Self::ExternalCommissioningEnabled => "TDA-SP-EXTERNAL",
            Self::LegacyRoutersEnabled => "TDA-SP-LEGACY-ROUTERS",
            Self::CommercialCommissioningEnabled => "TDA-SP-COMMERCIAL",
            Self::AutonomousEnrollmentEnabled => "TDA-SP-ENROLLMENT",
            Self::NetworkKeyProvisioningEnabled => "TDA-SP-PROVISIONING",
            Self::NonCcmRoutersEnabled => "TDA-SP-NON-CCM-ROUTERS",
            Self::VersionThresholdUnused => "TDA-SP-THRESHOLD-UNUSED",
            Self::PolicyReservedBits => "TDA-SP-RESERVED",
            Self::PolicyExtraFlags => "TDA-SP-EXTRA-FLAGS",
            Self::KeyRotationTooShort => "TDA-SP-ROTATION-SHORT",
            Self::KeyRotationTooLong => "TDA-SP-ROTATION-LONG",
            Self::ExtendedLengthUsed { .. } => "TDA-EXTENDED-LENGTH",
            Self::UnknownTlv { .. } => "TDA-UNKNOWN-TLV",
            Self::Undecodable(error) => error.code(),
        }
    }
}

const fn missing_code(element: Element) -> &'static str {
    match element {
        Element::ActiveTimestamp => "TDA-MISSING-ACTIVE-TS",
        Element::PendingTimestamp => "TDA-MISSING-PENDING-TS",
        Element::DelayTimer => "TDA-MISSING-DELAY",
        Element::Channel => "TDA-MISSING-CHANNEL",
        Element::ChannelMask => "TDA-MISSING-MASK",
        Element::PanId => "TDA-MISSING-PAN",
        Element::ExtendedPanId => "TDA-MISSING-XPAN",
        Element::NetworkName => "TDA-MISSING-NAME",
        Element::MeshLocalPrefix => "TDA-MISSING-PREFIX",
        Element::NetworkKey => "TDA-MISSING-KEY",
        Element::Pskc => "TDA-MISSING-PSKC",
        Element::SecurityPolicy => "TDA-MISSING-POLICY",
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NetworkKeyZero => "network key is all zero",
            Self::NetworkKeyExample => "network key is a published example",
            Self::PskcZero => "PSKc is all zero",
            Self::PskcExample => "PSKc is a published example",
            Self::Missing(element) => return write!(f, "{element} is missing"),
            Self::PanIdBroadcast => "PAN ID is the broadcast PAN ID",
            Self::PanIdDefault => "PAN ID is a software default",
            Self::ExtendedPanIdInvalid => "extended PAN ID is all zeros or all ones",
            Self::ExtendedPanIdDefault => "extended PAN ID is a default or published example",
            Self::NetworkNameInvalid => {
                "network name is empty, not UTF-8, or has a control character"
            }
            Self::NetworkNameDefault => "network name is a default or published example",
            Self::MeshLocalPrefixInvalid => "mesh-local prefix is not in fd00::/8",
            Self::MeshLocalPrefixDefault => "mesh-local prefix is a software default",
            Self::ChannelOutOfRange => "channel is not one of 11 to 26",
            Self::ChannelPageNotEvaluated => "channel page is not 0 and was not evaluated",
            Self::ChannelNotInMask => "channel is not in the channel mask",
            Self::ChannelMaskEmpty => "channel mask has none of the channels 11 to 26",
            Self::WakeUpChannelPresent => "former wake-up channel element is present",
            Self::ActiveTimestampInvalid => "active timestamp means \"no timestamp\"",
            Self::PendingTimestampInvalid => "pending timestamp means \"no timestamp\"",
            Self::DelayTimerShort => "delay timer is below 30 seconds",
            Self::DelayTimerLong => "delay timer exceeds 72 hours",
            Self::PendingElementsInActive => {
                "active dataset has a pending timestamp or a delay timer"
            }
            Self::ObtainNetworkKeyEnabled => "commissioners may read the network key",
            Self::NativeCommissioningEnabled => "native commissioning is allowed",
            Self::ExternalCommissioningEnabled => "external commissioning is allowed",
            Self::LegacyRoutersEnabled => "Thread 1.0 and 1.1 routers are allowed",
            Self::CommercialCommissioningEnabled => {
                "commercial commissioning is enabled (inverted bit)"
            }
            Self::AutonomousEnrollmentEnabled => "autonomous enrollment is enabled (inverted bit)",
            Self::NetworkKeyProvisioningEnabled => {
                "network key provisioning is enabled (inverted bit)"
            }
            Self::NonCcmRoutersEnabled => "routers without CCM are allowed (inverted bit)",
            Self::VersionThresholdUnused => {
                "version threshold has no effect while old routers are allowed"
            }
            Self::PolicyReservedBits => "a reserved security policy bit is 0",
            Self::PolicyExtraFlags => "security policy has unknown additional flags",
            Self::KeyRotationTooShort => "key rotation time is below 2 hours",
            Self::KeyRotationTooLong => "key rotation time exceeds the policy limit",
            Self::ExtendedLengthUsed { offset } => {
                return write!(f, "TLV at offset {offset} uses the extended length form")
            }
            Self::UnknownTlv { offset } => {
                return write!(f, "TLV at offset {offset} is not a dataset element")
            }
            Self::Undecodable(error) => return fmt::Display::fmt(error, f),
        };
        f.write_str(message)
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.kind.code(), self.kind)
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). With
/// `N = `[`MAX_FINDINGS`] nothing is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    fn push(&mut self, severity: Severity, kind: FindingKind) {
        self.highest = self.highest.max(Some(severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(Finding { severity, kind });
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    fn push_if(&mut self, condition: bool, severity: Severity, kind: FindingKind) {
        if condition {
            self.push(severity, kind);
        }
    }

    /// Iterates over the stored findings in the order of detection.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the audit found nothing at all, dropped findings included.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit into `N`.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Highest severity found, dropped findings included. `None` means that
    /// nothing was found.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }

    /// Whether a finding of this kind is stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }
}

/// Audits a decoded dataset.
#[must_use]
pub fn audit_dataset<const N: usize>(dataset: &Dataset, policy: &Policy) -> Findings<N> {
    let mut findings = Findings::new();
    check_secrets(dataset, &mut findings);
    check_identity(dataset, &mut findings);
    check_channels(dataset, &mut findings);
    check_timing(dataset, policy.kind, &mut findings);
    match dataset.security_policy() {
        Some(security) => check_security_policy(&security, policy, &mut findings),
        None => findings.push(Severity::Low, FindingKind::Missing(Element::SecurityPolicy)),
    }
    check_structure(dataset, &mut findings);
    findings
}

/// Decodes and audits a dataset supplied as bytes. A decoding error becomes the
/// only finding, [`FindingKind::Undecodable`].
#[must_use]
pub fn audit_dataset_bytes<const N: usize>(bytes: &[u8], policy: &Policy) -> Findings<N> {
    audit_result(parse_dataset(bytes), policy)
}

/// Decodes and audits a dataset supplied as hexadecimal text; see
/// [`parse_dataset_hex`]. A decoding error becomes the only finding,
/// [`FindingKind::Undecodable`].
#[must_use]
pub fn audit_dataset_hex<const N: usize>(text: &str, policy: &Policy) -> Findings<N> {
    audit_result(parse_dataset_hex(text), policy)
}

fn audit_result<const N: usize>(result: Result<Dataset, Error>, policy: &Policy) -> Findings<N> {
    match result {
        Ok(dataset) => audit_dataset(&dataset, policy),
        Err(error) => {
            let mut findings = Findings::new();
            findings.push(Severity::High, FindingKind::Undecodable(error));
            findings
        }
    }
}

fn check_secrets<const N: usize>(dataset: &Dataset, findings: &mut Findings<N>) {
    match dataset.network_key() {
        SecretStatus::Missing => {
            findings.push(Severity::High, FindingKind::Missing(Element::NetworkKey));
        }
        SecretStatus::AllZero => findings.push(Severity::High, FindingKind::NetworkKeyZero),
        SecretStatus::DocumentedExample => {
            findings.push(Severity::High, FindingKind::NetworkKeyExample);
        }
        SecretStatus::Set => {}
    }
    match dataset.pskc() {
        SecretStatus::Missing => {
            findings.push(Severity::Medium, FindingKind::Missing(Element::Pskc));
        }
        SecretStatus::AllZero => findings.push(Severity::High, FindingKind::PskcZero),
        SecretStatus::DocumentedExample => {
            findings.push(Severity::High, FindingKind::PskcExample);
        }
        SecretStatus::Set => {}
    }
}

fn check_identity<const N: usize>(dataset: &Dataset, findings: &mut Findings<N>) {
    match dataset.pan_id() {
        None => findings.push(Severity::Low, FindingKind::Missing(Element::PanId)),
        Some(BROADCAST_PAN_ID) => findings.push(Severity::Medium, FindingKind::PanIdBroadcast),
        Some(id) => findings.push_if(
            DEFAULT_PAN_IDS.contains(&id),
            Severity::Low,
            FindingKind::PanIdDefault,
        ),
    }

    match dataset.extended_pan_id() {
        None => findings.push(Severity::Low, FindingKind::Missing(Element::ExtendedPanId)),
        Some(id) if id == [0x00; 8] || id == [0xFF; 8] => {
            findings.push(Severity::Medium, FindingKind::ExtendedPanIdInvalid);
        }
        Some(id) => findings.push_if(
            DEFAULT_EXTENDED_PAN_IDS.contains(&id),
            Severity::Low,
            FindingKind::ExtendedPanIdDefault,
        ),
    }

    match dataset.network_name() {
        None => findings.push(Severity::Low, FindingKind::Missing(Element::NetworkName)),
        Some(name) if !name.is_valid() => {
            findings.push(Severity::Medium, FindingKind::NetworkNameInvalid);
        }
        Some(name) => findings.push_if(
            DEFAULT_NETWORK_NAMES.contains(&name.as_bytes()),
            Severity::Low,
            FindingKind::NetworkNameDefault,
        ),
    }

    match dataset.mesh_local_prefix() {
        None => findings.push(Severity::Low, FindingKind::Missing(Element::MeshLocalPrefix)),
        Some(prefix) if prefix[0] != 0xFD => {
            findings.push(Severity::Medium, FindingKind::MeshLocalPrefixInvalid);
        }
        Some(prefix) => findings.push_if(
            DEFAULT_MESH_LOCAL_PREFIXES.contains(&prefix),
            Severity::Low,
            FindingKind::MeshLocalPrefixDefault,
        ),
    }
}

fn check_channels<const N: usize>(dataset: &Dataset, findings: &mut Findings<N>) {
    let mask = dataset.channel_mask();
    let mask_is_empty =
        mask.is_some_and(|mask| mask.channels_2_4_ghz() == 0 && !mask.has_other_pages());

    match dataset.channel() {
        None => findings.push(Severity::Low, FindingKind::Missing(Element::Channel)),
        Some(channel) if !channel.is_page_2_4_ghz() => {
            findings.push(Severity::Low, FindingKind::ChannelPageNotEvaluated);
        }
        Some(channel) if !channel.is_valid_2_4_ghz() => {
            findings.push(Severity::Medium, FindingKind::ChannelOutOfRange);
        }
        Some(channel) => findings.push_if(
            !mask_is_empty && mask.is_some_and(|mask| !mask.contains_2_4_ghz(channel)),
            Severity::Low,
            FindingKind::ChannelNotInMask,
        ),
    }

    findings.push_if(
        mask.is_none(),
        Severity::Low,
        FindingKind::Missing(Element::ChannelMask),
    );
    findings.push_if(mask_is_empty, Severity::Medium, FindingKind::ChannelMaskEmpty);
    findings.push_if(
        dataset.wake_up_channel().is_some(),
        Severity::Info,
        FindingKind::WakeUpChannelPresent,
    );
}

fn check_timing<const N: usize>(dataset: &Dataset, kind: DatasetKind, findings: &mut Findings<N>) {
    // OpenThread drops a pending dataset without an active timestamp when the
    // delay timer expires (v2026.12.0, src/core/meshcop/dataset_manager.cpp:933).
    let missing_active_severity = match kind {
        DatasetKind::Active => Severity::Low,
        DatasetKind::Pending => Severity::Medium,
    };
    match dataset.active_timestamp() {
        None => findings.push(
            missing_active_severity,
            FindingKind::Missing(Element::ActiveTimestamp),
        ),
        Some(timestamp) => findings.push_if(
            timestamp.is_invalid(),
            Severity::Medium,
            FindingKind::ActiveTimestampInvalid,
        ),
    }

    match kind {
        DatasetKind::Active => findings.push_if(
            dataset.pending_timestamp().is_some() || dataset.delay_timer_ms().is_some(),
            Severity::Low,
            FindingKind::PendingElementsInActive,
        ),
        DatasetKind::Pending => {
            match dataset.pending_timestamp() {
                None => findings.push(
                    Severity::Medium,
                    FindingKind::Missing(Element::PendingTimestamp),
                ),
                Some(timestamp) => findings.push_if(
                    timestamp.is_invalid(),
                    Severity::Medium,
                    FindingKind::PendingTimestampInvalid,
                ),
            }
            match dataset.delay_timer_ms() {
                None => {
                    findings.push(Severity::Medium, FindingKind::Missing(Element::DelayTimer));
                }
                Some(delay) if delay < MIN_DELAY_MS => {
                    findings.push(Severity::Low, FindingKind::DelayTimerShort);
                }
                Some(delay) => findings.push_if(
                    delay > MAX_DELAY_MS,
                    Severity::Low,
                    FindingKind::DelayTimerLong,
                ),
            }
        }
    }
}

fn check_security_policy<const N: usize>(
    security: &SecurityPolicy,
    policy: &Policy,
    findings: &mut Findings<N>,
) {
    // Without commercial commissioning the bit is never looked at (OpenThread
    // v2026.12.0, src/core/thread/mle_ftd.cpp:90-97).
    let non_ccm_severity = if security.commercial_commissioning_enabled() {
        Severity::Medium
    } else {
        Severity::Info
    };
    let threshold_unused = security.legacy_routers_enabled() && security.version_threshold() != 0;
    let rotation_hours = security.rotation_hours();
    let too_short = rotation_hours < MIN_ROTATION_HOURS;

    for (condition, severity, kind) in [
        (
            security.obtain_network_key_enabled(),
            Severity::Low,
            FindingKind::ObtainNetworkKeyEnabled,
        ),
        (
            security.native_commissioning_enabled(),
            Severity::Info,
            FindingKind::NativeCommissioningEnabled,
        ),
        (
            security.external_commissioning_enabled(),
            Severity::Info,
            FindingKind::ExternalCommissioningEnabled,
        ),
        (
            security.legacy_routers_enabled(),
            Severity::Info,
            FindingKind::LegacyRoutersEnabled,
        ),
        (
            security.commercial_commissioning_enabled(),
            Severity::Low,
            FindingKind::CommercialCommissioningEnabled,
        ),
        (
            security.autonomous_enrollment_enabled(),
            Severity::Low,
            FindingKind::AutonomousEnrollmentEnabled,
        ),
        (
            security.network_key_provisioning_enabled(),
            Severity::Low,
            FindingKind::NetworkKeyProvisioningEnabled,
        ),
        (
            security.non_ccm_routers_enabled(),
            non_ccm_severity,
            FindingKind::NonCcmRoutersEnabled,
        ),
        (
            threshold_unused,
            Severity::Info,
            FindingKind::VersionThresholdUnused,
        ),
        (
            security.has_cleared_reserved_bits(),
            Severity::Low,
            FindingKind::PolicyReservedBits,
        ),
        (
            security.has_extra_flags(),
            Severity::Info,
            FindingKind::PolicyExtraFlags,
        ),
        (
            too_short,
            Severity::Medium,
            FindingKind::KeyRotationTooShort,
        ),
        (
            !too_short && rotation_hours > policy.max_rotation_hours,
            Severity::Low,
            FindingKind::KeyRotationTooLong,
        ),
    ] {
        findings.push_if(condition, severity, kind);
    }
}

fn check_structure<const N: usize>(dataset: &Dataset, findings: &mut Findings<N>) {
    if let Some(offset) = dataset.extended_length_offset() {
        findings.push(Severity::Medium, FindingKind::ExtendedLengthUsed { offset });
    }
    let first_unknown = dataset.unknown_tlvs().next().map(|tlv| tlv.offset);
    if let Some(offset) = first_unknown {
        findings.push(Severity::Info, FindingKind::UnknownTlv { offset });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn capacity_limits() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        assert_eq!(none.highest_severity(), None);
        none.push(Severity::Low, FindingKind::PanIdDefault);
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::Low));

        let mut one = Findings::<1>::new();
        one.push(Severity::Medium, FindingKind::PanIdBroadcast);
        one.push(Severity::High, FindingKind::NetworkKeyZero);
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::PanIdBroadcast));
        assert!(!one.contains(FindingKind::NetworkKeyZero));
        assert_eq!(one.highest_severity(), Some(Severity::High));
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(None < Some(Severity::Info));
    }

    #[test]
    fn display_format() {
        let finding = Finding {
            severity: Severity::High,
            kind: FindingKind::Missing(Element::NetworkKey),
        };
        assert_eq!(
            format!("{finding}"),
            "[high] TDA-MISSING-KEY: network key is missing"
        );
    }

    #[test]
    fn longest_delay_is_72_hours() {
        assert_eq!(MAX_DELAY_MS, 259_200_000);
    }
}
