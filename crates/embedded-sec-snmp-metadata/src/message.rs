//! SNMP message framing: v1 (RFC 1157 §4), v2c (RFC 1901 §3) and v3
//! (RFC 3412 §6 with RFC 3414 §2.4 USM parameters), paraphrased.

use core::fmt;

use crate::ber::{tag, Reader};
use crate::community::matches_any;
use crate::{Error, Pdu};

/// SNMP message version (`msgVersion` / `version` INTEGER).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Version {
    /// 0: SNMPv1 (RFC 1157).
    V1,
    /// 1: community-based SNMPv2c (RFC 1901).
    V2c,
    /// 3: SNMPv3 (RFC 3412).
    V3,
    /// Any other value (e.g. 2, the historic SNMPv2u/v2*); not interpreted.
    Unknown(i64),
}

impl Version {
    /// Maps the decoded INTEGER.
    #[must_use]
    pub const fn from_i64(value: i64) -> Self {
        match value {
            0 => Self::V1,
            1 => Self::V2c,
            3 => Self::V3,
            other => Self::Unknown(other),
        }
    }

    /// Whether the version authenticates with a cleartext community string.
    #[must_use]
    pub const fn is_community_based(self) -> bool {
        matches!(self, Self::V1 | Self::V2c)
    }
}

/// Parser resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Maximum accepted message length in octets.
    pub max_message_len: usize,
    /// Maximum variable bindings per PDU.
    pub max_varbinds: usize,
    /// Maximum arcs per OBJECT IDENTIFIER (RFC 2578 §3.5 allows 128).
    pub max_oid_arcs: usize,
}

impl Limits {
    /// Defaults: 65 507-octet messages (largest UDP/IPv4 payload), 128
    /// variable bindings, 128 OID arcs.
    pub const DEFAULT: Self = Self {
        max_message_len: 65_507,
        max_varbinds: 128,
        max_oid_arcs: 128,
    };

    /// Same as [`Limits::DEFAULT`].
    #[must_use]
    pub const fn new() -> Self {
        Self::DEFAULT
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Options for [`Message::parse`].
///
/// `known_default_communities` is a caller-supplied list of community strings
/// considered "known defaults" (for example `public` and `private`). Each is
/// compared with the message's community in constant time at parse time; only
/// the boolean result is kept. `Debug` prints only the number of entries.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct ParseOptions<'k> {
    /// Resource limits.
    pub limits: Limits,
    /// Community strings to flag as known defaults.
    pub known_default_communities: &'k [&'k [u8]],
}

impl ParseOptions<'static> {
    /// Options with `limits` and an empty known-default list.
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            known_default_communities: &[],
        }
    }
}

impl<'k> ParseOptions<'k> {
    /// Replaces the known-default community list.
    #[must_use]
    pub const fn with_known_default_communities<'b>(
        self,
        list: &'b [&'b [u8]],
    ) -> ParseOptions<'b> {
        ParseOptions {
            limits: self.limits,
            known_default_communities: list,
        }
    }
}

impl Default for ParseOptions<'static> {
    fn default() -> Self {
        Self::new(Limits::DEFAULT)
    }
}

impl fmt::Debug for ParseOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParseOptions")
            .field("limits", &self.limits)
            .field(
                "known_default_communities",
                &self.known_default_communities.len(),
            )
            .finish()
    }
}

/// Community metadata. The community bytes themselves are never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommunityInfo {
    len: usize,
    matches_known_default: bool,
}

impl CommunityInfo {
    /// Community length in octets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the community is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the community equals an entry of
    /// [`ParseOptions::known_default_communities`].
    #[must_use]
    pub const fn matches_known_default(&self) -> bool {
        self.matches_known_default
    }
}

/// SNMPv3 `msgFlags` (RFC 3412 §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MsgFlags(u8);

impl MsgFlags {
    /// Wraps the raw octet.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw octet.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// authFlag (bit 0x01).
    #[must_use]
    pub const fn authentication(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// privFlag (bit 0x02).
    #[must_use]
    pub const fn privacy(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// reportableFlag (bit 0x04).
    #[must_use]
    pub const fn reportable(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// Security level implied by the auth and priv bits.
    #[must_use]
    pub const fn security_level(self) -> SecurityLevel {
        match (self.authentication(), self.privacy()) {
            (false, false) => SecurityLevel::NoAuthNoPriv,
            (true, false) => SecurityLevel::AuthNoPriv,
            (true, true) => SecurityLevel::AuthPriv,
            (false, true) => SecurityLevel::PrivWithoutAuth,
        }
    }
}

/// SNMPv3 security level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityLevel {
    /// No authentication, no privacy.
    NoAuthNoPriv,
    /// Authentication without privacy.
    AuthNoPriv,
    /// Authentication and privacy.
    AuthPriv,
    /// privFlag without authFlag: an invalid combination (RFC 3412 §7.2).
    PrivWithoutAuth,
}

/// `msgSecurityModel` (RFC 3411 §5 `SnmpSecurityModel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityModel {
    /// 0: reserved for "any".
    Any,
    /// 1: SNMPv1.
    SnmpV1,
    /// 2: SNMPv2c.
    SnmpV2c,
    /// 3: User-based Security Model (RFC 3414).
    Usm,
    /// 4: Transport Security Model (RFC 5591).
    Tsm,
    /// Any other value.
    Unknown(i64),
}

impl SecurityModel {
    /// Maps the decoded INTEGER.
    #[must_use]
    pub const fn from_i64(value: i64) -> Self {
        match value {
            0 => Self::Any,
            1 => Self::SnmpV1,
            2 => Self::SnmpV2c,
            3 => Self::Usm,
            4 => Self::Tsm,
            other => Self::Unknown(other),
        }
    }
}

/// Interpretation of an `SnmpEngineID` (RFC 3411 §5 textual convention).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EngineIdFormat {
    /// Zero length (used during USM discovery, RFC 3414 §4).
    Empty,
    /// First bit 0: the older 12-octet format (enterprise + 8 octets).
    Legacy,
    /// Format octet 1: IPv4 address follows.
    Ipv4,
    /// Format octet 2: IPv6 address follows.
    Ipv6,
    /// Format octet 3: MAC address follows.
    Mac,
    /// Format octet 4: administratively assigned text follows.
    Text,
    /// Format octet 5: administratively assigned octets follow.
    Octets,
    /// Format octet 0 or 6..=127: reserved.
    Reserved(u8),
    /// Format octet 128..=255: enterprise specific.
    EnterpriseSpecific(u8),
    /// Length outside 5..=32, or a legacy ID that is not 12 octets.
    Malformed,
}

/// An SNMP engine ID (an identifier).
///
/// Engine IDs often embed a MAC or IP address, so they are treated as personal
/// data: `Debug` prints only the length and format. [`EngineId::as_bytes`]
/// exposes the raw value for callers that explicitly need it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EngineId<'a> {
    bytes: &'a [u8],
}

impl<'a> EngineId<'a> {
    /// Wraps raw engine ID octets.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Length in octets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the engine ID is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Raw octets. Identifier: handle as personal data.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// IANA private enterprise number from the first four octets (high bit
    /// masked), when at least four octets are present.
    #[must_use]
    pub fn enterprise(&self) -> Option<u32> {
        self.bytes
            .first_chunk::<4>()
            .map(|chunk| u32::from_be_bytes(*chunk) & 0x7FFF_FFFF)
    }

    /// Format per RFC 3411 §5.
    #[must_use]
    pub fn format(&self) -> EngineIdFormat {
        let Some(&first) = self.bytes.first() else {
            return EngineIdFormat::Empty;
        };
        let len = self.bytes.len();
        if !(5..=32).contains(&len) {
            return EngineIdFormat::Malformed;
        }
        if first & 0x80 == 0 {
            return if len == 12 {
                EngineIdFormat::Legacy
            } else {
                EngineIdFormat::Malformed
            };
        }
        match self.bytes.get(4) {
            Some(1) => EngineIdFormat::Ipv4,
            Some(2) => EngineIdFormat::Ipv6,
            Some(3) => EngineIdFormat::Mac,
            Some(4) => EngineIdFormat::Text,
            Some(5) => EngineIdFormat::Octets,
            Some(&other) if other < 128 => EngineIdFormat::Reserved(other),
            Some(&other) => EngineIdFormat::EnterpriseSpecific(other),
            None => EngineIdFormat::Malformed,
        }
    }
}

impl fmt::Debug for EngineId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineId")
            .field("len", &self.bytes.len())
            .field("format", &self.format())
            .finish_non_exhaustive()
    }
}

/// USM security parameters metadata (RFC 3414 §2.4). The user name,
/// authentication and privacy parameters are reported by length only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UsmInfo<'a> {
    engine_id: EngineId<'a>,
    engine_boots: i64,
    engine_time: i64,
    user_name_len: usize,
    auth_params_len: usize,
    priv_params_len: usize,
}

impl<'a> UsmInfo<'a> {
    fn parse(mut outer: Reader<'a>) -> Result<Self, Error> {
        let mut usm = outer.enter(tag::SEQUENCE)?;
        outer.finish()?;
        let engine_id = EngineId::new(usm.read_octets()?);
        let engine_boots = usm.read_i64()?;
        let engine_time = usm.read_i64()?;
        let user_name_len = usm.read_octets()?.len();
        let auth_params_len = usm.read_octets()?.len();
        let priv_params_len = usm.read_octets()?.len();
        usm.finish()?;
        Ok(Self {
            engine_id,
            engine_boots,
            engine_time,
            user_name_len,
            auth_params_len,
            priv_params_len,
        })
    }

    /// `msgAuthoritativeEngineID`.
    #[must_use]
    pub const fn engine_id(&self) -> EngineId<'a> {
        self.engine_id
    }

    /// `msgAuthoritativeEngineBoots` (raw INTEGER).
    #[must_use]
    pub const fn engine_boots(&self) -> i64 {
        self.engine_boots
    }

    /// `msgAuthoritativeEngineTime` (raw INTEGER).
    #[must_use]
    pub const fn engine_time(&self) -> i64 {
        self.engine_time
    }

    /// `msgUserName` length (the name itself is not retained).
    #[must_use]
    pub const fn user_name_len(&self) -> usize {
        self.user_name_len
    }

    /// `msgAuthenticationParameters` length.
    #[must_use]
    pub const fn auth_params_len(&self) -> usize {
        self.auth_params_len
    }

    /// `msgPrivacyParameters` length.
    #[must_use]
    pub const fn priv_params_len(&self) -> usize {
        self.priv_params_len
    }

    /// Whether this looks like USM discovery (empty engine ID, RFC 3414 §4).
    #[must_use]
    pub const fn is_discovery(&self) -> bool {
        self.engine_id.is_empty()
    }
}

/// `msgData` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ScopedPduInfo<'a> {
    /// Plaintext ScopedPDU; the PDU is available via [`Message::pdu`].
    Plaintext {
        /// `contextEngineID`.
        context_engine_id: EngineId<'a>,
        /// `contextName` length.
        context_name_len: usize,
    },
    /// `encryptedPDU` OCTET STRING; not decrypted.
    Encrypted {
        /// Ciphertext length in octets.
        len: usize,
    },
}

/// SNMPv3 header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct V3Info<'a> {
    msg_id: i64,
    max_size: i64,
    flags: MsgFlags,
    security_model: SecurityModel,
    security_parameters_len: usize,
    usm: Option<UsmInfo<'a>>,
    scoped_pdu: ScopedPduInfo<'a>,
}

impl<'a> V3Info<'a> {
    /// `msgID` (raw INTEGER).
    #[must_use]
    pub const fn msg_id(&self) -> i64 {
        self.msg_id
    }

    /// `msgMaxSize` (raw INTEGER).
    #[must_use]
    pub const fn max_size(&self) -> i64 {
        self.max_size
    }

    /// `msgFlags`.
    #[must_use]
    pub const fn flags(&self) -> MsgFlags {
        self.flags
    }

    /// `msgSecurityModel`.
    #[must_use]
    pub const fn security_model(&self) -> SecurityModel {
        self.security_model
    }

    /// Length of `msgSecurityParameters`.
    #[must_use]
    pub const fn security_parameters_len(&self) -> usize {
        self.security_parameters_len
    }

    /// USM parameters when the security model is USM (3).
    #[must_use]
    pub const fn usm(&self) -> Option<UsmInfo<'a>> {
        self.usm
    }

    /// `msgData` metadata.
    #[must_use]
    pub const fn scoped_pdu(&self) -> ScopedPduInfo<'a> {
        self.scoped_pdu
    }
}

/// A parsed SNMP message (metadata view).
///
/// The `Debug` output contains no community bytes, user names or engine ID
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    version: Version,
    community: Option<CommunityInfo>,
    v3: Option<V3Info<'a>>,
    pdu: Option<Pdu<'a>>,
}

impl<'a> Message<'a> {
    /// Parses one BER-encoded SNMP message.
    ///
    /// For an unknown version only the version is decoded; the rest of the
    /// message is not interpreted (and not validated).
    ///
    /// # Errors
    ///
    /// Any [`Error`] describing the first malformation found.
    pub fn parse(bytes: &'a [u8], options: &ParseOptions<'_>) -> Result<Self, Error> {
        let limits = &options.limits;
        if bytes.len() > limits.max_message_len {
            return Err(Error::MessageTooLarge);
        }
        let mut top = Reader::new(bytes);
        let mut msg = top.enter(tag::SEQUENCE)?;
        top.finish()?;
        let version = Version::from_i64(msg.read_i64()?);
        match version {
            Version::V1 | Version::V2c => {
                let community_bytes = msg.read_octets()?;
                let community = CommunityInfo {
                    len: community_bytes.len(),
                    matches_known_default: matches_any(
                        community_bytes,
                        options.known_default_communities,
                    ),
                };
                let pdu_tlv = msg.read()?;
                let pdu = Pdu::parse(pdu_tlv, &msg, limits)?;
                msg.finish()?;
                Ok(Self {
                    version,
                    community: Some(community),
                    v3: None,
                    pdu: Some(pdu),
                })
            }
            Version::V3 => {
                let (v3, pdu) = parse_v3(&mut msg, limits)?;
                msg.finish()?;
                Ok(Self {
                    version,
                    community: None,
                    v3: Some(v3),
                    pdu,
                })
            }
            Version::Unknown(_) => Ok(Self {
                version,
                community: None,
                v3: None,
                pdu: None,
            }),
        }
    }

    /// Message version.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// Community metadata (v1/v2c only).
    #[must_use]
    pub const fn community(&self) -> Option<CommunityInfo> {
        self.community
    }

    /// SNMPv3 header metadata (v3 only).
    #[must_use]
    pub const fn v3(&self) -> Option<&V3Info<'a>> {
        self.v3.as_ref()
    }

    /// The PDU, unless the version is unknown or the v3 PDU is encrypted.
    #[must_use]
    pub const fn pdu(&self) -> Option<&Pdu<'a>> {
        self.pdu.as_ref()
    }
}

fn parse_v3<'a>(
    msg: &mut Reader<'a>,
    limits: &Limits,
) -> Result<(V3Info<'a>, Option<Pdu<'a>>), Error> {
    let mut global = msg.enter(tag::SEQUENCE)?;
    let msg_id = global.read_i64()?;
    let max_size = global.read_i64()?;
    let flags = match global.read_octets()? {
        [bits] => MsgFlags(*bits),
        _ => return Err(Error::InvalidMsgFlags),
    };
    let security_model = SecurityModel::from_i64(global.read_i64()?);
    global.finish()?;

    let security_parameters = msg.read_octets()?;
    let usm = if security_model == SecurityModel::Usm {
        Some(UsmInfo::parse(msg.child(security_parameters)?)?)
    } else {
        None
    };

    let data = msg.read()?;
    let (scoped_pdu, pdu) = match data.tag() {
        tag::SEQUENCE => {
            let mut scoped = msg.child(data.content())?;
            let context_engine_id = EngineId::new(scoped.read_octets()?);
            let context_name_len = scoped.read_octets()?.len();
            let pdu_tlv = scoped.read()?;
            let pdu = Pdu::parse(pdu_tlv, &scoped, limits)?;
            scoped.finish()?;
            (
                ScopedPduInfo::Plaintext {
                    context_engine_id,
                    context_name_len,
                },
                Some(pdu),
            )
        }
        tag::OCTET_STRING => (
            ScopedPduInfo::Encrypted {
                len: data.content().len(),
            },
            None,
        ),
        other => {
            return Err(Error::UnexpectedTag {
                expected: tag::SEQUENCE,
                found: other,
            })
        }
    };
    Ok((
        V3Info {
            msg_id,
            max_size,
            flags,
            security_model,
            security_parameters_len: security_parameters.len(),
            usm,
            scoped_pdu,
        },
        pdu,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_mapping() {
        assert_eq!(Version::from_i64(0), Version::V1);
        assert_eq!(Version::from_i64(1), Version::V2c);
        assert_eq!(Version::from_i64(2), Version::Unknown(2));
        assert_eq!(Version::from_i64(3), Version::V3);
        assert!(Version::V1.is_community_based());
        assert!(!Version::V3.is_community_based());
    }

    #[test]
    fn msg_flags_levels() {
        assert_eq!(MsgFlags::from_bits(0).security_level(), SecurityLevel::NoAuthNoPriv);
        assert_eq!(MsgFlags::from_bits(1).security_level(), SecurityLevel::AuthNoPriv);
        assert_eq!(MsgFlags::from_bits(3).security_level(), SecurityLevel::AuthPriv);
        assert_eq!(MsgFlags::from_bits(2).security_level(), SecurityLevel::PrivWithoutAuth);
        assert!(MsgFlags::from_bits(4).reportable());
        assert!(!MsgFlags::from_bits(3).reportable());
    }

    #[test]
    fn engine_id_formats() {
        // IANA PEN 32473 (documentation, RFC 5612) = 0x00007ED9, high bit set.
        let text = [0x80, 0x00, 0x7E, 0xD9, 0x04, b'l', b'a', b'b'];
        let id = EngineId::new(&text);
        assert_eq!(id.format(), EngineIdFormat::Text);
        assert_eq!(id.enterprise(), Some(32473));
        assert_eq!(EngineId::new(&[]).format(), EngineIdFormat::Empty);
        assert_eq!(EngineId::new(&[0x80, 0, 0, 1]).format(), EngineIdFormat::Malformed);
        assert_eq!(EngineId::new(&[0x80, 0, 0, 1, 0]).format(), EngineIdFormat::Reserved(0));
        assert_eq!(
            EngineId::new(&[0x80, 0, 0, 1, 200]).format(),
            EngineIdFormat::EnterpriseSpecific(200)
        );
        assert_eq!(EngineId::new(&[0x00; 12]).format(), EngineIdFormat::Legacy);
        assert_eq!(EngineId::new(&[0x00; 11]).format(), EngineIdFormat::Malformed);
        assert_eq!(EngineId::new(&[0x80; 33]).format(), EngineIdFormat::Malformed);
    }

    #[test]
    fn engine_id_debug_is_redacted() {
        let mac = [0x80, 0x00, 0x7E, 0xD9, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let rendered = std::format!("{:?}", EngineId::new(&mac));
        assert!(rendered.contains("len: 11"));
        assert!(!rendered.contains("126")); // 0x7E would appear as 126 in a byte dump
    }

    #[test]
    fn parse_options_debug_hides_communities() {
        const LIST: &[&[u8]] = &[b"public"];
        let options = ParseOptions::default().with_known_default_communities(LIST);
        let rendered = std::format!("{options:?}");
        assert!(!rendered.contains("public"));
        assert!(!rendered.contains("112")); // 'p' as a decimal byte
    }

    #[test]
    fn message_too_large() {
        let mut limits = Limits::DEFAULT;
        limits.max_message_len = 2;
        let options = ParseOptions::new(limits);
        assert_eq!(
            Message::parse(&[0x30, 0x01, 0x00], &options),
            Err(Error::MessageTooLarge)
        );
    }

    #[test]
    fn unknown_version_is_not_interpreted() {
        // SEQUENCE { INTEGER 2, garbage-free tail is not inspected }
        let bytes = [0x30, 0x05, 0x02, 0x01, 0x02, 0x05, 0x00];
        let message = Message::parse(&bytes, &ParseOptions::default()).unwrap();
        assert_eq!(message.version(), Version::Unknown(2));
        assert!(message.pdu().is_none());
        assert!(message.community().is_none());
    }
}
