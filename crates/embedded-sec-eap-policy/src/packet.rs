//! EAPOL frames and EAP packets, reduced to metadata.

use crate::error::Error;
use crate::identity::{classify, IdentityClass, IdentitySet};
use crate::method::{Method, MethodSet};
use crate::reader::Reader;
use crate::tls::{read_hello, Side, TlsHello};

const TYPE_IDENTITY: u32 = 1;
const TYPE_NOTIFICATION: u32 = 2;
const TYPE_NAK: u32 = 3;
const TYPE_EXPANDED: u8 = 254;

const FLAG_LENGTH: u8 = 0x80;
const FLAG_MORE: u8 = 0x40;
const FLAG_START: u8 = 0x20;
const FLAG_OUTER_TLV: u8 = 0x10;
const VERSION_MASK: u8 = 0x07;

const PWD_EXCHANGE_MASK: u8 = 0x3F;
const PWD_EXCHANGE_ID: u8 = 1;
/// Group, random function, PRF, token and preparation, before the identity
/// (RFC 5931 section 3.2.1).
const PWD_ID_HEADER: usize = 9;

const AT_PERMANENT_ID_REQ: u8 = 10;
const AT_IDENTITY: u8 = 14;

/// The code of an EAP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Code {
    /// 1, from the server.
    Request,
    /// 2, from the client.
    Response,
    /// 3.
    Success,
    /// 4.
    Failure,
    /// 5, EAP re-authentication (RFC 6696).
    Initiate,
    /// 6, EAP re-authentication (RFC 6696).
    Finish,
    /// Any other value.
    Unknown(u8),
}

impl Code {
    const fn from_wire(value: u8) -> Self {
        match value {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::Success,
            4 => Self::Failure,
            5 => Self::Initiate,
            6 => Self::Finish,
            other => Self::Unknown(other),
        }
    }
}

/// The type of an EAPOL frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EapolKind {
    /// 0, an EAP packet.
    Eap,
    /// 1, EAPOL-Start.
    Start,
    /// 2, EAPOL-Logoff.
    Logoff,
    /// 3, EAPOL-Key. Its content is never read.
    Key,
    /// 4, encapsulated ASF alert.
    AsfAlert,
    /// 5, MACsec key agreement. Its content is never read.
    Mka,
    /// 6, 7 or 8, network announcements.
    Announcement(u8),
    /// Any other value.
    Unknown(u8),
}

impl EapolKind {
    const fn from_wire(value: u8) -> Self {
        match value {
            0 => Self::Eap,
            1 => Self::Start,
            2 => Self::Logoff,
            3 => Self::Key,
            4 => Self::AsfAlert,
            5 => Self::Mka,
            6..=8 => Self::Announcement(value),
            other => Self::Unknown(other),
        }
    }
}

/// Metadata of an EAPOL frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EapolInfo {
    /// The protocol version.
    pub version: u8,
    /// The frame type.
    pub kind: EapolKind,
    /// The length of the body.
    pub length: u16,
    /// The EAP packet, if the frame carries one.
    pub eap: Option<EapInfo>,
}

/// Metadata of an EAP packet. Holds no bytes of the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EapInfo {
    /// The packet code.
    pub code: Code,
    /// The identifier that connects a Response with its Request.
    pub identifier: u8,
    /// The length of the packet with its header.
    pub length: u16,
    /// What the packet carries.
    pub body: Body,
    /// Set if the type was readable but the content behind it was not. The
    /// metadata is then incomplete.
    pub defect: Option<Error>,
}

/// What an EAP packet carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    /// Nothing that this crate reads: Success, Failure, re-authentication and
    /// unknown codes.
    None,
    /// An identity Request (`None`) or the class of the identity in a Response.
    Identity(Option<IdentityClass>),
    /// A notification. Its text is not returned.
    Notification,
    /// The offered method is refused.
    Nak(NakInfo),
    /// A packet of an authentication method.
    Method(MethodInfo),
}

/// Content of a legacy or expanded Nak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NakInfo {
    /// The methods the client asks for. Their order is not kept.
    pub methods: MethodSet,
    /// The client has no other method to propose.
    pub no_alternative: bool,
    /// The client asks for an expanded type without naming it.
    pub wants_expanded: bool,
}

/// Metadata of a packet that belongs to an authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MethodInfo {
    /// The method.
    pub method: Method,
    /// Whether anything follows the type. For most methods this is a challenge
    /// or a response; the crate does not return it.
    pub has_data: bool,
    /// Framing of a TLS-based method, if it was readable.
    pub tls: Option<TlsInfo>,
    /// Classes of the identities that a Response of EAP-SIM, EAP-AKA, EAP-AKA'
    /// or EAP-pwd carries in the clear.
    pub identities: IdentitySet,
    /// The server asks for the permanent SIM identity.
    pub permanent_identity_requested: bool,
}

/// Framing of a packet of a TLS-based method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsInfo {
    /// The server starts the method.
    pub start: bool,
    /// More fragments of the same TLS message follow.
    pub more_fragments: bool,
    /// The version of the method; `None` for EAP-TLS, which has none.
    pub method_version: Option<u8>,
    /// Whether the packet carries TLS data. A packet without is an
    /// acknowledgement or a start.
    pub has_tls_data: bool,
    /// The hello message, if the packet is the first fragment of a TLS message.
    /// Meaningless for later fragments, which cannot be told from the packet
    /// alone; [`Exchange`](crate::Exchange) keeps track of them.
    pub hello: TlsHello,
}

/// Reads an EAPOL frame, starting with its version. Bytes behind the body are
/// ignored.
///
/// # Errors
///
/// [`Error::Truncated`] if the header or body is incomplete, and the errors of
/// [`parse_eap`].
pub fn parse_eapol(frame: &[u8]) -> Result<EapolInfo, Error> {
    let mut reader = Reader::new(frame);
    let [version, kind] = reader.array::<2>().ok_or(Error::Truncated)?;
    let length = reader.u16().ok_or(Error::Truncated)?;
    let body = reader.take(usize::from(length)).ok_or(Error::Truncated)?;
    let kind = EapolKind::from_wire(kind);
    let eap = match kind {
        EapolKind::Eap => Some(parse_eap(body)?),
        _ => None,
    };
    Ok(EapolInfo {
        version,
        kind,
        length,
        eap,
    })
}

/// Reads an EAP packet, starting with its code. Bytes behind the length are
/// ignored.
///
/// # Errors
///
/// An [`Error`] if the packet is incomplete or its type cannot be read. Errors
/// behind the type are reported in [`EapInfo::defect`].
pub fn parse_eap(packet: &[u8]) -> Result<EapInfo, Error> {
    let mut header = Reader::new(packet);
    let [code, identifier] = header.array::<2>().ok_or(Error::Truncated)?;
    let length = header.u16().ok_or(Error::Truncated)?;
    let data_length = usize::from(length)
        .checked_sub(4)
        .ok_or(Error::InvalidLength(length))?;
    let data = header.take(data_length).ok_or(Error::Truncated)?;

    let code = Code::from_wire(code);
    let (body, defect) = match code {
        Code::Request => parse_typed(data, Side::Server)?,
        Code::Response => parse_typed(data, Side::Client)?,
        Code::Success | Code::Failure if !data.is_empty() => {
            (Body::None, Some(Error::UnexpectedData))
        }
        _ => (Body::None, None),
    };
    Ok(EapInfo {
        code,
        identifier,
        length,
        body,
        defect,
    })
}

/// Reads the type and what follows it.
fn parse_typed(data: &[u8], sender: Side) -> Result<(Body, Option<Error>), Error> {
    let mut reader = Reader::new(data);
    let kind = reader.u8().ok_or(Error::MissingType)?;
    let expanded = kind == TYPE_EXPANDED;
    let method = if expanded {
        let vendor = reader.u24().ok_or(Error::TruncatedExpandedType)?;
        let kind = reader.u32().ok_or(Error::TruncatedExpandedType)?;
        Method::expanded(vendor, kind)
    } else {
        Method::ietf(kind)
    };
    let data = reader.rest();

    Ok(match (method.vendor(), method.kind()) {
        (0, TYPE_IDENTITY) => {
            let class = match sender {
                Side::Client => Some(classify(data, false)),
                Side::Server => None,
            };
            (Body::Identity(class), None)
        }
        (0, TYPE_NOTIFICATION) => (Body::Notification, None),
        (0, TYPE_NAK) => {
            let mut nak = NakInfo::default();
            let result = if expanded {
                parse_expanded_nak(data, &mut nak)
            } else {
                parse_legacy_nak(data, &mut nak)
            };
            (Body::Nak(nak), result.err())
        }
        _ => {
            let mut info = MethodInfo {
                method,
                has_data: !data.is_empty(),
                tls: None,
                identities: IdentitySet::default(),
                permanent_identity_requested: false,
            };
            let result = parse_method(data, sender, &mut info);
            (Body::Method(info), result.err())
        }
    })
}

/// One byte per method. All entries are read even if one is wrong.
fn parse_legacy_nak(data: &[u8], nak: &mut NakInfo) -> Result<(), Error> {
    let mut result = if data.is_empty() {
        Err(Error::MalformedNak)
    } else {
        Ok(())
    };
    for kind in data {
        match *kind {
            0 => nak.no_alternative = true,
            1..=3 => result = Err(Error::MalformedNak),
            TYPE_EXPANDED => nak.wants_expanded = true,
            kind => nak.methods.insert(Method::ietf(kind)),
        }
    }
    result
}

/// Eight bytes per method, each in the expanded format (RFC 3748 section
/// 5.3.2).
fn parse_expanded_nak(data: &[u8], nak: &mut NakInfo) -> Result<(), Error> {
    let mut reader = Reader::new(data);
    let mut result = if data.is_empty() {
        Err(Error::MalformedNak)
    } else {
        Ok(())
    };
    while !reader.is_empty() {
        let marker = reader.u8().ok_or(Error::MalformedNak)?;
        let vendor = reader.u24().ok_or(Error::MalformedNak)?;
        let kind = reader.u32().ok_or(Error::MalformedNak)?;
        if marker != TYPE_EXPANDED {
            return Err(Error::MalformedNak);
        }
        match (vendor, kind) {
            (0, 0) => nak.no_alternative = true,
            (0, 1..=3) => result = Err(Error::MalformedNak),
            _ => nak.methods.insert(Method::expanded(vendor, kind)),
        }
    }
    result
}

fn parse_method(data: &[u8], sender: Side, info: &mut MethodInfo) -> Result<(), Error> {
    match info.method {
        method if method.is_tls_based() => {
            info.tls = Some(parse_tls(data, sender, method)?);
            Ok(())
        }
        Method::EAP_SIM | Method::EAP_AKA | Method::EAP_AKA_PRIME => {
            parse_sim_attributes(data, sender, info)
        }
        Method::EAP_PWD if sender == Side::Client => parse_pwd_identity(data, info),
        _ => Ok(()),
    }
}

/// The flags octet and length fields shared by the TLS-based methods.
fn parse_tls(data: &[u8], sender: Side, method: Method) -> Result<TlsInfo, Error> {
    let mut reader = Reader::new(data);
    let flags = reader.u8().ok_or(Error::MalformedTlsFraming)?;
    let message_length = if flags & FLAG_LENGTH != 0 {
        Some(reader.u32().ok_or(Error::MalformedTlsFraming)?)
    } else {
        None
    };
    // TEAP may append data of its own behind the TLS data.
    let outer_length = if method == Method::TEAP && flags & FLAG_OUTER_TLV != 0 {
        reader.u32().ok_or(Error::MalformedTlsFraming)?
    } else {
        0
    };
    let tls_data = usize::try_from(outer_length)
        .ok()
        .and_then(|outer| reader.rest().len().checked_sub(outer))
        .and_then(|length| reader.take(length))
        .ok_or(Error::MalformedTlsFraming)?;
    if let Some(total) = message_length {
        if usize::try_from(total).is_ok_and(|total| total < tls_data.len()) {
            return Err(Error::MalformedTlsFraming);
        }
    }

    // Only a server starts a method. Its start packet may carry data that is
    // not TLS, for example the authority identifier of EAP-FAST.
    let start = sender == Side::Server && flags & FLAG_START != 0;
    Ok(TlsInfo {
        start,
        more_fragments: flags & FLAG_MORE != 0,
        method_version: method.is_tunnel().then_some(flags & VERSION_MASK),
        has_tls_data: !start && !tls_data.is_empty(),
        hello: if start {
            TlsHello::NotSeen
        } else {
            read_hello(tls_data, sender)
        },
    })
}

/// Walks the attributes of EAP-SIM and EAP-AKA. Only the two attributes about
/// identities are looked at; challenges and codes are skipped by length.
fn parse_sim_attributes(data: &[u8], sender: Side, info: &mut MethodInfo) -> Result<(), Error> {
    let mut reader = Reader::new(data);
    reader.take(3).ok_or(Error::MalformedAttribute)?; // subtype, reserved
    while !reader.is_empty() {
        let [kind, words] = reader.array::<2>().ok_or(Error::MalformedAttribute)?;
        let value_length = (usize::from(words) * 4)
            .checked_sub(2)
            .ok_or(Error::MalformedAttribute)?;
        let value = reader.take(value_length).ok_or(Error::MalformedAttribute)?;
        match (kind, sender) {
            (AT_PERMANENT_ID_REQ, Side::Server) => info.permanent_identity_requested = true,
            (AT_IDENTITY, Side::Client) => {
                let mut value = Reader::new(value);
                let length = value.u16().ok_or(Error::MalformedAttribute)?;
                let identity = value
                    .take(usize::from(length))
                    .ok_or(Error::MalformedAttribute)?;
                info.identities.insert(classify(identity, true));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The identity in the first Response of EAP-pwd.
fn parse_pwd_identity(data: &[u8], info: &mut MethodInfo) -> Result<(), Error> {
    let mut reader = Reader::new(data);
    let flags = reader.u8().ok_or(Error::MalformedPwdIdentity)?;
    if flags & PWD_EXCHANGE_MASK != PWD_EXCHANGE_ID {
        return Ok(());
    }
    if flags & FLAG_LENGTH != 0 {
        reader.u16().ok_or(Error::MalformedPwdIdentity)?;
    }
    if reader.is_empty() && flags & (FLAG_LENGTH | FLAG_MORE) == 0 {
        return Ok(()); // Acknowledges a fragment (RFC 5931 section 4).
    }
    reader
        .take(PWD_ID_HEADER)
        .ok_or(Error::MalformedPwdIdentity)?;
    info.identities.insert(if flags & FLAG_MORE != 0 {
        IdentityClass::Unknown // The rest is in the next fragment.
    } else {
        classify(reader.rest(), false)
    });
    Ok(())
}
