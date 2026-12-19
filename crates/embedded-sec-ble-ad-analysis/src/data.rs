//! Typed decoding of individual AD structures (CSS Part A §1).

use core::fmt;
use core::slice::ChunksExact;

use crate::{AdStructure, AdType, DecodeError};

/// Flags data type value (CSS Part A §1.3).
///
/// Bit 0: LE Limited Discoverable Mode; bit 1: LE General Discoverable Mode;
/// bit 2: BR/EDR Not Supported; bit 3: Simultaneous LE and BR/EDR
/// (Controller); bit 4: previously used (Host simultaneous LE and BR/EDR);
/// bits 5..=7: reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flags(u8);

impl Flags {
    /// LE Limited Discoverable Mode bit.
    pub const LE_LIMITED_DISCOVERABLE: u8 = 0x01;
    /// LE General Discoverable Mode bit.
    pub const LE_GENERAL_DISCOVERABLE: u8 = 0x02;
    /// BR/EDR Not Supported bit.
    pub const BR_EDR_NOT_SUPPORTED: u8 = 0x04;
    /// Mask of bits 5..=7, reserved for future use.
    pub const RESERVED_MASK: u8 = 0xE0;

    /// Wraps a raw flags octet.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw flags octet.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// `true` if LE Limited Discoverable Mode is set.
    #[must_use]
    pub const fn le_limited_discoverable(self) -> bool {
        self.0 & Self::LE_LIMITED_DISCOVERABLE != 0
    }

    /// `true` if LE General Discoverable Mode is set.
    #[must_use]
    pub const fn le_general_discoverable(self) -> bool {
        self.0 & Self::LE_GENERAL_DISCOVERABLE != 0
    }

    /// `true` if BR/EDR Not Supported is set.
    #[must_use]
    pub const fn br_edr_not_supported(self) -> bool {
        self.0 & Self::BR_EDR_NOT_SUPPORTED != 0
    }

    /// Reserved bits (5..=7) that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u8 {
        self.0 & Self::RESERVED_MASK
    }
}

/// The Bluetooth Base UUID `00000000-0000-1000-8000-00805F9B34FB` (Core Spec
/// Vol 3 Part B §2.5.1).
pub const BLUETOOTH_BASE_UUID: u128 = 0x0000_0000_0000_1000_8000_0080_5F9B_34FB;

/// A service UUID as it appeared on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Uuid {
    /// 16-bit alias of the Bluetooth Base UUID.
    Uuid16(u16),
    /// 32-bit alias of the Bluetooth Base UUID.
    Uuid32(u32),
    /// Full 128-bit UUID as a number (most significant bits = first group of
    /// the canonical text form). On the wire it is little-endian.
    Uuid128(u128),
}

impl Uuid {
    /// Full 128-bit value. 16/32-bit aliases expand as `value * 2^96 + Base`
    /// (Core Spec Vol 3 Part B §2.5.1).
    #[must_use]
    pub const fn to_u128(self) -> u128 {
        match self {
            Self::Uuid16(v) => BLUETOOTH_BASE_UUID | ((v as u128) << 96),
            Self::Uuid32(v) => BLUETOOTH_BASE_UUID | ((v as u128) << 96),
            Self::Uuid128(v) => v,
        }
    }

    /// `true` if both UUIDs denote the same 128-bit value.
    #[must_use]
    pub const fn same_as(self, other: Uuid) -> bool {
        self.to_u128() == other.to_u128()
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Uuid16(v) => write!(f, "0x{v:04X}"),
            Self::Uuid32(v) => write!(f, "0x{v:08X}"),
            Self::Uuid128(v) => write!(
                f,
                "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
                (v >> 96) as u32,
                (v >> 80) as u16,
                (v >> 64) as u16,
                (v >> 48) as u16,
                (v & 0xFFFF_FFFF_FFFF) as u64
            ),
        }
    }
}

/// Element width of a UUID list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuidWidth {
    /// 2-octet UUIDs.
    Bits16,
    /// 4-octet UUIDs.
    Bits32,
    /// 16-octet UUIDs.
    Bits128,
}

impl UuidWidth {
    /// Width in octets (never zero).
    #[must_use]
    pub const fn octets(self) -> usize {
        match self {
            Self::Bits16 => 2,
            Self::Bits32 => 4,
            Self::Bits128 => 16,
        }
    }

    const fn from_octets(n: usize) -> Option<Self> {
        match n {
            2 => Some(Self::Bits16),
            4 => Some(Self::Bits32),
            16 => Some(Self::Bits128),
            _ => None,
        }
    }

    fn decode(self, chunk: &[u8]) -> Option<Uuid> {
        match self {
            Self::Bits16 => chunk
                .first_chunk::<2>()
                .map(|b| Uuid::Uuid16(u16::from_le_bytes(*b))),
            Self::Bits32 => chunk
                .first_chunk::<4>()
                .map(|b| Uuid::Uuid32(u32::from_le_bytes(*b))),
            Self::Bits128 => chunk
                .first_chunk::<16>()
                .map(|b| Uuid::Uuid128(u128::from_le_bytes(*b))),
        }
    }
}

/// A validated list of UUIDs (length is a whole multiple of the width).
///
/// `Debug` prints the width and the number of UUIDs, never the raw octets.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UuidList<'a> {
    width: UuidWidth,
    bytes: &'a [u8],
}

impl<'a> UuidList<'a> {
    /// Element width.
    #[must_use]
    pub const fn width(&self) -> UuidWidth {
        self.width
    }

    /// Number of UUIDs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len() / self.width.octets()
    }

    /// `true` if the list holds no UUIDs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Iterates the UUIDs in wire order.
    #[must_use]
    pub fn iter(&self) -> UuidIter<'a> {
        UuidIter {
            width: self.width,
            chunks: self.bytes.chunks_exact(self.width.octets()),
        }
    }

    /// `true` if the list contains a UUID equal to `uuid` after expansion to
    /// 128 bits.
    #[must_use]
    pub fn contains(&self, uuid: Uuid) -> bool {
        self.iter().any(|u| u.same_as(uuid))
    }
}

impl<'a> IntoIterator for UuidList<'a> {
    type Item = Uuid;
    type IntoIter = UuidIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Debug for UuidList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UuidList")
            .field("width", &self.width)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// Iterator over a [`UuidList`].
///
/// `Debug` prints the width and the number of remaining UUIDs only.
#[derive(Clone)]
pub struct UuidIter<'a> {
    width: UuidWidth,
    chunks: ChunksExact<'a, u8>,
}

impl fmt::Debug for UuidIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UuidIter")
            .field("width", &self.width)
            .field("remaining", &self.chunks.len())
            .finish_non_exhaustive()
    }
}

impl Iterator for UuidIter<'_> {
    type Item = Uuid;

    fn next(&mut self) -> Option<Uuid> {
        let chunk = self.chunks.next()?;
        self.width.decode(chunk)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.chunks.size_hint()
    }
}

/// A validated list of 6-octet device addresses (Public/Random Target Address,
/// CSS Part A §1.13 and §1.14).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressList<'a> {
    bytes: &'a [u8],
}

impl<'a> AddressList<'a> {
    /// Number of addresses.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len() / 6
    }

    /// `true` if the list holds no addresses.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Iterates addresses in wire order; each address is returned as
    /// transmitted (least significant octet first).
    pub fn iter(self) -> impl Iterator<Item = [u8; 6]> + 'a {
        self.bytes
            .chunks_exact(6)
            .filter_map(|c| c.first_chunk::<6>().copied())
    }
}

impl fmt::Debug for AddressList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressList")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// LE Role value (CSS Part A §1.17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LeRole {
    /// 0x00: only Peripheral role supported.
    PeripheralOnly,
    /// 0x01: only Central role supported.
    CentralOnly,
    /// 0x02: both supported, Peripheral preferred for connection establishment.
    BothPeripheralPreferred,
    /// 0x03: both supported, Central preferred for connection establishment.
    BothCentralPreferred,
    /// Reserved value.
    Reserved(u8),
}

impl LeRole {
    /// Maps the raw octet.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::PeripheralOnly,
            0x01 => Self::CentralOnly,
            0x02 => Self::BothPeripheralPreferred,
            0x03 => Self::BothCentralPreferred,
            other => Self::Reserved(other),
        }
    }
}

/// Typed view of one AD structure.
///
/// `Debug` does not print names, addresses or opaque payload octets; it prints
/// their lengths instead.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdData<'a> {
    /// Flags (0x01). An empty Flags field decodes as all bits clear; octets
    /// after the first are ignored (CSS allows the field to grow).
    Flags(Flags),
    /// Service class UUID list (0x02..=0x07).
    ServiceUuids {
        /// `true` for the "Complete List" types.
        complete: bool,
        /// The UUIDs.
        list: UuidList<'a>,
    },
    /// Service solicitation UUID list (0x14, 0x15, 0x1F).
    SolicitationUuids(UuidList<'a>),
    /// Shortened (0x08) or Complete (0x09) Local Name, UTF-8.
    LocalName {
        /// `true` for Complete Local Name.
        complete: bool,
        /// The name.
        name: &'a str,
    },
    /// TX Power Level (0x0A), dBm.
    TxPowerLevel(i8),
    /// Service Data with 16, 32 or 128-bit UUID (0x16, 0x20, 0x21).
    ServiceData {
        /// Service UUID.
        uuid: Uuid,
        /// Service-specific data following the UUID.
        data: &'a [u8],
    },
    /// Manufacturer Specific Data (0xFF).
    ManufacturerSpecific {
        /// Company identifier (little-endian on the wire).
        company_id: u16,
        /// Data following the company identifier.
        data: &'a [u8],
    },
    /// Appearance (0x19) raw value.
    Appearance(u16),
    /// Advertising Interval (0x1A) in units of 0.625 ms.
    AdvertisingInterval(u16),
    /// Peripheral Connection Interval Range (0x12) in units of 1.25 ms;
    /// 0xFFFF means "no specific value".
    PeripheralConnectionIntervalRange {
        /// Minimum connection interval.
        min: u16,
        /// Maximum connection interval.
        max: u16,
    },
    /// Public (0x17) or Random (0x18) Target Address list.
    TargetAddresses {
        /// `true` for Random Target Address.
        random: bool,
        /// The addresses.
        list: AddressList<'a>,
    },
    /// LE Bluetooth Device Address (0x1B).
    LeDeviceAddress {
        /// Address as transmitted (least significant octet first).
        address: [u8; 6],
        /// `true` if the address type bit indicates a random address.
        random: bool,
    },
    /// LE Role (0x1C).
    LeRole(LeRole),
    /// URI (0x24): UTF-8 text whose first code point is a scheme code from
    /// Assigned Numbers "URI Schemes" (0x01 means no scheme prefix).
    Uri {
        /// First Unicode scalar value (scheme code).
        scheme_code: u32,
        /// Remaining text after the scheme code.
        rest: &'a str,
    },
    /// Broadcast_Name (0x30), UTF-8.
    BroadcastName(&'a str),
    /// Any other type, not decoded further (includes out-of-band pairing data
    /// types and [`AdType::Unknown`]).
    Raw(AdStructure<'a>),
}

impl fmt::Debug for AdData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flags(v) => f.debug_tuple("Flags").field(v).finish(),
            Self::ServiceUuids { complete, list } => f
                .debug_struct("ServiceUuids")
                .field("complete", complete)
                .field("list", list)
                .finish(),
            Self::SolicitationUuids(list) => {
                f.debug_tuple("SolicitationUuids").field(list).finish()
            }
            Self::LocalName { complete, name } => f
                .debug_struct("LocalName")
                .field("complete", complete)
                .field("name_len", &name.len())
                .finish_non_exhaustive(),
            Self::TxPowerLevel(v) => f.debug_tuple("TxPowerLevel").field(v).finish(),
            Self::ServiceData { uuid, data } => f
                .debug_struct("ServiceData")
                .field("uuid", uuid)
                .field("data_len", &data.len())
                .finish_non_exhaustive(),
            Self::ManufacturerSpecific { company_id, data } => f
                .debug_struct("ManufacturerSpecific")
                .field("company_id", company_id)
                .field("data_len", &data.len())
                .finish_non_exhaustive(),
            Self::Appearance(v) => f.debug_tuple("Appearance").field(v).finish(),
            Self::AdvertisingInterval(v) => {
                f.debug_tuple("AdvertisingInterval").field(v).finish()
            }
            Self::PeripheralConnectionIntervalRange { min, max } => f
                .debug_struct("PeripheralConnectionIntervalRange")
                .field("min", min)
                .field("max", max)
                .finish(),
            Self::TargetAddresses { random, list } => f
                .debug_struct("TargetAddresses")
                .field("random", random)
                .field("list", list)
                .finish(),
            Self::LeDeviceAddress { random, .. } => f
                .debug_struct("LeDeviceAddress")
                .field("random", random)
                .finish_non_exhaustive(),
            Self::LeRole(v) => f.debug_tuple("LeRole").field(v).finish(),
            Self::Uri { scheme_code, rest } => f
                .debug_struct("Uri")
                .field("scheme_code", scheme_code)
                .field("rest_len", &rest.len())
                .finish_non_exhaustive(),
            Self::BroadcastName(name) => f
                .debug_struct("BroadcastName")
                .field("len", &name.len())
                .finish_non_exhaustive(),
            Self::Raw(s) => f.debug_tuple("Raw").field(s).finish(),
        }
    }
}

fn exact<'a, const L: usize>(ad_type: AdType, data: &'a [u8]) -> Result<&'a [u8; L], DecodeError> {
    let err = DecodeError::WrongLength {
        ad_type,
        len: data.len(),
        expected: L,
    };
    if data.len() != L {
        return Err(err);
    }
    data.first_chunk::<L>().ok_or(err)
}

fn utf8(ad_type: AdType, data: &[u8]) -> Result<&str, DecodeError> {
    core::str::from_utf8(data).map_err(|e| DecodeError::InvalidUtf8 {
        ad_type,
        valid_up_to: e.valid_up_to(),
    })
}

fn uuid_list(ad_type: AdType, data: &[u8]) -> Result<UuidList<'_>, DecodeError> {
    let octets = ad_type.uuid_list_width().unwrap_or(2);
    let width = UuidWidth::from_octets(octets).unwrap_or(UuidWidth::Bits16);
    if data.len() % width.octets() != 0 {
        return Err(DecodeError::NotMultiple {
            ad_type,
            len: data.len(),
            element: width.octets(),
        });
    }
    Ok(UuidList { width, bytes: data })
}

fn too_short(ad_type: AdType, len: usize, min: usize) -> DecodeError {
    DecodeError::TooShort { ad_type, len, min }
}

impl<'a> AdStructure<'a> {
    /// Decodes this structure into a typed [`AdData`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the data length does not fit the type
    /// (wrong fixed length, too short, UUID/address list remainder) or a text
    /// field is not valid UTF-8. Never panics.
    pub fn decode(&self) -> Result<AdData<'a>, DecodeError> {
        let ad_type = self.ad_type();
        let data = self.data();
        match ad_type {
            AdType::Flags => Ok(AdData::Flags(Flags(data.first().copied().unwrap_or(0)))),
            AdType::IncompleteUuids16
            | AdType::IncompleteUuids32
            | AdType::IncompleteUuids128 => Ok(AdData::ServiceUuids {
                complete: false,
                list: uuid_list(ad_type, data)?,
            }),
            AdType::CompleteUuids16 | AdType::CompleteUuids32 | AdType::CompleteUuids128 => {
                Ok(AdData::ServiceUuids {
                    complete: true,
                    list: uuid_list(ad_type, data)?,
                })
            }
            AdType::SolicitationUuids16
            | AdType::SolicitationUuids32
            | AdType::SolicitationUuids128 => {
                Ok(AdData::SolicitationUuids(uuid_list(ad_type, data)?))
            }
            AdType::ShortenedLocalName => Ok(AdData::LocalName {
                complete: false,
                name: utf8(ad_type, data)?,
            }),
            AdType::CompleteLocalName => Ok(AdData::LocalName {
                complete: true,
                name: utf8(ad_type, data)?,
            }),
            AdType::TxPowerLevel => {
                let b = exact::<1>(ad_type, data)?;
                Ok(AdData::TxPowerLevel(i8::from_le_bytes(*b)))
            }
            AdType::ServiceData16 => {
                let (u, rest) = data
                    .split_first_chunk::<2>()
                    .ok_or_else(|| too_short(ad_type, data.len(), 2))?;
                Ok(AdData::ServiceData {
                    uuid: Uuid::Uuid16(u16::from_le_bytes(*u)),
                    data: rest,
                })
            }
            AdType::ServiceData32 => {
                let (u, rest) = data
                    .split_first_chunk::<4>()
                    .ok_or_else(|| too_short(ad_type, data.len(), 4))?;
                Ok(AdData::ServiceData {
                    uuid: Uuid::Uuid32(u32::from_le_bytes(*u)),
                    data: rest,
                })
            }
            AdType::ServiceData128 => {
                let (u, rest) = data
                    .split_first_chunk::<16>()
                    .ok_or_else(|| too_short(ad_type, data.len(), 16))?;
                Ok(AdData::ServiceData {
                    uuid: Uuid::Uuid128(u128::from_le_bytes(*u)),
                    data: rest,
                })
            }
            AdType::ManufacturerSpecificData => {
                let (c, rest) = data
                    .split_first_chunk::<2>()
                    .ok_or_else(|| too_short(ad_type, data.len(), 2))?;
                Ok(AdData::ManufacturerSpecific {
                    company_id: u16::from_le_bytes(*c),
                    data: rest,
                })
            }
            AdType::Appearance => {
                let b = exact::<2>(ad_type, data)?;
                Ok(AdData::Appearance(u16::from_le_bytes(*b)))
            }
            AdType::AdvertisingInterval => {
                let b = exact::<2>(ad_type, data)?;
                Ok(AdData::AdvertisingInterval(u16::from_le_bytes(*b)))
            }
            AdType::PeripheralConnectionIntervalRange => {
                let b = exact::<4>(ad_type, data)?;
                Ok(AdData::PeripheralConnectionIntervalRange {
                    min: u16::from_le_bytes([b[0], b[1]]),
                    max: u16::from_le_bytes([b[2], b[3]]),
                })
            }
            AdType::PublicTargetAddress | AdType::RandomTargetAddress => {
                if data.is_empty() {
                    return Err(too_short(ad_type, 0, 6));
                }
                if data.len() % 6 != 0 {
                    return Err(DecodeError::NotMultiple {
                        ad_type,
                        len: data.len(),
                        element: 6,
                    });
                }
                Ok(AdData::TargetAddresses {
                    random: ad_type == AdType::RandomTargetAddress,
                    list: AddressList { bytes: data },
                })
            }
            AdType::LeDeviceAddress => {
                let b = exact::<7>(ad_type, data)?;
                Ok(AdData::LeDeviceAddress {
                    address: [b[0], b[1], b[2], b[3], b[4], b[5]],
                    random: b[6] & 0x01 != 0,
                })
            }
            AdType::LeRole => {
                let b = exact::<1>(ad_type, data)?;
                Ok(AdData::LeRole(LeRole::from_u8(b[0])))
            }
            AdType::Uri => {
                let text = utf8(ad_type, data)?;
                let mut chars = text.chars();
                let first = chars.next().ok_or_else(|| too_short(ad_type, 0, 1))?;
                Ok(AdData::Uri {
                    scheme_code: u32::from(first),
                    rest: chars.as_str(),
                })
            }
            AdType::BroadcastName => Ok(AdData::BroadcastName(utf8(ad_type, data)?)),
            _ => Ok(AdData::Raw(*self)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iter_ad;

    fn one(p: &[u8]) -> AdStructure<'_> {
        iter_ad(p).next().unwrap().unwrap()
    }

    #[test]
    fn flags_bits() {
        let d = one(&[0x02, 0x01, 0x06]).decode().unwrap();
        let AdData::Flags(f) = d else { panic!("not flags") };
        assert!(f.le_general_discoverable());
        assert!(f.br_edr_not_supported());
        assert!(!f.le_limited_discoverable());
        assert_eq!(f.reserved_bits(), 0);
        assert_eq!(Flags::from_bits(0xE1).reserved_bits(), 0xE0);
    }

    #[test]
    fn empty_flags_decode_as_zero() {
        assert_eq!(
            one(&[0x01, 0x01]).decode(),
            Ok(AdData::Flags(Flags::from_bits(0)))
        );
    }

    #[test]
    fn uuid16_list() {
        // Complete 16-bit list: 0x180F, 0xFEAA (little-endian on the wire).
        let d = one(&[0x05, 0x03, 0x0F, 0x18, 0xAA, 0xFE]).decode().unwrap();
        let AdData::ServiceUuids { complete, list } = d else { panic!() };
        assert!(complete);
        assert_eq!(list.len(), 2);
        let v: std::vec::Vec<Uuid> = list.iter().collect();
        assert_eq!(v, [Uuid::Uuid16(0x180F), Uuid::Uuid16(0xFEAA)]);
        assert!(list.contains(Uuid::Uuid16(0xFEAA)));
        // 128-bit base form of 0x180F also matches.
        assert!(list.contains(Uuid::Uuid128(0x0000_180F_0000_1000_8000_0080_5F9B_34FB)));
    }

    #[test]
    fn uuid_list_remainders() {
        assert_eq!(
            one(&[0x04, 0x02, 0x01, 0x02, 0x03]).decode(),
            Err(DecodeError::NotMultiple {
                ad_type: AdType::IncompleteUuids16,
                len: 3,
                element: 2
            })
        );
        assert_eq!(
            one(&[0x04, 0x05, 0x01, 0x02, 0x03]).decode(),
            Err(DecodeError::NotMultiple {
                ad_type: AdType::CompleteUuids32,
                len: 3,
                element: 4
            })
        );
        let mut p = [0u8; 17];
        p[0] = 16; // type + 15 data octets
        p[1] = 0x07;
        assert_eq!(
            one(&p).decode(),
            Err(DecodeError::NotMultiple {
                ad_type: AdType::CompleteUuids128,
                len: 15,
                element: 16
            })
        );
    }

    #[test]
    fn uuid128_le_on_wire() {
        // 128-bit UUID 0x00112233_4455_6677_8899_AABBCCDDEEFF sent little-endian.
        let mut p = [0u8; 18];
        p[0] = 17;
        p[1] = 0x07;
        let value: u128 = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFF;
        p[2..18].copy_from_slice(&value.to_le_bytes());
        let AdData::ServiceUuids { list, .. } = one(&p).decode().unwrap() else { panic!() };
        assert_eq!(list.iter().next(), Some(Uuid::Uuid128(value)));
        assert_eq!(
            std::format!("{}", Uuid::Uuid128(value)),
            "00112233-4455-6677-8899-AABBCCDDEEFF"
        );
    }

    #[test]
    fn base_uuid_expansion() {
        // Core Vol 3 Part B §2.5.1: 0x180F -> 0000180F-0000-1000-8000-00805F9B34FB.
        assert_eq!(
            std::format!("{}", Uuid::Uuid128(Uuid::Uuid16(0x180F).to_u128())),
            "0000180F-0000-1000-8000-00805F9B34FB"
        );
        assert!(Uuid::Uuid32(0x0000_180F).same_as(Uuid::Uuid16(0x180F)));
    }

    #[test]
    fn local_names() {
        assert_eq!(
            one(&[0x04, 0x09, b'a', b'b', b'c']).decode(),
            Ok(AdData::LocalName {
                complete: true,
                name: "abc"
            })
        );
        assert_eq!(
            one(&[0x03, 0x08, 0xC3, 0x28]).decode(),
            Err(DecodeError::InvalidUtf8 {
                ad_type: AdType::ShortenedLocalName,
                valid_up_to: 0
            })
        );
    }

    #[test]
    fn tx_power_lengths() {
        assert_eq!(
            one(&[0x02, 0x0A, 0xF4]).decode(),
            Ok(AdData::TxPowerLevel(-12))
        );
        assert_eq!(
            one(&[0x01, 0x0A]).decode(),
            Err(DecodeError::WrongLength {
                ad_type: AdType::TxPowerLevel,
                len: 0,
                expected: 1
            })
        );
        assert!(one(&[0x03, 0x0A, 0x00, 0x00]).decode().is_err());
    }

    #[test]
    fn service_data_variants() {
        assert_eq!(
            one(&[0x05, 0x16, 0xAA, 0xFE, 0x10, 0x20]).decode(),
            Ok(AdData::ServiceData {
                uuid: Uuid::Uuid16(0xFEAA),
                data: &[0x10, 0x20]
            })
        );
        assert_eq!(
            one(&[0x02, 0x16, 0xAA]).decode(),
            Err(DecodeError::TooShort {
                ad_type: AdType::ServiceData16,
                len: 1,
                min: 2
            })
        );
        assert_eq!(
            one(&[0x05, 0x20, 0x04, 0x03, 0x02, 0x01]).decode(),
            Ok(AdData::ServiceData {
                uuid: Uuid::Uuid32(0x0102_0304),
                data: &[]
            })
        );
        assert!(one(&[0x04, 0x21, 0x00, 0x00, 0x00]).decode().is_err());
    }

    #[test]
    fn manufacturer_data() {
        assert_eq!(
            one(&[0x04, 0xFF, 0xFF, 0xFF, 0x01]).decode(),
            Ok(AdData::ManufacturerSpecific {
                company_id: 0xFFFF,
                data: &[0x01]
            })
        );
        assert!(one(&[0x02, 0xFF, 0x01]).decode().is_err());
    }

    #[test]
    fn fixed_length_types() {
        assert_eq!(
            one(&[0x03, 0x19, 0x40, 0x00]).decode(),
            Ok(AdData::Appearance(0x0040))
        );
        assert_eq!(
            one(&[0x03, 0x1A, 0x20, 0x00]).decode(),
            Ok(AdData::AdvertisingInterval(0x0020))
        );
        assert_eq!(
            one(&[0x05, 0x12, 0x06, 0x00, 0x80, 0x0C]).decode(),
            Ok(AdData::PeripheralConnectionIntervalRange {
                min: 0x0006,
                max: 0x0C80
            })
        );
        assert_eq!(
            one(&[0x02, 0x1C, 0x02]).decode(),
            Ok(AdData::LeRole(LeRole::BothPeripheralPreferred))
        );
        assert_eq!(
            one(&[0x02, 0x1C, 0x09]).decode(),
            Ok(AdData::LeRole(LeRole::Reserved(0x09)))
        );
        assert_eq!(
            one(&[0x08, 0x1B, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x01]).decode(),
            Ok(AdData::LeDeviceAddress {
                address: [0x01, 0x00, 0x00, 0x00, 0x00, 0xC0],
                random: true
            })
        );
    }

    #[test]
    fn target_addresses() {
        let p = [
            0x0D, 0x17, 1, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 2,
        ];
        let AdData::TargetAddresses { random, list } = one(&p).decode().unwrap() else { panic!() };
        assert!(!random);
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().nth(1), Some([2, 0, 0, 0, 0, 2]));
        assert!(one(&[0x04, 0x18, 1, 2, 3]).decode().is_err());
        assert!(one(&[0x01, 0x18]).decode().is_err());
    }

    #[test]
    fn uri_scheme_code() {
        // 0x17 is a scheme code; the rest is "//x.test" (synthetic).
        // Length 0x0A = AD type + 9 data octets (0x17 + 8 text octets).
        let p = [0x0A, 0x24, 0x17, b'/', b'/', b'x', b'.', b't', b'e', b's', b't'];
        let d = one(&p).decode().unwrap();
        assert_eq!(
            d,
            AdData::Uri {
                scheme_code: 0x17,
                rest: "//x.test"
            }
        );
        assert!(one(&[0x01, 0x24]).decode().is_err());
    }

    #[test]
    fn raw_types() {
        let d = one(&[0x03, 0x10, 0xAB, 0xCD]).decode().unwrap();
        let AdData::Raw(s) = d else { panic!() };
        assert_eq!(s.ad_type(), AdType::SecurityManagerTkValue);
        let text = std::format!("{d:?}");
        assert!(!text.contains("171")); // 0xAB
        let u = one(&[0x02, 0x42, 0x00]).decode().unwrap();
        assert!(matches!(u, AdData::Raw(s) if s.ad_type() == AdType::Unknown(0x42)));
    }

    #[test]
    fn debug_redacts_uuid_list_octets() {
        // Complete 128-bit list with one UUID whose octets are all 0xA7
        // (decimal 167); Length 0x11 = AD type + 16 octets.
        let mut p = [0xA7u8; 18];
        p[0] = 0x11;
        p[1] = 0x07;
        let d = one(&p).decode().unwrap();
        let AdData::ServiceUuids { list, .. } = d else { panic!("not a UUID list") };
        assert_eq!(
            std::format!("{list:?}"),
            "UuidList { width: Bits128, len: 1, .. }"
        );
        let iter = list.iter();
        assert_eq!(
            std::format!("{iter:?}"),
            "UuidIter { width: Bits128, remaining: 1, .. }"
        );
        let text = std::format!("{d:?}");
        for needle in ["167", "A7", "a7"] {
            assert!(!text.contains(needle), "{needle} leaked in {text}");
        }
    }

    #[test]
    fn debug_redacts_name() {
        let d = one(&[0x04, 0x09, b'Q', b'Q', b'Q']).decode().unwrap();
        let text = std::format!("{d:?}");
        assert!(!text.contains("QQQ"));
    }
}
