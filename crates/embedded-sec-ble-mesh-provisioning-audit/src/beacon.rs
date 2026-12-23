//! Unprovisioned device beacon (Mesh Protocol v1.1 section 3.10.2).

use core::fmt;

use crate::Error;

/// OOB Information field (Table 3.78): where the OOB data of the device can
/// be found. The field is a hint by the device and not authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OobInformation(u16);

impl OobInformation {
    /// Wraps the field value.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// `true` if the device sets the bit of this source.
    #[must_use]
    pub const fn contains(self, source: OobSource) -> bool {
        self.0 & (1 << source as u16) != 0
    }

    /// Sources the device names, in bit order.
    pub fn iter(self) -> impl Iterator<Item = OobSource> {
        OobSource::ALL
            .into_iter()
            .filter(move |source| self.contains(*source))
    }

    /// Reserved bits (9 and 10) that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u16 {
        self.0 & 0x0600
    }
}

/// One bit of [`OobInformation`]. The discriminant is the bit number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OobSource {
    /// Other.
    Other = 0,
    /// Electronic or URI.
    ElectronicOrUri = 1,
    /// 2D machine-readable code.
    TwoDimensionalCode = 2,
    /// Bar code.
    BarCode = 3,
    /// Near Field Communication.
    Nfc = 4,
    /// Number.
    Number = 5,
    /// String.
    String = 6,
    /// Certificate-based provisioning is supported.
    CertificateBasedProvisioning = 7,
    /// Provisioning records are supported.
    ProvisioningRecords = 8,
    /// On the box.
    OnBox = 11,
    /// Inside the box.
    InsideBox = 12,
    /// On a piece of paper.
    OnPaper = 13,
    /// Inside the manual.
    InsideManual = 14,
    /// On the device.
    OnDevice = 15,
}

impl OobSource {
    /// All defined sources in bit order.
    pub const ALL: [Self; 14] = [
        Self::Other,
        Self::ElectronicOrUri,
        Self::TwoDimensionalCode,
        Self::BarCode,
        Self::Nfc,
        Self::Number,
        Self::String,
        Self::CertificateBasedProvisioning,
        Self::ProvisioningRecords,
        Self::OnBox,
        Self::InsideBox,
        Self::OnPaper,
        Self::InsideManual,
        Self::OnDevice,
    ];
}

impl fmt::Display for OobSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Other => "other",
            Self::ElectronicOrUri => "electronic or URI",
            Self::TwoDimensionalCode => "2D code",
            Self::BarCode => "bar code",
            Self::Nfc => "NFC",
            Self::Number => "number",
            Self::String => "string",
            Self::CertificateBasedProvisioning => "certificate-based provisioning",
            Self::ProvisioningRecords => "provisioning records",
            Self::OnBox => "on box",
            Self::InsideBox => "inside box",
            Self::OnPaper => "on paper",
            Self::InsideManual => "inside manual",
            Self::OnDevice => "on device",
        })
    }
}

/// Contents of an unprovisioned device beacon.
///
/// The Device UUID never changes during the life of the product (section
/// 3.11.3), so it identifies the device. `Debug` hides it and the URI hash;
/// [`UnprovisionedBeacon::device_uuid`] is the one place that returns it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnprovisionedBeacon {
    device_uuid: [u8; 16],
    oob_information: OobInformation,
    uri_hash: Option<[u8; 4]>,
}

impl UnprovisionedBeacon {
    /// Parses the contents of the Mesh Beacon AD structure, starting at the
    /// beacon type octet: 19 octets, or 23 with a URI hash.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`], [`Error::NotUnprovisionedBeacon`] or
    /// [`Error::BeaconLength`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (&beacon_type, rest) = bytes.split_first().ok_or(Error::Empty)?;
        if beacon_type != 0x00 {
            return Err(Error::NotUnprovisionedBeacon { beacon_type });
        }
        let wrong_length = Error::BeaconLength {
            actual: bytes.len(),
        };
        let (common, tail) = rest.split_first_chunk::<18>().ok_or(wrong_length)?;
        let uri_hash = if tail.is_empty() {
            None
        } else {
            Some(<[u8; 4]>::try_from(tail).map_err(|_| wrong_length)?)
        };
        Ok(Self::from_common(common, uri_hash))
    }

    /// Parses the service data of the Mesh Provisioning Service (Table 7.3),
    /// without the service UUID: exactly 18 octets, no type and no URI hash.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] or [`Error::BeaconLength`].
    pub fn from_service_data(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Empty);
        }
        let common = <&[u8; 18]>::try_from(bytes).map_err(|_| Error::BeaconLength {
            actual: bytes.len(),
        })?;
        Ok(Self::from_common(common, None))
    }

    fn from_common(common: &[u8; 18], uri_hash: Option<[u8; 4]>) -> Self {
        let [device_uuid @ .., high, low] = *common;
        Self {
            device_uuid,
            oob_information: OobInformation(u16::from_be_bytes([high, low])),
            uri_hash,
        }
    }

    /// Device UUID. A lasting identifier of the device: do not log it without
    /// need.
    #[must_use]
    pub const fn device_uuid(&self) -> &[u8; 16] {
        &self.device_uuid
    }

    /// OOB Information field.
    #[must_use]
    pub const fn oob_information(&self) -> OobInformation {
        self.oob_information
    }

    /// URI hash, if the beacon has the field. Zephyr v4.5.1 always sends the
    /// field and fills it with zeros if there is no URI (`beacon.c:346-371`).
    #[must_use]
    pub const fn uri_hash(&self) -> Option<&[u8; 4]> {
        self.uri_hash.as_ref()
    }
}

impl fmt::Debug for UnprovisionedBeacon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnprovisionedBeacon")
            .field("device_uuid", &"<redacted>")
            .field("oob_information", &self.oob_information)
            .field("uri_hash", &self.uri_hash.map(|_| "<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    fn beacon(oob: u16, hash: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::from([0x00]);
        bytes.extend([0xA7_u8; 16]);
        bytes.extend(oob.to_be_bytes());
        bytes.extend(hash);
        bytes
    }

    #[test]
    fn parses_both_lengths() {
        let short = UnprovisionedBeacon::parse(&beacon(0x8020, &[])).unwrap();
        assert_eq!(short.device_uuid(), &[0xA7; 16]);
        assert_eq!(short.uri_hash(), None);
        assert!(short
            .oob_information()
            .iter()
            .eq([OobSource::Number, OobSource::OnDevice]));

        let long = UnprovisionedBeacon::parse(&beacon(0x0002, &[1, 2, 3, 4])).unwrap();
        assert_eq!(long.uri_hash(), Some(&[1, 2, 3, 4]));
        assert!(long.oob_information().contains(OobSource::ElectronicOrUri));
    }

    #[test]
    fn rejects_every_other_length() {
        let full = beacon(0, &[0; 8]);
        assert_eq!(UnprovisionedBeacon::parse(&[]), Err(Error::Empty));
        for length in 1..=full.len() {
            let result = UnprovisionedBeacon::parse(&full[..length]);
            if length == 19 || length == 23 {
                assert!(result.is_ok(), "length {length}");
            } else {
                assert_eq!(result, Err(Error::BeaconLength { actual: length }));
            }
        }
    }

    #[test]
    fn rejects_other_beacon_types() {
        for beacon_type in 1..=u8::MAX {
            assert_eq!(
                UnprovisionedBeacon::parse(&[beacon_type; 19]),
                Err(Error::NotUnprovisionedBeacon { beacon_type })
            );
        }
    }

    #[test]
    fn service_data_has_no_type_octet() {
        let mut data = [0x11; 18];
        data[16] = 0x01;
        data[17] = 0x80;
        let parsed = UnprovisionedBeacon::from_service_data(&data).unwrap();
        assert_eq!(parsed.oob_information().raw(), 0x0180);
        assert_eq!(parsed.uri_hash(), None);
        assert_eq!(
            UnprovisionedBeacon::from_service_data(&[]),
            Err(Error::Empty)
        );
        for length in [1, 17, 19, 22] {
            assert_eq!(
                UnprovisionedBeacon::from_service_data(&[0; 22][..length]),
                Err(Error::BeaconLength { actual: length })
            );
        }
    }

    #[test]
    fn bits_and_reserved_bits_cover_the_field() {
        let mut defined = 0u16;
        for source in OobSource::ALL {
            let information = OobInformation::from_raw(1 << source as u16);
            assert!(information.contains(source));
            assert_eq!(information.reserved_bits(), 0);
            defined |= information.raw();
        }
        assert_eq!(!defined, 0x0600);
        assert_eq!(OobInformation::from_raw(0xFFFF).reserved_bits(), 0x0600);
    }

    #[test]
    fn debug_hides_identifiers() {
        let parsed = UnprovisionedBeacon::parse(&beacon(0, &[0xA7; 4])).unwrap();
        let text = format!("{parsed:?}");
        assert!(text.contains("redacted"));
        // 0xA7 = 167
        assert!(!text.contains("167") && !text.to_lowercase().contains("a7"));
    }
}
