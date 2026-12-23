//! Name and GeneralNames structure (RFC 5280 §4.1.2.4, §4.2.1.6, §5.3.3).
//!
//! Names are validated structurally and otherwise kept as raw DER. Matching
//! is a byte comparison; RFC 5280 §7.1 string preparation is not implemented.

use core::fmt;
use core::iter::FusedIterator;

use crate::der::{Reader, TAG_CONTEXT_4_CONSTRUCTED, TAG_OID, TAG_SEQUENCE, TAG_SET};
use crate::Error;

/// Maximum number of attributes accepted in one distinguished name.
pub const MAX_NAME_ATTRIBUTES: usize = 64;

/// Maximum number of GeneralName values accepted in one GeneralNames list.
pub const MAX_GENERAL_NAMES: usize = 64;

/// Highest GeneralName context tag number (`registeredID [8]`).
const LAST_GENERAL_NAME_TAG: u8 = 8;

/// Checks the content of `Name ::= SEQUENCE OF SET OF SEQUENCE { type, value }`.
pub(crate) fn validate_name(content: &[u8]) -> Result<(), Error> {
    let mut attributes: usize = 0;
    let mut rdns = Reader::new(content);
    while !rdns.is_empty() {
        let mut rdn = Reader::new(rdns.read_expected(TAG_SET)?);
        while !rdn.is_empty() {
            attributes = attributes.saturating_add(1);
            if attributes > MAX_NAME_ATTRIBUTES {
                return Err(Error::LimitExceeded);
            }
            let mut attribute = Reader::new(rdn.read_expected(TAG_SEQUENCE)?);
            attribute.read_expected(TAG_OID)?;
            attribute.read_any()?;
            attribute.finish()?;
        }
    }
    Ok(())
}

/// A structurally validated GeneralNames list.
///
/// `Debug` prints only the length; names can identify people and devices.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct GeneralNames<'a> {
    content: &'a [u8],
}

impl<'a> GeneralNames<'a> {
    /// Validates the content octets of a GeneralNames SEQUENCE.
    pub(crate) fn from_content(content: &'a [u8]) -> Result<Self, Error> {
        let mut count: usize = 0;
        let mut names = Reader::new(content);
        while !names.is_empty() {
            count = count.saturating_add(1);
            if count > MAX_GENERAL_NAMES {
                return Err(Error::LimitExceeded);
            }
            let name = names.read_any()?;
            if name.tag & 0xC0 != 0x80 || name.tag & 0x1F > LAST_GENERAL_NAME_TAG {
                return Err(Error::InvalidExtension);
            }
            if name.tag == TAG_CONTEXT_4_CONSTRUCTED {
                // Name is a CHOICE, so [4] is an EXPLICIT tag around it.
                let mut explicit = Reader::new(name.value);
                validate_name(explicit.read_expected(TAG_SEQUENCE)?)?;
                explicit.finish()?;
            }
        }
        if count == 0 {
            // GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
            return Err(Error::InvalidExtension);
        }
        Ok(Self { content })
    }

    /// The concatenated GeneralName elements (content of the SEQUENCE).
    #[must_use]
    pub const fn content(&self) -> &'a [u8] {
        self.content
    }

    /// The directoryName entries, each as a complete DER `Name`.
    #[must_use]
    pub const fn directory_names(&self) -> DirectoryNames<'a> {
        DirectoryNames {
            rest: Reader::new(self.content),
        }
    }
}

impl fmt::Debug for GeneralNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneralNames")
            .field("octets", &self.content.len())
            .finish_non_exhaustive()
    }
}

/// Iterator over the directoryName entries of a [`GeneralNames`] list; yields
/// the complete DER encoding of each `Name`.
#[derive(Clone)]
pub struct DirectoryNames<'a> {
    rest: Reader<'a>,
}

impl<'a> Iterator for DirectoryNames<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            // The list was validated, so errors cannot occur; stop if one does.
            let Ok(name) = self.rest.read_any() else {
                self.rest = Reader::new(&[]);
                return None;
            };
            if name.tag == TAG_CONTEXT_4_CONSTRUCTED {
                if let Ok(directory_name) = Reader::new(name.value).read_tlv(TAG_SEQUENCE) {
                    return Some(directory_name.raw);
                }
            }
        }
        None
    }
}

impl FusedIterator for DirectoryNames<'_> {}

impl fmt::Debug for DirectoryNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryNames").finish_non_exhaustive()
    }
}

/// Which certificate issuer a revoked entry belongs to (RFC 5280 §5.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryIssuer<'a> {
    /// No certificateIssuer extension has appeared yet: the entry belongs to
    /// the CRL issuer.
    CrlIssuer,
    /// The names from the certificateIssuer extension of this entry, or of
    /// the closest preceding entry that had one.
    Named(GeneralNames<'a>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    /// Name with one CN attribute, value UTF8String "A".
    const NAME_A: &[u8] = &[
        0x30, 0x0C, // Name, 12 octets
        0x31, 0x0A, // RelativeDistinguishedName
        0x30, 0x08, // AttributeTypeAndValue
        0x06, 0x03, 0x55, 0x04, 0x03, // 2.5.4.3
        0x0C, 0x01, 0x41, // UTF8String "A"
    ];

    #[test]
    fn valid_and_empty_names() {
        assert_eq!(validate_name(&NAME_A[2..]), Ok(()));
        assert_eq!(validate_name(&[]), Ok(()));
    }

    #[test]
    fn malformed_names() {
        // RDN is a SEQUENCE instead of a SET.
        assert_eq!(
            validate_name(&[0x30, 0x00]),
            Err(Error::UnexpectedTag { expected: TAG_SET, found: TAG_SEQUENCE })
        );
        // Attribute without a value.
        assert_eq!(
            validate_name(&[0x31, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03]),
            Err(Error::Truncated)
        );
        // Attribute with a third element.
        assert_eq!(
            validate_name(&[
                0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x00, 0x0C, 0x00
            ]),
            Err(Error::TrailingData)
        );
    }

    #[test]
    fn attribute_limit() {
        // SET { SEQUENCE { OID 2.5, NULL } }: 06 01 55 05 00 is 5 octets.
        let rdn = [0x31, 0x07, 0x30, 0x05, 0x06, 0x01, 0x55, 0x05, 0x00];
        assert_eq!(validate_name(&rdn.repeat(MAX_NAME_ATTRIBUTES)), Ok(()));
        assert_eq!(
            validate_name(&rdn.repeat(MAX_NAME_ATTRIBUTES + 1)),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn directory_names_skip_other_forms() {
        // dNSName "a" ([2] IA5String), then directoryName ([4] EXPLICIT Name).
        let mut content = Vec::from([0x82, 0x01, 0x61, 0xA4, 0x0E]);
        content.extend_from_slice(NAME_A);
        let names = GeneralNames::from_content(&content).unwrap();
        let found: Vec<&[u8]> = names.directory_names().collect();
        assert_eq!(found, [NAME_A]);
        assert_eq!(names.content().len(), content.len());
        assert_eq!(
            format!("{names:?}"),
            "GeneralNames { octets: 19, .. }"
        );
    }

    #[test]
    fn general_names_rejects_bad_lists() {
        assert_eq!(GeneralNames::from_content(&[]), Err(Error::InvalidExtension));
        // Universal tag.
        assert_eq!(
            GeneralNames::from_content(&[0x0C, 0x01, 0x41]),
            Err(Error::InvalidExtension)
        );
        // Context tag [9] does not exist.
        assert_eq!(
            GeneralNames::from_content(&[0x89, 0x00]),
            Err(Error::InvalidExtension)
        );
        // Empty directoryName wrapper.
        assert_eq!(
            GeneralNames::from_content(&[0xA4, 0x00]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn general_name_limit() {
        let one = [0x82, 0x00];
        assert!(GeneralNames::from_content(&one.repeat(MAX_GENERAL_NAMES)).is_ok());
        assert_eq!(
            GeneralNames::from_content(&one.repeat(MAX_GENERAL_NAMES + 1)),
            Err(Error::LimitExceeded)
        );
    }
}
