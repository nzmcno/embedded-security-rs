//! Typed errors with the place they were found.

use core::fmt;

use crate::{HashAlgorithm, PurlError};

/// The text field an [`ErrorKind`] refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// Component identifier.
    Id,
    /// Component, tool or creator name.
    Name,
    /// Component or tool version.
    Version,
    /// Supplier name.
    Supplier,
    /// Component description.
    Description,
    /// SPDX document name.
    DocumentName,
    /// Name of an extracted license.
    LicenseName,
    /// Text of an extracted license.
    LicenseText,
}

impl Field {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Name => "name",
            Self::Version => "version",
            Self::Supplier => "supplier",
            Self::Description => "description",
            Self::DocumentName => "document name",
            Self::LicenseName => "license name",
            Self::LicenseText => "license text",
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The part of the input an [`Error`] refers to. Indexes are zero-based
/// positions in the slices the caller supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Location {
    /// Document-level data, or the output sink.
    Document,
    /// [`Inventory::root`](crate::Inventory::root).
    Root,
    /// An entry of [`Inventory::components`](crate::Inventory::components).
    Component(usize),
    /// An entry of [`Inventory::dependencies`](crate::Inventory::dependencies).
    Dependency(usize),
    /// An entry of [`SpdxHeader::creators`](crate::SpdxHeader::creators).
    Creator(usize),
    /// An entry given to [`CycloneDx::with_tools`](crate::CycloneDx::with_tools).
    Tool(usize),
    /// An entry given to
    /// [`SpdxTagValue::with_extracted_licenses`](crate::SpdxTagValue::with_extracted_licenses).
    ExtractedLicense(usize),
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document => f.write_str("document"),
            Self::Root => f.write_str("root component"),
            Self::Component(index) => write!(f, "component {index}"),
            Self::Dependency(index) => write!(f, "dependency {index}"),
            Self::Creator(index) => write!(f, "creator {index}"),
            Self::Tool(index) => write!(f, "tool {index}"),
            Self::ExtractedLicense(index) => write!(f, "extracted license {index}"),
        }
    }
}

/// What is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The field is empty or only whitespace.
    Blank(Field),
    /// A single-line SPDX field contains a line terminator.
    LineBreak(Field),
    /// An SPDX field contains a control character it may not hold.
    ControlCharacter(Field),
    /// An SPDX field contains a `<text>` or `</text>` delimiter that would
    /// change how the document is read.
    TextDelimiter(Field),
    /// The value is longer than the format allows.
    TooLong(Field),
    /// The id is reserved: `DOCUMENT` in SPDX, a `urn:cdx:` prefix in CycloneDX.
    ReservedId,
    /// Two components have the same id.
    DuplicateId {
        /// The earlier component.
        first: Location,
    },
    /// Two different ids become the same SPDX identifier after sanitising.
    IdCollision {
        /// The earlier component.
        first: Location,
    },
    /// The purl does not follow the purl grammar.
    InvalidPurl(PurlError),
    /// The digest has the wrong number of hex digits.
    HashLength {
        /// Algorithm of the checksum; see [`HashAlgorithm::hex_len`].
        algorithm: HashAlgorithm,
        /// Length supplied, in bytes.
        actual: usize,
    },
    /// The digest contains something other than hex digits.
    HashDigit(HashAlgorithm),
    /// One component has two checksums for the same algorithm.
    DuplicateHash(HashAlgorithm),
    /// The license is not a well-formed SPDX license expression.
    InvalidLicenseExpression,
    /// An extracted license id is not `LicenseRef-` plus letters, digits, `.` or `-`.
    InvalidLicenseRef,
    /// Two extracted licenses have the same id.
    DuplicateLicenseRef,
    /// The SPDX document uses a `LicenseRef-` that no extracted license defines.
    UndefinedLicenseRef,
    /// The license expression uses `DocumentRef-`; external documents are not supported.
    ExternalLicenseRef,
    /// The timestamp does not have the required RFC 3339 form.
    InvalidTimestamp,
    /// The serial number is not a UUID in 8-4-4-4-12 form.
    InvalidSerialNumber,
    /// The namespace is not an absolute URI without a `#`.
    InvalidNamespace,
    /// An SPDX document needs at least one creator.
    MissingCreator,
    /// The same tool is listed twice.
    DuplicateTool,
    /// A dependency record belongs to a component that is not in the inventory.
    UnknownDependent,
    /// A dependency target is not in the inventory.
    UnknownDependency {
        /// Position in [`Dependency::depends_on`](crate::Dependency::depends_on).
        target: usize,
    },
    /// Two dependency records belong to the same component.
    DuplicateDependent {
        /// Index of the earlier record.
        first: usize,
    },
    /// A dependency record lists the same target twice.
    DuplicateDependency {
        /// Position in [`Dependency::depends_on`](crate::Dependency::depends_on).
        target: usize,
    },
    /// The sink returned an error. The sink may hold partial output.
    Write,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blank(field) => write!(f, "{field} is blank"),
            Self::LineBreak(field) => write!(f, "{field} contains a line break"),
            Self::ControlCharacter(field) => write!(f, "{field} contains a control character"),
            Self::TextDelimiter(field) => write!(f, "{field} contains a text delimiter"),
            Self::TooLong(field) => write!(f, "{field} is too long"),
            Self::ReservedId => f.write_str("id is reserved"),
            Self::DuplicateId { first } => write!(f, "id is already used by {first}"),
            Self::IdCollision { first } => {
                write!(f, "sanitised id collides with the id of {first}")
            }
            Self::InvalidPurl(error) => write!(f, "{error}"),
            Self::HashLength { algorithm, actual } => write!(
                f,
                "{} digest needs {} hex digits, got {actual}",
                algorithm.cyclonedx_name(),
                algorithm.hex_len()
            ),
            Self::HashDigit(algorithm) => {
                write!(f, "{} digest is not hexadecimal", algorithm.cyclonedx_name())
            }
            Self::DuplicateHash(algorithm) => {
                write!(f, "more than one {} digest", algorithm.cyclonedx_name())
            }
            Self::InvalidLicenseExpression => f.write_str("invalid SPDX license expression"),
            Self::InvalidLicenseRef => f.write_str("invalid extracted license id"),
            Self::DuplicateLicenseRef => f.write_str("extracted license id is already used"),
            Self::UndefinedLicenseRef => f.write_str("license reference has no extracted license"),
            Self::ExternalLicenseRef => {
                f.write_str("license references to other documents are not supported")
            }
            Self::InvalidTimestamp => f.write_str("invalid timestamp"),
            Self::InvalidSerialNumber => f.write_str("serial number is not a UUID"),
            Self::InvalidNamespace => f.write_str("invalid document namespace"),
            Self::MissingCreator => f.write_str("no creator given"),
            Self::DuplicateTool => f.write_str("tool is already listed"),
            Self::UnknownDependent => f.write_str("dependent component is not in the inventory"),
            Self::UnknownDependency { target } => {
                write!(f, "dependency target {target} is not in the inventory")
            }
            Self::DuplicateDependent { first } => {
                write!(f, "component already has dependency record {first}")
            }
            Self::DuplicateDependency { target } => {
                write!(f, "dependency target {target} is listed twice")
            }
            Self::Write => f.write_str("output sink failed"),
        }
    }
}

/// A validation or output error.
///
/// Nothing has been written unless [`Error::kind`] is [`ErrorKind::Write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Error {
    /// What is wrong.
    pub kind: ErrorKind,
    /// Where it was found.
    pub location: Location,
}

impl Error {
    pub(crate) const fn new(kind: ErrorKind, location: Location) -> Self {
        Self { kind, location }
    }

    pub(crate) const fn document(kind: ErrorKind) -> Self {
        Self::new(kind, Location::Document)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.location, self.kind)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_names_place_and_problem() {
        let error = Error::new(ErrorKind::LineBreak(Field::Name), Location::Component(3));
        assert_eq!(error.to_string(), "component 3: name contains a line break");

        let error = Error::new(
            ErrorKind::HashLength { algorithm: HashAlgorithm::Sha256, actual: 40 },
            Location::Root,
        );
        assert_eq!(
            error.to_string(),
            "root component: SHA-256 digest needs 64 hex digits, got 40"
        );

        let error = Error::document(ErrorKind::Write);
        assert_eq!(error.to_string(), "document: output sink failed");
    }
}
