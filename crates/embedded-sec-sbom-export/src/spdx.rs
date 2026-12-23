//! SPDX 2.3 tag-value writer.

use core::fmt::{self, Write};

use crate::check::{delimited_text, is_document_namespace, single_line, timestamp, TimestampForm};
use crate::json::write_lowercase;
use crate::license::{is_document_ref, is_license_ref, references};
use crate::{
    Component, Error, ErrorKind, Field, Inventory, License, Location, SpdxId, Supplier, Tool,
};

/// Who or what created an SPDX document (SPDX 2.3 clause 6.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Creator<'a> {
    /// A person.
    Person(&'a str),
    /// An organization.
    Organization(&'a str),
    /// A software tool.
    Tool(Tool<'a>),
}

/// The document-level data SPDX requires. The caller supplies all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdxHeader<'a> {
    /// Document name.
    pub name: &'a str,
    /// An absolute URI without `#`, unique for this version of the document.
    pub namespace: &'a str,
    /// Creation time in the form `YYYY-MM-DDThh:mm:ssZ`.
    pub created: &'a str,
    /// Creators; at least one.
    pub creators: &'a [Creator<'a>],
}

/// A license that is not on the SPDX License List (SPDX 2.3 clause 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractedLicense<'a> {
    /// Identifier as used in license expressions, such as `LicenseRef-vendor`.
    pub id: &'a str,
    /// Name of the license, if it has one.
    pub name: Option<&'a str>,
    /// License text. May have several lines.
    pub text: &'a str,
}

/// An SPDX 2.3 document in the tag-value format.
///
/// Component ids are written as [`SpdxId`]s. Two ids that become the same
/// identifier are an error.
///
/// SPDX 2.3 clause 6.2 places the metadata of every SPDX document under
/// CC0-1.0, and the output says so.
///
/// ```rust
/// use embedded_sec_sbom_export::{
///     Component, ComponentKind, Creator, Inventory, SpdxHeader, SpdxTagValue,
/// };
///
/// let inventory = Inventory {
///     root: Component::new("fw", ComponentKind::Firmware, "sensor-fw"),
///     components: &[],
///     dependencies: &[],
/// };
/// let header = SpdxHeader {
///     name: "sensor-fw",
///     namespace: "https://example.com/spdx/sensor-fw-1",
///     created: "2026-12-23T00:00:00Z",
///     creators: &[Creator::Organization("Example Devices")],
/// };
/// let mut out = String::new();
/// SpdxTagValue::new(&inventory, header).write_to(&mut out)?;
/// assert!(out.starts_with("SPDXVersion: SPDX-2.3\n"));
/// # Ok::<(), embedded_sec_sbom_export::Error>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct SpdxTagValue<'a> {
    inventory: &'a Inventory<'a>,
    header: SpdxHeader<'a>,
    extracted_licenses: &'a [ExtractedLicense<'a>],
}

impl<'a> SpdxTagValue<'a> {
    /// Creates a document.
    #[must_use]
    pub const fn new(inventory: &'a Inventory<'a>, header: SpdxHeader<'a>) -> Self {
        Self {
            inventory,
            header,
            extracted_licenses: &[],
        }
    }

    /// Sets the text of the `LicenseRef-` licenses that components use. SPDX
    /// requires an entry for each of them.
    #[must_use]
    pub const fn with_extracted_licenses(mut self, licenses: &'a [ExtractedLicense<'a>]) -> Self {
        self.extracted_licenses = licenses;
        self
    }

    /// Checks the whole document without writing anything.
    ///
    /// # Errors
    ///
    /// The first problem found; never [`ErrorKind::Write`].
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_header()?;
        self.inventory.validate()?;
        self.validate_extracted_licenses()?;
        for (index, (location, component)) in self.inventory.all().enumerate() {
            let id = self
                .validate_component(component)
                .map_err(|kind| Error::new(kind, location))?;
            let earlier = self
                .inventory
                .all()
                .take(index)
                .find(|(_, earlier)| SpdxId::new(earlier.id) == Ok(id));
            if let Some((first, _)) = earlier {
                return Err(Error::new(ErrorKind::IdCollision { first }, location));
            }
        }
        Ok(())
    }

    fn validate_header(&self) -> Result<(), Error> {
        let header = &self.header;
        single_line(header.name, Field::DocumentName).map_err(Error::document)?;
        if !is_document_namespace(header.namespace) {
            return Err(Error::document(ErrorKind::InvalidNamespace));
        }
        if timestamp(header.created) != Some(TimestampForm::UtcSeconds) {
            return Err(Error::document(ErrorKind::InvalidTimestamp));
        }
        if header.creators.is_empty() {
            return Err(Error::document(ErrorKind::MissingCreator));
        }
        for (index, creator) in header.creators.iter().enumerate() {
            validate_creator(creator)
                .map_err(|kind| Error::new(kind, Location::Creator(index)))?;
        }
        Ok(())
    }

    fn validate_extracted_licenses(&self) -> Result<(), Error> {
        for (index, license) in self.extracted_licenses.iter().enumerate() {
            let error = |kind| Error::new(kind, Location::ExtractedLicense(index));
            if !is_license_ref(license.id) {
                return Err(error(ErrorKind::InvalidLicenseRef));
            }
            if self
                .extracted_licenses
                .iter()
                .take(index)
                .any(|earlier| earlier.id == license.id)
            {
                return Err(error(ErrorKind::DuplicateLicenseRef));
            }
            if let Some(name) = license.name {
                single_line(name, Field::LicenseName).map_err(error)?;
            }
            delimited_text(license.text, Field::LicenseText).map_err(error)?;
        }
        Ok(())
    }

    /// Adds the SPDX rules to the checks of [`Inventory::validate`].
    fn validate_component<'c>(&self, component: &Component<'c>) -> Result<SpdxId<'c>, ErrorKind> {
        let id = SpdxId::new(component.id)?;
        single_line(component.name, Field::Name)?;
        if let Some(version) = component.version {
            single_line(version, Field::Version)?;
        }
        if let Some(supplier) = component.supplier {
            single_line(supplier.name(), Field::Supplier)?;
        }
        if let Some(description) = component.description {
            delimited_text(description, Field::Description)?;
        }
        if let License::Expression(expression) = component.license {
            for reference in references(expression) {
                if is_document_ref(reference) {
                    return Err(ErrorKind::ExternalLicenseRef);
                }
                if !self.extracted_licenses.iter().any(|l| l.id == reference) {
                    return Err(ErrorKind::UndefinedLicenseRef);
                }
            }
        }
        Ok(id)
    }

    /// Validates the document and writes it to `out`.
    ///
    /// # Errors
    ///
    /// The same errors as [`SpdxTagValue::validate`], with nothing written, or
    /// [`ErrorKind::Write`] if `out` fails, after which `out` may hold part of
    /// the document.
    pub fn write_to<W: Write + ?Sized>(&self, out: &mut W) -> Result<(), Error> {
        self.validate()?;
        self.emit(out)
            .map_err(|_| Error::document(ErrorKind::Write))
    }

    fn emit<W: Write + ?Sized>(&self, out: &mut W) -> fmt::Result {
        let header = &self.header;
        out.write_str("SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\n")?;
        writeln!(out, "DocumentName: {}", header.name)?;
        writeln!(out, "DocumentNamespace: {}", header.namespace)?;
        for creator in header.creators {
            match creator {
                Creator::Person(name) => writeln!(out, "Creator: Person: {name}")?,
                Creator::Organization(name) => writeln!(out, "Creator: Organization: {name}")?,
                Creator::Tool(tool) => {
                    writeln!(out, "Creator: Tool: {}-{}", tool.name, tool.version)?;
                }
            }
        }
        writeln!(out, "Created: {}", header.created)?;

        for (_, component) in self.inventory.all() {
            write_package(out, component)?;
        }
        for license in self.extracted_licenses {
            writeln!(out, "\nLicenseID: {}", license.id)?;
            writeln!(out, "ExtractedText: <text>{}</text>", license.text)?;
            if let Some(name) = license.name {
                writeln!(out, "LicenseName: {name}")?;
            }
        }

        out.write_str("\nRelationship: SPDXRef-DOCUMENT DESCRIBES ")?;
        writeln!(out, "{}", element(self.inventory.root.id)?)?;
        for dependency in self.inventory.dependencies {
            let from = element(dependency.component)?;
            if dependency.depends_on.is_empty() {
                writeln!(out, "Relationship: {from} DEPENDS_ON NONE")?;
            }
            for id in dependency.depends_on {
                writeln!(out, "Relationship: {from} DEPENDS_ON {}", element(id)?)?;
            }
        }
        Ok(())
    }
}

/// The identifier of a component that passed validation.
fn element(id: &str) -> Result<SpdxId<'_>, fmt::Error> {
    SpdxId::new(id).map_err(|_| fmt::Error)
}

fn validate_creator(creator: &Creator<'_>) -> Result<(), ErrorKind> {
    match creator {
        Creator::Person(name) | Creator::Organization(name) => single_line(name, Field::Name),
        Creator::Tool(tool) => {
            single_line(tool.name, Field::Name)?;
            single_line(tool.version, Field::Version)
        }
    }
}

/// Writes one package section, starting with a blank line (clause 7).
fn write_package<W: Write + ?Sized>(out: &mut W, component: &Component<'_>) -> fmt::Result {
    writeln!(out, "\nPackageName: {}", component.name)?;
    writeln!(out, "SPDXID: {}", element(component.id)?)?;
    if let Some(version) = component.version {
        writeln!(out, "PackageVersion: {version}")?;
    }
    match component.supplier {
        Some(Supplier::Organization(name)) => {
            writeln!(out, "PackageSupplier: Organization: {name}")?;
        }
        Some(Supplier::Person(name)) => writeln!(out, "PackageSupplier: Person: {name}")?,
        None => out.write_str("PackageSupplier: NOASSERTION\n")?,
    }
    out.write_str("PackageDownloadLocation: NOASSERTION\nFilesAnalyzed: false\n")?;
    for checksum in component.checksums {
        write!(out, "PackageChecksum: {}: ", checksum.algorithm.spdx_name())?;
        write_lowercase(out, checksum.hex)?;
        out.write_char('\n')?;
    }
    let license = match component.license {
        License::NoAssertion => "NOASSERTION",
        License::None => "NONE",
        License::Expression(expression) => expression,
    };
    writeln!(out, "PackageLicenseDeclared: {license}")?;
    if let Some(description) = component.description {
        writeln!(out, "PackageDescription: <text>{description}</text>")?;
    }
    if let Some(purl) = component.purl {
        writeln!(out, "ExternalRef: PACKAGE-MANAGER purl {purl}")?;
    }
    writeln!(out, "PrimaryPackagePurpose: {}", component.kind.spdx_name())
}
