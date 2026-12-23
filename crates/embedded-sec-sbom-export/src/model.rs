//! The component inventory both writers read.

use crate::check::{checksums, not_blank};
use crate::license::check_expression;
use crate::purl::check_purl;
use crate::{Error, ErrorKind, Field, Location};

/// What a component is, as a CycloneDX 1.6 component type.
///
/// SPDX has fewer values; kinds without an equivalent are written as `OTHER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ComponentKind {
    /// A software application.
    Application,
    /// A software framework.
    Framework,
    /// A software library.
    Library,
    /// A container image.
    Container,
    /// A runtime platform. SPDX: `OTHER`.
    Platform,
    /// An operating system or RTOS.
    OperatingSystem,
    /// A hardware device, such as a chip or board.
    Device,
    /// Software that operates a device. SPDX: `OTHER`.
    DeviceDriver,
    /// Low-level device software.
    Firmware,
    /// A single file.
    File,
    /// A machine-learning model. SPDX: `OTHER`.
    MachineLearningModel,
    /// A collection of data. SPDX: `OTHER`.
    Data,
    /// A cryptographic asset. SPDX: `OTHER`.
    CryptographicAsset,
}

impl ComponentKind {
    pub(crate) const fn cyclonedx_name(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Framework => "framework",
            Self::Library => "library",
            Self::Container => "container",
            Self::Platform => "platform",
            Self::OperatingSystem => "operating-system",
            Self::Device => "device",
            Self::DeviceDriver => "device-driver",
            Self::Firmware => "firmware",
            Self::File => "file",
            Self::MachineLearningModel => "machine-learning-model",
            Self::Data => "data",
            Self::CryptographicAsset => "cryptographic-asset",
        }
    }

    /// `PrimaryPackagePurpose` value (SPDX 2.3 clause 7.24).
    pub(crate) const fn spdx_name(self) -> &'static str {
        match self {
            Self::Application => "APPLICATION",
            Self::Framework => "FRAMEWORK",
            Self::Library => "LIBRARY",
            Self::Container => "CONTAINER",
            Self::OperatingSystem => "OPERATING-SYSTEM",
            Self::Device => "DEVICE",
            Self::Firmware => "FIRMWARE",
            Self::File => "FILE",
            Self::Platform
            | Self::DeviceDriver
            | Self::MachineLearningModel
            | Self::Data
            | Self::CryptographicAsset => "OTHER",
        }
    }
}

/// Hash algorithms that both CycloneDX 1.6 and SPDX 2.3 define.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// MD5. Identifies a file; gives no tamper protection.
    Md5,
    /// SHA-1. Identifies a file; gives no tamper protection.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// BLAKE2b with a 256-bit digest.
    Blake2b256,
    /// BLAKE2b with a 384-bit digest.
    Blake2b384,
    /// BLAKE2b with a 512-bit digest.
    Blake2b512,
    /// BLAKE3 with its default 256-bit digest.
    Blake3,
}

impl HashAlgorithm {
    /// Number of hex digits in a digest.
    #[must_use]
    pub const fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha1 => 40,
            Self::Sha256 | Self::Sha3_256 | Self::Blake2b256 | Self::Blake3 => 64,
            Self::Sha384 | Self::Sha3_384 | Self::Blake2b384 => 96,
            Self::Sha512 | Self::Sha3_512 | Self::Blake2b512 => 128,
        }
    }

    pub(crate) const fn cyclonedx_name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
            Self::Blake2b256 => "BLAKE2b-256",
            Self::Blake2b384 => "BLAKE2b-384",
            Self::Blake2b512 => "BLAKE2b-512",
            Self::Blake3 => "BLAKE3",
        }
    }

    /// `PackageChecksum` algorithm (SPDX 2.3 clause 7.10).
    pub(crate) const fn spdx_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
            // The remaining names are the same in both formats.
            _ => self.cyclonedx_name(),
        }
    }
}

/// A digest of a component, computed by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checksum<'a> {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Digest as hex digits in either case. Written in lower case.
    pub hex: &'a str,
}

/// Who supplied a component.
///
/// CycloneDX output keeps only the name, not whether it is a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Supplier<'a> {
    /// An organization.
    Organization(&'a str),
    /// A person.
    Person(&'a str),
}

impl<'a> Supplier<'a> {
    pub(crate) const fn name(self) -> &'a str {
        match self {
            Self::Organization(name) | Self::Person(name) => name,
        }
    }
}

/// The license the component's authors declare.
///
/// CycloneDX output has no license entry for `NoAssertion` and `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum License<'a> {
    /// Unknown, or deliberately not stated.
    #[default]
    NoAssertion,
    /// The component contains no license information.
    None,
    /// An SPDX license expression.
    Expression(&'a str),
}

/// One component.
///
/// Build it with [`Component::new`] and the `with_` methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Component<'a> {
    /// Identifier, unique in the inventory. Used by [`Dependency`], as the
    /// CycloneDX `bom-ref`, and through [`SpdxId`](crate::SpdxId) as the SPDX
    /// identifier.
    pub id: &'a str,
    /// What the component is.
    pub kind: ComponentKind,
    /// Name.
    pub name: &'a str,
    /// Version, if known.
    pub version: Option<&'a str>,
    /// Supplier, if known.
    pub supplier: Option<Supplier<'a>>,
    /// Description. May have several lines.
    pub description: Option<&'a str>,
    /// Declared license.
    pub license: License<'a>,
    /// Package URL; see [`check_purl`](crate::check_purl).
    pub purl: Option<&'a str>,
    /// Digests, at most one for each algorithm.
    pub checksums: &'a [Checksum<'a>],
}

impl<'a> Component<'a> {
    /// Creates a component without optional data.
    #[must_use]
    pub const fn new(id: &'a str, kind: ComponentKind, name: &'a str) -> Self {
        Self {
            id,
            kind,
            name,
            version: None,
            supplier: None,
            description: None,
            license: License::NoAssertion,
            purl: None,
            checksums: &[],
        }
    }

    /// Sets the version.
    #[must_use]
    pub const fn with_version(mut self, version: &'a str) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the supplier.
    #[must_use]
    pub const fn with_supplier(mut self, supplier: Supplier<'a>) -> Self {
        self.supplier = Some(supplier);
        self
    }

    /// Sets the description.
    #[must_use]
    pub const fn with_description(mut self, description: &'a str) -> Self {
        self.description = Some(description);
        self
    }

    /// Sets the declared license.
    #[must_use]
    pub const fn with_license(mut self, license: License<'a>) -> Self {
        self.license = license;
        self
    }

    /// Sets the package URL.
    #[must_use]
    pub const fn with_purl(mut self, purl: &'a str) -> Self {
        self.purl = Some(purl);
        self
    }

    /// Sets the digests.
    #[must_use]
    pub const fn with_checksums(mut self, checksums: &'a [Checksum<'a>]) -> Self {
        self.checksums = checksums;
        self
    }

    /// Checks that do not depend on the output format.
    fn validate(&self) -> Result<(), ErrorKind> {
        not_blank(self.id, Field::Id)?;
        not_blank(self.name, Field::Name)?;
        if let Some(version) = self.version {
            not_blank(version, Field::Version)?;
        }
        if let Some(supplier) = self.supplier {
            not_blank(supplier.name(), Field::Supplier)?;
        }
        if let Some(description) = self.description {
            not_blank(description, Field::Description)?;
        }
        if let License::Expression(expression) = self.license {
            check_expression(expression)?;
        }
        if let Some(purl) = self.purl {
            check_purl(purl).map_err(ErrorKind::InvalidPurl)?;
        }
        checksums(self.checksums)
    }
}

/// The direct dependencies of one component.
///
/// A component with an empty `depends_on` is known to have no dependencies. A
/// component without a `Dependency` record has unknown dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dependency<'a> {
    /// [`Component::id`] of the component that has the dependencies.
    pub component: &'a str,
    /// [`Component::id`] of each direct dependency.
    pub depends_on: &'a [&'a str],
}

/// Everything an SBOM describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inventory<'a> {
    /// The product the SBOM is about, such as a firmware image.
    pub root: Component<'a>,
    /// The components it consists of, without the root.
    pub components: &'a [Component<'a>],
    /// Dependency records for the root and the components.
    pub dependencies: &'a [Dependency<'a>],
}

impl<'a> Inventory<'a> {
    /// The root, then the components in caller order.
    pub(crate) fn all(&self) -> impl Iterator<Item = (Location, &Component<'a>)> + '_ {
        core::iter::once((Location::Root, &self.root)).chain(
            self.components
                .iter()
                .enumerate()
                .map(|(index, component)| (Location::Component(index), component)),
        )
    }

    fn contains(&self, id: &str) -> bool {
        self.all().any(|(_, component)| component.id == id)
    }

    /// Checks that do not depend on the output format.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        for (index, (location, component)) in self.all().enumerate() {
            component
                .validate()
                .map_err(|kind| Error::new(kind, location))?;
            let earlier = self
                .all()
                .take(index)
                .find(|(_, earlier)| earlier.id == component.id);
            if let Some((first, _)) = earlier {
                return Err(Error::new(ErrorKind::DuplicateId { first }, location));
            }
        }
        for (index, dependency) in self.dependencies.iter().enumerate() {
            self.validate_dependency(index, dependency)
                .map_err(|kind| Error::new(kind, Location::Dependency(index)))?;
        }
        Ok(())
    }

    fn validate_dependency(
        &self,
        index: usize,
        dependency: &Dependency<'_>,
    ) -> Result<(), ErrorKind> {
        if !self.contains(dependency.component) {
            return Err(ErrorKind::UnknownDependent);
        }
        let earlier = self
            .dependencies
            .iter()
            .take(index)
            .position(|earlier| earlier.component == dependency.component);
        if let Some(first) = earlier {
            return Err(ErrorKind::DuplicateDependent { first });
        }
        for (target, id) in dependency.depends_on.iter().enumerate() {
            if !self.contains(id) {
                return Err(ErrorKind::UnknownDependency { target });
            }
            if dependency.depends_on.iter().take(target).any(|earlier| earlier == id) {
                return Err(ErrorKind::DuplicateDependency { target });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Component<'static> = Component::new("fw", ComponentKind::Firmware, "fw");
    const LIB: Component<'static> = Component::new("lib", ComponentKind::Library, "lib");

    fn check(
        components: &[Component<'_>],
        dependencies: &[Dependency<'_>],
    ) -> Result<(), Error> {
        Inventory { root: ROOT, components, dependencies }.validate()
    }

    #[test]
    fn duplicate_ids_name_the_first_user() {
        assert_eq!(check(&[LIB], &[]), Ok(()));
        assert_eq!(
            check(&[ROOT], &[]),
            Err(Error::new(
                ErrorKind::DuplicateId { first: Location::Root },
                Location::Component(0)
            ))
        );
        assert_eq!(
            check(&[LIB, LIB], &[]),
            Err(Error::new(
                ErrorKind::DuplicateId { first: Location::Component(0) },
                Location::Component(1)
            ))
        );
    }

    #[test]
    fn dependency_references_must_resolve_and_be_unique() {
        let fw = |depends_on| Dependency { component: "fw", depends_on };
        let error = |kind, index| -> Result<(), Error> {
            Err(Error::new(kind, Location::Dependency(index)))
        };

        assert_eq!(check(&[LIB], &[fw(&["lib"])]), Ok(()));
        assert_eq!(check(&[LIB], &[fw(&[])]), Ok(()));
        assert_eq!(
            check(&[LIB], &[fw(&["lib", "Lib"])]),
            error(ErrorKind::UnknownDependency { target: 1 }, 0)
        );
        assert_eq!(
            check(&[LIB], &[fw(&["lib", "lib"])]),
            error(ErrorKind::DuplicateDependency { target: 1 }, 0)
        );
        assert_eq!(
            check(&[LIB], &[Dependency { component: "gone", depends_on: &[] }]),
            error(ErrorKind::UnknownDependent, 0)
        );
        assert_eq!(
            check(&[LIB], &[fw(&["lib"]), fw(&[])]),
            error(ErrorKind::DuplicateDependent { first: 0 }, 1)
        );
    }

    #[test]
    fn component_fields_are_checked() {
        let kind = |component: Component<'_>| check(&[component], &[]).map_err(|e| e.kind);

        assert_eq!(kind(LIB.with_version(" ")), Err(ErrorKind::Blank(Field::Version)));
        assert_eq!(
            kind(LIB.with_supplier(Supplier::Person(""))),
            Err(ErrorKind::Blank(Field::Supplier))
        );
        assert_eq!(kind(LIB.with_description("")), Err(ErrorKind::Blank(Field::Description)));
        assert_eq!(
            kind(LIB.with_license(License::Expression("MIT OR"))),
            Err(ErrorKind::InvalidLicenseExpression)
        );
        assert_eq!(
            kind(LIB.with_purl("pkg:cargo")),
            Err(ErrorKind::InvalidPurl(crate::PurlError::Name))
        );
        assert_eq!(
            kind(Component::new("", ComponentKind::Library, "x")),
            Err(ErrorKind::Blank(Field::Id))
        );
        assert_eq!(
            kind(Component::new("x", ComponentKind::Library, "")),
            Err(ErrorKind::Blank(Field::Name))
        );
    }

    #[test]
    fn hash_names_differ_only_for_sha1_and_sha2() {
        assert_eq!(HashAlgorithm::Sha256.cyclonedx_name(), "SHA-256");
        assert_eq!(HashAlgorithm::Sha256.spdx_name(), "SHA256");
        assert_eq!(HashAlgorithm::Sha3_256.spdx_name(), "SHA3-256");
        assert_eq!(HashAlgorithm::Blake2b384.spdx_name(), "BLAKE2b-384");
    }
}
