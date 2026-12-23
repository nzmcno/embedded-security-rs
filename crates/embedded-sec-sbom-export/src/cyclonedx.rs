//! CycloneDX 1.6 JSON writer.

use core::fmt::{self, Write};
use core::num::NonZeroU32;

use crate::check::{is_uuid, not_blank, timestamp};
use crate::json::{write_lowercase, write_string};
use crate::{Component, Error, ErrorKind, Field, Inventory, License, Location};

/// `maxLength` of a version in the CycloneDX 1.6 schema, in characters.
const MAX_VERSION_CHARS: usize = 1024;

/// A software tool that helped to create the SBOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool<'a> {
    /// Tool name.
    pub name: &'a str,
    /// Tool version.
    pub version: &'a str,
}

/// A CycloneDX 1.6 JSON document.
///
/// The output is compact JSON without a trailing newline. Component ids are
/// written verbatim as `bom-ref`. Equal input gives equal output.
///
/// ```rust
/// use embedded_sec_sbom_export::{Component, ComponentKind, CycloneDx, Inventory};
///
/// let inventory = Inventory {
///     root: Component::new("fw", ComponentKind::Firmware, "sensor-fw"),
///     components: &[],
///     dependencies: &[],
/// };
/// let mut out = String::new();
/// CycloneDx::new(&inventory).write_to(&mut out)?;
/// assert!(out.contains(r#""specVersion":"1.6""#));
/// # Ok::<(), embedded_sec_sbom_export::Error>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct CycloneDx<'a> {
    inventory: &'a Inventory<'a>,
    timestamp: Option<&'a str>,
    serial_number: Option<&'a str>,
    bom_version: NonZeroU32,
    tools: &'a [Tool<'a>],
}

impl<'a> CycloneDx<'a> {
    /// Creates a document with BOM version 1 and no optional metadata.
    #[must_use]
    pub const fn new(inventory: &'a Inventory<'a>) -> Self {
        Self {
            inventory,
            timestamp: None,
            serial_number: None,
            bom_version: NonZeroU32::MIN,
            tools: &[],
        }
    }

    /// Sets the creation time, an RFC 3339 `date-time` with upper-case `T` and `Z`.
    #[must_use]
    pub const fn with_timestamp(mut self, timestamp: &'a str) -> Self {
        self.timestamp = Some(timestamp);
        self
    }

    /// Sets the serial number, a UUID such as
    /// `3e671687-395b-41f5-a30f-a58921a69b79` without the `urn:uuid:` prefix.
    ///
    /// The caller must make it unique for each BOM.
    #[must_use]
    pub const fn with_serial_number(mut self, uuid: &'a str) -> Self {
        self.serial_number = Some(uuid);
        self
    }

    /// Sets the version of this BOM, which grows when a BOM with the same
    /// serial number is changed.
    #[must_use]
    pub const fn with_bom_version(mut self, version: NonZeroU32) -> Self {
        self.bom_version = version;
        self
    }

    /// Sets the tools that created the BOM.
    #[must_use]
    pub const fn with_tools(mut self, tools: &'a [Tool<'a>]) -> Self {
        self.tools = tools;
        self
    }

    /// Checks the whole document without writing anything.
    ///
    /// # Errors
    ///
    /// The first problem found; never [`ErrorKind::Write`].
    pub fn validate(&self) -> Result<(), Error> {
        if self.timestamp.is_some_and(|t| timestamp(t).is_none()) {
            return Err(Error::document(ErrorKind::InvalidTimestamp));
        }
        if self.serial_number.is_some_and(|uuid| !is_uuid(uuid)) {
            return Err(Error::document(ErrorKind::InvalidSerialNumber));
        }
        for (index, tool) in self.tools.iter().enumerate() {
            validate_tool(tool).map_err(|kind| Error::new(kind, Location::Tool(index)))?;
            if self.tools.iter().take(index).any(|earlier| earlier == tool) {
                return Err(Error::new(ErrorKind::DuplicateTool, Location::Tool(index)));
            }
        }
        self.inventory.validate()?;
        for (location, component) in self.inventory.all() {
            // The schema reserves this prefix for links to other BOMs.
            if component.id.starts_with("urn:cdx:") {
                return Err(Error::new(ErrorKind::ReservedId, location));
            }
            if let Some(version) = component.version {
                check_version_length(version).map_err(|kind| Error::new(kind, location))?;
            }
        }
        Ok(())
    }

    /// Validates the document and writes it to `out`.
    ///
    /// # Errors
    ///
    /// The same errors as [`CycloneDx::validate`], with nothing written, or
    /// [`ErrorKind::Write`] if `out` fails, after which `out` may hold part of
    /// the document.
    pub fn write_to<W: Write + ?Sized>(&self, out: &mut W) -> Result<(), Error> {
        self.validate()?;
        self.emit(out)
            .map_err(|_| Error::document(ErrorKind::Write))
    }

    fn emit<W: Write + ?Sized>(&self, out: &mut W) -> fmt::Result {
        out.write_str(concat!(
            r#"{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","#,
            r#""bomFormat":"CycloneDX","specVersion":"1.6""#
        ))?;
        if let Some(uuid) = self.serial_number {
            // The schema allows only lower-case hex digits.
            out.write_str(r#","serialNumber":"urn:uuid:"#)?;
            write_lowercase(out, uuid)?;
            out.write_char('"')?;
        }
        write!(out, r#","version":{}"#, self.bom_version)?;

        out.write_str(r#","metadata":{"#)?;
        if let Some(timestamp) = self.timestamp {
            out.write_str(r#""timestamp":"#)?;
            write_string(out, timestamp)?;
            out.write_char(',')?;
        }
        if !self.tools.is_empty() {
            out.write_str(r#""tools":{"components":["#)?;
            write_list(out, self.tools, |out, tool| {
                out.write_str(r#"{"type":"application","name":"#)?;
                write_string(out, tool.name)?;
                write_member(out, "version", tool.version)?;
                out.write_char('}')
            })?;
            out.write_str("]},")?;
        }
        out.write_str(r#""component":"#)?;
        write_component(out, &self.inventory.root)?;

        out.write_str(r#"},"components":["#)?;
        write_list(out, self.inventory.components, write_component)?;

        out.write_str(r#"],"dependencies":["#)?;
        write_list(out, self.inventory.dependencies, |out, dependency| {
            out.write_str(r#"{"ref":"#)?;
            write_string(out, dependency.component)?;
            out.write_str(r#","dependsOn":["#)?;
            write_list(out, dependency.depends_on, |out, id| write_string(out, id))?;
            out.write_str("]}")
        })?;
        out.write_str("]}")
    }
}

fn validate_tool(tool: &Tool<'_>) -> Result<(), ErrorKind> {
    not_blank(tool.name, Field::Name)?;
    not_blank(tool.version, Field::Version)?;
    check_version_length(tool.version)
}

fn check_version_length(version: &str) -> Result<(), ErrorKind> {
    if version.chars().count() > MAX_VERSION_CHARS {
        return Err(ErrorKind::TooLong(Field::Version));
    }
    Ok(())
}

/// Writes the items with commas between them.
fn write_list<W, T, F>(out: &mut W, items: &[T], mut write_item: F) -> fmt::Result
where
    W: Write + ?Sized,
    F: FnMut(&mut W, &T) -> fmt::Result,
{
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.write_char(',')?;
        }
        write_item(out, item)?;
    }
    Ok(())
}

/// Writes `,"key":"value"`. `key` must not need escaping.
fn write_member<W: Write + ?Sized>(out: &mut W, key: &str, value: &str) -> fmt::Result {
    write!(out, r#","{key}":"#)?;
    write_string(out, value)
}

fn write_component<W: Write + ?Sized>(out: &mut W, component: &Component<'_>) -> fmt::Result {
    write!(out, r#"{{"type":"{}""#, component.kind.cyclonedx_name())?;
    write_member(out, "bom-ref", component.id)?;
    if let Some(supplier) = component.supplier {
        out.write_str(r#","supplier":{"name":"#)?;
        write_string(out, supplier.name())?;
        out.write_char('}')?;
    }
    write_member(out, "name", component.name)?;
    if let Some(version) = component.version {
        write_member(out, "version", version)?;
    }
    if let Some(description) = component.description {
        write_member(out, "description", description)?;
    }
    if !component.checksums.is_empty() {
        out.write_str(r#","hashes":["#)?;
        write_list(out, component.checksums, |out, checksum| {
            let algorithm = checksum.algorithm.cyclonedx_name();
            write!(out, r#"{{"alg":"{algorithm}","content":""#)?;
            write_lowercase(out, checksum.hex)?;
            out.write_str(r#""}"#)
        })?;
        out.write_char(']')?;
    }
    if let License::Expression(expression) = component.license {
        out.write_str(r#","licenses":[{"expression":"#)?;
        write_string(out, expression)?;
        out.write_str(r#","acknowledgement":"declared"}]"#)?;
    }
    if let Some(purl) = component.purl {
        write_member(out, "purl", purl)?;
    }
    out.write_char('}')
}
