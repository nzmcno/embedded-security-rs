//! SPDX 2.3 tag-value output and validation through the public API.

mod common;

use common::{read_tags, LimitedWriter, FULL, HEADER, ROOT};
use embedded_sec_sbom_export::{
    Component, ComponentKind, Creator, Error, ErrorKind, ExtractedLicense, Field, Inventory,
    License, Location, SpdxHeader, SpdxTagValue, Supplier, Tool,
};

const LICENSES: &[ExtractedLicense<'static>] = &[ExtractedLicense {
    id: "LicenseRef-Example",
    name: Some("Example License"),
    text: "All rights reserved.\n\nPackageName: not a tag",
}];

const FULL_TEXT: &str = "\
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: sensor-fw-1.2.0
DocumentNamespace: https://example.com/spdx/sensor-fw-1.2.0
Creator: Organization: Example Devices
Creator: Tool: example-sbom-0.1.0
Created: 2026-12-23T07:00:00Z

PackageName: sensor-fw
SPDXID: SPDXRef-fw
PackageVersion: 1.2.0
PackageSupplier: Organization: Example Devices
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseDeclared: LicenseRef-Example
PrimaryPackagePurpose: FIRMWARE

PackageName: heapless
SPDXID: SPDXRef-heapless-0.8.0
PackageVersion: 0.8.0
PackageSupplier: NOASSERTION
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageChecksum: SHA256: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
PackageLicenseDeclared: MIT OR Apache-2.0
PackageDescription: <text>Fixed-capacity
collections</text>
ExternalRef: PACKAGE-MANAGER purl pkg:cargo/heapless@0.8.0
PrimaryPackagePurpose: LIBRARY

PackageName: toy \"rtos\"
SPDXID: SPDXRef-rtos
PackageSupplier: NOASSERTION
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseDeclared: NONE
PrimaryPackagePurpose: OPERATING-SYSTEM

LicenseID: LicenseRef-Example
ExtractedText: <text>All rights reserved.

PackageName: not a tag</text>
LicenseName: Example License

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-fw
Relationship: SPDXRef-fw DEPENDS_ON SPDXRef-heapless-0.8.0
Relationship: SPDXRef-fw DEPENDS_ON SPDXRef-rtos
Relationship: SPDXRef-heapless-0.8.0 DEPENDS_ON NONE
";

fn full_document() -> SpdxTagValue<'static> {
    SpdxTagValue::new(&FULL, HEADER).with_extracted_licenses(LICENSES)
}

fn library(id: &str) -> Component<'_> {
    Component::new(id, ComponentKind::Library, "lib")
}

fn write(components: &[Component<'_>]) -> Result<String, Error> {
    let inventory = Inventory {
        root: ROOT,
        components,
        dependencies: &[],
    };
    let mut out = String::new();
    let result = SpdxTagValue::new(&inventory, HEADER).write_to(&mut out);
    if result.is_err() {
        assert_eq!(out, "", "nothing is written after a validation error");
    }
    result.map(|()| out)
}

fn write_header(header: SpdxHeader<'_>) -> Result<(), Error> {
    let inventory = Inventory {
        root: ROOT,
        components: &[],
        dependencies: &[],
    };
    let mut out = String::new();
    let result = SpdxTagValue::new(&inventory, header).write_to(&mut out);
    assert_eq!(out.is_empty(), result.is_err());
    result
}

#[test]
fn minimal_document() {
    let expected = "\
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: sensor-fw-1.2.0
DocumentNamespace: https://example.com/spdx/sensor-fw-1.2.0
Creator: Organization: Example Devices
Creator: Tool: example-sbom-0.1.0
Created: 2026-12-23T07:00:00Z

PackageName: fw
SPDXID: SPDXRef-fw
PackageSupplier: NOASSERTION
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseDeclared: NOASSERTION
PrimaryPackagePurpose: FIRMWARE

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-fw
";
    assert_eq!(write(&[]).unwrap(), expected);
}

#[test]
fn full_document_is_exact_and_repeatable() {
    let mut first = String::new();
    full_document().write_to(&mut first).unwrap();
    assert_eq!(first, FULL_TEXT);

    let mut second = String::new();
    full_document().write_to(&mut second).unwrap();
    assert_eq!(first, second);
}

#[test]
fn multi_line_text_adds_no_tags() {
    let tags = read_tags(FULL_TEXT);
    let packages = tags.iter().filter(|(tag, _)| tag == "PackageName").count();
    assert_eq!(packages, 3);
}

#[test]
fn sink_failure_at_every_byte() {
    let document = full_document();
    for limit in 0..FULL_TEXT.len() {
        let mut out = LimitedWriter::new(limit);
        let error = document.write_to(&mut out).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Write);
        assert_eq!(out.text, FULL_TEXT[..limit]);
    }
    let mut out = LimitedWriter::new(FULL_TEXT.len());
    assert_eq!(document.write_to(&mut out), Ok(()));
}

#[test]
fn line_breaks_cannot_add_a_tag() {
    let attack = "x\nPackageName: injected";
    for (component, field) in [
        (
            Component::new("a", ComponentKind::Library, attack),
            Field::Name,
        ),
        (library("a").with_version(attack), Field::Version),
        (
            library("a").with_supplier(Supplier::Person(attack)),
            Field::Supplier,
        ),
    ] {
        let error = write(&[component]).unwrap_err();
        assert_eq!(error.kind, ErrorKind::LineBreak(field));
        assert_eq!(error.location, Location::Component(0));
    }

    let error = write(&[library("a").with_license(License::Expression("MIT\nSPDXID: x"))]);
    assert_eq!(error.unwrap_err().kind, ErrorKind::InvalidLicenseExpression);

    // In an id the line break is replaced like any other character.
    let out = write(&[library(attack)]).unwrap();
    assert!(out.contains("\nSPDXID: SPDXRef-x-PackageName--injected\n"));
}

#[test]
fn text_delimiters() {
    let error = write(&[Component::new("a", ComponentKind::Library, "<text>")]).unwrap_err();
    assert_eq!(error.kind, ErrorKind::TextDelimiter(Field::Name));

    // The SPDX Java reader refuses a document with the second of these.
    for description in ["x</text>\nPackageName: y", "x\ny <text>"] {
        let error = write(&[library("a").with_description(description)]).unwrap_err();
        assert_eq!(error.kind, ErrorKind::TextDelimiter(Field::Description));
    }

    let out = write(&[library("a").with_description("x\nPackageName: y")]).unwrap();
    let tags = read_tags(&out);
    assert_eq!(tags.iter().filter(|(tag, _)| tag == "PackageName").count(), 2);
    assert!(tags.contains(&(
        "PackageDescription".to_owned(),
        "x\nPackageName: y".to_owned()
    )));
}

#[test]
fn quotes_backslashes_and_utf8_are_unchanged() {
    let name = "\"a\\b\" caf\u{e9} \u{6c34}";
    let out = write(&[Component::new("a", ComponentKind::Library, name)]).unwrap();
    assert!(read_tags(&out).contains(&("PackageName".to_owned(), name.to_owned())));
}

#[test]
fn identifier_collisions_and_reserved_id() {
    let error = write(&[library("a_b"), library("c"), library("a b")]).unwrap_err();
    assert_eq!(
        error.kind,
        ErrorKind::IdCollision { first: Location::Component(0) }
    );
    assert_eq!(error.location, Location::Component(2));

    let error = write(&[library("fw")]).unwrap_err();
    assert_eq!(error.kind, ErrorKind::DuplicateId { first: Location::Root });

    let error = write(&[library("DOCUMENT")]).unwrap_err();
    assert_eq!(error.kind, ErrorKind::ReservedId);
}

#[test]
fn header_is_validated() {
    let kind = |header| write_header(header).map_err(|error| error.kind);

    assert_eq!(kind(HEADER), Ok(()));
    assert_eq!(
        kind(SpdxHeader { name: "a\nCreated: x", ..HEADER }),
        Err(ErrorKind::LineBreak(Field::DocumentName))
    );
    assert_eq!(
        kind(SpdxHeader { namespace: "https://example.com/a#b", ..HEADER }),
        Err(ErrorKind::InvalidNamespace)
    );
    assert_eq!(
        kind(SpdxHeader { creators: &[], ..HEADER }),
        Err(ErrorKind::MissingCreator)
    );
    // Valid RFC 3339, but not in the form SPDX requires.
    for created in ["2026-12-23T07:00:00.5Z", "2026-12-23T07:00:00+00:00"] {
        assert_eq!(
            kind(SpdxHeader { created, ..HEADER }),
            Err(ErrorKind::InvalidTimestamp)
        );
    }
}

#[test]
fn creators_are_validated() {
    let creators = [
        Creator::Person("Example Person"),
        Creator::Tool(Tool { name: "x", version: "1\n2" }),
    ];
    let error = write_header(SpdxHeader { creators: &creators, ..HEADER }).unwrap_err();
    assert_eq!(error.kind, ErrorKind::LineBreak(Field::Version));
    assert_eq!(error.location, Location::Creator(1));
}

#[test]
fn license_references_need_an_extracted_license() {
    let error = SpdxTagValue::new(&FULL, HEADER).validate().unwrap_err();
    assert_eq!(error.kind, ErrorKind::UndefinedLicenseRef);
    assert_eq!(error.location, Location::Root);

    let expression = License::Expression("DocumentRef-a:LicenseRef-b");
    let error = write(&[library("a").with_license(expression)]).unwrap_err();
    assert_eq!(error.kind, ErrorKind::ExternalLicenseRef);
}

#[test]
fn extracted_licenses_are_validated() {
    let good = LICENSES[0];
    for (license, kind) in [
        (
            ExtractedLicense { id: "Example", ..good },
            ErrorKind::InvalidLicenseRef,
        ),
        (good, ErrorKind::DuplicateLicenseRef),
        (
            ExtractedLicense { id: "LicenseRef-b", name: Some("a\nb"), ..good },
            ErrorKind::LineBreak(Field::LicenseName),
        ),
        (
            ExtractedLicense { id: "LicenseRef-b", text: "a</text>b", ..good },
            ErrorKind::TextDelimiter(Field::LicenseText),
        ),
    ] {
        let licenses = [good, license];
        let error = SpdxTagValue::new(&FULL, HEADER)
            .with_extracted_licenses(&licenses)
            .validate()
            .unwrap_err();
        assert_eq!(error.kind, kind);
        assert_eq!(error.location, Location::ExtractedLicense(1));
    }
}
