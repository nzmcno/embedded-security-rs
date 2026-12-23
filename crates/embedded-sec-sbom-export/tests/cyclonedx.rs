//! CycloneDX 1.6 output and validation through the public API.

mod common;

use core::num::NonZeroU32;

use common::{LimitedWriter, FULL, ROOT, TOOL};
use embedded_sec_sbom_export::{
    Component, ComponentKind, CycloneDx, Dependency, Error, ErrorKind, Field, Inventory, License,
    Location, PurlError, Tool,
};

const FULL_JSON: &str = concat!(
    r#"{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","#,
    r#""bomFormat":"CycloneDX","specVersion":"1.6","#,
    r#""serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","version":2,"#,
    r#""metadata":{"timestamp":"2026-12-23T08:00:00+01:00","#,
    r#""tools":{"components":[{"type":"application","name":"example-sbom","version":"0.1.0"}]},"#,
    r#""component":{"type":"firmware","bom-ref":"fw","supplier":{"name":"Example Devices"},"#,
    r#""name":"sensor-fw","version":"1.2.0","#,
    r#""licenses":[{"expression":"LicenseRef-Example","acknowledgement":"declared"}]}},"#,
    r#""components":[{"type":"library","bom-ref":"heapless@0.8.0","name":"heapless","#,
    r#""version":"0.8.0","description":"Fixed-capacity\ncollections","#,
    r#""hashes":[{"alg":"SHA-256","content":"#,
    r#""000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}],"#,
    r#""licenses":[{"expression":"MIT OR Apache-2.0","acknowledgement":"declared"}],"#,
    r#""purl":"pkg:cargo/heapless@0.8.0"},"#,
    r#"{"type":"operating-system","bom-ref":"rtos","name":"toy \"rtos\""}],"#,
    r#""dependencies":[{"ref":"fw","dependsOn":["heapless@0.8.0","rtos"]},"#,
    r#"{"ref":"heapless@0.8.0","dependsOn":[]}]}"#
);

fn full_document() -> CycloneDx<'static> {
    CycloneDx::new(&FULL)
        .with_timestamp("2026-12-23T08:00:00+01:00")
        .with_serial_number("3E671687-395B-41F5-A30F-A58921A69B79")
        .with_bom_version(NonZeroU32::new(2).unwrap())
        .with_tools(&[TOOL])
}

fn inventory<'a>(components: &'a [Component<'a>]) -> Inventory<'a> {
    Inventory {
        root: ROOT,
        components,
        dependencies: &[],
    }
}

fn library(id: &'static str) -> Component<'static> {
    Component::new(id, ComponentKind::Library, "lib")
}

/// Writes a document that must be refused and checks that nothing was written.
fn refuse(document: &CycloneDx<'_>) -> Error {
    let mut out = String::new();
    let error = document.write_to(&mut out).unwrap_err();
    assert_eq!(out, "");
    assert_eq!(document.validate(), Err(error));
    error
}

#[test]
fn minimal_document() {
    let inventory = inventory(&[]);
    let mut out = String::new();
    CycloneDx::new(&inventory).write_to(&mut out).unwrap();
    assert_eq!(
        out,
        concat!(
            r#"{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","#,
            r#""bomFormat":"CycloneDX","specVersion":"1.6","version":1,"#,
            r#""metadata":{"component":{"type":"firmware","bom-ref":"fw","name":"fw"}},"#,
            r#""components":[],"dependencies":[]}"#
        )
    );
}

#[test]
fn full_document_is_exact_and_repeatable() {
    let mut first = String::new();
    full_document().write_to(&mut first).unwrap();
    assert_eq!(first, FULL_JSON);

    let mut second = String::new();
    full_document().write_to(&mut second).unwrap();
    assert_eq!(first, second);
}

#[test]
fn full_document_parses() {
    let value: serde_json::Value = serde_json::from_str(FULL_JSON).unwrap();
    assert_eq!(value["components"][1]["name"], "toy \"rtos\"");
    assert_eq!(value["dependencies"][0]["dependsOn"][1], "rtos");
}

#[test]
fn hostile_strings_are_escaped() {
    let hostile = "\"},{\"name\":\"x\\\r\n\t\0\u{1f}\u{7f}</text>\u{2028}\u{e9}\u{1f980}";
    let components = [Component::new(hostile, ComponentKind::Library, hostile)
        .with_version(hostile)
        .with_description(hostile)];
    let inventory = inventory(&components);
    let mut out = String::new();
    CycloneDx::new(&inventory).write_to(&mut out).unwrap();

    assert!(!out.chars().any(|c| u32::from(c) < 0x20));
    let value: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(value["components"].as_array().unwrap().len(), 1);
    for key in ["bom-ref", "name", "version", "description"] {
        assert_eq!(value["components"][0][key], hostile, "{key}");
    }
}

#[test]
fn sink_failure_at_every_byte() {
    let document = full_document();
    for limit in 0..FULL_JSON.len() {
        let mut out = LimitedWriter::new(limit);
        let error = document.write_to(&mut out).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Write);
        assert_eq!(error.location, Location::Document);
        assert_eq!(out.text, FULL_JSON[..limit]);
    }
    let mut out = LimitedWriter::new(FULL_JSON.len());
    assert_eq!(document.write_to(&mut out), Ok(()));
}

#[test]
fn accepts_a_trait_object_sink() {
    let mut out = String::new();
    let sink: &mut dyn core::fmt::Write = &mut out;
    full_document().write_to(sink).unwrap();
    assert_eq!(out, FULL_JSON);
}

#[test]
fn document_metadata_is_validated() {
    let inventory = inventory(&[]);
    let document = CycloneDx::new(&inventory);

    let error = refuse(&document.with_timestamp("2026-12-23"));
    assert_eq!(error.kind, ErrorKind::InvalidTimestamp);
    let prefixed = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
    let error = refuse(&document.with_serial_number(prefixed));
    assert_eq!(error.kind, ErrorKind::InvalidSerialNumber);

    let error = refuse(&document.with_tools(&[TOOL, TOOL]));
    assert_eq!(error.kind, ErrorKind::DuplicateTool);
    assert_eq!(error.location, Location::Tool(1));
    let error = refuse(&document.with_tools(&[Tool { name: "x", version: "" }]));
    assert_eq!(error.kind, ErrorKind::Blank(Field::Version));
}

#[test]
fn a_late_error_leaves_the_sink_untouched() {
    let components = [library("a"), library("b").with_purl("pkg:cargo/b@")];
    let inventory = inventory(&components);
    let error = refuse(&CycloneDx::new(&inventory));
    assert_eq!(error.kind, ErrorKind::InvalidPurl(PurlError::Version));
    assert_eq!(error.location, Location::Component(1));

    let inventory = Inventory {
        root: ROOT,
        components: &[],
        dependencies: &[Dependency { component: "fw", depends_on: &["gone"] }],
    };
    let error = refuse(&CycloneDx::new(&inventory));
    assert_eq!(error.kind, ErrorKind::UnknownDependency { target: 0 });
    assert_eq!(error.location, Location::Dependency(0));
}

#[test]
fn bom_ref_rules() {
    let components = [library("urn:cdx:x")];
    let error = refuse(&CycloneDx::new(&inventory(&components)));
    assert_eq!(error.kind, ErrorKind::ReservedId);

    let components = [library("a"), library("a")];
    let error = refuse(&CycloneDx::new(&inventory(&components)));
    assert_eq!(error.kind, ErrorKind::DuplicateId { first: Location::Component(0) });

    // These collide only in SPDX, where ids are sanitised.
    let components = [library("a_b"), library("a-b")];
    assert_eq!(CycloneDx::new(&inventory(&components)).validate(), Ok(()));
}

#[test]
fn version_length_is_counted_in_characters() {
    let longest = "\u{e9}".repeat(1024);
    let components = [library("a").with_version(&longest)];
    assert_eq!(CycloneDx::new(&inventory(&components)).validate(), Ok(()));

    let too_long = "\u{e9}".repeat(1025);
    let components = [library("a").with_version(&too_long)];
    let error = refuse(&CycloneDx::new(&inventory(&components)));
    assert_eq!(error.kind, ErrorKind::TooLong(Field::Version));
}

#[test]
fn unknown_licenses_are_omitted() {
    let components = [library("a"), library("b").with_license(License::None)];
    let inventory = inventory(&components);
    let mut out = String::new();
    CycloneDx::new(&inventory).write_to(&mut out).unwrap();
    assert!(!out.contains("licenses"));
}
