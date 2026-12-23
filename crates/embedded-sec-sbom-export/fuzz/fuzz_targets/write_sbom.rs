#![no_main]

use embedded_sec_sbom_export::{
    Component, ComponentKind, Creator, CycloneDx, Dependency, Inventory, License, SpdxHeader,
    SpdxTagValue, Supplier,
};
use libfuzzer_sys::fuzz_target;

/// Tags written for the inventory below: 7 in the header, 9 for the root, 8 for
/// the library and 2 relationships.
const EXPECTED_TAGS: usize = 26;

/// Counts tags, treating `<text>` to `</text>` as one value.
fn count_tags(document: &str) -> usize {
    let mut count = 0;
    let mut rest = document;
    while let Some((line, next)) = rest.split_once('\n') {
        if line.is_empty() {
            rest = next;
            continue;
        }
        count += 1;
        let (_, value) = line.split_once(": ").expect("a line is `Tag: value`");
        rest = if value.starts_with("<text>") {
            let (_, after) = rest.split_once("</text>").expect("text is closed");
            after.strip_prefix('\n').expect("text ends the line")
        } else {
            next
        };
    }
    assert!(rest.is_empty());
    count
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    // Fields are separated by U+0001; a missing field gets a valid default.
    let mut fields = text.split('\u{1}');
    let mut field = |default| fields.next().unwrap_or(default);

    let root = Component::new("root", ComponentKind::Firmware, field("fw"))
        .with_version(field("1"))
        .with_supplier(Supplier::Person(field("someone")))
        .with_description(field("text"));
    let id = field("lib");
    let components = [Component::new(id, ComponentKind::Library, field("lib"))
        .with_license(License::Expression(field("MIT")))
        .with_purl(field("pkg:generic/lib"))];
    let depends_on = [id];
    let dependencies = [Dependency {
        component: "root",
        depends_on: &depends_on,
    }];
    let inventory = Inventory {
        root,
        components: &components,
        dependencies: &dependencies,
    };

    let mut out = String::new();
    match CycloneDx::new(&inventory)
        .with_timestamp(field("2026-12-23T00:00:00Z"))
        .write_to(&mut out)
    {
        Ok(()) => {
            serde_json::from_str::<serde_json::Value>(&out).expect("output is JSON");
        }
        Err(_) => assert!(out.is_empty()),
    }

    let creators = [Creator::Organization(field("org"))];
    let header = SpdxHeader {
        name: field("doc"),
        namespace: field("https://example.com/doc"),
        created: field("2026-12-23T00:00:00Z"),
        creators: &creators,
    };
    out.clear();
    match SpdxTagValue::new(&inventory, header).write_to(&mut out) {
        Ok(()) => assert_eq!(count_tags(&out), EXPECTED_TAGS),
        Err(_) => assert!(out.is_empty()),
    }
});
