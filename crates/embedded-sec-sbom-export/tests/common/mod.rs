//! Fixtures and helpers shared by the integration tests. All data is synthetic.
#![allow(dead_code)] // each test binary uses a different part

use std::fmt;

use embedded_sec_sbom_export::{
    Checksum, Component, ComponentKind, Creator, Dependency, HashAlgorithm, Inventory, License,
    SpdxHeader, Supplier, Tool,
};

/// The bytes 0x00 to 0x1f, in upper case to show that output is lower case.
pub const DIGEST: &str = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

const CHECKSUMS: &[Checksum<'static>] = &[Checksum {
    algorithm: HashAlgorithm::Sha256,
    hex: DIGEST,
}];

const COMPONENTS: &[Component<'static>] = &[
    Component::new("heapless@0.8.0", ComponentKind::Library, "heapless")
        .with_version("0.8.0")
        .with_description("Fixed-capacity\ncollections")
        .with_license(License::Expression("MIT OR Apache-2.0"))
        .with_purl("pkg:cargo/heapless@0.8.0")
        .with_checksums(CHECKSUMS),
    Component::new("rtos", ComponentKind::OperatingSystem, "toy \"rtos\"")
        .with_license(License::None),
];

/// The first record has targets, the second is known to have none, and `rtos`
/// has no record.
const DEPENDENCIES: &[Dependency<'static>] = &[
    Dependency {
        component: "fw",
        depends_on: &["heapless@0.8.0", "rtos"],
    },
    Dependency {
        component: "heapless@0.8.0",
        depends_on: &[],
    },
];

pub const FULL: Inventory<'static> = Inventory {
    root: Component::new("fw", ComponentKind::Firmware, "sensor-fw")
        .with_version("1.2.0")
        .with_supplier(Supplier::Organization("Example Devices"))
        .with_license(License::Expression("LicenseRef-Example")),
    components: COMPONENTS,
    dependencies: DEPENDENCIES,
};

pub const ROOT: Component<'static> = Component::new("fw", ComponentKind::Firmware, "fw");

pub const TOOL: Tool<'static> = Tool {
    name: "example-sbom",
    version: "0.1.0",
};

pub const HEADER: SpdxHeader<'static> = SpdxHeader {
    name: "sensor-fw-1.2.0",
    namespace: "https://example.com/spdx/sensor-fw-1.2.0",
    created: "2026-12-23T07:00:00Z",
    creators: &[Creator::Organization("Example Devices"), Creator::Tool(TOOL)],
};

/// Accepts `remaining` bytes, then fails.
pub struct LimitedWriter {
    pub text: String,
    remaining: usize,
}

impl LimitedWriter {
    pub fn new(limit: usize) -> Self {
        Self {
            text: String::new(),
            remaining: limit,
        }
    }
}

impl fmt::Write for LimitedWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut end = s.len().min(self.remaining);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&s[..end]);
        if end == s.len() {
            self.remaining -= end;
            Ok(())
        } else {
            self.remaining = 0;
            Err(fmt::Error)
        }
    }
}

/// A small tag-value reader, independent of the writer: one `Tag: value` per
/// line, with values between `<text>` and `</text>` free to span lines.
/// Panics on anything else.
pub fn read_tags(document: &str) -> Vec<(String, String)> {
    let mut tags = Vec::new();
    let mut rest = document;
    while !rest.is_empty() {
        let line_end = rest.find('\n').expect("the last line is terminated");
        let line = &rest[..line_end];
        if line.is_empty() {
            rest = &rest[1..];
            continue;
        }
        let (tag, value) = line.split_once(": ").expect("a line is `Tag: value`");
        assert!(
            tag.chars().all(|c| c.is_ascii_alphabetic()),
            "bad tag {tag:?}"
        );
        if value.starts_with("<text>") {
            let start = tag.len() + ": <text>".len();
            let length = rest[start..].find("</text>").expect("text is closed");
            let end = start + length;
            tags.push((tag.to_owned(), rest[start..end].to_owned()));
            rest = rest[end..]
                .strip_prefix("</text>\n")
                .expect("nothing follows the closing delimiter");
        } else {
            tags.push((tag.to_owned(), value.to_owned()));
            rest = &rest[line_end + 1..];
        }
    }
    tags
}
