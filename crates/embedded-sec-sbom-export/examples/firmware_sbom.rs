//! Writes one inventory as CycloneDX JSON and as SPDX tag-value.
//!
//! The values are synthetic. A real caller takes the time from its own clock
//! and creates a new UUID and namespace for each document.

use embedded_sec_sbom_export::{
    Component, ComponentKind, Creator, CycloneDx, Dependency, Error, Inventory, License,
    SpdxHeader, SpdxTagValue, Supplier, Tool,
};

fn main() -> Result<(), Error> {
    let components = [
        Component::new("heapless@0.8.0", ComponentKind::Library, "heapless")
            .with_version("0.8.0")
            .with_license(License::Expression("MIT OR Apache-2.0"))
            .with_purl("pkg:cargo/heapless@0.8.0"),
    ];
    let inventory = Inventory {
        root: Component::new("sensor-fw", ComponentKind::Firmware, "sensor-fw")
            .with_version("1.2.0")
            .with_supplier(Supplier::Organization("Example Devices")),
        components: &components,
        dependencies: &[Dependency {
            component: "sensor-fw",
            depends_on: &["heapless@0.8.0"],
        }],
    };
    let tool = Tool {
        name: "example-sbom",
        version: "0.1.0",
    };

    let mut json = String::new();
    CycloneDx::new(&inventory)
        .with_timestamp("2026-12-23T07:00:00Z")
        .with_serial_number("3e671687-395b-41f5-a30f-a58921a69b79")
        .with_tools(&[tool])
        .write_to(&mut json)?;
    println!("{json}\n");

    let mut spdx = String::new();
    let header = SpdxHeader {
        name: "sensor-fw-1.2.0",
        namespace: "https://example.com/spdx/sensor-fw-1.2.0",
        created: "2026-12-23T07:00:00Z",
        creators: &[Creator::Tool(tool)],
    };
    SpdxTagValue::new(&inventory, header).write_to(&mut spdx)?;
    print!("{spdx}");
    Ok(())
}
