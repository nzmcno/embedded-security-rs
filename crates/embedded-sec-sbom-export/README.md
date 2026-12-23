# embedded-sec-sbom-export

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Writes a software bill of materials from a component inventory that you supply, as
**CycloneDX 1.6 JSON** or **SPDX 2.3 tag-value**, to any `core::fmt::Write`. It is meant for
firmware and tools that must report what they contain and cannot use a `std` SBOM library.

- The whole document is validated before the first byte is written.
- Metadata is treated as hostile: quotes cannot break the JSON, and newlines cannot add a tag
  to the SPDX document.
- Timestamps, serial numbers and namespaces come from you. Equal input gives equal output.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |
| MSRV | 1.81 (edition 2021) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | no API change (template parity) |
| `std` | no | implies `alloc`; no API change |

## Example

```rust,ignore
use embedded_sec_sbom_export::*;

let components = [
    Component::new("heapless@0.8.0", ComponentKind::Library, "heapless")
        .with_version("0.8.0")
        .with_license(License::Expression("MIT OR Apache-2.0"))
        .with_purl("pkg:cargo/heapless@0.8.0"),
];
let inventory = Inventory {
    root: Component::new("fw", ComponentKind::Firmware, "sensor-fw").with_version("1.2.0"),
    components: &components,
    dependencies: &[Dependency { component: "fw", depends_on: &["heapless@0.8.0"] }],
};

CycloneDx::new(&inventory)
    .with_timestamp("2026-12-23T07:00:00Z")
    .with_serial_number("3e671687-395b-41f5-a30f-a58921a69b79")
    .write_to(&mut sink)?;

let header = SpdxHeader {
    name: "sensor-fw-1.2.0",
    namespace: "https://example.com/spdx/sensor-fw-1.2.0",
    created: "2026-12-23T07:00:00Z",
    creators: &[Creator::Organization("Example Devices")],
};
SpdxTagValue::new(&inventory, header).write_to(&mut sink)?;
```

`examples/firmware_sbom.rs` prints both documents.

## What is checked

| Input | Rule |
|---|---|
| Component id | Not blank, unique. SPDX: characters outside `[A-Za-z0-9.-]` become `-`; two ids that become equal are an error, and so is `DOCUMENT`. CycloneDX: written unchanged, but `urn:cdx:` is refused. |
| Purl | ECMA-427 grammar, canonical form only |
| Hash | Hex digits, exact length for the algorithm, one digest per algorithm |
| License | SPDX 2.3 expression syntax. In SPDX output each `LicenseRef-` needs an `ExtractedLicense`. |
| Dependency | Both ends exist; no duplicate records or targets |
| Timestamp | RFC 3339 with a real calendar date; SPDX accepts only `YYYY-MM-DDThh:mm:ssZ` |
| Serial number | UUID in 8-4-4-4-12 form, without `urn:uuid:` |
| Namespace | URI with a scheme, RFC 3986 characters, no `#` |
| SPDX single-line text | No line terminator, control character, `<text>` or `</text>` |
| SPDX multi-line text | Written between `<text>` and `</text>`; an embedded `<text>` or `</text>` is an error because the format has no escape for them |

An `Error` says what is wrong and which component, dependency, creator, tool or license it is
in. If its kind is `ErrorKind::Write`, your sink failed and may hold part of the document.
After any other error the sink is untouched.

## Resource use (estimates, not measurements)

| Item | Size (32-bit) |
|---|---|
| `Component` | about 76 bytes |
| `Dependency` | 16 bytes |
| Writers | less than 60 bytes each, on the stack |

No heap and no recursion. Validation compares every id with every other one, so its time grows
with the square of the number of components. For a very large inventory, use a host tool.

## Limitations and unsupported cases

- Purls must be in canonical form. A version such as `1.0.0+build` must be written
  `1.0.0%2Bbuild`, and `%3A` is refused because a colon must not be encoded. Rules of single
  purl types ("cargo has no namespace") are not checked.
- License identifiers are not looked up in the SPDX License List.
- `PackageDownloadLocation` is always `NOASSERTION` and `FilesAnalyzed` is always `false`.
- The license is written as the *declared* one. SPDX concluded license and copyright text are
  omitted, which SPDX 2.3 treats as `NOASSERTION`.
- CycloneDX output does not distinguish an unknown license from a component without one, or a
  person from an organization as supplier.
- CycloneDX kinds without an SPDX purpose (`Platform`, `DeviceDriver`, `Data` and others)
  become `OTHER`.
- A UUID is checked for its shape only; you must make it unique.
- The SPDX project's Python reader (`spdx-tools`) trims spaces around values and gives words
  such as `NOASSERTION` a special meaning in every field. A component with such a name is
  written, but that reader may refuse the document.
- SPDX gives a person or organization an optional `(email)` at the end. A supplier or creator
  name that ends in parentheses, such as `Example Corp (Germany)`, is written unchanged, and a
  reader takes the part in parentheses as the email address.
- Unicode look-alikes and bidirectional controls in names are written unchanged. Sanitise
  them before you show an SBOM on a terminal.
- No SPDX files, snippets, annotations or external documents. No CycloneDX services,
  vulnerabilities or nested components. No parsing.
- The output has not been checked with an official validator; see `docs/validation.md`.
- SPDX places document metadata under CC0-1.0, and the output says so.

## Reused crates vs. new code

All code is new; there are no runtime dependencies. Checked on 2026-12-23 and not reused:
`cyclonedx-bom` 0.9.0 (`std`, MSRV 1.86), `spdx-rs` 0.5.5 (`std`), `serde-spdx` 0.10.0 (`std`),
`cargo-cyclonedx` 0.5.10 and `cargo-sbom` 0.10.0 (command-line tools). On a host, prefer
`cyclonedx-bom` if you need the full CycloneDX model.

The concepts match the sibling package `embedded-sec-dependency-manifest`, which reads
`Cargo.lock` and evaluates license expressions. This package does not depend on it.

## License

Licensed under either of MIT or Apache-2.0 at your option.
