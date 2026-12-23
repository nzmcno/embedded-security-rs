//! Property tests: hostile metadata never breaks either format.

mod common;

use common::{read_tags, HEADER, ROOT};
use embedded_sec_sbom_export::{
    check_purl, Component, ComponentKind, CycloneDx, Dependency, ErrorKind, Inventory, SpdxId,
    SpdxTagValue, Supplier,
};
use proptest::prelude::*;

#[derive(Debug, Clone)]
struct RawComponent {
    id: String,
    name: String,
    version: Option<String>,
    supplier: Option<String>,
    description: Option<String>,
}

impl RawComponent {
    fn as_component(&self) -> Component<'_> {
        let mut component = Component::new(&self.id, ComponentKind::Library, &self.name);
        if let Some(version) = &self.version {
            component = component.with_version(version);
        }
        if let Some(supplier) = &self.supplier {
            component = component.with_supplier(Supplier::Organization(supplier));
        }
        if let Some(description) = &self.description {
            component = component.with_description(description);
        }
        component
    }
}

/// Text that mixes ordinary characters with pieces chosen to break a format.
fn hostile() -> BoxedStrategy<String> {
    let piece = prop_oneof![
        8 => "[a-zA-Z0-9 ._:-]{1,8}",
        1 => any::<char>().prop_map(String::from),
        1 => (0u32..0x20).prop_map(|c| char::from_u32(c).unwrap_or('\0').to_string()),
        1 => prop::sample::select(vec![
            "\n", "\r", "\"", "\\", "\u{85}", "\u{2028}", "<text>", "</text>", "</TEXT>",
            "\nPackageName: injected\n", "\"},{\"name\":\"injected",
        ])
        .prop_map(String::from),
    ];
    prop::collection::vec(piece, 1..5)
        .prop_map(|pieces| pieces.concat())
        .boxed()
}

/// Printable ASCII without `<`; never blank.
fn plain() -> BoxedStrategy<String> {
    "[!-;=-~][ -;=-~]{0,19}".boxed()
}

fn components(
    id: BoxedStrategy<String>,
    line: BoxedStrategy<String>,
    text: BoxedStrategy<String>,
) -> impl Strategy<Value = Vec<RawComponent>> {
    let component = (
        id,
        line.clone(),
        prop::option::of(line.clone()),
        prop::option::of(line),
        prop::option::of(text),
    )
        .prop_map(|(id, name, version, supplier, description)| RawComponent {
            id,
            name,
            version,
            supplier,
            description,
        });
    prop::collection::vec(component, 0..4)
}

/// The tags a document for `components` must have, in order.
fn expected_tags(components: &[Component<'_>]) -> Vec<(String, String)> {
    let mut tags: Vec<(String, String)> = Vec::new();
    let mut push = |tag: &str, value: &str| tags.push((tag.to_owned(), value.to_owned()));

    push("SPDXVersion", "SPDX-2.3");
    push("DataLicense", "CC0-1.0");
    push("SPDXID", "SPDXRef-DOCUMENT");
    push("DocumentName", HEADER.name);
    push("DocumentNamespace", HEADER.namespace);
    push("Creator", "Organization: Example Devices");
    push("Creator", "Tool: example-sbom-0.1.0");
    push("Created", HEADER.created);
    for component in core::iter::once(&ROOT).chain(components) {
        push("PackageName", component.name);
        push("SPDXID", &SpdxId::new(component.id).unwrap().to_string());
        if let Some(version) = component.version {
            push("PackageVersion", version);
        }
        match component.supplier {
            Some(Supplier::Organization(name)) => {
                push("PackageSupplier", &format!("Organization: {name}"));
            }
            _ => push("PackageSupplier", "NOASSERTION"),
        }
        push("PackageDownloadLocation", "NOASSERTION");
        push("FilesAnalyzed", "false");
        push("PackageLicenseDeclared", "NOASSERTION");
        if let Some(description) = component.description {
            push("PackageDescription", description);
        }
        let purpose = if component.id == ROOT.id { "FIRMWARE" } else { "LIBRARY" };
        push("PrimaryPackagePurpose", purpose);
    }
    push("Relationship", "SPDXRef-DOCUMENT DESCRIBES SPDXRef-fw");
    push("Relationship", "SPDXRef-fw DEPENDS_ON NONE");
    tags
}

const DEPENDENCIES: &[Dependency<'static>] = &[Dependency {
    component: "fw",
    depends_on: &[],
}];

fn inventory<'a>(components: &'a [Component<'a>]) -> Inventory<'a> {
    Inventory {
        root: ROOT,
        components,
        dependencies: DEPENDENCIES,
    }
}

proptest! {
    #[test]
    fn cyclonedx_always_parses(raw in components(hostile(), hostile(), hostile())) {
        let components: Vec<Component<'_>> = raw.iter().map(RawComponent::as_component).collect();
        let inventory = inventory(&components);
        let mut out = String::new();
        if let Err(error) = CycloneDx::new(&inventory).write_to(&mut out) {
            prop_assert!(out.is_empty());
            prop_assert_ne!(error.kind, ErrorKind::Write);
            return Ok(());
        }
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        prop_assert_eq!(value["components"].as_array().unwrap().len(), components.len());
        for (index, component) in components.iter().enumerate() {
            let written = &value["components"][index];
            prop_assert_eq!(written["bom-ref"].as_str(), Some(component.id));
            prop_assert_eq!(written["name"].as_str(), Some(component.name));
            prop_assert_eq!(written["version"].as_str(), component.version);
            prop_assert_eq!(written["description"].as_str(), component.description);
        }
    }

    #[test]
    fn spdx_never_gains_a_tag(raw in components(hostile(), hostile(), hostile())) {
        let components: Vec<Component<'_>> = raw.iter().map(RawComponent::as_component).collect();
        let inventory = inventory(&components);
        let mut out = String::new();
        if let Err(error) = SpdxTagValue::new(&inventory, HEADER).write_to(&mut out) {
            prop_assert!(out.is_empty());
            prop_assert_ne!(error.kind, ErrorKind::Write);
            return Ok(());
        }
        prop_assert_eq!(read_tags(&out), expected_tags(&components));
    }

    /// Guards the test above against passing only because everything is refused.
    #[test]
    fn spdx_accepts_plain_metadata(
        mut raw in components(plain(), plain(), "[!-;=-~][ -;=-~\n]{0,29}".boxed())
    ) {
        for (index, component) in raw.iter_mut().enumerate() {
            component.id = format!("c{index}");
        }
        let components: Vec<Component<'_>> = raw.iter().map(RawComponent::as_component).collect();
        let inventory = inventory(&components);
        let mut out = String::new();
        prop_assert_eq!(SpdxTagValue::new(&inventory, HEADER).write_to(&mut out), Ok(()));
        prop_assert_eq!(read_tags(&out), expected_tags(&components));
    }

    #[test]
    fn spdx_ids_use_only_allowed_characters(raw in hostile()) {
        if let Ok(id) = SpdxId::new(&raw) {
            let text = id.to_string();
            prop_assert!(text.starts_with("SPDXRef-"));
            prop_assert!(text.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'));
        }
    }

    #[test]
    fn accepted_purls_have_only_permitted_characters(
        tail in prop_oneof![hostile(), "[a-z0-9/@?=&#%.:]{0,24}"]
    ) {
        let purl = format!("pkg:generic/{tail}");
        if check_purl(&purl).is_ok() {
            prop_assert!(purl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_~%:/@?=&#".contains(&b)));
        }
    }
}
