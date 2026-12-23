//! Properties over arbitrary input.

use embedded_sec_rauc_config_audit::{
    audit_config, audit_manifest, FindingKind, Findings, RaucVersion, Severity,
};
use proptest::prelude::*;

/// Compares the results for several capacities.
fn check<const N: usize>(text: &[u8], all: &Findings<512>, few: &Findings<N>) {
    let lines = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=lines).contains(&(line as usize)));
        }
        assert!(finding.count >= 1);
        assert!(finding.kind.code().starts_with("RAUC-"));
        let has_key = finding.kind.key().is_some();
        assert_eq!(has_key, format!("{}", finding.kind).starts_with('['));
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fn check_both(text: &[u8], version: Option<RaucVersion>) {
    let config = audit_config(text, version);
    check(text, &config, &audit_config::<2>(text, version));
    check(text, &config, &audit_config::<0>(text, version));
    let manifest = audit_manifest(text, version);
    check(text, &manifest, &audit_manifest::<2>(text, version));
    check(text, &manifest, &audit_manifest::<0>(text, version));
}

fn any_version() -> impl Strategy<Value = Option<RaucVersion>> {
    prop::option::of((0..18u8, 0..3u8))
        .prop_map(|version| version.map(|(minor, patch)| RaucVersion::new(1, minor, patch)))
}

/// A line that is often valid.
fn line() -> impl Strategy<Value = String> {
    let group = prop::sample::select(vec![
        "system", "keyring", "streaming", "encryption", "handlers", "slot.a.0", "slot.a.1",
        "slot.b.0", "slot.c.0", "artifacts.a", "log.x", "update", "bundle", "hooks", "handler",
        "image.a", "image.a/b.v", "meta.x", "slot.a", "other",
    ]);
    let key = prop::sample::select(vec![
        "compatible", "bootloader", "bundle-formats", "min-bundle-version", "boot-attempts",
        "data-directory", "statusfile", "variant-dtb", "variant-name", "path", "directory",
        "check-crl", "check-purpose", "allowed-signer-cns", "send-headers", "tls-cert", "key",
        "pre-install", "device", "type", "bootname", "parent", "readonly", "install-same",
        "region-start", "filename", "hooks", "format", "crypt-key", "version", "max-files",
        "key[de]", "other",
    ]);
    let value = prop_oneof![
        8 => prop::sample::select(vec![
            "", "true", "0", "3", "-1", "1.2", "uboot", "noop", "custom", "efi", "plain",
            "verity crypt", "-plain", "per-slot", "/tmp/x", "/usr/x", "../x", "codesign", "any",
            "a;b;", " a ;*", "a.0", "a.1", "b.0", "c.0", "raw", "boot-emmc", "boot-mbr-switch",
            "A", "B", "install", "install-check", "emptyfs", r"a\sb", r"a\x", "serial;x",
        ])
        .prop_map(String::from),
        1 => any::<String>(),
    ];
    prop_oneof![
        3 => group.prop_map(|group| format!("[{group}]")),
        9 => (key, value).prop_map(|(key, value)| format!("{key}={value}")),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        text in prop::collection::vec(any::<u8>(), 0..600),
        version in any_version(),
    ) {
        check_both(&text, version);
    }

    #[test]
    fn arbitrary_lines_never_panic(
        lines in prop::collection::vec(line(), 0..60),
        version in any_version(),
    ) {
        check_both(lines.join("\n").as_bytes(), version);
    }

    /// Names influence nothing but whether they are equal.
    #[test]
    fn output_does_not_depend_on_names(class in "[a-z]{1,40}", device in "[a-z]{1,40}") {
        let text = |class: &str, device: &str| format!(
            "[slot.{class}.0]\ndevice=/dev/{device}\n[slot.{class}.1]\ndevice=/dev/{device}\n"
        );
        let results: [Findings<32>; 2] = [text("x", "y"), text(&class, &device)]
            .map(|text| audit_config(text.as_bytes(), None));
        prop_assert_eq!(&results[0], &results[1]);
    }

    /// Whatever stands before it, a last word that allows plain bundles is seen.
    #[test]
    fn plain_is_never_overlooked(lines in prop::collection::vec(line(), 0..20)) {
        let text = format!("{}\n[system]\nbundle-formats=plain verity\n", lines.join("\n"));
        let findings: Findings<256> = audit_config(text.as_bytes(), None);
        prop_assert!(findings.contains(FindingKind::PlainAllowed));
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }
}
