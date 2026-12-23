//! Properties over arbitrary input.

mod common;

use common::{CMS, DESCRIPTION};
use embedded_sec_swupdate_config_audit::{
    audit_config, audit_description, FindingKind, Findings, Setup, Severity, Signatures,
    SwupdateVersion, UpdateServer,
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
        assert!(finding.kind.code().starts_with("SWU-"));
        if let Some(setting) = finding.kind.setting() {
            assert!(finding.kind.to_string().starts_with(setting.name()));
        }
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fn check_both(text: &[u8], setup: Setup) {
    let config = audit_config(text, setup);
    check(text, &config, &audit_config::<2>(text, setup));
    check(text, &config, &audit_config::<0>(text, setup));
    let description = audit_description(text, setup);
    check(text, &description, &audit_description::<2>(text, setup));
    check(text, &description, &audit_description::<0>(text, setup));
}

fn any_setup() -> impl Strategy<Value = Setup> {
    let signatures = prop::sample::select(vec![
        Signatures::Unknown,
        Signatures::NotRequired,
        Signatures::Required,
        Signatures::Rsa,
        Signatures::Cms,
        Signatures::Gpg,
    ]);
    let version = prop::option::of((2018..2028u16, 1..13u8, 0..3u8));
    let server = prop::sample::select(vec![
        UpdateServer::Unknown,
        UpdateServer::Hawkbit,
        UpdateServer::Lua,
    ]);
    let choices = (signatures, version, server, any::<bool>());
    choices.prop_map(|(signatures, version, server, has_web_tls)| {
        let mut setup = Setup::new(signatures).with_server(server);
        if has_web_tls {
            setup = setup.with_web_tls();
        }
        match version {
            Some((year, month, patch)) => {
                setup.with_version(SwupdateVersion::new(year, month, patch))
            }
            None => setup,
        }
    })
}

/// Pieces that often make a valid text.
fn piece() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "globals", "suricatta", "webserver", "download", "update-types", "processes", "software",
        "stable", "copy", "images", "files", "scripts", "partitions", "bootenv", "vars",
        "hardware-compatibility", "properties", "version", "public-key-file", "crl-path",
        "forced-signer-name", "no-downgrading", "url", "nocheckcert", "ciphers", "userid",
        "postupdatecmd", "loglevel", "filename", "type", "sha256", "device", "ref", "encrypted",
        "ivt", "install-if-higher", "name", "value", "other", "delta", "hawkbit", "wfx",
        "thingsboard", "custom-http-headers", "ca-path", "groupid", "user", "group", "strictssl",
        "ctrl-socket-mode", "ctrl-socket-group", "progress-max-clients", "targettoken",
        "document_root", "retrywait",
    ]);
    let value = prop::sample::select(vec![
        "{", "(", "[", "true", "false", "0", "-1", "0x10", "1.0", "@@A@@", "\"\"", "\"0\"",
        "\"1.2\"", "\"raw\"", "\"ubiswap\"", "\"lua\"", "\"/tmp/x\"", "\"http://x\"", "\"#./x\"",
        "\"#RE:.*\"", "\"0660\"", "\"ustate\"", "\"RC4\"", "\"a\" \"b\"", "\"\\x41\"", "\"\\q\"",
    ]);
    let sign = prop::sample::select(vec![
        "{", "}", "(", ")", "[", "]", ";", ",", "\n", "# x\n", "/* x */", "@include \"x\"\n",
        "\"", "/*",
    ]);
    prop_oneof![
        5 => (name, value).prop_map(|(name, value)| format!("{name} = {value}\n")),
        4 => sign.prop_map(String::from),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        text in prop::collection::vec(any::<u8>(), 0..600),
        setup in any_setup(),
    ) {
        check_both(&text, setup);
    }

    #[test]
    fn arbitrary_pieces_never_panic(
        pieces in prop::collection::vec(piece(), 0..80),
        setup in any_setup(),
        is_json in any::<bool>(),
    ) {
        let start = if is_json { "{" } else { "" };
        let text = format!("{start}{}", pieces.concat());
        check_both(text.as_bytes(), setup);
    }

    /// Names influence nothing but whether they are equal.
    #[test]
    fn output_does_not_depend_on_names(collection in "[a-e]{1,40}", device in "[a-z]{1,40}") {
        let text = DESCRIPTION
            .replace("stable", &collection)
            .replace("mmcblk0p3", &format!("{device}3"));
        let findings: Findings<32> = audit_description(text.as_bytes(), CMS);
        prop_assert!(findings.is_empty());
    }

    /// Whatever stands before it, a part without a hash is seen.
    #[test]
    fn a_missing_hash_is_never_overlooked(
        names in prop::collection::btree_set("[a-z]{1,8}x", 0..20),
    ) {
        let settings: String = names.iter().map(|name| format!("{name} = 1;\n")).collect();
        let text = format!(
            "software = {{ {settings} images = ( {{ {settings} filename = \"a\"; }} ); }};"
        );
        let findings: Findings<256> = audit_description(text.as_bytes(), CMS);
        prop_assert!(findings.contains(FindingKind::HashMissing));
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }
}
