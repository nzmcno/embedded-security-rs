//! Properties over arbitrary input.

mod common;

use common::{list, newest, replace, swanctl, IPSEC};
use embedded_sec_ipsec_config_audit::{
    audit, Findings, Format, Policy, Severity, Side, Source, Version,
};
use proptest::prelude::*;

const FORMATS: [Format; 4] = [
    Format::Swanctl,
    Format::Strongswan,
    Format::IpsecConf,
    Format::IpsecSecrets,
];

fn check_places(texts: &[&[u8]], findings: &Findings<1024>) {
    for finding in findings.iter() {
        assert!(finding.count >= 1);
        for place in [finding.place, finding.related].into_iter().flatten() {
            let lines = texts[place.file].split(|byte| *byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
}

fn check_texts(texts: &[&[u8]]) {
    for format in FORMATS {
        let sources: Vec<Source<'_>> = texts
            .iter()
            .map(|text| Source::new(format, text).within("charon.plugins"))
            .chain(texts.iter().map(|text| Source::new(format, text)))
            .collect();
        // The same texts twice, so that the places stay valid.
        let texts: Vec<&[u8]> = texts.iter().chain(texts).copied().collect();
        for policy in [
            Policy::new(),
            Policy::new()
                .with_version(Version::new(6, 2, 0))
                .with_own_side(Side::Right)
                .with_all_files(),
        ] {
            let all = audit::<1024>(&sources, &policy);
            check_places(&texts, &all);
            let few = audit::<2>(&sources, &policy);
            assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
            assert_eq!(few.highest_severity(), all.highest_severity());
            let _ = audit::<0>(&sources, &policy);
        }
    }
}

/// A line that is often valid for one of the formats.
fn line() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "connections {", "secrets {", "children {", "charon {", "plugins {", "a {", "b : a {",
        "local {", "remote {", "ike {", "}", "}", "}", "version =", "aggressive =", "proposals =",
        "esp_proposals =", "remote_ts =", "auth =", "id =", "secret =", "mode =", "start_action =",
        "include", "conn", "ca", "config setup", " also=", " auto=", " ike=", " esp=", " right=",
        " left=", " rightid=", " rightauth=", " authby=", " leftsubnet=", " charondebug=", ": PSK",
        ": RSA", "a : EAP", "socket =", "load =", "user =", "#", "other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "", "0", "1", "yes", "no", "psk", "any", "pubkey", "eap-mschapv2", "rsa-1024-sha1",
            "%any", "%default", "a", "b", "a.example", "0.0.0.0/0", "192.0.2.0/24", "pass",
            "transport", "trap", "default", "des-md5-modp768", "aes256gcm16-ecp384!",
            "aes256-sha256-ecp384,3des-sha1-modp1024", "\"a", "\"a\\", "\"short\"", "0x00",
            "0sAAAA", "tcp://0.0.0.0:1", "unix:///tmp/a", "ike 4, enc 3", "start", "/tmp/a", "a }",
            "{",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    prop_oneof![
        8 => (name, value).prop_map(|(name, value)| format!("{name} {value}")),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..400),
        second in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        check_texts(&[&first, &second]);
    }

    #[test]
    fn arbitrary_lines_never_panic(lines in prop::collection::vec(line(), 0..60)) {
        let text = lines.join("\n");
        let (first, second) = text.as_bytes().split_at(text.len() / 2);
        check_texts(&[first, second]);
    }

    /// Another name for a connection or a host changes nothing in the result.
    #[test]
    fn output_does_not_depend_on_names(name in "[a-z][a-z0-9]{0,14}") {
        let result = |name: &str| {
            let config = swanctl(12, "").replace("gw.example", &format!("{name}.example"));
            list(&[(Format::Swanctl, config.as_str())], newest())
        };
        prop_assert_eq!(result(&name), result("a"));
    }

    /// A weak proposal is found wherever it stands in the list.
    #[test]
    fn a_weak_proposal_is_always_reported(before in 0_usize..6, after in 0_usize..6) {
        let mut proposals = vec!["aes256gcm16-prfsha384-ecp384"; before];
        proposals.push("3des-sha256-ecp384");
        proposals.extend(vec!["aes256-sha256-x25519"; after]);
        let proposals = proposals.join(",");

        let config = swanctl(5, &format!("proposals = {proposals}"));
        let found = list(&[(Format::Swanctl, config.as_str())], newest());
        prop_assert_eq!(found, ["medium IPS-CIPHER-SMALL-BLOCK 5"]);

        let config = replace(IPSEC, 10, &format!("  ike={proposals}!"));
        let found = list(&[(Format::IpsecConf, config.as_str())], newest());
        prop_assert_eq!(found, ["medium IPS-CIPHER-SMALL-BLOCK 10"]);
    }

    /// A short secret is reported whatever its characters are, and never quoted.
    #[test]
    fn short_secrets_are_reported(secret in "[a-zA-Z1-9]{1,21}") {
        let text = format!("a.example b.example : PSK \"{secret}\"\n");
        let source = Source::new(Format::IpsecSecrets, text.as_bytes());
        let findings = audit::<8>(&[source], &Policy::new());
        prop_assert_eq!(findings.len(), 2);
        prop_assert!(findings.highest_severity() >= Some(Severity::Medium));
    }
}
