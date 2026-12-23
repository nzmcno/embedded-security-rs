//! Properties that hold for every input.

use embedded_sec_openwrt_config_audit::{audit, ConfigFile, FindingKind, Policy};
use proptest::prelude::*;

fn files() -> impl Strategy<Value = ConfigFile> {
    prop::sample::select(vec![
        ConfigFile::Wireless,
        ConfigFile::Firewall,
        ConfigFile::Dropbear,
        ConfigFile::Uhttpd,
        ConfigFile::Dhcp,
        ConfigFile::Rpcd,
    ])
}

/// Text from the words that matter, so that sections with options come out.
fn configuration() -> impl Strategy<Value = String> {
    let words = prop::sample::select(vec![
        "config zone\n",
        "config rule\n",
        "config redirect\n",
        "config defaults\n",
        "config wifi-iface\n",
        "config wifi-device 'radio0'\n",
        "config dropbear\n",
        "config uhttpd main\n",
        "config login\n",
        "config dnsmasq\n",
        "package other\n",
        "option name wan\n",
        "option name lan\n",
        "option src wan\n",
        "option dest lan\n",
        "option src '*'\n",
        "option target ACCEPT\n",
        "option target drop\n",
        "option proto all\n",
        "list dest_port 22\n",
        "option dest_port '80-90 !85'\n",
        "option encryption psk2\n",
        "option key '12345678'\n",
        "option device radio0\n",
        "list listen_http [::]:80\n",
        "option input ''\n",
        "option input ACCEPT\n",
        "option enabled 0\n",
        "'",
        "\"",
        "\\",
        "#",
        ";",
        " ",
        "\n",
    ]);
    prop::collection::vec(words, 0..60).prop_map(|words| words.concat())
}

proptest! {
    #[test]
    fn any_bytes_are_accepted(
        file in files(),
        text in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        let findings = audit::<4, 8>(file, Some(&text), &Policy::new());
        prop_assert!(findings.len() <= 8);
        prop_assert_eq!(findings.iter().count(), findings.len());
    }

    #[test]
    fn a_small_list_is_the_start_of_a_large_one(file in files(), text in configuration()) {
        let small = audit::<8, 2>(file, Some(text.as_bytes()), &Policy::new());
        let large = audit::<8, 256>(file, Some(text.as_bytes()), &Policy::new());
        prop_assert_eq!(small.len() + small.dropped(), large.len() + large.dropped());
        prop_assert_eq!(small.highest_severity(), large.highest_severity());
        prop_assert_eq!(
            small.highest_inactive_severity(),
            large.highest_inactive_severity()
        );
        prop_assert!(small.iter().eq(large.iter().take(2)));
    }

    #[test]
    fn lines_exist(file in files(), text in configuration()) {
        let lines = text.split('\n').count();
        let findings = audit::<8, 256>(file, Some(text.as_bytes()), &Policy::new());
        for finding in findings.iter() {
            for line in [finding.line, finding.related].into_iter().flatten() {
                prop_assert!((1..=lines).contains(&usize::try_from(line).unwrap()));
            }
        }
    }

    /// Comments and empty lines change line numbers only.
    #[test]
    fn comments_change_nothing(file in files(), count in 1usize..5) {
        let text = "config zone\noption name wan\noption input ACCEPT\n";
        let commented = "# note 'it\n\n".repeat(count) + text;
        let plain = audit::<8, 32>(file, Some(text.as_bytes()), &Policy::new());
        let moved = audit::<8, 32>(file, Some(commented.as_bytes()), &Policy::new());
        let kinds = |findings: &embedded_sec_openwrt_config_audit::Findings<32>| {
            findings.iter().map(|f| (f.kind, f.severity)).collect::<Vec<_>>()
        };
        prop_assert_eq!(kinds(&plain), kinds(&moved));
    }

    /// Whatever else a file says, an open network without `disabled` is found.
    #[test]
    fn open_networks_are_found(before in prop::collection::vec(0u8..3, 0..5)) {
        let mut text = String::new();
        for kind in before {
            text += match kind {
                0 => "config wifi-device\noption disabled 1\n",
                1 => "config wifi-iface\noption disabled 1\noption encryption sae\n",
                _ => "config wifi-iface\noption encryption sae\noption key 'long-Enough-77'\n",
            };
        }
        text += "config wifi-iface\noption encryption none\n";
        let findings = audit::<8, 32>(ConfigFile::Wireless, Some(text.as_bytes()), &Policy::new());
        prop_assert_eq!(findings.contains(FindingKind::WifiOpen), Some(true));
        prop_assert!(findings
            .iter()
            .any(|f| f.kind == FindingKind::WifiOpen && !f.inactive));
    }
}
