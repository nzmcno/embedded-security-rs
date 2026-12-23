//! Properties over arbitrary input.

mod common;

use common::{list, OPEN};
use embedded_sec_dnsmasq_config_audit::{audit, Policy, Version};
use proptest::prelude::*;

fn check_files(files: &[&[u8]]) {
    let open = Policy::new(&["wan0", "ppp*", "192.0.2.1"], &["br-lan", "192.168.1.1"]);
    for policy in [
        open,
        open.with_version(Version::new(2, 90)).with_firewall(),
        Policy::new(&[], &[]).with_all_files(),
    ] {
        let all = audit::<512>(files, &policy);
        for finding in all.iter() {
            assert!(finding.count >= 1);
            for place in [finding.place, finding.related].into_iter().flatten() {
                let lines = files[place.file].split(|byte| *byte == b'\n').count();
                assert!((1..=lines).contains(&(place.line as usize)));
            }
        }
        let few = audit::<2>(files, &policy);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let _ = audit::<0>(files, &policy);
    }
}

/// A line that is often valid.
fn line() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "interface",
        "except-interface",
        "listen-address",
        "local-service",
        "auth-server",
        "port",
        "no-dhcp-interface",
        "dhcp-range",
        "enable-ra",
        "dhcp-relay",
        "dhcp-option",
        "leasequery",
        "stop-dns-rebind",
        "rebind-domain-ok",
        "dnssec",
        "trust-anchor",
        "cache-size",
        "server",
        "address",
        "rev-server",
        "add-subnet",
        "enable-tftp",
        "tftp-root",
        "dhcp-script",
        "conf-script",
        "user",
        "--port",
        "other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "", "0", "1", "wan0", "br-lan,wan*", "*", "192.0.2.1", "[::]", "fe80::1%wan0",
            "/#/", "/a.example/#", "//", "/com/192.0.2.1@wan0#1", ".,38696,8,2,AB", "root",
            "192.168.1.2,ra-only", "option:router,192.0.2.1", "\"a,b", "\"\\q\"", "/etc/..",
            "ns.example,wan0/4", "::,constructor:wan0,slaac", "x # y",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    prop_oneof![
        8 => (name, value).prop_map(|(name, value)| format!("{name}={value}")),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..400),
        second in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        check_files(&[&first, &second]);
    }

    #[test]
    fn arbitrary_lines_never_panic(lines in prop::collection::vec(line(), 0..40)) {
        let text = lines.join("\n");
        let (first, second) = text.as_bytes().split_at(text.len() / 2);
        check_files(&[first, second]);
    }

    /// Another name for the outside interface changes nothing in the result.
    #[test]
    fn output_does_not_depend_on_names(name in "[a-km-z][a-z0-9]{0,14}") {
        let result = |name: &str| {
            let text = format!("interface={name}\ndhcp-range=192.168.1.10,192.168.1.20\n");
            list(&[OPEN, &text], &Policy::new(&[name], &["lan0"]))
        };
        prop_assert_eq!(result(&name), result("wan0"));
    }

    /// The order of the lines and the split into files do not decide who is served.
    #[test]
    fn order_of_interfaces_does_not_matter(is_swapped in any::<bool>(), is_split in any::<bool>()) {
        let (first, second) = if is_swapped {
            ("except-interface=wan0\n", "interface=*\n")
        } else {
            ("interface=*\n", "except-interface=wan0\n")
        };
        let joined = format!("{first}{second}");
        let policy = Policy::new(&["wan0"], &["br-lan"]);
        let findings = if is_split {
            list(&[OPEN, first, second], &policy)
        } else {
            list(&[OPEN, &joined], &policy)
        };
        prop_assert!(!findings.iter().any(|finding| finding.starts_with("high")));
    }
}
