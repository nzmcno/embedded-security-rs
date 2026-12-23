//! Properties that hold for every text.

use embedded_sec_bluez_config_audit::{
    audit, BluezVersion, ConfigFile, FindingKind, Findings, Severity,
};
use proptest::prelude::*;

static NAMES: [&str; 24] = [
    "DiscoverableTimeout",
    "AlwaysPairable",
    "PairableTimeout",
    "JustWorksRepairing",
    "Privacy",
    "SecureConnections",
    "DebugKeys",
    "ControllerMode",
    "Experimental",
    "KernelExperimental",
    "Testing",
    "KeySize",
    "ExportClaimedServices",
    "Security",
    "Encryption",
    "AutoEnable",
    "ClassicBondedOnly",
    "LEAutoSecurity",
    "DisableSecurity",
    "Encoding",
    "Name",
    "SIRK",
    "privacy",
    "Privacy[de]",
];

static VALUES: [&str; 24] = [
    "", "0", "1", "7", "16", "-1", "0x10", "010", "4294967295", "99999999999999999999", "true",
    "false", "yes", "on", "off", "only", "always", "confirm", "device", "limited-device", "low",
    "read-write", "le", "x,true",
];

prop_compose! {
    fn setting()(
        name in prop::sample::select(&NAMES[..]),
        equals in prop::sample::select(vec!["=", " = "]),
        value in prop::sample::select(&VALUES[..]),
        end in prop::sample::select(vec!["", " ", " # x", "\r"]),
    ) -> String {
        format!("{name}{equals}{value}{end}\n")
    }
}

fn line() -> impl Strategy<Value = String> {
    let other = vec![
        "[General]\n", "[GATT]\n", "[CSIS]\n", "[Policy]\n", "[Other]\n", "# x\n", "\n", "x\n",
    ];
    prop_oneof![
        6 => setting(),
        2 => prop::sample::select(other).prop_map(String::from),
    ]
}

fn text() -> impl Strategy<Value = String> {
    prop::collection::vec(line(), 0..16).prop_map(|lines| format!("[General]\n{}", lines.concat()))
}

fn file() -> impl Strategy<Value = ConfigFile> {
    prop::sample::select(vec![
        ConfigFile::Main,
        ConfigFile::Input,
        ConfigFile::Network,
    ])
}

fn version() -> impl Strategy<Value = Option<BluezVersion>> {
    prop::option::of((4u8..7, any::<u8>()).prop_map(|(major, minor)| {
        BluezVersion::new(major, minor)
    }))
}

proptest! {
    #[test]
    fn any_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..400),
        file in file(),
        version in version(),
    ) {
        check(file, &bytes, version);
    }

    #[test]
    fn likely_lines(text in text(), file in file(), version in version()) {
        check(file, text.as_bytes(), version);
    }

    #[test]
    fn a_later_line_decides(text in text(), minor in 54u8..=88) {
        let text = format!("{text}[General]\nClassicBondedOnly=false\n");
        let version = Some(BluezVersion::new(5, minor));
        let findings: Findings<256> = audit(ConfigFile::Input, text.as_bytes(), version);
        // Without a malformed line, the last setting is in effect.
        let is_refused = findings.contains(FindingKind::FileRefused) == Some(true);
        let is_open = findings.contains(FindingKind::UnbondedInput) == Some(true);
        prop_assert_ne!(is_refused, is_open);
        prop_assert!(is_refused || findings.highest_severity() == Some(Severity::High));
    }
}

fn check(file: ConfigFile, text: &[u8], version: Option<BluezVersion>) {
    let all: Findings<512> = audit(file, text, version);
    let last = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=last).contains(&(line as usize)));
        }
        if let (Some(line), Some(related)) = (finding.line, finding.related) {
            assert!(related < line);
        }
        assert_eq!(all.contains(finding.kind), Some(true));
    }
    let two: Findings<2> = audit(file, text, version);
    let count = all.len() + all.dropped();
    assert_eq!(two.len() + two.dropped(), count);
    assert_eq!(two.highest_severity(), all.highest_severity());
    assert!(two.iter().eq(all.iter().take(2)));
}
