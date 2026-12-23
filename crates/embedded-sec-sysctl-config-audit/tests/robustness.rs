//! No text of the files in any output, and no panic on any input.

mod common;

use common::{host, visited};
use embedded_sec_sysctl_config_audit::{audit_sysctl, ConfigFile, DeviceRole, Place, Tool};
use proptest::prelude::*;

/// Occurs in no message of the crate.
const SECRET: &str = "zqz";

const TEXT: &str = "# comment\n\
    net.ipv4.conf.wan0.rp_filter = 0\n\
    net/ipv4/conf/eth0.100/accept_redirects = 1\n\
    -net.ipv4.conf.*.send_redirects = 0\n\
    -net.ipv4.conf.all.send_redirects\n\
    kernel.core_pattern = |/usr/lib/handler %p\n\
    kernel.modprobe = /opt/modprobe\n\
    kernel.domainname = example.com\n";

const TOOLS: [Tool; 5] = [
    Tool::ProcpsLoad,
    Tool::ProcpsSystem,
    Tool::BusyBoxLoad,
    Tool::SystemdSysctl,
    Tool::Unknown,
];

#[test]
fn no_text_of_the_files_is_printed() {
    for at in 0..=TEXT.len() {
        let (before, after) = TEXT.split_at(at);
        let text = format!("{before}{SECRET}{after}");
        let files = [ConfigFile::new(Place::Etc, b"zqz.conf", text.as_bytes())];
        assert!(!format!("{files:?}").contains(SECRET));
        for tool in TOOLS {
            let report = audit_sysctl::<64>(&files, tool, DeviceRole::Router);
            assert!(!format!("{report:?}").contains(SECRET));
            for finding in report.iter() {
                assert!(!format!("{finding} {finding:?}").contains(SECRET));
            }
        }
    }
}

fn check_invariants(first: &[u8], second: &[u8]) -> Result<(), TestCaseError> {
    let files = [
        ConfigFile::new(Place::Etc, b"b.conf", first),
        ConfigFile::new(Place::Run, b"a.conf", second),
        ConfigFile::sysctl_conf(second),
    ];
    let contents = [first, second, second];
    for tool in TOOLS {
        for role in [DeviceRole::Router, DeviceRole::Host, DeviceRole::Unknown] {
            let all = visited(&files, tool, role);
            for finding in &all {
                if let Some(line) = finding.line {
                    let file = usize::from(finding.file.unwrap_or(u8::MAX));
                    prop_assert!(file < contents.len());
                    let line_count = contents[file].split(|&byte| byte == b'\n').count();
                    prop_assert!(line >= 1 && line as usize <= line_count);
                }
                prop_assert!(finding.to_string().contains("SCA-"));
            }
            let report = audit_sysctl::<4>(&files, tool, role);
            prop_assert_eq!(report.len() + report.dropped(), all.len());
            prop_assert!(report.iter().eq(all.iter().take(4)));
            prop_assert_eq!(
                report.highest_severity(),
                all.iter().map(|finding| finding.severity).max()
            );
        }
    }
    Ok(())
}

/// Text made of words and characters that have a meaning.
fn sysctl_text() -> impl Strategy<Value = String> {
    let parts = vec![
        "net.ipv4.conf.", "net/ipv6/conf/", "all", "default", "*", "eth0", "eth0/1", ".", "/",
        "rp_filter", "accept_redirects", "accept_ra", "forwarding", "send_redirects",
        "net.ipv4.ip_forward", "kernel.sysrq", "kernel.core_pattern", "kernel.modprobe",
        "kernel.yama.ptrace_scope", "=", "=", "=", " ", "-", "0", "1", "2", "3", "0x", "\n", "\n",
        "\n", "\r", "\0", "#", ";", "|", "/tmp/x", "\"", "\u{202E}",
    ];
    prop::collection::vec(prop::sample::select(parts), 0..80).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        first in prop::collection::vec(any::<u8>(), 0..400),
        second in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        check_invariants(&first, &second)?;
    }

    #[test]
    fn arbitrary_text(first in sysctl_text(), second in sysctl_text()) {
        check_invariants(first.as_bytes(), second.as_bytes())?;
    }

    /// Any number for a setting is judged or reported as unclear, unless it is a good one.
    #[test]
    fn no_silence_about_a_number(value in any::<i64>()) {
        let found = host(&format!("fs.suid_dumpable = {value}"));
        prop_assert_eq!(found.is_empty(), value == 0);
    }

    /// The weak value is found in every spelling of the line.
    #[test]
    fn spellings(
        before in "[ \t]{0,3}",
        name in prop::sample::select(vec!["fs.suid_dumpable", "fs/suid_dumpable"]),
        around in "[ \t]{0,3}",
        zeros in "0{0,4}",
    ) {
        let found = host(&format!("{before}{name}{around}={around}{zeros}1{before}"));
        prop_assert_eq!(found, ["high WEAK 1"]);
    }
}
