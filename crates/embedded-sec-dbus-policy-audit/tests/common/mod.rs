//! A bus with nothing to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_dbus_policy_audit::{audit_files, audit_text, Bus, ConfigFile, Findings};

/// The main file of a system bus. No findings.
pub const MAIN: &str = r#"<?xml version="1.0"?>
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <user>bus</user>
  <fork/>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <limit name="max_connections_per_user">64</limit>
  <limit name="max_completed_connections">512</limit>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"/>
  </policy>
</busconfig>
"#;

/// The main file without its last line, so that more elements can follow. They start
/// in line 23.
pub fn main_with(elements: &str) -> String {
    MAIN.replace("</busconfig>\n", &format!("{elements}\n</busconfig>\n"))
}

/// A file for one service. Its first rule is in line 3.
pub fn rules(policy: &str, rules: &str) -> String {
    format!("<busconfig>\n<policy {policy}>\n{rules}\n</policy>\n</busconfig>\n")
}

/// Severity, code without `DBP-`, item and place of each finding. The place is
/// `file:line`, or `-` if there is none. `x2` is the count, `< 0:3` the other place.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    assert_eq!(findings.dropped(), 0);
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let mut text = format!(
                "{} {}",
                finding.severity,
                finding.kind.code().trim_start_matches("DBP-")
            );
            if let Some(item) = finding.kind.item() {
                text += &format!("({})", item.name());
            }
            text += &match finding.place {
                Some(place) => format!(" {}:{}", place.file, place.line.unwrap_or(0)),
                None => String::from(" -"),
            };
            if finding.count > 1 {
                text += &format!(" x{}", finding.count);
            }
            if let Some(place) = finding.related {
                text += &format!(" < {}:{}", place.file, place.line.unwrap_or(0));
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of several files. The names are `/etc/x.conf` for the first and
/// `/etc/system.d/1.conf` and so on for the others.
pub fn in_files(texts: &[&str], bus: Bus) -> String {
    let names: Vec<String> = (0..texts.len())
        .map(|index| match index {
            0 => String::from("/etc/x.conf"),
            _ => format!("/etc/system.d/{index}.conf"),
        })
        .collect();
    let files: Vec<ConfigFile<'_>> = names
        .iter()
        .zip(texts)
        .map(|(name, text)| ConfigFile::new(name, text.as_bytes()))
        .collect();
    let findings: Findings<64> = audit_files(&files, bus);
    found(&findings)
}

/// Findings of the main file of a system bus with more elements from line 23 on.
pub fn in_main(elements: &str) -> String {
    in_files(&[&main_with(elements)], Bus::System)
}

/// Findings of a single file without settings of the bus. The one that says so is
/// left out.
pub fn in_drop_in(text: &[u8], bus: Bus) -> String {
    let findings: Findings<64> = audit_text(text, bus);
    let text = found(&findings);
    let rest = text
        .strip_suffix("info NO-MAIN-FILE -")
        .unwrap_or_else(|| panic!("no finding about the main file: {text}"));
    rest.trim_end_matches(", ").to_string()
}

/// Findings of `rule` in a policy for everybody on a system bus, in line 3.
pub fn for_all(rule: &str) -> String {
    in_drop_in(rules("context='default'", rule).as_bytes(), Bus::System)
}

/// The same for one user.
pub fn for_one(rule: &str) -> String {
    in_drop_in(rules("user='updater'", rule).as_bytes(), Bus::System)
}
