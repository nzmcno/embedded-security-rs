//! Audits a bus and the file of one service together.
//!
//! A real program reads the texts from the files.

use embedded_sec_dbus_policy_audit::{audit_files, Bus, ConfigFile, Findings, Severity};

const MAIN: &str = r#"<busconfig>
  <type>system</type>
  <user>bus</user>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
  </policy>
  <includedir>system.d</includedir>
</busconfig>
"#;

const UPDATER: &str = r#"<busconfig>
  <policy user="updater">
    <allow own="com.example.Updater"/>
  </policy>
  <policy context="default">
    <deny send_destination="com.example.Updater"
          send_interface="com.example.Updater" send_member="Erase"/>
    <allow send_interface="com.example.Updater"/>
  </policy>
</busconfig>
"#;

fn main() {
    let files = [
        ConfigFile::new("/etc/dbus-1/system.conf", MAIN.as_bytes()),
        ConfigFile::new(
            "/etc/dbus-1/system.d/com.example.Updater.conf",
            UPDATER.as_bytes(),
        ),
    ];
    let findings: Findings<32> = audit_files(&files, Bus::System);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found",
    };
    println!("{verdict}");
}
