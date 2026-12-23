//! The typical texts of the README and the texts of the example.

mod common;

use common::{found, in_files, rules, MAIN};
use embedded_sec_dbus_policy_audit::{audit_files, Bus, ConfigFile, Findings};

const MAIN_OF_EXAMPLE: &str = r#"<busconfig>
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

#[test]
fn example() {
    let files = [
        ConfigFile::new("/etc/dbus-1/system.conf", MAIN_OF_EXAMPLE.as_bytes()),
        ConfigFile::new(
            "/etc/dbus-1/system.d/com.example.Updater.conf",
            UPDATER.as_bytes(),
        ),
    ];
    let findings: Findings<32> = audit_files(&files, Bus::System);
    assert_eq!(
        found(&findings),
        "info DENY-INTERFACE 1:6, medium SEND-NO-DESTINATION 1:8, \
         medium DENY-LIFTED 1:8 < 1:6, info LIMITS-DEFAULT -"
    );
}

#[test]
fn services() {
    let with = |text: &str| in_files(&[MAIN, text], Bus::System);
    // One user may own the name, everybody may call one interface.
    let good = "<busconfig>\n\
        <policy user='updater'><allow own='com.example.Updater'/></policy>\n\
        <policy context='default'><allow send_destination='com.example.Updater' \
        send_interface='com.example.Updater'/></policy>\n\
        <policy user='root'><allow send_destination='com.example.Updater'/></policy>\n\
        </busconfig>";
    assert_eq!(with(good), "");
    // The same for all interfaces.
    let whole = rules(
        "context='default'",
        "<allow send_destination='com.example.Updater'/>",
    );
    assert_eq!(with(&whole), "info WHOLE-SERVICE 1:3");
    // Rights for everybody, as they are sometimes given to get a service running.
    let open = rules(
        "context='default'",
        "<allow own='*'/>\n<allow send_destination='*'/>\n<allow receive_sender='*' eavesdrop='true'/>",
    );
    assert_eq!(
        with(&open),
        "high OWN-ANY 1:3, high SEND-ANYWHERE 1:4, high EAVESDROP 1:5"
    );
}
