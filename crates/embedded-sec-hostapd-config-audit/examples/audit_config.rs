//! Audits the configuration of an access point with several mistakes.
//!
//! Do not write a real configuration into a program or pass it on a command line;
//! read it from its file.

use embedded_sec_hostapd_config_audit::{audit_hostapd, Severity};

const TEXT: &str = "interface=wlan0
driver=nl80211
ssid=example
wpa=2
wpa_key_mgmt=WPA-PSK
wpa_passphrase=secret passphrase
wps_state=2
ap_pin=12345670
# A second network. It inherits nothing.
bss=wlan0_guest
ssid=example-guest
";

fn main() {
    // Room for 32 findings.
    let findings = audit_hostapd::<32>(TEXT.as_bytes());
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "should be changed",
        Some(_) => "review",
        None => "nothing found",
    };
    println!("{verdict}");
}
