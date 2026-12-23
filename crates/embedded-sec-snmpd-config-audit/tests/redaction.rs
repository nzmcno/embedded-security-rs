//! Nothing of the input may appear in the output.

use embedded_sec_snmpd_config_audit::{audit, Findings, Input};

/// Values that a file can hold. No part of 8 characters may be repeated.
const VALUES: [&str; 6] = [
    "Zq7Xw9Kv2Lm4",
    "198.51.100.77",
    "2001:db8:77:88::99",
    "/opt/qxz/7731-helper",
    ".1.3.6.1.4.1.8072.9999.77",
    "public-qxz-writer",
];

/// `%` stands for a value.
const LINES: [&str; 38] = [
    "rocommunity %",
    "rwcommunity % %",
    "rwcommunity6 % % %",
    "authcommunity % %",
    "authcommunity read,write % % -V %",
    "com2sec % % %",
    "com2sec -Cn % % default %",
    "group % any %",
    "group % % %",
    "access % % any noauth exact % % %",
    "setaccess % \"\" any noauth exact % %",
    "authaccess read,write % %",
    "view % included % %",
    "rouser %",
    "rwuser -s % % noauth %",
    "authgroup write % noauth -V %",
    "createUser -e % % MD5 % DES %",
    "createUser % % %",
    "usmUser 1 3 % % % NULL % % % % %",
    "vacmAccess 1 3 % %",
    "agentaddress %,udp:%:161",
    "master %",
    "agentXSocket %",
    "agentXPerms % %",
    "extend % % %",
    "pass % %",
    "perl %",
    "trapcommunity %",
    "trapsink % %",
    "trapsess -v 2c -c % -A % %",
    "trapsess -v 3 -Y % --%=% %",
    "setEvent % % = 1",
    "override % octet_str %",
    "targetParams % %",
    "includeDir %",
    "[%] % %",
    "[snmp] defAuthPassphrase %",
    "% %",
];

fn assert_silent(text: &[u8]) {
    for input in [Input::Config, Input::Persistent] {
        let findings: Findings<256> = audit(text, input);
        let mut output = format!("{findings:?}");
        for finding in findings.iter() {
            output += &format!("{finding}\n");
        }
        let output = output.to_ascii_lowercase();
        for value in VALUES {
            let value = value.to_ascii_lowercase();
            for start in 0..=value.len() - 8 {
                let part = &value[start..start + 8];
                assert!(!output.contains(part), "{part}");
            }
        }
    }
}

fn with_values(value: &str) -> String {
    LINES.map(|line| line.replace('%', value)).join("\n")
}

#[test]
fn intact_text() {
    for value in VALUES {
        assert_silent(with_values(value).as_bytes());
        assert_silent(with_values(&format!("\"{value}\"")).as_bytes());
    }
}

#[test]
fn damaged_text() {
    for value in VALUES {
        // An open quotation mark, a NUL byte, a line break and an odd byte.
        for damaged in [
            format!("\"{value}"),
            format!("{value}\0{value}"),
            format!("{value}\n{value}"),
            format!("{value}\\"),
        ] {
            assert_silent(with_values(&damaged).as_bytes());
        }
        let mut bytes = with_values(value).into_bytes();
        for byte in bytes.iter_mut().step_by(13) {
            *byte = 0xFF;
        }
        assert_silent(&bytes);
    }
}

#[test]
fn text_that_ends_early() {
    let text = with_values(VALUES[0]);
    for end in (0..text.len()).step_by(7) {
        assert_silent(&text.as_bytes()[..end]);
    }
}
