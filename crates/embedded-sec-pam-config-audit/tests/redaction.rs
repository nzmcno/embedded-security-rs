//! No text from the input comes out, whatever happens to the texts.

use embedded_sec_pam_config_audit::{audit, File, Policy};

/// Values that must not be shown. Each also stands in one of the texts.
const SENSITIVE: [&str; 9] = [
    "zq-service-name",
    "zq-inner-file",
    "pam_zqvendor",
    "/zqopt/zqplace-one",
    "zq-synthetic-secret",
    "zq-person-name",
    "/tmp/zqprogram",
    "zqcontrolword",
    "zqtypeword",
];

const SERVICE: &str = "auth required pam_faillock.so preauth deny=zq-synthetic-secret
auth [success=1 default=ignore] pam_mysql.so user=zq-person-name passwd=zq-synthetic-secret
auth sufficient pam_zqvendor.so
auth sufficient /zqopt/zqplace-one/pam_permit.so
auth include zq-inner-file
auth zqcontrolword pam_unix.so [zq-person-name
zqtypeword required pam_unix.so
account sufficient pam_succeed_if.so user = zq-person-name
session optional pam_exec.so /tmp/zqprogram zq-person-name
";

const CONF: &str = "zq-service-name auth sufficient pam_permit.so
zq-service-name account required pam_zqvendor.so
";

fn assert_hidden(texts: [&[u8]; 2]) {
    let files = [
        File::new("/etc/pam.d/zq-service-name", texts[0]),
        File::new("/etc/pam.conf", texts[1]),
    ];
    for files in [&files[..], &files[1..]] {
        let findings = audit::<64>(files, &Policy::new());
        let mut output = format!("{findings:?} {files:?}");
        for finding in findings.iter() {
            output += &finding.to_string();
        }
        for value in SENSITIVE {
            for part in value.as_bytes().windows(8) {
                let part = String::from_utf8_lossy(part);
                assert!(!output.contains(&*part), "{part}");
            }
        }
    }
}

#[test]
fn values_are_in_the_texts() {
    for value in SENSITIVE {
        assert!(SERVICE.contains(value) || CONF.contains(value), "{value}");
    }
}

#[test]
fn intact_texts() {
    assert_hidden([SERVICE.as_bytes(), CONF.as_bytes()]);
}

#[test]
fn truncated_texts() {
    for len in 0..SERVICE.len() {
        let conf = &CONF.as_bytes()[..len.min(CONF.len())];
        assert_hidden([&SERVICE.as_bytes()[..len], conf]);
    }
}

#[test]
fn damaged_texts() {
    for position in 0..SERVICE.len() {
        for byte in [b'\n', b'\\', b'[', b'#', 0, b' ', 0xFF] {
            let mut service = SERVICE.as_bytes().to_vec();
            service[position] = byte;
            let mut conf = CONF.as_bytes().to_vec();
            conf[position % CONF.len()] = byte;
            assert_hidden([&service, &conf]);
        }
    }
}
