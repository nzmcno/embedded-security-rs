//! The typical texts of the README, and its example.

mod common;

use common::{config_after, in_config, in_description, CMS, CONFIG, DESCRIPTION};
use embedded_sec_swupdate_config_audit::{audit_description, Findings, Setup, Signatures};

const KEY_ONLY: &str = "globals = { public-key-file = \"/etc/swupdate/ca.pem\"; };";

#[test]
fn only_a_key() {
    let rest = "low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0, medium OLDER-IMAGES 0";
    assert_eq!(in_config(KEY_ONLY, CMS), rest);
    assert_eq!(
        in_config(KEY_ONLY, Setup::new(Signatures::Unknown)),
        format!("high SIGNATURES-NOT-STATED 0, {rest}")
    );
}

#[test]
fn careful() {
    assert_eq!(in_config(CONFIG, CMS), "info REVOCATION-LIST-NEEDED 5");
    assert_eq!(in_description(DESCRIPTION, CMS), "");
}

#[test]
fn careful_with_a_server() {
    assert_eq!(
        config_after(
            "suricatta = { userid = 1000; tenant = \"default\"; id = \"25\";\n\
             url = \"https://updates.example.com\";\ntargettoken = \"synthetic\"; };"
        ),
        "low SECRET-IN-TEXT(targettoken) 12"
    );
}

#[test]
fn careful_with_a_web_server() {
    assert_eq!(
        config_after("webserver = {\ndocument-root = \"/var/www/swupdate\";\nport = 8080; };"),
        "medium WEB-NO-AUTH 10, low WEB-NO-TLS 10, low WEB-NO-TIMEOUT 10, medium RUNS-AS-ROOT 10"
    );
}

/// The texts of `examples/audit_texts.rs`.
#[test]
fn example() {
    let config = r#"globals :
{
    public-key-file = "/etc/swupdate/ca.pem";
    cert-purpose = "codeSigning";
    no-downgradng = "2.0";
};
suricatta :
{
    userid = 1000;
    url = "http://updates.example.com:8080";
    targettoken = "synthetic";
};
"#;
    assert_eq!(
        in_config(config, CMS),
        "medium NAME-UNKNOWN 5, medium NO-REVOCATION-CHECK 0, medium PLAIN-HTTP(url) 10, \
         low SECRET-IN-TEXT(targettoken) 11, medium OLDER-IMAGES 0"
    );
    let description = r#"software = {
    version = "2.1.0";
    hardware-compatibility: [ "1.0" ];
    images: ( {
        filename = "rootfs.ext4";
        type = "raw";
        device = "/dev/mmcblk0p2";
    } );
};
"#;
    let findings: Findings<32> = audit_description(description.as_bytes(), CMS);
    let texts: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert_eq!(
        texts,
        [
            "[high] SWU-HASH-MISSING: line 4: no sha256; with signatures SWUpdate refuses \
             the image, else changes go unnoticed",
            "[medium] SWU-ONE-COPY: line 4: one set of images, running software may be \
             written over",
        ]
    );
}
