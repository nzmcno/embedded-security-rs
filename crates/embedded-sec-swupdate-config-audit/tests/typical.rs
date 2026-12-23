//! The typical texts of the README, and its example.

mod common;

use common::{config_after, in_config, in_description, CMS, CONFIG, DESCRIPTION, OPEN};
use embedded_sec_swupdate_config_audit::{audit_description, Findings, Setup, Signatures};

const KEY_ONLY: &str = "globals = { public-key-file = \"/etc/swupdate/ca.pem\"; };";

#[test]
fn only_a_key() {
    let first = "low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0";
    let last = "medium OLDER-IMAGES 0";
    assert_eq!(in_config(KEY_ONLY, CMS), format!("{first}, {OPEN}, {last}"));
    let open = OPEN.replace("medium", "high");
    assert_eq!(
        in_config(KEY_ONLY, Setup::new(Signatures::Unknown)),
        format!("high SIGNATURES-NOT-STATED 0, {first}, {open}, {last}")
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
            "suricatta = { userid = 1000; groupid = 1000; tenant = \"default\"; id = \"25\";\n\
             url = \"https://updates.example.com\";\n\
             targettoken = \"synthetic\"; usetokentodwl = false; };"
        ),
        "low SECRET-IN-TEXT(targettoken) 12"
    );
}

#[test]
fn careful_with_a_web_server() {
    let rest = "medium WEB-NO-AUTH 10, low WEB-NO-TLS 10, low WEB-NO-TIMEOUT 10";
    assert_eq!(
        config_after(
            "webserver = {\ndocument_root = \"/var/www/swupdate\";\nlistening_ports = \"8080\"; };"
        ),
        format!("{rest}, medium RUNS-AS-ROOT 10")
    );
    // The names of the options do nothing in the file.
    assert_eq!(
        config_after("webserver = {\ndocument-root = \"/var/www/swupdate\";\nport = 8080; };"),
        format!(
            "medium SETTING-NO-EFFECT(document-root) 11, medium SETTING-NO-EFFECT(port) 12, \
             {rest}, medium WEB-NO-ROOT(document_root) 10, medium RUNS-AS-ROOT 10"
        )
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
        format!(
            "medium NAME-UNKNOWN 5, medium NO-REVOCATION-CHECK 0, {OPEN}, \
             low SECRET-IN-TEXT(targettoken) 11, medium PLAIN-HTTP(url) 10, \
             info TOKEN-WITH-DOWNLOAD(usetokentodwl) 11, medium OLDER-IMAGES 0, low ROOT-GROUP 7"
        )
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
