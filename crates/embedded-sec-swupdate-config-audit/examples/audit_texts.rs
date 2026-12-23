//! Audits a configuration and an image description that look safer than they are.
//!
//! A real program reads the texts from the files.

use embedded_sec_swupdate_config_audit::{
    audit_config, audit_description, Findings, Setup, Severity, Signatures, SwupdateVersion,
};

const CONFIG: &str = r#"globals :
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

const DESCRIPTION: &str = r#"software = {
    version = "2.1.0";
    hardware-compatibility: [ "1.0" ];
    images: ( {
        filename = "rootfs.ext4";
        type = "raw";
        device = "/dev/mmcblk0p2";
    } );
};
"#;

fn print(title: &str, findings: &Findings<32>) {
    println!("{title}");
    for finding in findings.iter() {
        println!("  {finding}");
    }
    if findings.dropped() > 0 {
        println!("  {} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found",
    };
    println!("  {verdict}");
}

fn main() {
    let setup = Setup::new(Signatures::Cms).with_version(SwupdateVersion::new(2026, 12, 1));
    print("swupdate.cfg", &audit_config(CONFIG.as_bytes(), setup));
    print("sw-description", &audit_description(DESCRIPTION.as_bytes(), setup));
}
