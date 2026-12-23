//! Two texts with little to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_swupdate_config_audit::{
    audit_config, audit_description, Findings, Setup, Signatures, SwupdateVersion,
};

/// Certificates and the version whose documentation the crate follows.
pub const CMS: Setup =
    Setup::new(Signatures::Cms).with_version(SwupdateVersion::NEWEST_COMPARED);

/// Line 2 of [`CONFIG`] without the bracket: only one group can use the sockets.
pub const SOCKETS: &str = "ctrl-socket-mode = \"0660\"; ctrl-socket-group = \"swupdate\"; \
    progress-socket-mode = \"0660\"; progress-socket-group = \"swupdate\";";

/// Findings of images with signatures if no line sets the rights of the sockets.
pub const OPEN: &str = "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 0, \
    low PROGRESS-SOCKET-OPEN(progress-socket-mode) 0";

/// With [`CMS`] there is one finding, the revocation list that is needed.
pub const CONFIG: &str = r#"globals :
{ ctrl-socket-mode = "0660"; ctrl-socket-group = "swupdate"; progress-socket-mode = "0660"; progress-socket-group = "swupdate";
    public-key-file = "/etc/swupdate/ca.pem";
    forced-signer-name = "update-signer";
    crl-path = "/data/crl.pem";
    crl-check-all = true;
    no-downgrading = "2.0";
    bootloader = "uboot";
};
"#;

/// With [`CMS`] there are no findings.
pub const DESCRIPTION: &str = r#"software =
{
    version = "2.1.0";
    hardware-compatibility = [ "1.0", "1.1" ];

    stable = {
        copy-1 = {
            images = ( {
                filename = "rootfs.ext4";
                type = "raw";
                device = "/dev/mmcblk0p2";
                sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            } );
            bootenv = ( { name = "rootpart"; value = "2"; } );
        };
        copy-2 = {
            images = ( {
                filename = "rootfs.ext4";
                type = "raw";
                device = "/dev/mmcblk0p3";
                sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            } );
            bootenv = ( { name = "rootpart"; value = "3"; } );
        };
    };
};
"#;

pub fn setup(signatures: Signatures, version: (u16, u8, u8)) -> Setup {
    let (year, month, patch) = version;
    Setup::new(signatures).with_version(SwupdateVersion::new(year, month, patch))
}

/// A text with some lines replaced. Lines count from 1.
pub fn at(text: &str, edits: &[(usize, &str)]) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    for (number, line) in edits {
        lines[*number - 1] = *line;
    }
    lines.join("\n")
}

/// Severity, code without `SWU-`, setting and line of each finding, line 0 if there
/// is none, and the number of places if there are several.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    assert_eq!(findings.dropped(), 0);
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let mut text = format!("{} ", finding.severity);
            text += finding.kind.code().trim_start_matches("SWU-");
            if let Some(setting) = finding.kind.setting() {
                text += &format!("({setting})");
            }
            text += &format!(" {}", finding.line.unwrap_or(0));
            if finding.count > 1 {
                text += &format!(" x{}", finding.count);
            }
            text
        })
        .collect();
    texts.join(", ")
}

pub fn in_config(text: &str, setup: Setup) -> String {
    let findings: Findings<64> = audit_config(text.as_bytes(), setup);
    found(&findings)
}

pub fn in_description(text: &str, setup: Setup) -> String {
    let findings: Findings<64> = audit_description(text.as_bytes(), setup);
    found(&findings)
}

/// Findings of [`CONFIG`] with some lines replaced, without the one that it always
/// has.
pub fn config_at(edits: &[(usize, &str)]) -> String {
    let texts = in_config(&at(CONFIG, edits), CMS);
    let texts: Vec<&str> = texts
        .split(", ")
        .filter(|text| !text.starts_with("info REVOCATION-LIST-NEEDED"))
        .collect();
    texts.join(", ")
}

/// The same with lines at the end, from line 10 on.
pub fn config_after(lines: &str) -> String {
    config_at(&[(10, lines)])
}

/// Findings of [`DESCRIPTION`] with some lines replaced.
pub fn description_at(edits: &[(usize, &str)]) -> String {
    in_description(&at(DESCRIPTION, edits), CMS)
}
