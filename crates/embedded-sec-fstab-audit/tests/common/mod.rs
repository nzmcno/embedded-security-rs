//! A table with nothing to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_fstab_audit::{audit, Context, Findings, Reader};

/// Two lines without a finding.
pub const QUIET: &str = "/dev/mmcblk0p2 / ext4 ro 0 1
tmpfs /tmp tmpfs nosuid,nodev,noexec,size=16m 0 0
";

/// Audits with ample capacity.
pub fn audit_text(text: &[u8], context: &Context<'_>) -> Findings<128> {
    let findings = audit(text, context);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// Severity, code without `FSTAB-`, and line of each finding, line 0 if there is
/// none. `>` precedes the related line and `*` the number of places.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("FSTAB-");
            let mut text = format!("{} {code} {}", finding.severity, finding.line.unwrap_or(0));
            if let Some(related) = finding.related {
                text += &format!(">{related}");
            }
            if finding.count > 1 {
                text += &format!("*{}", finding.count);
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of a whole table.
pub fn table(reader: Reader, text: &str) -> String {
    found(&audit_text(text.as_bytes(), &Context::new(reader)))
}

/// Findings with these lines after [`QUIET`], from line 3 on.
pub fn after(reader: Reader, lines: &str) -> String {
    table(reader, &format!("{QUIET}{lines}\n"))
}

/// The same for a reader that is not known.
pub fn unknown(lines: &str) -> String {
    after(Reader::Unknown, lines)
}
