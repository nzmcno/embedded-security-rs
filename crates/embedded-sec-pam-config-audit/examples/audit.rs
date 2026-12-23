//! Audits two synthetic sets of PAM files: a sound one, and one with typical mistakes.

use embedded_sec_pam_config_audit::{audit, File, Policy, Severity, Version};

/// The lock is checked first, a wrong password is counted, and the last line refuses.
/// `pam_faillock` in `account` sets the counter back after a login.
const LOGIN: &str = "auth required pam_faillock.so preauth deny=5 unlock_time=600
auth sufficient pam_unix.so
auth required pam_faillock.so authfail deny=5 unlock_time=600
auth required pam_deny.so
account required pam_faillock.so
account required pam_unix.so
password required pam_unix.so yescrypt
session required pam_unix.so
";

const OTHER: &str = "auth required pam_deny.so
account required pam_deny.so
password required pam_deny.so
session required pam_deny.so
";

/// `preauth` says yes, a wrong password is ignored, and nothing refuses.
const MISTAKES: &str = "auth required pam_faillock.so preauth deny=5 unlock_time=600
auth sufficient pam_unix.so nullok
account required pam_permit.so
password required pam_unix.so md5
session optional pam_exec.so /tmp/hello
";

fn main() {
    report("sound", LOGIN);
    report("mistakes", MISTAKES);
}

fn report(title: &str, login: &str) {
    let policy = Policy::new()
        .with_version(Version::new(1, 7, 4))
        .with_all_files();
    let files = [
        File::new("/etc/pam.d/login", login.as_bytes()),
        File::new("/etc/pam.d/other", OTHER.as_bytes()),
    ];
    // Room for 48 findings.
    let findings = audit::<48>(&files, &policy);
    println!("{title}");
    for finding in findings.iter() {
        println!("  {finding}");
    }
    if findings.dropped() > 0 {
        println!("  {} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "fix",
        Some(_) => "review",
        None => "nothing found",
    };
    println!("  {verdict}");
}
