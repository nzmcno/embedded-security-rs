//! Audits the file next to this one, and two texts with typical mistakes.

use embedded_sec_sudoers_audit::{
    audit_doas, audit_sudoers, File, Findings, Policy, Program, Severity, Version,
};

const SUDOERS: &str = include_str!("sudoers");

/// The refusal comes too early and would not protect anyway, and NOPASSWD stays in force.
const MISTAKES: &str = "\
Defaults !authenticate, env_keep += LD_PRELOAD
bob ALL = !/bin/su, ALL
carol ALL = NOPASSWD: /sbin/reboot, /usr/bin/less /var/log/messages
";

const DOAS: &str = "\
deny bob cmd /bin/su
permit nopass keepenv :wheel
";

fn main() {
    let policy =
        Policy::new(Program::Sudo(Version::new(1, 9, 17, 2))).with_administrators(&["%wheel"]);
    // Room for 32 findings.
    for (title, text) in [("sudoers", SUDOERS), ("mistakes", MISTAKES)] {
        let files = [File::new("/etc/sudoers", text.as_bytes())];
        print(title, &audit_sudoers::<32>(&files, &policy));
    }
    print("doas.conf", &audit_doas::<32>(DOAS.as_bytes(), &policy));
}

fn print(title: &str, findings: &Findings<32>) {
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
