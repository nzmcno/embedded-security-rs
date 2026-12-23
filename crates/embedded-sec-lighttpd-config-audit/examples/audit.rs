//! Audits the file next to this one, and one with typical mistakes for comparison.

use embedded_sec_lighttpd_config_audit::{audit, File, Policy, Severity, Version};

const CONFIG: &str = include_str!("lighttpd.conf");

/// `mod_auth` is missing, and the socket for HTTPS does not close the one for HTTP.
const MISTAKES: &str = r#"server.modules = ("mod_status")
$SERVER["socket"] == ":443" { ssl.engine = "enable" }
auth.require = ("" => ("method" => "basic", "realm" => "a", "require" => "valid-user"))
status.status-url = "/server-status"
"#;

fn main() {
    report("lighttpd.conf", CONFIG);
    report("mistakes", MISTAKES);
}

fn report(title: &str, config: &str) {
    let policy = Policy::new(&[], &["192.168.1.1"]).with_version(Version::new(1, 4, 85));
    let files = [File::new("/etc/lighttpd/lighttpd.conf", config.as_bytes())];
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
