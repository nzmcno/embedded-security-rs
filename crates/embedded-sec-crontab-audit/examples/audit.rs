//! Judges a usual crontab and one with typical mistakes. Both are synthetic.

use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind, Severity};

const USUAL: &str = "\
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
17 * * * * root cd / && run-parts /etc/cron.hourly
30 2 * * * backup /usr/local/bin/save-data
";

/// A script on a stick, a wildcard, a sign that ends the command, and no account.
const MISTAKES: &str = "\
@reboot root /mnt/usb/start.sh
0 1 * * * root cd /home/shop && tar czf /srv/shop.tgz *
0 2 * * * root /opt/report > /var/log/report-$(date +%F)
0 3 * * * /opt/clean
";

fn main() {
    for (title, text) in [("usual", USUAL), ("mistakes", MISTAKES)] {
        println!("{title}");
        let files = [File::new(FileKind::System, "crontab", text.as_bytes())];
        // Room for 32 findings.
        let findings = audit_crontabs::<32>(&files, CronProgram::Debian);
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
}
