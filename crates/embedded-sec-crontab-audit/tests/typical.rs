//! Texts in the form of usual files give neither High nor Medium. All are synthetic.

mod common;

use common::{check_file, list};
use embedded_sec_crontab_audit::{CronProgram, FileKind, FindingKind};
use std::collections::BTreeSet;

const DEBIAN: &str = "\
# jobs of the system
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# m h dom mon dow user command
11 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly
31 5\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )
41 5\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }
";

const CRONIE: &str = "\
SHELL=/bin/bash
PATH=/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=root
4 * * * * root run-parts /etc/cron.hourly
";

const PACKAGES: &str = "\
9 */12 * * * root test -x /usr/bin/renew -a \\! -d /run/systemd/system && perl -e 'sleep 9' && renew -q
7-57/10 * * * * root command -v collect > /dev/null && collect 1 1
12,42 * * * * root [ -x /usr/lib/x/clean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/x/clean; fi
50 0 * * 0 root if [ -x /usr/share/x/check ] && [ $(date +\\%d) -le 7 ]; then /usr/share/x/check --all; fi
10 3 * * * www-data [ -d /srv/x ] && QUIET=1 /usr/bin/x-maintain
";

const ANACRON: &str = "\
SHELL=/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=root
RANDOM_DELAY=30
START_HOURS_RANGE=4-21
1\t5\tdaily\t\tnice run-parts /etc/cron.daily
7\t25\tweekly\tnice run-parts /etc/cron.weekly
@monthly 45\tmonthly\tnice run-parts /etc/cron.monthly
";

const OPENWRT: &str = "\
# restart once a week
30 4 * * 1 sleep 70 && touch /etc/banner && reboot
*/15 * * * * /etc/init.d/x reload
0 3 * * * /usr/bin/x-update >/dev/null 2>&1
";

const NOTES: &[&str] = &["info NOT-JUDGED 6", "info ROOT 6"];

#[test]
fn usual_files() {
    for program in [CronProgram::Debian, CronProgram::Unknown] {
        check_file(FileKind::System, program, DEBIAN, NOTES);
    }
    let expected = &["info NOT-JUDGED 4", "info ROOT 4"];
    for program in [CronProgram::Cronie, CronProgram::Debian, CronProgram::Unknown] {
        check_file(FileKind::System, program, CRONIE, expected);
    }
    let expected = &["info NOT-JUDGED 6"];
    check_file(FileKind::Anacrontab, CronProgram::Cronie, ANACRON, expected);
    check_file(
        FileKind::User,
        CronProgram::BusyBox,
        OPENWRT,
        &["info NOT-JUDGED 3", "info OUTPUT-OFF 4"],
    );
    check_file(FileKind::User, CronProgram::BusyBox, "", &["info FILE-EMPTY 1"]);
}

#[test]
fn usual_files_of_packages() {
    let expected = &["low UNCLEAR 1", "info NOT-JUDGED 1", "info ROOT 1"];
    check_file(FileKind::Directory, CronProgram::Debian, PACKAGES, expected);
}

/// Several mistakes in one file, with the order of the findings.
#[test]
fn careless_file() {
    let text = "\
PATH=/usr/bin:/bin
@reboot root /mnt/usb/start.sh
*/5 * * * * root wget -q http://example.com/list -O /tmp/list
0 1 * * * root cd /home/shop && tar czf /srv/backup.tgz *
0 2 * * * root /opt/sync --password abcdefgh
0 3 31 2 * root /opt/report
0 4 * * * /opt/clean
";
    let findings = list(&[(FileKind::System, "crontab", text)], CronProgram::Debian);
    assert_eq!(
        findings,
        [
            "high PROGRAM-WRITABLE 0:2",
            "low REBOOT-PLACE 0:2",
            "low DOWNLOAD-CLEAR 0:3",
            "medium OUTPUT-WRITABLE 0:3",
            "high WILDCARD 0:4",
            "medium SECRET 0:5",
            "medium TIME-NEVER 0:6",
            "high USER-MISSING 0:7",
            "info NOT-JUDGED 0:2",
            "info ROOT 0:2",
        ]
    );
}

#[test]
fn every_code_is_in_an_expected_result() {
    let tests = [
        include_str!("commands.rs"),
        include_str!("files.rs"),
        include_str!("typical.rs"),
    ]
    .concat();
    // The words of all texts in the tests.
    let words: BTreeSet<&str> = tests
        .split(|c: char| !(c.is_ascii_uppercase() || c == '-'))
        .collect();
    for kind in FindingKind::ALL {
        let code = kind.code().strip_prefix("CTB-").unwrap();
        // Those about bytes are compared by their kind in `files.rs`.
        let name = format!("FindingKind::{kind:?}");
        assert!(words.contains(code) || tests.contains(&name), "{code}");
    }
}
