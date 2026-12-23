//! Rights, programs, logs and further files.

use crate::finding::{FindingKind, Report, Severity};
use crate::policy::Policy;
use crate::reader::{named, settings, Seen, Setting};
use crate::text::Word;

/// Directories in which every user can create files.
const OPEN_DIRECTORIES: [&str; 3] = ["/tmp/", "/var/tmp/", "/dev/shm/"];

fn is_root(user: Word<'_>) -> bool {
    user.is("root") || user.number() == Some(0)
}

/// Whether dnsmasq keeps root rights, by one of its options at least.
pub(crate) fn runs_as_root(files: &[&[u8]], seen: &Seen) -> bool {
    seen.has("no-daemon") || named(files, "user").any(|setting| is_root(setting.value))
}

pub(crate) fn audit(files: &[&[u8]], policy: &Policy<'_>, seen: &Seen, report: &mut dyn Report) {
    // Without this option, or if one of its values is root.
    let script_as_root = !seen.has("dhcp-scriptuser")
        || named(files, "dhcp-scriptuser").any(|setting| is_root(setting.value));
    // The caller may vouch for the included files.
    let unseen = |severity| {
        if policy.has_all_files() {
            Severity::Info
        } else {
            severity
        }
    };
    let not_seen = FindingKind::ConfigurationNotSeen;
    for setting in settings(files) {
        let (severity, kind) = match setting.name() {
            "user" if is_root(setting.value) => (Severity::Medium, FindingKind::RunsAsRoot),
            "group" if is_root(setting.value) => (Severity::Low, FindingKind::RunsAsRoot),
            "dhcp-script" | "dhcp-luascript" => {
                program(&setting, setting.value, report);
                if script_as_root {
                    (Severity::Medium, FindingKind::ScriptAsRoot)
                } else {
                    (Severity::Info, FindingKind::ScriptRuns)
                }
            }
            "conf-script" => {
                // Arguments follow after a space.
                program(&setting, setting.value.cut(b' ').0, report);
                report.add(setting.finding(Severity::Medium, FindingKind::ConfigurationProgram));
                (unseen(Severity::High), not_seen)
            }
            "conf-file" | "conf-dir" => (unseen(Severity::High), not_seen),
            // Only `server` and `rev-server` lines.
            "servers-file" => (unseen(Severity::Medium), not_seen),
            "addn-hosts" | "hostsdir" | "dhcp-hostsfile" | "dhcp-hostsdir" | "dhcp-optsfile"
            | "dhcp-optsdir" => (Severity::Low, FindingKind::DataNotSeen),
            "dumpfile" => (Severity::Medium, FindingKind::DumpFile),
            _ => continue,
        };
        report.add(setting.finding(severity, kind));
    }
    for (option, severity, kind) in [
        ("no-daemon", Severity::Medium, FindingKind::RunsAsRoot),
        ("read-ethers", Severity::Low, FindingKind::DataNotSeen),
        ("log-queries", Severity::Info, FindingKind::LogQueries),
        ("log-dhcp", Severity::Info, FindingKind::LogDhcp),
    ] {
        seen.report(option, severity, kind, report);
    }
}

/// Judges where a program lies.
fn program(setting: &Setting<'_>, path: Word<'_>, report: &mut dyn Report) {
    let is_replaceable = OPEN_DIRECTORIES
        .iter()
        .any(|directory| path.starts_with(directory))
        || path.split(b'/').any(|part| part.is(".."));
    if is_replaceable {
        report.add(setting.finding(Severity::High, FindingKind::ProgramReplaceable));
    }
}
