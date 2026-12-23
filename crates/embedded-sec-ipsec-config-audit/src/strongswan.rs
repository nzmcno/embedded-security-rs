//! Judges the settings of `strongswan.conf` that matter for security.

use crate::finding::{Finding, FindingKind, Once, Report, Severity};
use crate::policy::{Format, Policy, Source};
use crate::reader;
use crate::syntax;
use crate::table::{Setting, Table, View, ROOT};
use crate::text;
use crate::totals::{add, has_format, judge_replay_window, report_cut, Totals};

/// Sections of the programs that speak IKE, and of the library they share.
const DAEMONS: [&str; 7] = [
    "charon",
    "charon-cmd",
    "charon-nm",
    "charon-svc",
    "charon-systemd",
    "charon-tkm",
    "libstrongswan",
];

/// Those that keep running as a service, whose user matters.
const SERVICES: [&str; 2] = ["charon", "charon-systemd"];

/// All sections at the top that the documentation has.
const TOP: &[&str] = &[
    "aikgen",
    "attest",
    "charon",
    "charon-cmd",
    "charon-nm",
    "charon-svc",
    "charon-systemd",
    "charon-tkm",
    "imv_policy_manager",
    "libimcv",
    "libstrongswan",
    "libtls",
    "libtnccs",
    "manager",
    "medcli",
    "medsrv",
    "pacman",
    "pki",
    "pool",
    "pt-tls-client",
    "scepclient",
    "sec-updater",
    "starter",
    "sw-collector",
    "swanctl",
];

/// Parts of the daemon that have a debug level of their own.
pub(crate) const LEVELS: [&str; 20] = [
    "app", "asn", "cfg", "chd", "default", "dmn", "enc", "esp", "ike", "imc", "imv", "job", "knl",
    "lib", "mgr", "net", "pts", "tls", "tnc", "wch",
];

/// A setting with `yes` or `no`.
struct Switch {
    /// Sections around it, below that of the daemon.
    sections: &'static [&'static str],
    option: &'static str,
    /// The value that is reported.
    worse: bool,
    severity: Severity,
    kind: FindingKind,
}

const fn switch(
    sections: &'static [&'static str],
    option: &'static str,
    worse: bool,
    severity: Severity,
    kind: FindingKind,
) -> Switch {
    Switch {
        sections,
        option,
        worse,
        severity,
        kind,
    }
}

const RISKY: FindingKind = FindingKind::RiskySwitch;

const SWITCHES: [Switch; 13] = [
    switch(
        &[],
        "i_dont_care_about_security_and_use_aggressive_mode_psk",
        true,
        Severity::Medium,
        FindingKind::AggressivePskAllowed,
    ),
    switch(&[], "accept_unencrypted_mainmode_messages", true, Severity::Medium, RISKY),
    switch(&[], "accept_private_algs", true, Severity::Low, RISKY),
    switch(&[], "accept_crls", true, Severity::Low, RISKY),
    switch(&[], "hash_and_url", true, Severity::Low, RISKY),
    switch(&[], "send_vendor_id", true, Severity::Info, RISKY),
    switch(&[], "signature_authentication", false, Severity::Low, RISKY),
    switch(&[], "signature_authentication_constraints", false, Severity::Low, RISKY),
    switch(&["x509"], "enforce_critical", false, Severity::Medium, RISKY),
    switch(
        &["plugins", "stroke"],
        "ignore_missing_ca_basic_constraint",
        true,
        Severity::Medium,
        RISKY,
    ),
    switch(
        &["plugins", "load-tester"],
        "enable",
        true,
        Severity::High,
        FindingKind::LoadTester,
    ),
    switch(
        &["plugins", "save-keys"],
        "esp",
        true,
        Severity::Medium,
        FindingKind::KeysSaved,
    ),
    switch(
        &["plugins", "save-keys"],
        "ike",
        true,
        Severity::Medium,
        FindingKind::KeysSaved,
    ),
];

/// Limits against floods, and the value above which they hardly limit anything: ten
/// times the default.
const LIMITS: [(&str, u32); 4] = [
    ("block_threshold", 50),
    ("cookie_threshold", 300),
    ("cookie_threshold_ip", 30),
    ("half_open_timeout", 300),
];

// Not inlined, so that the table leaves the stack at the end.
#[inline(never)]
pub(crate) fn audit(
    sources: &[Source<'_>],
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    if !has_format(sources, Format::Strongswan) {
        return;
    }
    let mut table = Table::new();
    syntax::read(&mut table, sources, Format::Strongswan, policy, report);
    let mut once = Once::new(report);
    let report: &mut dyn Report = &mut once;
    table.check(TOP, report);
    let root = table.view(ROOT);

    let mut user = None;
    for name in SERVICES {
        if let Some(daemon) = table.child(&root, name.as_bytes()) {
            user = table.take(&daemon, "user").or(user);
        }
    }
    judge_user(user, report);
    for name in DAEMONS {
        if let Some(daemon) = table.child(&root, name.as_bytes()) {
            judge_daemon(&table, &daemon, totals, report);
        }
    }
    let rest = table.not_judged();
    rest.report(Severity::Info, FindingKind::NotJudged, report);
}

fn judge_user(user: Option<Setting<'_>>, report: &mut dyn Report) {
    let kind = FindingKind::RunsAsRoot;
    match user {
        None => report.add(Finding::new(Severity::Info, kind).option("user")),
        Some(setting) if matches!(setting.value, b"root" | b"0") => {
            add(Severity::Low, kind, setting.place, "user", report);
        }
        Some(_) => {}
    }
}

/// The section behind several names. One that inherits too much is reported.
fn inner(
    table: &Table<'_>,
    start: &View,
    names: &[&str],
    report: &mut dyn Report,
) -> Option<View> {
    let mut view = *start;
    for name in names {
        view = table.child(&view, name.as_bytes())?;
        report_cut(&view, report);
    }
    Some(view)
}

fn judge_daemon(table: &Table<'_>, daemon: &View, totals: &mut Totals, report: &mut dyn Report) {
    report_cut(daemon, report);
    for switch in &SWITCHES {
        let Some(view) = inner(table, daemon, switch.sections, report) else {
            continue;
        };
        let Some(setting) = table.take(&view, switch.option) else {
            continue;
        };
        let value = text::switch(setting.value);
        if value.is_none() {
            reader::malformed(setting.place, switch.option, report);
        }
        if value != Some(!switch.worse) {
            add(switch.severity, switch.kind, setting.place, switch.option, report);
        }
    }
    for (option, high) in LIMITS {
        if let Some(setting) = table.take(daemon, option) {
            match text::number(setting.value) {
                Some(value) if value > 0 && value <= high => {}
                Some(_) => {
                    let kind = FindingKind::FloodLimit;
                    add(Severity::Low, kind, setting.place, option, report);
                }
                None => reader::malformed(setting.place, option, report),
            }
        }
    }
    judge_replay_window(table.take(daemon, "replay_window"), report);
    if let Some(setting) = table.take(daemon, "rdn_matching") {
        match setting.value {
            b"strict" => {}
            b"reordered" | b"relaxed" => {
                add(Severity::Low, RISKY, setting.place, "rdn_matching", report);
            }
            _ => reader::malformed(setting.place, "rdn_matching", report),
        }
    }
    judge_revocation(table, daemon, report);
    judge_logs(table, daemon, report);
    judge_plugins(table, daemon, totals, report);
}

/// Checks whether CRL and OCSP are still used.
fn judge_revocation(table: &Table<'_>, daemon: &View, report: &mut dyn Report) {
    let kind = FindingKind::RevocationOff;
    if let Some(setting) = table.take(daemon, "load") {
        let mut words = setting.value.split(|byte| text::is_blank(*byte));
        // A `!` after the name of a plugin makes it mandatory.
        if !words.any(|word| word.strip_suffix(b"!").unwrap_or(word) == b"revocation") {
            add(Severity::Medium, kind, setting.place, "load", report);
        }
    }
    let Some(view) = inner(table, daemon, &["plugins", "revocation"], report) else {
        return;
    };
    if let Some(setting) = table.take(&view, "load") {
        // Other values are a priority, or `yes`.
        if matches!(setting.value, b"no" | b"0") {
            add(Severity::Medium, kind, setting.place, "load", report);
        }
    }
    let mut off = [None, None];
    for (slot, option) in off.iter_mut().zip(["enable_crl", "enable_ocsp"]) {
        if let Some(setting) = table.take(&view, option) {
            let value = text::switch(setting.value);
            if value.is_none() {
                reader::malformed(setting.place, option, report);
            }
            if value != Some(true) {
                *slot = Some((setting.place, option));
            }
        }
    }
    let severity = if off.iter().all(Option::is_some) {
        Severity::Medium
    } else {
        Severity::Low
    };
    for (place, option) in off.into_iter().flatten() {
        add(severity, kind, place, option, report);
    }
}

fn judge_logs(table: &Table<'_>, daemon: &View, report: &mut dyn Report) {
    for section in ["filelog", "syslog"] {
        let Some(loggers) = inner(table, daemon, &[section], report) else {
            continue;
        };
        for (name, logger) in table.children(loggers) {
            // Older versions name the file here.
            if section == "filelog" {
                reader::check_paths(name, logger.place, "filelog", Severity::Low, report);
            }
            judge_logger(table, &logger, report);
        }
    }
    if let Some(journal) = inner(table, daemon, &["journal"], report) {
        judge_logger(table, &journal, report);
    }
}

fn judge_logger(table: &Table<'_>, logger: &View, report: &mut dyn Report) {
    report_cut(logger, report);
    for option in LEVELS {
        if let Some(setting) = table.take(logger, option) {
            reader::check_log_level(setting.value, setting.place, option, report);
        }
    }
    if let Some(setting) = table.take(logger, "path") {
        reader::check_paths(setting.value, setting.place, "path", Severity::Low, report);
    }
}

fn judge_plugins(table: &Table<'_>, daemon: &View, totals: &mut Totals, report: &mut dyn Report) {
    let Some(plugins) = inner(table, daemon, &["plugins"], report) else {
        return;
    };
    for (_, plugin) in table.children(plugins) {
        report_cut(&plugin, report);
        if let Some(setting) = table.take(&plugin, "socket") {
            judge_socket(setting, report);
        }
        if let Some(setting) = table.take(&plugin, "secret") {
            totals.in_text.add_line(setting.place);
        }
        // An address such as `mysql://user:password@host/name`.
        if let Some(setting) = table.take(&plugin, "database") {
            if setting.value.contains(&b'@') {
                totals.in_text.add_line(setting.place);
            }
        }
        if let Some(servers) = inner(table, &plugin, &["servers"], report) {
            for (_, server) in table.children(servers) {
                report_cut(&server, report);
                if let Some(setting) = table.take(&server, "secret") {
                    totals.in_text.add_line(setting.place);
                }
            }
        }
    }
}

/// Judges where a control interface listens. It has no authentication of its own.
fn judge_socket(setting: Setting<'_>, report: &mut dyn Report) {
    let option = "socket";
    if let Some(address) = setting.value.strip_prefix(b"tcp://") {
        let is_local = [&b"127."[..], b"[::1]", b"localhost:"]
            .iter()
            .any(|start| address.starts_with(start));
        // Every user of the device can still connect.
        let severity = if is_local {
            Severity::Medium
        } else {
            Severity::High
        };
        add(severity, FindingKind::ControlSocket, setting.place, option, report);
    } else if let Some(path) = setting.value.strip_prefix(b"unix://") {
        reader::check_paths(path, setting.place, option, Severity::Medium, report);
    } else {
        reader::malformed(setting.place, option, report);
    }
}
