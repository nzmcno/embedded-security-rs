//! Judges the options of `apt.conf`. Everything else in it is not reported.

use super::conf::{Event, Parts};
use crate::address::{judge_login, Sources};
use crate::command;
use crate::finding::{FindingKind, Place, Report, Severity};
use crate::names::{is_one_of, resembles, state, State};
use crate::place;
use crate::text::{contains, split_once, trim, unquote, words};

/// An option with yes or no.
struct Switch {
    path: &'static [&'static str],
    /// The answer that lowers a protection.
    weak: bool,
    kind: FindingKind,
}

impl Switch {
    fn state(&self, is_item: bool, value: &[u8]) -> State {
        if is_item {
            // A switch is no list.
            State::Unclear
        } else {
            state(value, self.weak)
        }
    }
}

const fn switch(path: &'static [&'static str], weak: bool, kind: FindingKind) -> Switch {
    Switch { path, weak, kind }
}

const COUNT: usize = 12;

static SWITCHES: [Switch; COUNT] = [
    switch(
        &["APT", "Get", "AllowUnauthenticated"],
        true,
        FindingKind::UnauthenticatedAllowed,
    ),
    // An old option that includes the first one.
    switch(
        &["APT", "Get", "Force-Yes"],
        true,
        FindingKind::UnauthenticatedAllowed,
    ),
    // The same for aptitude, says its manual.
    switch(
        &["Aptitude", "CmdLine", "Ignore-Trust-Violations"],
        true,
        FindingKind::UnauthenticatedAllowed,
    ),
    switch(
        &["Acquire", "AllowInsecureRepositories"],
        true,
        FindingKind::InsecureAllowed,
    ),
    switch(
        &["Acquire", "AllowWeakRepositories"],
        true,
        FindingKind::WeakAllowed,
    ),
    switch(
        &["Acquire", "AllowDowngradeToInsecureRepositories"],
        true,
        FindingKind::DowngradeAllowed,
    ),
    switch(
        &["Acquire", "Check-Valid-Until"],
        false,
        FindingKind::ExpiryNotChecked,
    ),
    switch(
        &["Acquire", "Check-Date"],
        false,
        FindingKind::ExpiryNotChecked,
    ),
    switch(
        &["Acquire", "https", "Verify-Peer"],
        false,
        FindingKind::CertificateNotChecked,
    ),
    switch(
        &["Acquire", "https", "Verify-Host"],
        false,
        FindingKind::CertificateNotChecked,
    ),
    switch(
        &["APT", "Authentication", "TrustCDROM"],
        true,
        FindingKind::DiscTrusted,
    ),
    switch(
        &["Acquire", "AllowReleaseInfoChange"],
        true,
        FindingKind::ReleaseChangeAllowed,
    ),
];

/// Options of dpkg that are usual or do not lower a protection.
const HARMLESS_FORCE: [&str; 8] = [
    "confold",
    "confdef",
    "confnew",
    "confmiss",
    "confask",
    "unsafe-io",
    "security-mac",
    "statoverride-add",
];

#[derive(Clone, Copy)]
struct Setting {
    state: State,
    place: Place,
}

/// The values that count in the end.
pub(super) struct Settings {
    values: [Option<Setting>; COUNT],
    /// Allowed for one program: below `Binary::`, or as an argument of `DSelect`.
    is_unauthenticated_for_one: bool,
}

impl Settings {
    pub(super) const fn new() -> Self {
        Self {
            values: [None; COUNT],
            is_unauthenticated_for_one: false,
        }
    }

    /// Whether packages without a valid signature are installed without a question.
    pub(super) fn is_unauthenticated_allowed(&self) -> bool {
        self.is_unauthenticated_for_one
            || self
                .weak()
                .any(|(switch, _)| switch.kind == FindingKind::UnauthenticatedAllowed)
    }

    fn weak(&self) -> impl Iterator<Item = (&'static Switch, Place)> + '_ {
        SWITCHES
            .iter()
            .zip(&self.values)
            .filter_map(|(switch, value)| match value {
                Some(setting) if setting.state == State::Weak => Some((switch, setting.place)),
                _ => None,
            })
    }

    pub(super) fn apply(&mut self, event: Event<'_, '_>, report: &mut Report<'_>) {
        match event {
            Event::Value {
                path,
                is_item,
                value,
                line,
            } => {
                if is_unauthenticated_for_one(path, is_item, value) {
                    self.is_unauthenticated_for_one = true;
                }
                let (path, is_scoped) = without_scope(path);
                // Those for one program or host are judged after the sources.
                if scoped_switch(path, is_scoped).is_none() {
                    self.value(path, is_item, value, line, report);
                }
            }
            Event::Clear { name, line } => self.clear(name, line, report),
            Event::Include { line } => {
                report.add(line, Severity::Medium, FindingKind::IncludeNotFollowed);
            }
            Event::Broken { line } => {
                report.add(line, Severity::Medium, FindingKind::LineBroken);
            }
            Event::Limit { line } => report.add(line, Severity::High, FindingKind::LimitReached),
        }
    }

    fn value(
        &mut self,
        path: &[&[u8]],
        is_item: bool,
        value: &[u8],
        line: u32,
        report: &mut Report<'_>,
    ) {
        let found = SWITCHES
            .iter()
            .zip(&mut self.values)
            .find(|(switch, _)| is_path(path, switch.path));
        if let Some((switch, slot)) = found {
            let state = switch.state(is_item, value);
            let place = report.place(line);
            replace(slot, Some(Setting { state, place }), place, report);
        } else {
            judge_other(path, value, line, report);
        }
    }

    /// Judges a switch that counts for one program or host, where it stands. Later
    /// settings are not compared.
    pub(super) fn judge_scoped(
        &self,
        event: Event<'_, '_>,
        sources: &Sources,
        is_complete: bool,
        report: &mut Report<'_>,
    ) {
        let Event::Value {
            path,
            is_item,
            value,
            line,
        } = event
        else {
            return;
        };
        if is_argument_for_unauthenticated(path, value) {
            let kind = FindingKind::UnauthenticatedAllowed;
            report.add(line, self.severity(kind, sources, is_complete), kind);
            return;
        }
        let (path, is_scoped) = without_scope(path);
        let Some(switch) = scoped_switch(path, is_scoped) else {
            return;
        };
        match switch.state(is_item, value) {
            State::Safe => {}
            State::Unclear => report.add(line, Severity::Medium, FindingKind::ValueUnclear),
            State::Weak => {
                let severity = self.severity(switch.kind, sources, is_complete);
                report.add(line, severity, switch.kind);
            }
        }
    }

    /// Forgets an option and everything below it.
    fn clear(&mut self, name: &[u8], line: u32, report: &mut Report<'_>) {
        if Parts(Some(name)).all(<[u8]>::is_empty) {
            return;
        }
        let place = report.place(line);
        for (switch, slot) in SWITCHES.iter().zip(&mut self.values) {
            let mut parts = switch.path.iter();
            let is_below = Parts(Some(name))
                .map(unquote)
                .filter(|part| !part.is_empty())
                .all(|part| parts.next().is_some_and(|known| is(part, known)));
            if is_below {
                replace(slot, None, place, report);
            }
        }
    }

    /// How serious a weak switch is with these sources.
    fn severity(&self, kind: FindingKind, sources: &Sources, is_complete: bool) -> Severity {
        let is_unasked = self.is_unauthenticated_allowed();
        let most = match kind {
            FindingKind::UnauthenticatedAllowed => Severity::High,
            // apt still asks before it installs something.
            FindingKind::InsecureAllowed if is_unasked => Severity::High,
            FindingKind::CertificateNotChecked if is_unasked || sources.has_unchecked_tls() => {
                Severity::High
            }
            FindingKind::InsecureAllowed
            | FindingKind::WeakAllowed
            | FindingKind::DowngradeAllowed => Severity::Medium,
            // As serious as `trusted=yes` for a disc.
            FindingKind::DiscTrusted if sources.has_disc() => Severity::Medium,
            _ => Severity::Low,
        };
        sources.limit(most, is_complete)
    }

    /// Reports what counts in the end.
    pub(super) fn finish(&self, sources: &Sources, is_complete: bool, report: &mut Report<'_>) {
        for (switch, place) in self.weak() {
            let severity = self.severity(switch.kind, sources, is_complete);
            report.add_at(place, severity, switch.kind, None);
        }
        for setting in self.values.iter().flatten() {
            if setting.state == State::Unclear {
                report.add_at(
                    setting.place,
                    Severity::Medium,
                    FindingKind::ValueUnclear,
                    None,
                );
            }
        }
    }
}

/// The name without `Binary::NAME` in front, and whether that was there. Such a setting
/// counts for one program, and for it more than others.
fn without_scope<'e, 'a>(path: &'e [&'a [u8]]) -> (&'e [&'a [u8]], bool) {
    match path {
        [binary, _, rest @ ..] if is(binary, "Binary") => (rest, true),
        _ => (path, false),
    }
}

/// The switch that this name sets for one program or host.
fn scoped_switch(path: &[&[u8]], is_scoped: bool) -> Option<&'static Switch> {
    if is_scoped {
        let found = SWITCHES.iter().find(|switch| is_path(path, switch.path));
        if found.is_some() {
            return found;
        }
    }
    host_switch(path)
}

/// Whether this lets one program install packages without a signature.
fn is_unauthenticated_for_one(path: &[&[u8]], is_item: bool, value: &[u8]) -> bool {
    let (inner, is_scoped) = without_scope(path);
    let is_weak = scoped_switch(inner, is_scoped).is_some_and(|switch| {
        switch.kind == FindingKind::UnauthenticatedAllowed
            && switch.state(is_item, value) == State::Weak
    });
    is_weak || is_argument_for_unauthenticated(path, value)
}

/// `DSelect::Options` and `DSelect::UpdateOptions` hold arguments for `apt-get`.
fn is_argument_for_unauthenticated(path: &[&[u8]], value: &[u8]) -> bool {
    let is_arguments = starts(path, &["DSelect"])
        && path
            .get(1)
            .is_some_and(|name| is_one_of(name, &["Options", "UpdateOptions"]));
    is_arguments
        && words(value).any(|word| word == b"--allow-unauthenticated" || word == b"--force-yes")
}

/// `Acquire::https::HOST::Verify-Peer` and `Verify-Host` count for one server.
fn host_switch(path: &[&[u8]]) -> Option<&'static Switch> {
    let [acquire, https, _, name] = path else {
        return None;
    };
    if !is(acquire, "Acquire") || !is(https, "https") {
        return None;
    }
    SWITCHES.iter().find(|switch| {
        switch.kind == FindingKind::CertificateNotChecked
            && switch.path.last().is_some_and(|last| is(name, last))
    })
}

/// Sets a new value. A weak one that no longer counts is worth a note.
fn replace(
    slot: &mut Option<Setting>,
    new: Option<Setting>,
    place: Place,
    report: &mut Report<'_>,
) {
    let is_weak = |setting: Setting| setting.state == State::Weak;
    if let Some(old) = *slot {
        if is_weak(old) && !new.is_some_and(is_weak) {
            report.add_at(
                old.place,
                Severity::Info,
                FindingKind::SettingReplaced,
                Some(place),
            );
        }
    }
    *slot = new;
}

fn judge_other(path: &[&[u8]], value: &[u8], line: u32, report: &mut Report<'_>) {
    let [area, rest @ ..] = path else {
        return;
    };
    if is(area, "Dir") {
        judge_place(rest, value, line, report);
        return;
    }
    // Goes in front of all paths, also absolute ones.
    if is_path(path, &["RootDir"]) {
        judge_place(&[], value, line, report);
        return;
    }
    if is_hook(path) {
        if !value.is_empty() {
            command::judge(value, line, report);
        }
        return;
    }
    if is(area, "Acquire") {
        judge_acquire(rest, value, line, report);
    } else if is(area, "Unattended-Upgrade") {
        let is_origins = rest.first().is_some_and(|name| {
            is_one_of(name, &["Origins-Pattern", "Allowed-Origins"])
        });
        if is_origins && is_any_origin(value) {
            report.add(line, Severity::Low, FindingKind::AnyOrigin);
        }
    } else if starts(path, &["DPkg", "Options"]) {
        judge_dpkg(value, line, report);
    } else if is_path(path, &["DPkg", "Path"]) {
        for path in value.split(|byte| *byte == b':') {
            place::judge(path, line, Severity::High, report);
        }
    } else if is_path(path, &["APT", "Key", "gpgvcommand"]) {
        report.add(line, Severity::Medium, FindingKind::VerifierChanged);
        place::judge(value, line, Severity::High, report);
    } else if is_path(path, &["APT", "Key", "Assert-Pubkey-Algo"]) {
        // Which kinds of keys count. The value is not judged.
        report.add(line, Severity::Low, FindingKind::VerifierChanged);
    } else if is_path(path, &["APT", "Sandbox", "User"]) {
        if value == b"root" || value == b"0" {
            report.add(line, Severity::Low, FindingKind::DownloadAsRoot);
        }
    } else if let [_, hashes, name, last] = path {
        let is_weak_name = is_weak_hash(name) && is(last, "Untrusted");
        let is_hashes = is(area, "APT") && is(hashes, "Hashes");
        if is_hashes && is_weak_name && state(value, false) != State::Safe {
            report.add(line, Severity::Medium, FindingKind::WeakHash);
        }
    }
    judge_spelling(path, line, report);
}

/// Reports a last part that resembles that of a switch, or stands in the wrong place.
fn judge_spelling(path: &[&[u8]], line: u32, report: &mut Report<'_>) {
    let names = SWITCHES
        .iter()
        .filter_map(|switch| switch.path.last().copied());
    if path.last().is_some_and(|name| resembles(name, names)) {
        report.add(line, Severity::Low, FindingKind::OptionMisspelt);
    }
}

/// Whether the value is a command that apt runs.
fn is_hook(path: &[&[u8]]) -> bool {
    match path {
        [area, name, ..] if is(area, "DPkg") => {
            is_one_of(name, &["Pre-Invoke", "Post-Invoke", "Pre-Install-Pkgs"])
        }
        [area, update, name, ..] if is(area, "APT") && is(update, "Update") => {
            is_one_of(name, &["Pre-Invoke", "Post-Invoke", "Post-Invoke-Success"])
        }
        // Programs that find a proxy can be set for each scheme.
        [area, rest @ ..] if is(area, "Acquire") => rest
            .iter()
            .any(|part| is_one_of(part, &["Proxy-Auto-Detect", "ProxyAutoDetect"])),
        _ => false,
    }
}

/// Options below `Dir::`.
fn judge_place(rest: &[&[u8]], value: &[u8], line: u32, report: &mut Report<'_>) {
    let Some(area) = rest.first() else {
        if !value.is_empty() && value != b"/" {
            report.add(line, Severity::Low, FindingKind::PlacesChanged);
            place::judge(value, line, Severity::High, report);
        }
        return;
    };
    if value.is_empty() {
        return;
    }
    if is(area, "Bin") {
        // One of the methods in the directory `methods` checks signatures.
        let is_verifier = rest
            .get(1)
            .is_some_and(|name| is_one_of(name, &["gpg", "gpgv", "sqv", "apt-key", "methods"]));
        if is_verifier {
            report.add(line, Severity::Medium, FindingKind::VerifierChanged);
        }
        place::judge(value, line, Severity::High, report);
    } else if is(area, "Etc") {
        report.add(line, Severity::Low, FindingKind::PlacesChanged);
        place::judge(value, line, Severity::High, report);
    } else {
        place::judge(value, line, Severity::Medium, report);
    }
}

/// Options below `Acquire::`.
fn judge_acquire(rest: &[&[u8]], value: &[u8], line: u32, report: &mut Report<'_>) {
    if rest.iter().any(|part| is(part, "Proxy")) {
        judge_login(value, line, report);
    }
    match rest {
        [area, _] if is(area, "AllowReleaseInfoChange") => {
            if state(value, true) == State::Weak {
                report.add(line, Severity::Low, FindingKind::ReleaseChangeAllowed);
            }
        }
        [area, ..] if is(area, "gpgv") => {
            report.add(line, Severity::Medium, FindingKind::VerifierChanged);
        }
        [name] if is(name, "ForceHash") => {
            if is_weak_hash(value) {
                report.add(line, Severity::Medium, FindingKind::WeakHash);
            }
        }
        _ => {}
    }
    // Certificates and the own key.
    let is_file = rest.last().is_some_and(|name| {
        is_one_of(name, &["CAInfo", "CAPath", "CRLFile", "SSLCert", "SSLKey"])
    });
    if is_file {
        place::judge(value, line, Severity::Medium, report);
    }
}

fn judge_dpkg(value: &[u8], line: u32, report: &mut Report<'_>) {
    for word in words(value) {
        if word == b"--no-debsig" {
            report.add(line, Severity::Info, FindingKind::PackageSignatureIgnored);
        }
        let Some(names) = word.strip_prefix(b"--force-") else {
            continue;
        };
        for name in names.split(|byte| *byte == b',') {
            if name == b"bad-verify" {
                report.add(line, Severity::Low, FindingKind::PackageSignatureIgnored);
            } else if name == b"all" {
                report.add(line, Severity::Medium, FindingKind::ForceOption);
            } else if !is_one_of(name, &HARMLESS_FORCE) {
                report.add(line, Severity::Low, FindingKind::ForceOption);
            }
        }
    }
}

/// Whether a pattern of unattended-upgrades fits every source: `origin=*`, `*:*`, `*`.
fn is_any_origin(value: &[u8]) -> bool {
    let value = trim(value);
    !value.is_empty()
        && value.split(|byte| *byte == b',').all(|part| {
            let pattern = split_once(part, b'=').map_or(part, |(_, pattern)| pattern);
            pattern.contains(&b'*')
                && trim(pattern)
                    .iter()
                    .all(|byte| matches!(byte, b'*' | b':'))
        })
}

fn is_weak_hash(name: &[u8]) -> bool {
    contains(name, b"md5") || is_one_of(name, &["sha1", "sha-1", "sha1sum"])
}

fn is(part: &[u8], name: &str) -> bool {
    part.eq_ignore_ascii_case(name.as_bytes())
}

fn starts(path: &[&[u8]], names: &[&str]) -> bool {
    path.len() >= names.len() && path.iter().zip(names).all(|(part, name)| is(part, name))
}

fn is_path(path: &[&[u8]], names: &[&str]) -> bool {
    path.len() == names.len() && starts(path, names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        for (value, expected) in [
            ("origin=*", true),
            ("*:*", true),
            ("origin=*, suite=*", true),
            ("*", true),
            ("origin=Example,suite=*", false),
            ("${distro_id}:${distro_codename}-security", false),
            (":", false),
            ("", false),
        ] {
            assert_eq!(is_any_origin(value.as_bytes()), expected, "{value}");
        }
    }

    #[test]
    fn paths() {
        let path: [&[u8]; 3] = [b"apt", b"UPDATE", b"Post-Invoke"];
        assert!(starts(&path, &["APT", "Update"]));
        assert!(!is_path(&path, &["APT", "Update"]));
        assert!(is_hook(&path));
        assert!(!is_hook(&[b"APT", b"Update"]));
        assert!(is_hook(&[b"DPkg", b"Pre-Invoke"]));
        assert!(is_hook(&[b"Acquire", b"http", b"Proxy-Auto-Detect"]));
        assert!(!is_hook(&[b"DPkg", b"Tools", b"Options"]));
    }
}
