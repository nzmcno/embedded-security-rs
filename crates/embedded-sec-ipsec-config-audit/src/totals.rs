//! What is reported once for all texts, and what several formats share.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::{Format, Source};
use crate::reader;
use crate::table::{Setting, Table, View};
use crate::text;

/// Pairs of a connection and a child, and connections, that are judged. Sections that
/// many connections inherit could otherwise multiply the work.
pub(crate) const PAIRS: u32 = 512;

/// Counts of all texts.
pub(crate) struct Totals {
    /// First place that uses a pre-shared key.
    pub(crate) shared_key: Option<Place>,
    /// Whether a pre-shared key is in the given texts.
    pub(crate) has_shared_secret: bool,
    /// Certificates that are accepted if a check for revocation fails.
    pub(crate) relaxed: Tally,
    /// The same, unless there is an address for the check.
    pub(crate) if_uri: Tally,
    pub(crate) in_text: Tally,
    pub(crate) programs: Tally,
    pub(crate) not_loaded: Tally,
    /// Connections in `ipsec.conf` that name an address on the side that was taken as
    /// this device.
    pub(crate) assumed_side: Tally,
    /// What is left of [`PAIRS`].
    pub(crate) budget: u32,
}

impl Totals {
    pub(crate) const fn new() -> Self {
        Self {
            shared_key: None,
            has_shared_secret: false,
            relaxed: Tally::NONE,
            if_uri: Tally::NONE,
            in_text: Tally::NONE,
            programs: Tally::NONE,
            not_loaded: Tally::NONE,
            assumed_side: Tally::NONE,
            budget: PAIRS,
        }
    }

    /// Takes one unit of the budget. If there is none, that is reported.
    pub(crate) fn spend(&mut self, place: Place, report: &mut dyn Report) -> bool {
        let is_left = self.budget > 0;
        if is_left {
            self.budget -= 1;
        } else {
            report.add(Finding::new(Severity::High, FindingKind::TooLarge).at(place));
        }
        is_left
    }

    pub(crate) fn report(&self, report: &mut dyn Report) {
        let kind = FindingKind::NoRevocation;
        self.relaxed.report(Severity::Low, kind, report);
        self.if_uri.report(Severity::Info, kind, report);
        let kind = FindingKind::NotLoaded;
        self.not_loaded.report(Severity::Info, kind, report);
        let kind = FindingKind::SidesAssumed;
        self.assumed_side.report(Severity::Info, kind, report);
        let kind = FindingKind::ProgramRuns;
        self.programs.report(Severity::Info, kind, report);
        let kind = FindingKind::SecretInText;
        self.in_text.report(Severity::Info, kind, report);
        if let (Some(place), false) = (self.shared_key, self.has_shared_secret) {
            report.add(Finding::new(Severity::Info, FindingKind::PskNotSeen).at(place));
        }
    }
}

/// Whether there is a text of this format.
pub(crate) fn has_format(sources: &[Source<'_>], format: Format) -> bool {
    sources.iter().any(|source| source.format == format)
}

pub(crate) fn add(
    severity: Severity,
    kind: FindingKind,
    place: Place,
    option: &'static str,
    report: &mut dyn Report,
) {
    report.add(Finding::new(severity, kind).at(place).option(option));
}

/// Reports a setting or section with a name that this crate does not know.
pub(crate) fn unknown(place: Place, report: &mut dyn Report) {
    report.add(Finding::new(Severity::Medium, FindingKind::SettingUnknown).at(place));
}

/// Reports a section that inherits too much.
pub(crate) fn report_cut(view: &View, report: &mut dyn Report) {
    if view.is_cut {
        report.add(Finding::new(Severity::High, FindingKind::TooLarge).at(view.place));
    }
}

/// Checks the paths in some settings of a section.
pub(crate) fn check_files(
    table: &Table<'_>,
    view: &View,
    options: &[&'static str],
    report: &mut dyn Report,
) {
    for option in options.iter().copied() {
        if let Some(setting) = table.get(view, option) {
            reader::check_paths(setting.value, setting.place, option, Severity::Medium, report);
        }
    }
}

/// Whether a mark, with or without a mask, or an interface ID is something other than
/// zero. `None` if it is missing.
pub(crate) fn mark(table: &Table<'_>, view: &View, option: &str) -> Option<bool> {
    let setting = table.get(view, option)?;
    let number = setting.value.split(|byte| *byte == b'/').next();
    Some(number.and_then(text::is_zero) != Some(true))
}

/// The place of a switch that is in its worse position, or that cannot be read.
pub(crate) fn worse_switch(
    table: &Table<'_>,
    view: &View,
    option: &'static str,
    worse: bool,
    report: &mut dyn Report,
) -> Option<Place> {
    let setting = table.get(view, option)?;
    let value = text::switch(setting.value);
    if value.is_none() {
        reader::malformed(setting.place, option, report);
    }
    (value != Some(!worse)).then_some(setting.place)
}

/// Reports a window of zero, which switches the protection off.
pub(crate) fn judge_replay_window(setting: Option<Setting<'_>>, report: &mut dyn Report) {
    let Some(setting) = setting else {
        return;
    };
    let option = "replay_window";
    match text::number(setting.value) {
        Some(0) => {
            let kind = FindingKind::NoReplayProtection;
            add(Severity::Medium, kind, setting.place, option, report);
        }
        Some(_) => {}
        // The value of `strongswan.conf` counts.
        None if setting.value == b"-1" => {}
        None => reader::malformed(setting.place, option, report),
    }
}
