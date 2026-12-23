//! The audit: framing, settings, and the state shared with the boot command walk.

use crate::bytes::{is_yes, list_words, parse_integer, starts_with_ignore_case};
use crate::context::{Context, DeviceStage, LinuxAccess};
use crate::finding::{
    CopyIndex, Finding, FindingKind, FindingList, Limit, Reach, Severity, UnresolvedReason,
};
use crate::image::{CopyState, EnvCopy, Image, Selection};
use crate::layout::{ByteOrder, Layout};
use crate::names;
use crate::variables::{is_plain_name, Entry, Name, Variable, Variables};
use crate::walk::{SetVariable, Visit, MAX_LOOKUPS, MAX_SET_NAMES, MAX_VISITED};

/// Most variables that are compared with each other to find duplicate names.
const MAX_DUPLICATE_CHECK: usize = 512;

/// What the boot delay setting does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BootDelay {
    /// Not set, not readable, set to different values, or nothing was audited.
    Unknown,
    /// U-Boot waits this long and lets the console stop the boot. That includes 0.
    Seconds(u32),
    /// -1: no automatic boot.
    NoAutoboot,
    /// -2: automatic boot without a check for a key.
    NoCheck,
}

/// Result of an audit.
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    findings: FindingList<'a>,
    boot_delay: Option<BootDelay>,
    variables: usize,
    selection: Option<Selection>,
}

impl<'a> Report<'a> {
    const fn new(selection: Option<Selection>) -> Self {
        Self {
            findings: FindingList::new(),
            boot_delay: None,
            variables: 0,
            selection,
        }
    }

    /// The findings.
    #[must_use]
    pub const fn findings(&self) -> &FindingList<'a> {
        &self.findings
    }

    /// The boot delay in effect, as far as it is known.
    #[must_use]
    pub fn boot_delay(&self) -> BootDelay {
        self.boot_delay.unwrap_or(BootDelay::Unknown)
    }

    /// Number of variables audited. If two copies were audited, the sum of both.
    #[must_use]
    pub const fn variables(&self) -> usize {
        self.variables
    }

    /// Which copy the loader takes. `None` for text.
    #[must_use]
    pub const fn selection(&self) -> Option<Selection> {
        self.selection
    }

    /// `true` if a finding says that something was not judged, or if findings were lost.
    ///
    /// `false` does not mean that the device is safe: the README lists what no environment can
    /// show.
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        self.findings.dropped() > 0 || self.findings.iter().any(|known| known.kind.is_unknown())
    }

    fn push(&mut self, kind: FindingKind, severity: Severity, copy: Option<CopyIndex>) {
        self.findings.push(Finding {
            kind,
            severity,
            variable: None,
            reach: None,
            copy,
        });
    }

    fn audit(&mut self, variables: Variables<'a>, context: &Context, copy: Option<CopyIndex>) {
        let mut auditor = Auditor {
            variables,
            context,
            findings: &mut self.findings,
            copy,
            visits: [None; MAX_VISITED],
            visit_count: 0,
            sets: [None; MAX_SET_NAMES],
            set_count: 0,
            lookups: 0,
            booted: false,
            arguments_seen: false,
            argument_words: 0,
        };
        let delay = auditor.audit();
        self.boot_delay = Some(match self.boot_delay {
            Some(other) if other != delay => BootDelay::Unknown,
            _ => delay,
        });
        self.variables = self.variables.saturating_add(variables.iter().count());
    }
}

/// Audit the copy that the loader uses, or every valid copy if that is not known.
#[must_use]
pub fn audit_image<'a>(image: &Image<'a>, context: &Context) -> Report<'a> {
    let selection = image.selection();
    let mut report = Report::new(Some(selection));
    context_findings(&mut report, context);
    let first = image.first();
    copy_findings(&mut report, first, CopyIndex::First, image);
    if let Some(second) = image.second() {
        copy_findings(&mut report, second, CopyIndex::Second, image);
        pair_findings(&mut report, first, second, selection);
    } else if image.layout().redundant() == Some(true)
        || first.fit().is_some_and(|fit| fit.redundant)
    {
        report.push(FindingKind::SecondCopyMissing, Severity::Medium, None);
    }
    match selection {
        Selection::BuiltInDefault => {
            report.push(FindingKind::BuiltInDefaultUsed, Severity::High, None);
        }
        Selection::Undecided => {
            report.push(FindingKind::SelectionUndecided, Severity::Medium, None);
        }
        _ => {}
    }
    // Only a valid copy has variables.
    if selection != Selection::Second {
        if let Some(variables) = first.variables() {
            report.audit(variables, context, Some(CopyIndex::First));
        }
    }
    if selection != Selection::First {
        if let Some(variables) = image.second().and_then(EnvCopy::variables) {
            report.audit(variables, context, Some(CopyIndex::Second));
        }
    }
    if selection == Selection::Unknown && report.boot_delay.is_none() {
        // Neither a copy to audit nor the knowledge that the loader uses its default.
        report.push(FindingKind::NoVariables, Severity::High, None);
    }
    report
}

/// Audit the text that `printenv`, `fw_printenv` or `env export -t` produced.
#[must_use]
pub fn audit_text<'a>(text: &'a [u8], context: &Context) -> Report<'a> {
    let mut report = Report::new(None);
    context_findings(&mut report, context);
    report.audit(Variables::from_text(text), context, None);
    report
}

fn context_findings(report: &mut Report<'_>, context: &Context) {
    if context.stored_environment_used() == Some(false) {
        report.push(FindingKind::StoredEnvironmentUnused, Severity::High, None);
    }
    match context.linux_access() {
        LinuxAccess::ReadWrite => {
            report.push(FindingKind::WritableFromLinux, Severity::Medium, None);
        }
        LinuxAccess::Unknown => {
            report.push(FindingKind::LinuxAccessUnknown, Severity::Low, None);
        }
        LinuxAccess::ReadOnly | LinuxAccess::Blocked => {}
    }
    if context.writeable_list() == Some(true) {
        report.push(FindingKind::WriteableListEnforced, Severity::Info, None);
    }
}

fn copy_findings(report: &mut Report<'_>, copy: &EnvCopy<'_>, index: CopyIndex, image: &Image<'_>) {
    let index = Some(index);
    let layout = image.layout();
    match copy.state() {
        CopyState::Valid => {}
        CopyState::CrcMismatch => report.push(FindingKind::CrcMismatch, Severity::High, index),
        CopyState::Blank => report.push(FindingKind::CopyBlank, Severity::Low, index),
        CopyState::NotVerified => report.push(FindingKind::NotVerified, Severity::High, index),
    }
    if let Some(fit) = copy.fit() {
        if copy.state() != CopyState::Valid {
            report.push(FindingKind::OtherLayoutFits(fit), Severity::Medium, index);
        } else if !is_stated(layout, fit.byte_order, image.second().is_some()) {
            report.push(FindingKind::LayoutDetected(fit), Severity::Info, index);
        }
    }
    let bytes = copy.unread_bytes();
    if bytes > 0 {
        let kind = FindingKind::InputBeyondEnvironment { bytes };
        report.push(kind, Severity::Low, index);
    }
}

/// `true` if the caller stated what was needed to read the copy.
fn is_stated(layout: &Layout, found: ByteOrder, two_copies: bool) -> bool {
    layout.size().is_some()
        && (two_copies || layout.redundant().is_some())
        && (found == ByteOrder::Little || layout.byte_order().is_some())
}

fn pair_findings(
    report: &mut Report<'_>,
    first: &EnvCopy<'_>,
    second: &EnvCopy<'_>,
    selection: Selection,
) {
    if first.state() != CopyState::Valid || second.state() != CopyState::Valid {
        return;
    }
    if first.fit() != second.fit() {
        report.push(FindingKind::CopiesDiffer, Severity::Medium, None);
    }
    let other = match selection {
        Selection::First => CopyIndex::Second,
        Selection::Second => CopyIndex::First,
        _ => return,
    };
    report.push(FindingKind::OtherCopyNotAudited, Severity::Info, Some(other));
}

/// State of the audit of one environment.
pub(crate) struct Auditor<'a, 'r> {
    pub(crate) variables: Variables<'a>,
    pub(crate) context: &'r Context,
    findings: &'r mut FindingList<'a>,
    copy: Option<CopyIndex>,
    pub(crate) visits: [Option<Visit<'a>>; MAX_VISITED],
    pub(crate) visit_count: usize,
    sets: [Option<SetVariable<'a>>; MAX_SET_NAMES],
    set_count: usize,
    lookups: u16,
    /// A boot command came before the current command.
    pub(crate) booted: bool,
    pub(crate) arguments_seen: bool,
    pub(crate) argument_words: u16,
}

impl<'a> Auditor<'a, '_> {
    fn audit(&mut self) -> BootDelay {
        self.structure();
        if self.variables.iter().next().is_none() {
            self.report(FindingKind::NoVariables, Severity::High, None, None);
            return BootDelay::Unknown;
        }
        self.names();
        for variable in self.variables.iter() {
            let name = variable.name();
            self.setting(name.raw(), variable.value(), name, None);
        }
        let delay = self.stored_boot_delay();
        self.boot_commands();
        // Last, because scripts set variables that kernel arguments refer to.
        self.stored_arguments();
        delay
    }

    /// Record a finding. What only may happen is one step less severe.
    pub(crate) fn report(
        &mut self,
        kind: FindingKind,
        severity: Severity,
        variable: Option<Name<'a>>,
        reach: Option<Reach>,
    ) {
        let severity = match (reach, severity) {
            (Some(Reach::Possible), Severity::High) => Severity::Medium,
            (Some(Reach::Possible), Severity::Medium) => Severity::Low,
            (Some(Reach::Possible), Severity::Low) => Severity::Info,
            _ => severity,
        };
        self.findings.push(Finding {
            kind,
            severity,
            variable,
            reach,
            copy: self.copy,
        });
    }

    pub(crate) fn limit(&mut self, limit: Limit) {
        self.report(FindingKind::LimitReached(limit), Severity::Medium, None, None);
    }

    /// `true` if [`Self::allow_lookup`] would allow one more.
    pub(crate) const fn has_lookups(&self) -> bool {
        self.lookups < MAX_LOOKUPS
    }

    /// Count a pass over the environment. `false` if there were too many.
    pub(crate) fn allow_lookup(&mut self) -> bool {
        if self.lookups >= MAX_LOOKUPS {
            self.limit(Limit::Lookups);
            return false;
        }
        self.lookups += 1;
        true
    }

    /// All stored variables with this name.
    pub(crate) fn named<'n>(
        &mut self,
        name: &'n [u8],
    ) -> impl Iterator<Item = Variable<'a>> + 'n
    where
        'a: 'n,
    {
        let most = if self.allow_lookup() { usize::MAX } else { 0 };
        self.variables
            .iter()
            .filter(move |variable| variable.name().raw() == name)
            .take(most)
    }

    /// Remember that a script sets, computes or deletes a variable.
    pub(crate) fn note_set(&mut self, name: &'a [u8], value: Option<&'a [u8]>) {
        // The same command can be walked again with another reach.
        let known = self.sets.iter().flatten().any(|set| {
            set.name == name
                && match (set.value, value) {
                    (Some(old), Some(new)) => core::ptr::eq(old, new),
                    (None, None) => true,
                    _ => false,
                }
        });
        if known {
            return;
        }
        match self.sets.get_mut(self.set_count) {
            Some(slot) => {
                *slot = Some(SetVariable { name, value });
                self.set_count += 1;
            }
            None => self.limit(Limit::SetNames),
        }
    }

    pub(crate) const fn set_count(&self) -> usize {
        self.set_count
    }

    pub(crate) fn set_at(&self, index: usize) -> Option<SetVariable<'a>> {
        self.sets.get(index).copied().flatten()
    }

    pub(crate) fn is_set(&self, name: &[u8]) -> bool {
        self.sets.iter().flatten().any(|set| set.name == name)
    }

    /// Findings about the block or text itself.
    fn structure(&mut self) {
        for entry in self.variables.entries() {
            if let Entry::Malformed { len } = entry {
                let kind = FindingKind::EntryMalformed { bytes: len };
                self.report(kind, Severity::Low, None, None);
            }
        }
        if let Some(end) = self.variables.block_end() {
            if !end.marker_found {
                self.report(FindingKind::EndMarkerMissing, Severity::Medium, None, None);
            }
            if end.residual > 0 {
                let kind = FindingKind::ResidualData {
                    bytes: end.residual,
                };
                self.report(kind, Severity::Low, None, None);
            }
        }
        if let Some(notes) = self.variables.text_notes() {
            if notes.default_warning {
                let kind = FindingKind::DefaultEnvironmentShown;
                self.report(kind, Severity::High, None, None);
            }
            if notes.skipped_lines > 0 {
                let kind = FindingKind::TextLinesSkipped {
                    lines: notes.skipped_lines,
                };
                self.report(kind, Severity::Medium, None, None);
            }
            if notes.unread > 0 {
                let kind = FindingKind::TextNotRead {
                    bytes: notes.unread,
                };
                self.report(kind, Severity::Medium, None, None);
            }
        }
    }

    fn names(&mut self) {
        for (index, variable) in self.variables.iter().enumerate() {
            let name = variable.name();
            if !is_plain_name(name.raw()) {
                self.report(FindingKind::NameUnusual, Severity::Low, Some(name), None);
            }
            if variable.is_continued() {
                let kind = FindingKind::ValueBoundaryGuessed;
                self.report(kind, Severity::Low, Some(name), None);
            }
            if variable.value().contains(&b'\\') {
                self.report(FindingKind::ValueEscaped, Severity::Low, Some(name), None);
            }
            if index >= MAX_DUPLICATE_CHECK {
                self.limit(Limit::Duplicates);
            } else if self
                .variables
                .iter()
                .take(index)
                .any(|earlier| earlier.name().raw() == name.raw())
            {
                self.report(FindingKind::NameDuplicated, Severity::Medium, Some(name), None);
            }
        }
    }

    fn stored_boot_delay(&mut self) -> BootDelay {
        if let Some(value) = self.context.device_tree_bootdelay() {
            return self.boot_delay(Some(value), None, None);
        }
        let mut found: Option<BootDelay> = None;
        for variable in self.variables.iter() {
            let name = variable.name();
            if name.raw() != b"bootdelay" {
                continue;
            }
            let delay = self.boot_delay(parse_integer(variable.value()), Some(name), None);
            found = Some(match found {
                Some(other) if other != delay => BootDelay::Unknown,
                _ => delay,
            });
        }
        found.unwrap_or_else(|| {
            self.report(FindingKind::BootDelayMissing, Severity::Medium, None, None);
            BootDelay::Unknown
        })
    }

    fn boot_delay(
        &mut self,
        value: Option<i32>,
        variable: Option<Name<'a>>,
        reach: Option<Reach>,
    ) -> BootDelay {
        let development = self.context.stage() == DeviceStage::Development;
        match value {
            Some(-2) => BootDelay::NoCheck,
            Some(-1) => {
                let severity = if development {
                    Severity::Info
                } else {
                    Severity::High
                };
                self.report(FindingKind::AutobootDisabled, severity, variable, reach);
                BootDelay::NoAutoboot
            }
            Some(value) if value >= 0 => {
                let severity = match self.context.keyed_autoboot() {
                    _ if development => Severity::Info,
                    Some(true) => Severity::Low,
                    Some(false) => Severity::High,
                    None => Severity::Medium,
                };
                let seconds = value.unsigned_abs();
                let kind = FindingKind::AutobootInterruptible { seconds };
                self.report(kind, severity, variable, reach);
                BootDelay::Seconds(seconds)
            }
            _ => {
                self.report(FindingKind::BootDelayUnclear, Severity::Medium, variable, reach);
                BootDelay::Unknown
            }
        }
    }

    /// Judge one setting by its name. `holder` is the variable to show in the finding.
    pub(crate) fn setting(
        &mut self,
        name: &[u8],
        value: &[u8],
        holder: Name<'a>,
        reach: Option<Reach>,
    ) {
        let found = match name {
            b"verify" if is_yes(value) => None,
            // U-Boot drops an empty stored value, but takes one set by a script as "no".
            b"verify" if value.is_empty() || value.contains(&b'$') => {
                Some((FindingKind::ImageCheckUnclear, Severity::Medium))
            }
            b"verify" => Some((FindingKind::ImageCheckOff, Severity::High)),
            b"autostart" if is_yes(value) => {
                Some((FindingKind::AutostartEnabled, Severity::Medium))
            }
            b"silent" => Some((FindingKind::ConsoleSilent, Severity::Info)),
            b".flags" | b".callbacks" => Some((FindingKind::AccessListStored, Severity::Medium)),
            _ if value.is_empty() => None,
            b"updatefile" => Some((FindingKind::NetworkUpdateFile, self.load_severity())),
            b"bootstopkeysha256" => Some(stop_string_hash(value.contains(&b':'))),
            b"bootstopkeycrypt" => Some(stop_string_hash(true)),
            _ if names::is_stop_string(name) => {
                Some((FindingKind::StopStringPlain, Severity::High))
            }
            _ if names::is_network_setting(name) => {
                let severity = if self.context.stage() == DeviceStage::Development {
                    Severity::Info
                } else {
                    Severity::Low
                };
                Some((FindingKind::NetworkSettings, severity))
            }
            _ => None,
        };
        if let Some((kind, severity)) = found {
            self.report(kind, severity, Some(holder), reach);
        }
        match name {
            // The stored value is judged by `stored_boot_delay`.
            b"bootdelay" if reach.is_some() => {
                if self.context.device_tree_bootdelay().is_none() {
                    self.boot_delay(parse_integer(value), Some(holder), reach);
                }
            }
            b"stdin" | b"stdout" | b"stderr" => {
                for device in list_words(value) {
                    if device == b"nc" {
                        let kind = FindingKind::NetworkConsole;
                        self.report(kind, Severity::High, Some(holder), reach);
                    } else if device == b"usbkbd" {
                        let kind = FindingKind::UsbKeyboard;
                        self.report(kind, Severity::Medium, Some(holder), reach);
                    }
                }
            }
            b"boot_targets" => self.boot_targets(value, holder, reach),
            _ => {}
        }
        if !value.is_empty() && (names::is_secret(name) || names::is_secret_value(value)) {
            let kind = FindingKind::SecretStored { bytes: value.len() };
            self.report(kind, Severity::High, Some(holder), reach);
        }
    }

    fn boot_targets(&mut self, value: &[u8], holder: Name<'a>, reach: Option<Reach>) {
        let severity = self.load_severity();
        for target in list_words(value) {
            if names::is_network_target(target) {
                self.report(FindingKind::NetworkTarget, severity, Some(holder), reach);
            } else if starts_with_ignore_case(target, b"usb") {
                self.report(FindingKind::UsbTarget, severity, Some(holder), reach);
            }
        }
        if value.contains(&b'$') {
            let kind = FindingKind::Unresolved(UnresolvedReason::ValueFromVariable);
            self.report(kind, Severity::Medium, Some(holder), reach);
        }
    }
}

const fn stop_string_hash(salted: bool) -> (FindingKind, Severity) {
    let severity = if salted {
        Severity::Low
    } else {
        Severity::Medium
    };
    (FindingKind::StopStringHashed { salted }, severity)
}
