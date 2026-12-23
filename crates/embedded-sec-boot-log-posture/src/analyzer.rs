//! Line-by-line analysis: boot tracking, confidence, facts and findings.

use crate::clean::CleanLine;
use crate::fact::{BootMode, Fact, FlashEncryptionMessage, OtaMessage, SecureBootMessage};
use crate::finding::{Evidence, FindingCode, Report};
use crate::prefix::{parse_log_line, LogLine};
use crate::rules::{is_bootloader_tag, lookup, Basis, Citation, Emitter, Hit};
use crate::stage::{stage_cap, Confidence, Stage};

/// Smallest configurable number of boot starts for the repeated-reset finding.
pub const MIN_REPEAT_BOOTS: u8 = 2;
/// Largest configurable number of boot starts for the repeated-reset finding.
pub const MAX_REPEAT_BOOTS: u8 = 8;

const START_HISTORY: usize = MAX_REPEAT_BOOTS as usize;

/// What the caller knows about the beginning of the capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CaptureStart {
    /// Unknown: the application may already have been running, so even the first ROM line
    /// could be forged.
    Unknown,
    /// The capture began while the device was off or held in reset, so nothing was running
    /// that could have printed the first line.
    ///
    /// Do not use this when an application was running between the start of the capture and
    /// the reset: a boot it imitated in that time would be taken for the first boot.
    BeforeReset,
}

/// Analyzer settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnalyzerConfig {
    capture_start: CaptureStart,
    repeat_boots: u8,
    repeat_lines: u32,
}

impl AnalyzerConfig {
    /// Unknown capture start; repeated resets mean 3 boot starts within 200 lines.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            capture_start: CaptureStart::Unknown,
            repeat_boots: 3,
            repeat_lines: 200,
        }
    }

    /// Sets what is known about the beginning of the capture.
    #[must_use]
    pub const fn with_capture_start(mut self, start: CaptureStart) -> Self {
        self.capture_start = start;
        self
    }

    /// Reports repeated resets when `boots` boot starts lie at most `lines` lines apart
    /// (first to last). `boots` is clamped to
    /// [`MIN_REPEAT_BOOTS`]`..=`[`MAX_REPEAT_BOOTS`].
    #[must_use]
    pub const fn with_repeated_resets(mut self, boots: u8, lines: u32) -> Self {
        self.repeat_boots = if boots < MIN_REPEAT_BOOTS {
            MIN_REPEAT_BOOTS
        } else if boots > MAX_REPEAT_BOOTS {
            MAX_REPEAT_BOOTS
        } else {
            boots
        };
        self.repeat_lines = lines;
        self
    }
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// A stored fact with its origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactRecord {
    /// The fact.
    pub fact: Fact,
    /// Where the message pattern comes from.
    pub citation: &'static Citation,
    /// Stage the line was seen in.
    pub stage: Stage,
    /// How far the line supports the fact.
    pub confidence: Confidence,
    /// Boot number of the first occurrence: 1 for the first boot, 0 before any boot start.
    pub boot: u16,
    /// Line number of the first occurrence, starting at 1.
    pub line: u32,
    /// Times the same fact was seen with the same stage and confidence, in any boot.
    pub occurrences: u32,
}

/// Line counters. `total == blank + log + plain + noisy`; the other counters overlap.
/// All counters saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct LineStats {
    /// Lines supplied.
    pub total: u32,
    /// Lines without visible content.
    pub blank: u32,
    /// Lines with an ESP-IDF log prefix.
    pub log: u32,
    /// Other readable lines.
    pub plain: u32,
    /// Lines with at least a quarter unprintable bytes; not analysed.
    pub noisy: u32,
    /// Lines supplied as truncated or longer than [`MAX_LINE`](crate::MAX_LINE).
    pub truncated: u32,
    /// Lines from which ANSI sequences were removed.
    pub with_escapes: u32,
    /// Lines that yielded a fact.
    pub recognised: u32,
    /// Facts not stored because the capacity was reached. Findings still include them.
    pub facts_dropped: u32,
}

/// State of the boot being read.
#[derive(Debug, Clone, Copy)]
struct Boot {
    /// 0 while no boot start has been seen.
    number: u16,
    start_line: u32,
    stage: Stage,
    /// Upper bound on the confidence of everything in this boot.
    cap: Confidence,
    reset_line_seen: bool,
    banner_seen: bool,
    /// The ROM printed its `entry 0x..` line, so what follows is not ROM output.
    rom_finished: bool,
    /// Info-level output seen while the bootloader was running.
    bootloader_info: bool,
    secure_boot_stated: bool,
    flash_encryption_stated: bool,
}

impl Boot {
    const NONE: Self = Self {
        number: 0,
        start_line: 0,
        stage: Stage::Unknown,
        cap: Confidence::Low,
        reset_line_seen: false,
        banner_seen: false,
        rom_finished: false,
        bootloader_info: false,
        secure_boot_stated: false,
        flash_encryption_stated: false,
    };

    /// Moves forward to `target`. Never leaves [`Stage::Unknown`]: only a boot start does.
    fn advance(&mut self, target: Stage) {
        if self.stage != Stage::Unknown && self.stage < target {
            self.stage = target;
        }
    }

    /// `true` once something other than the ROM may have printed. With silent bootloader and
    /// start-up logs, the ROM's `entry` line is the only sign that an application may run.
    fn has_left_rom(&self) -> bool {
        self.rom_finished || self.stage > Stage::Rom
    }

    /// Adds "not reported" findings for this boot.
    fn report_absence(&self, report: &mut Report) {
        let confidence = if self.bootloader_info && self.stage.is_application() {
            self.cap.min(Confidence::Medium)
        } else {
            Confidence::Low
        };
        let evidence = Evidence {
            confidence,
            stage: self.stage,
            boot: self.number,
            line: self.start_line,
        };
        if !self.secure_boot_stated {
            report.raise(FindingCode::SecureBootNotReported, evidence);
        }
        if !self.flash_encryption_stated {
            report.raise(FindingCode::FlashEncryptionNotReported, evidence);
        }
    }
}

/// How a boot start was recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootStart {
    RomLine,
    BootloaderBanner,
}

/// Reads the lines of **one** console in order and keeps at most `FACTS` distinct facts.
///
/// Every byte sequence is acceptable input; no operation fails or panics.
///
/// Memory: roughly 60 to 70 bytes per fact plus about 500 bytes (estimate, not measured).
#[derive(Debug, Clone)]
pub struct BootLogAnalyzer<const FACTS: usize> {
    config: AnalyzerConfig,
    facts: [Option<FactRecord>; FACTS],
    stats: LineStats,
    raised: Report,
    boot: Boot,
    /// Lines of the latest boot starts, newest first.
    starts: [u32; START_HISTORY],
    /// Boots that already contributed to the "not reported" findings.
    judged_boots: u16,
}

impl<const FACTS: usize> BootLogAnalyzer<FACTS> {
    /// Creates an empty analyzer.
    #[must_use]
    pub const fn new(config: AnalyzerConfig) -> Self {
        Self {
            config,
            facts: [None; FACTS],
            stats: LineStats {
                total: 0,
                blank: 0,
                log: 0,
                plain: 0,
                noisy: 0,
                truncated: 0,
                with_escapes: 0,
                recognised: 0,
                facts_dropped: 0,
            },
            raised: Report::new(),
            boot: Boot::NONE,
            starts: [0; START_HISTORY],
            judged_boots: 0,
        }
    }

    /// Analyses one complete line. A trailing CR, LF or CRLF is ignored.
    pub fn push_line(&mut self, line: &[u8]) {
        self.ingest(line, false);
    }

    /// Analyses a line known to be incomplete, for example a record that a line framer
    /// flagged as truncated or split.
    ///
    /// It can move the boot stage but yields no fact, because a cut number would be wrong.
    pub fn push_truncated_line(&mut self, line: &[u8]) {
        self.ingest(line, true);
    }

    /// Analyses a buffer of whole lines separated by LF or CRLF.
    ///
    /// The last line may lack a terminator and is then taken as complete. To feed a
    /// stream in arbitrary chunks, frame the lines first.
    pub fn push_log(&mut self, log: &[u8]) {
        if log.is_empty() {
            return;
        }
        let body = log.strip_suffix(b"\n").unwrap_or(log);
        for line in body.split(|b| *b == b'\n') {
            self.push_line(line);
        }
    }

    /// Stored facts in order of first occurrence.
    pub fn facts(&self) -> impl Iterator<Item = &FactRecord> {
        self.facts.iter().flatten()
    }

    /// Line counters.
    #[must_use]
    pub const fn stats(&self) -> &LineStats {
        &self.stats
    }

    /// Number of boot starts recognised (saturating).
    #[must_use]
    pub const fn boots(&self) -> u16 {
        self.boot.number
    }

    /// Stage of the current boot.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        self.boot.stage
    }

    /// Findings for everything read so far. More lines can be pushed afterwards.
    #[must_use]
    pub fn report(&self) -> Report {
        let mut report = self.raised;
        if self.boot.number == 0 {
            report.raise(
                FindingCode::NoBootObserved,
                Evidence {
                    confidence: Confidence::High,
                    stage: Stage::Unknown,
                    boot: 0,
                    line: 0,
                },
            );
        } else if self.boot.stage > Stage::Rom || self.judged_boots == 0 {
            self.boot.report_absence(&mut report);
        }
        report
    }

    fn ingest(&mut self, raw: &[u8], supplied_truncated: bool) {
        self.stats.total = self.stats.total.saturating_add(1);
        let line_number = self.stats.total;
        let clean = CleanLine::new(raw);
        if clean.escapes {
            self.stats.with_escapes = self.stats.with_escapes.saturating_add(1);
        }
        let truncated = supplied_truncated || clean.cut;
        if truncated {
            self.stats.truncated = self.stats.truncated.saturating_add(1);
        }
        if clean.noisy {
            self.stats.noisy = self.stats.noisy.saturating_add(1);
        }
        if truncated || clean.noisy {
            self.raise_degraded(line_number);
        }
        if clean.noisy {
            return;
        }
        let text = clean.text();
        if text.is_empty() {
            self.stats.blank = self.stats.blank.saturating_add(1);
            return;
        }

        let log = parse_log_line(text);
        let hit = lookup(text, log.as_ref());
        // Before counting this line: `start_boot` looks at the readable lines so far.
        self.track_stage(line_number, text, log.as_ref(), hit.as_ref());
        if log.is_some() {
            self.stats.log = self.stats.log.saturating_add(1);
        } else {
            self.stats.plain = self.stats.plain.saturating_add(1);
        }
        let Some(hit) = hit else {
            return;
        };
        if !truncated {
            self.record(line_number, hit);
        }
        if matches!(hit.fact, Fact::AppPartitionLoaded { .. }) {
            self.boot.advance(Stage::Handoff);
        }
    }

    /// Updates boot and stage before the line itself is recorded.
    fn track_stage(
        &mut self,
        line_number: u32,
        text: &[u8],
        log: Option<&LogLine<'_>>,
        hit: Option<&Hit>,
    ) {
        match hit.map(|h| h.fact) {
            Some(Fact::RomIdentity { .. }) => {
                self.start_boot(line_number, BootStart::RomLine);
                return;
            }
            Some(Fact::Reset { .. }) => {
                let same_boot = self.boot.stage == Stage::Rom
                    && !self.boot.reset_line_seen
                    && !self.boot.rom_finished;
                if !same_boot {
                    self.start_boot(line_number, BootStart::RomLine);
                }
                self.boot.reset_line_seen = true;
                return;
            }
            Some(Fact::BootloaderIdfVersion { .. }) => {
                // The bootloader prints its banner before any state message. A state seen
                // earlier must not count for the boot that this banner opens: with ROM
                // output off, an application could print it just before a reset.
                let same_boot = matches!(self.boot.stage, Stage::Rom | Stage::Bootloader)
                    && !self.boot.banner_seen
                    && !self.boot.secure_boot_stated
                    && !self.boot.flash_encryption_stated;
                if !same_boot {
                    self.start_boot(line_number, BootStart::BootloaderBanner);
                }
                self.boot.banner_seen = true;
            }
            _ => {}
        }

        let from_application = hit.is_some_and(|h| h.citation.emitter == Emitter::Application);
        match log {
            Some(line) if line.tag == b"main_task" => self.boot.advance(Stage::AppMain),
            Some(line) if !from_application && is_bootloader_tag(line.tag) => {
                self.boot.advance(Stage::Bootloader);
                if line.is_info && matches!(self.boot.stage, Stage::Bootloader | Stage::Handoff) {
                    self.boot.bootloader_info = true;
                }
            }
            Some(_) => self.boot.advance(Stage::AppStartup),
            None if from_application => self.boot.advance(Stage::AppStartup),
            // Free text belongs to the ROM until it hands over. The bootloader only logs
            // with a prefix, so later free text comes from the application.
            None if self.boot.stage == Stage::Rom && !self.boot.rom_finished => {
                self.boot.rom_finished = text.starts_with(b"entry 0x");
            }
            None => self.boot.advance(Stage::AppStartup),
        }
    }

    fn start_boot(&mut self, line_number: u32, start: BootStart) {
        // Not only boots that reached the hand-off: the application may have printed the line
        // that ends this boot, and must not escape the judgement by doing so early.
        if self.boot.has_left_rom() {
            self.boot.report_absence(&mut self.raised);
            self.judged_boots = self.judged_boots.saturating_add(1);
        }
        let trusted = self.config.capture_start == CaptureStart::BeforeReset
            && self.boot.number == 0
            && self.stats.log == 0
            && self.stats.plain == 0;
        let cap = match start {
            _ if trusted => Confidence::High,
            BootStart::RomLine => Confidence::Medium,
            BootStart::BootloaderBanner => Confidence::Low,
        };
        self.boot = Boot {
            number: self.boot.number.saturating_add(1),
            start_line: line_number,
            stage: match start {
                BootStart::RomLine => Stage::Rom,
                BootStart::BootloaderBanner => Stage::Bootloader,
            },
            cap,
            ..Boot::NONE
        };

        self.starts.rotate_right(1);
        if let Some(newest) = self.starts.first_mut() {
            *newest = line_number;
        }
        let needed = self.config.repeat_boots;
        if self.boot.number >= u16::from(needed) {
            let oldest = self
                .starts
                .get(usize::from(needed).saturating_sub(1))
                .copied()
                .unwrap_or(0);
            if line_number.saturating_sub(oldest) <= self.config.repeat_lines {
                let evidence = self.evidence(line_number, cap.min(Confidence::Medium));
                self.raised.raise(FindingCode::RepeatedResets, evidence);
            }
        }
    }

    /// Stores the fact and raises the findings that follow from it.
    fn record(&mut self, line_number: u32, hit: Hit) {
        self.stats.recognised = self.stats.recognised.saturating_add(1);
        let is_claim = hit.fact.is_security_claim();
        let basis_cap = match hit.citation.basis {
            Basis::Source | Basis::Documentation => Confidence::High,
            Basis::ObservedAssumption => Confidence::Medium,
        };
        let confidence = stage_cap(self.boot.stage, is_claim)
            .min(self.boot.cap)
            .min(basis_cap);
        self.store(line_number, hit, confidence);

        // A claim the application could have printed must not count as "reported".
        if confidence >= Confidence::Medium {
            self.boot.secure_boot_stated |= hit.fact.states_secure_boot();
            self.boot.flash_encryption_stated |= hit.fact.states_flash_encryption();
        }

        let evidence = self.evidence(line_number, confidence);
        for code in findings_for(&hit.fact).into_iter().flatten() {
            self.raised.raise(code, evidence);
        }
        if is_claim
            && hit.citation.emitter == Emitter::Bootloader
            && self.boot.stage.is_application()
        {
            let evidence = self.evidence(line_number, Confidence::Medium);
            self.raised
                .raise(FindingCode::BootloaderClaimAfterAppStart, evidence);
        }
    }

    fn store(&mut self, line_number: u32, hit: Hit, confidence: Confidence) {
        let stage = self.boot.stage;
        for slot in &mut self.facts {
            match slot {
                Some(known) => {
                    if known.fact == hit.fact
                        && known.stage == stage
                        && known.confidence == confidence
                    {
                        known.occurrences = known.occurrences.saturating_add(1);
                        return;
                    }
                }
                None => {
                    *slot = Some(FactRecord {
                        fact: hit.fact,
                        citation: hit.citation,
                        stage,
                        confidence,
                        boot: self.boot.number,
                        line: line_number,
                        occurrences: 1,
                    });
                    return;
                }
            }
        }
        self.stats.facts_dropped = self.stats.facts_dropped.saturating_add(1);
        self.raise_degraded(line_number);
    }

    fn raise_degraded(&mut self, line_number: u32) {
        let evidence = self.evidence(line_number, Confidence::High);
        self.raised.raise(FindingCode::CaptureDegraded, evidence);
    }

    fn evidence(&self, line: u32, confidence: Confidence) -> Evidence {
        Evidence {
            confidence,
            stage: self.boot.stage,
            boot: self.boot.number,
            line,
        }
    }
}

impl<const FACTS: usize> Default for BootLogAnalyzer<FACTS> {
    fn default() -> Self {
        Self::new(AnalyzerConfig::new())
    }
}

/// Findings raised directly by one fact (a reset line can raise two).
fn findings_for(fact: &Fact) -> [Option<FindingCode>; 2] {
    use FlashEncryptionMessage as Fe;
    use OtaMessage as Ota;
    use SecureBootMessage as Sb;

    let code = match fact {
        Fact::Reset {
            reason, boot_mode, ..
        } => {
            return [
                reason.is_abnormal().then_some(FindingCode::AbnormalReset),
                (*boot_mode == BootMode::Download).then_some(FindingCode::DownloadMode),
            ];
        }
        Fact::RomWaitingForDownload => FindingCode::DownloadMode,
        Fact::SecureBoot(
            Sb::RefusedNotEnabled
            | Sb::NotYetEnabled
            | Sb::EnableFailed
            | Sb::AppConfigWithoutEfuse,
        ) => FindingCode::SecureBootReportedOff,
        Fact::SecureBoot(Sb::SignatureRejected) => FindingCode::SignatureRejected,
        Fact::FlashEncryption(
            Fe::RefusedNotEnabled
            | Fe::CannotEnable
            | Fe::EnableFailed
            | Fe::AppConfigWithoutEfuse,
        ) => FindingCode::FlashEncryptionReportedOff,
        Fact::FlashEncryption(
            Fe::Enabled {
                plaintext_flashes_left: 1..,
            }
            | Fe::ModeDevelopment
            | Fe::ReleaseAppOnDevelopmentEfuses,
        ) => FindingCode::FlashEncryptionDevelopment,
        Fact::ControlLeftOpen(_) => FindingCode::ControlLeftOpen,
        Fact::VirtualEfuses => FindingCode::VirtualEfuses,
        Fact::Ota(
            Ota::OtadataInvalidUsingFactory
            | Ota::OtadataInvalidNoFactory
            | Ota::NotBootable { .. }
            | Ota::NoBootableApp
            | Ota::FactoryResetTriggered
            | Ota::TestAppTriggered
            | Ota::PendingVerify
            | Ota::RolledBack
            | Ota::RollbackImpossible
            | Ota::SecureVersionTooLow,
        ) => FindingCode::BootSelectionAnomaly,
        Fact::Panic { .. } => FindingCode::PanicReported,
        _ => return [None, None],
    };
    [Some(code), None]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_clamps_boot_count() {
        for (requested, stored) in [(0, 2), (1, 2), (2, 2), (8, 8), (9, 8), (255, 8)] {
            let config = AnalyzerConfig::new().with_repeated_resets(requested, 10);
            assert_eq!(config.repeat_boots, stored);
            assert_eq!(config.repeat_lines, 10);
        }
        assert_eq!(AnalyzerConfig::default(), AnalyzerConfig::new());
    }

    #[test]
    fn stage_never_moves_back_or_leaves_unknown() {
        let mut boot = Boot::NONE;
        boot.advance(Stage::AppMain);
        assert_eq!(boot.stage, Stage::Unknown);
        boot.stage = Stage::Handoff;
        boot.advance(Stage::Bootloader);
        assert_eq!(boot.stage, Stage::Handoff);
        boot.advance(Stage::AppStartup);
        assert_eq!(boot.stage, Stage::AppStartup);
    }

    #[test]
    fn zero_plaintext_flashes_is_not_development() {
        let enabled = |plaintext_flashes_left| {
            findings_for(&Fact::FlashEncryption(FlashEncryptionMessage::Enabled {
                plaintext_flashes_left,
            }))
        };
        assert_eq!(enabled(0), [None, None]);
        assert_eq!(
            enabled(1),
            [Some(FindingCode::FlashEncryptionDevelopment), None]
        );
    }
}
