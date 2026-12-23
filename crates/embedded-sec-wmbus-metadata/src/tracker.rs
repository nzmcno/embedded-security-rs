//! Compares frames of the same meter over time.

use crate::address::MeterAddress;
use crate::ell::LinkEncryption;
use crate::finding::{Evidence, FindingCode, Findings};
use crate::framing::CrcStatus;
use crate::link::{Direction, MessageType};
use crate::report::{Fingerprint, Protection, Report, UnknownReason};
use crate::tpl::SecurityMode;
use crate::Error;

/// Default of [`TrackerPolicy::still_limit`]. The value is this crate's own.
pub const DEFAULT_STILL_LIMIT: u16 = 16;

/// Message counters kept per meter. A meter has one for each of its keys.
const COUNTERS: usize = 2;

/// Settings of a [`Tracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TrackerPolicy {
    /// Frames in a row with the same number that give
    /// [`FindingCode::NumberStandsStill`]. Copies from repeaters do not count.
    /// Zero turns the check off.
    pub still_limit: u16,
}

impl TrackerPolicy {
    /// The defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self { still_limit: DEFAULT_STILL_LIMIT }
    }
}

impl Default for TrackerPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Place of a meter in one tracker. It says nothing about the address and has
/// no meaning in another tracker. After [`Tracker::remove`] or
/// [`Tracker::forget_unknown`] a place can go to another meter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MeterSlot(usize);

impl MeterSlot {
    /// Index below the capacity of the tracker.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// What the tracker did with a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// First frame of this meter.
    FirstFrame,
    /// Compared with earlier frames.
    Compared,
    /// A copy from a repeater. Its numbers were not compared.
    RepeaterCopy,
    /// Not used.
    Ignored(IgnoredReason),
    /// No free entry. The meter is not tracked.
    TrackerFull,
}

/// Why a report was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IgnoredReason {
    /// The frame could not be read, or its framing is unknown.
    NotReadable,
    /// The frame goes to a meter.
    NotFromMeter,
    /// The direction is unknown.
    DirectionUnknown,
}

/// Result of [`Tracker::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Observation {
    /// What was done.
    pub outcome: Outcome,
    /// The meter, if it is tracked.
    pub slot: Option<MeterSlot>,
    /// Whether the meter is one of the known ones. `None` if no meter was
    /// identified or no known meters were given.
    pub known: Option<bool>,
    /// Findings from the comparison. Those of the frame itself are in the
    /// report.
    pub findings: Findings,
}

impl Observation {
    const fn without_meter(outcome: Outcome) -> Self {
        Self { outcome, slot: None, known: None, findings: Findings::new() }
    }
}

/// Last value of a number and how often it was seen in a row.
#[derive(Debug, Clone, Copy)]
struct Last {
    value: u32,
    /// Control bits or key number, which must also be equal for a comparison
    /// of the content.
    context: u8,
    content: Fingerprint,
    run: u16,
}

/// Relation of a number to the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// First value, or a higher one.
    Forward,
    /// A lower value.
    Back,
    /// Same value and content.
    Repeated,
    /// Same value, other content.
    Reused,
    /// Same value, but the content cannot be compared.
    Unclear,
}

/// Stores a number and says how it relates to the one before.
fn step(last: &mut Option<Last>, value: u32, context: u8, content: Fingerprint) -> Step {
    let (result, run) = match last {
        Some(old) if old.value == value => {
            let result = if old.content == content {
                Step::Repeated
            } else if old.context == context {
                Step::Reused
            } else {
                Step::Unclear
            };
            (result, old.run.saturating_add(1))
        }
        Some(old) if old.value > value => (Step::Back, 1),
        _ => (Step::Forward, 1),
    };
    *last = Some(Last { value, context, content, run });
    result
}

/// What is remembered of one meter.
#[derive(Clone, Copy)]
struct Entry {
    address: MeterAddress,
    known: bool,
    seen: bool,
    /// Best level that the meter has certainly shown, or that was expected.
    floor: Option<u8>,
    mode: Option<SecurityMode>,
    access: Option<Last>,
    session: Option<Last>,
    message: [Option<Last>; COUNTERS],
}

impl Entry {
    const fn new(address: MeterAddress, known: bool) -> Self {
        Self {
            address,
            known,
            seen: false,
            floor: None,
            mode: None,
            access: None,
            session: None,
            message: [None; COUNTERS],
        }
    }

    fn raise_floor(&mut self, level: u8) {
        self.floor = Some(self.floor.map_or(level, |floor| floor.max(level)));
    }

    fn compare_protection(&mut self, report: &Report, findings: &mut Findings) {
        let level = report.protection.level();
        let weakened = match (self.floor, level) {
            (Some(floor), Some((_, highest))) => highest < floor,
            _ => false,
        };
        if weakened {
            findings.push(FindingCode::ProtectionWeakened, Evidence::None);
        }
        if let Some((lowest, _)) = level {
            self.raise_floor(lowest);
        }
        // Frames without data that needs protection use mode 0 by rule.
        if matches!(report.protection, Protection::NoApplicationData | Protection::ClearServiceData)
        {
            return;
        }
        if let Some(mode) = report.security_mode() {
            if !weakened && self.mode.is_some_and(|before| before != mode) {
                findings.push(FindingCode::SecurityModeChanged, Evidence::None);
            }
            self.mode = Some(mode);
        }
    }

    fn compare_numbers(
        &mut self,
        report: &Report,
        message_type: MessageType,
        still_limit: u16,
        findings: &mut Findings,
    ) {
        // Without a fingerprint nothing behind the header was read.
        let Some(content) = report.fingerprint else {
            return;
        };
        let mut still = false;
        let mut check_run = |last: &Option<Last>| {
            still |= still_limit > 0 && last.is_some_and(|last| last.run == still_limit);
        };

        // Only in these messages the access number is the meter's own.
        let own_number = matches!(
            message_type,
            MessageType::SendNoReply
                | MessageType::InstallationRequest
                | MessageType::AccessNoReply
                | MessageType::AccessDemand
        );
        let access_number = match (report.extended_link, report.transport) {
            (Some(link), _) => Some(link.access_number),
            (None, Some(transport)) => Some(transport.access_number),
            (None, None) => None,
        };
        if let (true, Some(number)) = (own_number, access_number) {
            let synchronous = report.synchronous();
            let before = self.access;
            // The number starts at random and wraps at 256, so "back" means
            // nothing here.
            let result = step(&mut self.access, u32::from(number), 0, content);
            if result == Step::Reused {
                if synchronous == Some(true) {
                    findings.push(FindingCode::AccessNumberReused, Evidence::None);
                } else if synchronous == Some(false) {
                    // Allowed: new content between two synchronous frames. It
                    // does not count as standing still.
                    if let (Some(last), Some(before)) = (&mut self.access, before) {
                        last.run = before.run;
                    }
                }
            }
            if result != Step::Reused || synchronous != Some(false) {
                check_run(&self.access);
            }
        }

        let by_itself =
            matches!(message_type, MessageType::SendNoReply | MessageType::InstallationRequest);
        let session = report.extended_link.and_then(|link| {
            let session = link.session?;
            // Another control field gives another key stream. The two repeater
            // bits are not part of it.
            Some((session, link.control.raw() & !0x12))
        });
        if let (true, Some((session, control))) = (by_itself, session) {
            let result = step(&mut self.session, session.progress(), control, content);
            match result {
                Step::Back => findings.push(FindingCode::SessionNumberDecreased, Evidence::None),
                Step::Reused if session.encryption() == LinkEncryption::AesCtr => {
                    findings.push(FindingCode::SessionNumberReused, Evidence::None);
                }
                _ => {}
            }
            check_run(&self.session);
        }

        if let Some(counter) = report.message_counter() {
            let key = report.counter_key();
            let own =
                self.message.iter().position(|last| last.is_some_and(|last| last.context == key));
            let free = self.message.iter().position(Option::is_none);
            // With more keys than places, a further key takes the first place.
            if let Some(place) = self.message.get_mut(own.or(free).unwrap_or(0)) {
                if own.is_none() {
                    *place = None;
                }
                match step(place, counter.get(), key, content) {
                    Step::Back => {
                        findings.push(FindingCode::MessageCounterDecreased, Evidence::None);
                    }
                    Step::Reused => {
                        findings.push(FindingCode::MessageCounterReused, Evidence::None);
                    }
                    _ => {}
                }
                check_run(&*place);
            }
        }

        if still {
            let count = usize::from(still_limit);
            findings.push(FindingCode::NumberStandsStill, Evidence::Count(count));
        }
    }
}

/// Remembers up to `N` meters. It never drops one by itself.
///
/// The addresses stay inside. Anybody with a transmitter can forge frames, so
/// a finding is a reason to look and not a proof.
pub struct Tracker<const N: usize> {
    entries: [Option<Entry>; N],
    policy: TrackerPolicy,
}

impl<const N: usize> Tracker<N> {
    /// An empty tracker.
    #[must_use]
    pub const fn new(policy: TrackerPolicy) -> Self {
        Self { entries: [None; N], policy }
    }

    /// Adds a known meter, or marks a tracked one as known.
    ///
    /// `expected` is the protection that the meter should have. Weaker frames
    /// then give [`FindingCode::ProtectionWeakened`] from the first one on.
    /// Values that cannot be compared, such as [`Protection::Unknown`], set no
    /// expectation.
    ///
    /// # Errors
    ///
    /// [`Error::TrackerFull`] if there is no free entry.
    pub fn add_known(
        &mut self,
        meter: MeterAddress,
        expected: Option<Protection>,
    ) -> Result<MeterSlot, Error> {
        let index = self.find_or_insert(meter, true).ok_or(Error::TrackerFull)?;
        if let Some(entry) = self.entries.get_mut(index).and_then(Option::as_mut) {
            entry.known = true;
            if let Some((lowest, _)) = expected.and_then(Protection::level) {
                entry.raise_floor(lowest);
            }
        }
        Ok(MeterSlot(index))
    }

    /// Compares a report with earlier ones of the same meter and stores it.
    pub fn observe(&mut self, report: &Report) -> Observation {
        let ignored = |reason| Observation::without_meter(Outcome::Ignored(reason));
        let Some(link) = report.link else {
            return ignored(IgnoredReason::NotReadable);
        };
        if report.crc == CrcStatus::NotChecked
            || report.protection == Protection::Unknown(UnknownReason::Malformed)
        {
            return ignored(IgnoredReason::NotReadable);
        }
        match report.direction() {
            Direction::FromMeter => {}
            Direction::ToMeter => return ignored(IgnoredReason::NotFromMeter),
            Direction::Unknown => return ignored(IgnoredReason::DirectionUnknown),
        }
        let Some(address) = report.meter_address() else {
            return ignored(IgnoredReason::DirectionUnknown);
        };

        let has_known = self.entries.iter().flatten().any(|entry| entry.known);
        let mut observation = Observation::without_meter(Outcome::TrackerFull);
        let index = self.find_or_insert(address, false);
        let entry = match index {
            Some(index) => self.entries.get_mut(index).and_then(Option::as_mut),
            None => None,
        };
        let (Some(index), Some(entry)) = (index, entry) else {
            // Known meters always have an entry, so this one is unknown.
            if has_known {
                observation.known = Some(false);
                observation.findings.push(FindingCode::UnknownMeter, Evidence::None);
            }
            return observation;
        };

        observation.slot = Some(MeterSlot(index));
        observation.known = if has_known { Some(entry.known) } else { None };
        let first = !entry.seen;
        entry.seen = true;
        if first && has_known && !entry.known {
            observation.findings.push(FindingCode::UnknownMeter, Evidence::None);
        }
        entry.compare_protection(report, &mut observation.findings);
        observation.outcome = if report.from_repeater() == Some(true) {
            Outcome::RepeaterCopy
        } else {
            entry.compare_numbers(
                report,
                link.control.message_type(),
                self.policy.still_limit,
                &mut observation.findings,
            );
            if first {
                Outcome::FirstFrame
            } else {
                Outcome::Compared
            }
        };
        observation
    }

    /// Known meters that have not sent a frame yet.
    pub fn known_not_seen(&self) -> impl Iterator<Item = MeterSlot> + '_ {
        self.entries.iter().enumerate().filter_map(|(index, entry)| match entry {
            Some(entry) if entry.known && !entry.seen => Some(MeterSlot(index)),
            _ => None,
        })
    }

    /// Number of meters in the tracker.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    /// Whether the tracker is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes one meter, for example after it was configured on purpose.
    /// Returns whether there was one.
    pub fn remove(&mut self, slot: MeterSlot) -> bool {
        self.entries.get_mut(slot.0).and_then(Option::take).is_some()
    }

    /// Removes all meters that are not known, to make room.
    pub fn forget_unknown(&mut self) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| !entry.known) {
                *slot = None;
            }
        }
    }

    /// Index of the entry for `address`. `None` if a new one does not fit.
    fn find_or_insert(&mut self, address: MeterAddress, known: bool) -> Option<usize> {
        let found = self
            .entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.address == address));
        if found.is_some() {
            return found;
        }
        let free = self.entries.iter().position(Option::is_none)?;
        *self.entries.get_mut(free)? = Some(Entry::new(address, known));
        Some(free)
    }
}

impl<const N: usize> Default for Tracker<N> {
    fn default() -> Self {
        Self::new(TrackerPolicy::new())
    }
}

impl<const N: usize> core::fmt::Debug for Tracker<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tracker")
            .field("meters", &self.len())
            .field("capacity", &N)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}
