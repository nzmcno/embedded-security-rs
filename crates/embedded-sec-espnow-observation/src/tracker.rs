//! Fixed-capacity table of ESP-NOW links.

use crate::baseline::{Baseline, LinkProtection, ListStatus};
use crate::error::FrameError;
use crate::finding::{Finding, FindingKind, Findings};
use crate::frame::{inspect_frame, ActionFrame, Content, Fcs, ProtectedGuess, VersionSet};
use crate::issues::Issues;
use crate::mac::MacAddr;

/// Half of the 12-bit sequence number space. A larger step forward is read as
/// a step back.
const SEQUENCE_HALF: u16 = 2048;
const SEQUENCE_MASK: u16 = 0x0fff;

/// How a frame was received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RxMeta {
    /// Receive time in milliseconds. It should not run backwards or wrap.
    pub now_ms: u64,
    /// Whether the frame still ends with the FCS.
    pub fcs: Fcs,
    /// Channel. Only copied into findings.
    pub channel: Option<u8>,
    /// Signal strength in dBm.
    pub rssi_dbm: Option<i8>,
}

impl RxMeta {
    /// Receive time and FCS presence, without channel and signal strength.
    #[must_use]
    pub const fn new(now_ms: u64, fcs: Fcs) -> Self {
        Self {
            now_ms,
            fcs,
            channel: None,
            rssi_dbm: None,
        }
    }

    /// Adds the channel.
    #[must_use]
    pub const fn with_channel(mut self, channel: u8) -> Self {
        self.channel = Some(channel);
        self
    }

    /// Adds the signal strength.
    #[must_use]
    pub const fn with_rssi(mut self, rssi_dbm: i8) -> Self {
        self.rssi_dbm = Some(rssi_dbm);
        self
    }
}

/// Thresholds of a [`LinkTracker`].
///
/// All defaults are this crate's own choice and were not measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrackerConfig {
    /// Each kind of finding is given once per link in a period of this
    /// length. The period starts with the first finding of the link, so the
    /// same finding can come again earlier if it was first given late in the
    /// period. `0` reports it for every frame.
    pub repeat_ms: u64,
    /// A frame with the retry bit and a known sequence number and random
    /// value (or packet number) counts as an ordinary retry for this long
    /// after the value was first seen.
    pub retry_window_ms: u64,
    /// Sequence numbers and signal levels of two frames of a link are only
    /// compared if the frames are at most this far apart. A device that slept
    /// starts again with low sequence numbers.
    pub adjacent_ms: u64,
    /// Steps back and signal jumps are counted within this time. With `0`
    /// they never add up, which turns both checks off for limits above 1.
    pub step_window_ms: u64,
    /// Steps back that give a [`FindingKind::SequenceMismatch`]. `0` turns
    /// the check off.
    pub sequence_steps: u32,
    /// Difference in dB that counts as a signal jump.
    pub signal_jump_db: u8,
    /// Jumps that give a [`FindingKind::SignalMismatch`]. `0` turns the check
    /// off.
    pub signal_jumps: u32,
    /// Length of the counting window for rates. The windows are fixed, so a
    /// burst across a boundary can reach twice the limit unnoticed. `0` turns
    /// both rate checks off.
    pub rate_window_ms: u64,
    /// Frames per window on one link, retries included, above which
    /// [`FindingKind::HighLinkRate`] is given. `0` turns the check off.
    pub link_rate_limit: u32,
    /// Same for all ESP-NOW frames together. `0` turns the check off.
    pub total_rate_limit: u32,
}

impl TrackerConfig {
    /// Defaults: repeat after 60 s, retry window 1 s, compare within 1 s, 3
    /// steps or jumps of 20 dB within 10 s, 200 frames per second on a link
    /// and 400 in total.
    pub const DEFAULT: Self = Self {
        repeat_ms: 60_000,
        retry_window_ms: 1_000,
        adjacent_ms: 1_000,
        step_window_ms: 10_000,
        sequence_steps: 3,
        signal_jump_db: 20,
        signal_jumps: 3,
        rate_window_ms: 1_000,
        link_rate_limit: 200,
        total_rate_limit: 400,
    };
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Counters of a [`LinkTracker`]. They stop at their maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct TrackerStats {
    /// Calls of [`LinkTracker::observe`].
    pub frames: u32,
    /// Frames that were not action frames. If nearly all frames are counted
    /// here, a radiotap header may not have been removed.
    pub not_action: u32,
    /// Frames that were cut off or have an unsupported protocol version.
    pub unreadable: u32,
    /// Readable ESP-NOW frames.
    pub espnow_readable: u32,
    /// Protected frames that match ESP-NOW ([`ProtectedGuess::Likely`] or
    /// [`ProtectedGuess::Possible`]).
    pub espnow_protected: u32,
    /// Protected action frames for which nothing can be said.
    pub protected_unclear: u32,
    /// Espressif action frames without an ESP-NOW element.
    pub espressif_other: u32,
    /// Other action frames.
    pub other_action: u32,
    /// Later fragments, which cannot be classified.
    pub fragments: u32,
    /// Links that were replaced because the table was full.
    pub evictions: u32,
    /// Frames whose link could not be stored.
    pub not_stored: u32,
    /// Findings that were held back because of
    /// [`TrackerConfig::repeat_ms`].
    pub suppressed: u32,
}

/// What was seen on a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkState {
    /// Only protected frames that match ESP-NOW.
    Protected(ProtectedGuess),
    /// Only unprotected frames.
    Unprotected,
    /// Both kinds.
    Mixed(ProtectedGuess),
    /// Only frames whose protection cannot be judged, see
    /// [`Issues::PROTECTED_BUT_READABLE`].
    Undetermined,
}

/// A pair of sender and receiver, in this direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Link {
    /// Sending address.
    pub sender: MacAddr,
    /// Receiving address, possibly a group address.
    pub receiver: MacAddr,
    /// Whether the table keeps this link in preference to others because of
    /// the baseline given with the last frame.
    pub kept: bool,
    /// Best match among the protected frames, if there were any.
    pub protected: Option<ProtectedGuess>,
    /// Versions seen in readable frames.
    pub versions: VersionSet,
    /// Protected frames, retries included.
    pub protected_frames: u32,
    /// Unprotected frames, retries included.
    pub unprotected_frames: u32,
    /// Frames with the retry bit.
    pub retries: u32,
    /// Frames that gave a [`FindingKind::RepeatedFrame`], also if the finding
    /// was held back.
    pub repeated: u32,
    /// Time of the first frame.
    pub first_seen_ms: u64,
    /// Time of the latest frame.
    pub last_seen_ms: u64,
}

impl Link {
    /// Summary of the protection seen so far.
    #[must_use]
    pub const fn state(&self) -> LinkState {
        match (self.protected, self.unprotected_frames) {
            (Some(guess), 0) => LinkState::Protected(guess),
            (Some(guess), _) => LinkState::Mixed(guess),
            (None, 0) => LinkState::Undetermined,
            (None, _) => LinkState::Unprotected,
        }
    }
}

/// Result of one call of [`LinkTracker::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Observation {
    /// Metadata of the frame.
    pub frame: ActionFrame,
    /// Sender against the baseline. A group address as sender is
    /// [`ListStatus::NotListed`] if there is a baseline.
    pub sender: ListStatus,
    /// Receiver against the baseline.
    pub receiver: ListStatus,
    /// Link against the baseline.
    pub link: ListStatus,
    /// `true` if the link is in the table. For `false`, the checks that need
    /// memory (dropped protection, repeats, sequence, signal, link rate) were
    /// not done.
    pub tracked: bool,
}

/// Identifies a transmission. Retries keep the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Random(u32),
    PacketNumber(u64),
}

#[derive(Debug, Clone, Copy)]
struct SeenFrame {
    token: Token,
    sequence: u16,
    first_ms: u64,
}

/// Event counter in a fixed window that starts with its first event.
#[derive(Debug, Clone, Copy)]
struct Window {
    start_ms: u64,
    count: u32,
}

impl Window {
    const EMPTY: Self = Self {
        start_ms: 0,
        count: 0,
    };

    /// Counts one event and returns the number in the current window.
    fn add(&mut self, now_ms: u64, length_ms: u64) -> u32 {
        let over = match now_ms.checked_sub(self.start_ms) {
            Some(age) => age >= length_ms,
            None => true, // the clock ran backwards
        };
        if self.count == 0 || over {
            self.start_ms = now_ms;
            self.count = 1;
        } else {
            self.count = self.count.saturating_add(1);
        }
        self.count
    }
}

/// Which findings were already given in the current period.
#[derive(Debug, Clone, Copy)]
struct Reported {
    since_ms: u64,
    mask: u32,
    issues: Issues,
}

impl Reported {
    const EMPTY: Self = Self {
        since_ms: 0,
        mask: 0,
        issues: Issues::NONE,
    };

    /// Decides whether a finding is given and remembers it. A malformed frame
    /// with a deviation that was not reported yet is always given.
    fn allow(&mut self, kind: &FindingKind, now_ms: u64, repeat_ms: u64) -> bool {
        let over = match now_ms.checked_sub(self.since_ms) {
            Some(age) => age >= repeat_ms,
            None => true, // the clock ran backwards
        };
        if self.mask == 0 || over {
            *self = Self {
                since_ms: now_ms,
                ..Self::EMPTY
            };
        }
        let bit = 1u32 << kind.number();
        let mut new = self.mask & bit == 0;
        self.mask |= bit;
        if let FindingKind::Malformed { issues, .. } = kind {
            new = new || !self.issues.contains(*issues);
            self.issues.insert(*issues);
        }
        new
    }
}

/// One frame gives at most 8 findings of a link: malformed, version, one of the
/// three baseline findings, one protection finding, repeated (or both packet
/// number and sequence), signal, link rate.
const PENDING_CAPACITY: usize = 10;

/// Findings of one frame before suppression.
struct Pending {
    items: [Option<FindingKind>; PENDING_CAPACITY],
    len: usize,
}

impl Pending {
    const fn new() -> Self {
        Self {
            items: [None; PENDING_CAPACITY],
            len: 0,
        }
    }

    fn push(&mut self, kind: FindingKind) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(kind);
            self.len += 1;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Slot<const H: usize> {
    link: Link,
    seen: [Option<SeenFrame>; H],
    next_seen: usize,
    last_sequence: Option<(u16, u64)>,
    last_packet_number: Option<u64>,
    last_signal: Option<(i8, u64)>,
    sequence_steps: Window,
    signal_jumps: Window,
    rate: Window,
    reported: Reported,
}

impl<const H: usize> Slot<H> {
    const fn new(sender: MacAddr, receiver: MacAddr, now_ms: u64) -> Self {
        Self {
            link: Link {
                sender,
                receiver,
                kept: false,
                protected: None,
                versions: VersionSet::EMPTY,
                protected_frames: 0,
                unprotected_frames: 0,
                retries: 0,
                repeated: 0,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
            },
            seen: [None; H],
            next_seen: 0,
            last_sequence: None,
            last_packet_number: None,
            last_signal: None,
            sequence_steps: Window::EMPTY,
            signal_jumps: Window::EMPTY,
            rate: Window::EMPTY,
            reported: Reported::EMPTY,
        }
    }

    fn remember(&mut self, frame: SeenFrame) {
        if let Some(slot) = self.seen.get_mut(self.next_seen) {
            *slot = Some(frame);
            self.next_seen += 1;
            if self.next_seen >= H {
                self.next_seen = 0;
            }
        }
    }

    /// Checks that compare the frame with earlier frames of the link.
    fn compare(
        &mut self,
        frame: &ActionFrame,
        token: Option<Token>,
        meta: &RxMeta,
        config: &TrackerConfig,
        pending: &mut Pending,
    ) {
        let now_ms = meta.now_ms;

        let frames = self.rate.add(now_ms, config.rate_window_ms);
        if config.link_rate_limit != 0 && frames > config.link_rate_limit {
            pending.push(FindingKind::HighLinkRate {
                frames,
                limit: config.link_rate_limit,
            });
        }
        if let Some(rssi) = meta.rssi_dbm {
            self.compare_signal(rssi, now_ms, config, pending);
        }

        let Some(token) = token else { return };
        let known = self
            .seen
            .iter()
            .flatten()
            .find(|seen| seen.token == token)
            .copied();
        if let Some(seen) = known {
            let age_ms = now_ms.saturating_sub(seen.first_ms);
            let same_sequence = seen.sequence == frame.sequence;
            let ordinary_retry =
                frame.retry && same_sequence && age_ms <= config.retry_window_ms;
            if !ordinary_retry {
                bump(&mut self.link.repeated);
                pending.push(FindingKind::RepeatedFrame {
                    protected: matches!(token, Token::PacketNumber(_)),
                    same_sequence,
                    retry_bit: frame.retry,
                    age_ms,
                });
            }
            return;
        }
        self.remember(SeenFrame {
            token,
            sequence: frame.sequence,
            first_ms: now_ms,
        });

        if let Token::PacketNumber(observed) = token {
            if let Some(previous) = self.last_packet_number {
                if observed < previous {
                    pending.push(FindingKind::PacketNumberWentBack { previous, observed });
                }
            }
            self.last_packet_number = Some(observed);
        }
        self.compare_sequence(frame, now_ms, config, pending);
    }

    fn compare_sequence(
        &mut self,
        frame: &ActionFrame,
        now_ms: u64,
        config: &TrackerConfig,
        pending: &mut Pending,
    ) {
        let previous = self.last_sequence.replace((frame.sequence, now_ms));
        let Some((last, last_ms)) = previous else {
            return;
        };
        if now_ms.saturating_sub(last_ms) > config.adjacent_ms {
            return;
        }
        // 0 is a step back as well: another transmission with the same number.
        // Only a retry whose first frame is no longer remembered is not.
        let step = frame.sequence.wrapping_sub(last) & SEQUENCE_MASK;
        let forward = step != 0 && step <= SEQUENCE_HALF;
        if forward || (step == 0 && frame.retry) {
            return;
        }
        let steps = self.sequence_steps.add(now_ms, config.step_window_ms);
        if config.sequence_steps != 0 && steps >= config.sequence_steps {
            pending.push(FindingKind::SequenceMismatch { steps });
        }
    }

    fn compare_signal(
        &mut self,
        rssi_dbm: i8,
        now_ms: u64,
        config: &TrackerConfig,
        pending: &mut Pending,
    ) {
        let previous = self.last_signal.replace((rssi_dbm, now_ms));
        let Some((last, last_ms)) = previous else {
            return;
        };
        if now_ms.saturating_sub(last_ms) > config.adjacent_ms {
            return;
        }
        let jump = i16::from(rssi_dbm).abs_diff(i16::from(last));
        if jump == 0 || jump < u16::from(config.signal_jump_db) {
            return;
        }
        let jumps = self.signal_jumps.add(now_ms, config.step_window_ms);
        if config.signal_jumps != 0 && jumps >= config.signal_jumps {
            pending.push(FindingKind::SignalMismatch {
                jumps,
                last_jump_db: jump,
            });
        }
    }
}

/// What the tracker needs to know about an ESP-NOW frame.
struct Summary {
    /// `None` for a readable frame.
    protected: Option<ProtectedGuess>,
    /// `true` if the frame certainly has no protection.
    unprotected: bool,
    body_len: u16,
    trailing_len: usize,
    versions: VersionSet,
    token: Option<Token>,
}

/// Tracks up to `L` links and the last `H` transmissions of each.
///
/// If the table is full, a new link replaces the one that was seen least
/// recently. Links of the baseline are only replaced by other links of the
/// baseline; use an `L` above the number of links you expect. With `L = 0`
/// nothing is remembered, with `H = 0` repeats are not found.
///
/// Feed one tracker with the frames of one receiver only. Two receivers hear
/// the same frame twice and at different levels, which looks like a repeat and
/// a signal jump.
///
/// RAM: about `(184 + 32 * H) * L + 144` octets (estimate, not measured).
#[derive(Debug, Clone)]
pub struct LinkTracker<const L: usize, const H: usize> {
    config: TrackerConfig,
    slots: [Option<Slot<H>>; L],
    total_rate: Window,
    reported: Reported,
    stats: TrackerStats,
}

impl<const L: usize, const H: usize> LinkTracker<L, H> {
    /// Creates an empty tracker.
    #[must_use]
    pub fn new(config: TrackerConfig) -> Self {
        Self {
            config,
            slots: [None; L],
            total_rate: Window::EMPTY,
            reported: Reported::EMPTY,
            stats: TrackerStats::default(),
        }
    }

    /// Classifies one frame, updates the table and writes findings to `out`.
    ///
    /// One frame gives at most 9 findings, so use `M >= 9` and clear `out`
    /// after every frame. A finding that does not fit into `out` is lost and
    /// counted in [`Findings::dropped`]. It does not count as given: if a
    /// later frame has the same finding, it is not held back.
    ///
    /// # Errors
    ///
    /// The errors of [`inspect_frame`]. The table is not changed then.
    pub fn observe<const M: usize>(
        &mut self,
        meta: &RxMeta,
        bytes: &[u8],
        baseline: &Baseline<'_>,
        out: &mut Findings<M>,
    ) -> Result<Observation, FrameError> {
        bump(&mut self.stats.frames);
        let frame = match inspect_frame(bytes, meta.fcs) {
            Ok(frame) => frame,
            Err(error) => {
                bump(match error {
                    FrameError::NotAction { .. } => &mut self.stats.not_action,
                    _ => &mut self.stats.unreadable,
                });
                return Err(error);
            }
        };
        let mut observation = Observation {
            frame,
            sender: baseline.sender(frame.sender),
            receiver: baseline.device(frame.receiver),
            link: baseline.link(frame.sender, frame.receiver),
            tracked: false,
        };

        let summary = match frame.content {
            Content::EspNow(info) => {
                bump(&mut self.stats.espnow_readable);
                Summary {
                    protected: None,
                    unprotected: !frame.protected_bit,
                    body_len: info.body_len,
                    trailing_len: info.trailing_len,
                    versions: info.versions,
                    token: Some(Token::Random(info.random_value)),
                }
            }
            Content::Protected(info) if info.guess != ProtectedGuess::CannotTell => {
                bump(&mut self.stats.espnow_protected);
                Summary {
                    protected: Some(info.guess),
                    unprotected: false,
                    body_len: 0,
                    trailing_len: 0,
                    versions: VersionSet::EMPTY,
                    token: info
                        .header
                        .map(|header| Token::PacketNumber(header.packet_number)),
                }
            }
            Content::Protected(_) => {
                bump(&mut self.stats.protected_unclear);
                return Ok(observation);
            }
            Content::EspressifOther { first_type } => {
                bump(&mut self.stats.espressif_other);
                let kind = FindingKind::EspressifOther {
                    first_type,
                    issues: frame.issues,
                };
                self.report_overall(kind, &frame, meta, out);
                return Ok(observation);
            }
            Content::OtherAction { .. } => {
                bump(&mut self.stats.other_action);
                return Ok(observation);
            }
            Content::Fragment => {
                bump(&mut self.stats.fragments);
                return Ok(observation);
            }
        };

        let total = self.total_rate.add(meta.now_ms, self.config.rate_window_ms);
        if self.config.total_rate_limit != 0 && total > self.config.total_rate_limit {
            let kind = FindingKind::HighTotalRate {
                frames: total,
                limit: self.config.total_rate_limit,
            };
            self.report_overall(kind, &frame, meta, out);
        }

        let mut pending = Pending::new();
        if !frame.issues.is_empty() {
            pending.push(FindingKind::Malformed {
                issues: frame.issues,
                trailing_len: summary.trailing_len,
            });
        }
        if summary.versions.has_unknown() {
            pending.push(FindingKind::UnknownVersion {
                versions: summary.versions,
            });
        }
        check_lists(&observation, &summary, &mut pending);

        let index = self.slot_for(&frame, baseline, meta.now_ms);
        let config = self.config;
        let mut slot = match index {
            Some(index) => self.slots.get_mut(index).and_then(Option::as_mut),
            None => None,
        };
        observation.tracked = slot.is_some();

        let earlier = slot.as_ref().and_then(|slot| slot.link.protected);
        check_protection(&observation, &summary, baseline, earlier, &mut pending);

        if let Some(slot) = slot.as_mut() {
            let link = &mut slot.link;
            link.last_seen_ms = link.last_seen_ms.max(meta.now_ms);
            link.versions.merge(summary.versions);
            if frame.retry {
                bump(&mut link.retries);
            }
            if let Some(guess) = summary.protected {
                bump(&mut link.protected_frames);
                if link.protected != Some(ProtectedGuess::Likely) {
                    link.protected = Some(guess);
                }
            }
            if summary.unprotected {
                bump(&mut link.unprotected_frames);
            }
            slot.compare(&frame, summary.token, meta, &config, &mut pending);
        }

        for kind in pending.items.into_iter().flatten() {
            let reported = slot.as_mut().map(|slot| &mut slot.reported);
            if !give(reported, finding(kind, &frame, meta), config.repeat_ms, out) {
                bump(&mut self.stats.suppressed);
            }
        }
        Ok(observation)
    }

    /// All links in the table, in no particular order.
    pub fn links(&self) -> impl Iterator<Item = &Link> + '_ {
        self.slots.iter().flatten().map(|slot| &slot.link)
    }

    /// The link from `sender` to `receiver`, if it is in the table.
    #[must_use]
    pub fn link(&self, sender: MacAddr, receiver: MacAddr) -> Option<&Link> {
        self.links()
            .find(|link| link.sender == sender && link.receiver == receiver)
    }

    /// Removes one link and returns what was known about it. Use it after a
    /// deliberate change, for example after a device was replaced or
    /// protection was turned off on purpose.
    pub fn forget(&mut self, sender: MacAddr, receiver: MacAddr) -> Option<Link> {
        let index = self.position(sender, receiver)?;
        let slot = self.slots.get_mut(index)?.take()?;
        Some(slot.link)
    }

    /// Removes all links and counters.
    pub fn clear(&mut self) {
        *self = Self::new(self.config);
    }

    /// Counters since creation or the last [`clear`](Self::clear).
    #[must_use]
    pub const fn stats(&self) -> &TrackerStats {
        &self.stats
    }

    /// Thresholds in use.
    #[must_use]
    pub const fn config(&self) -> &TrackerConfig {
        &self.config
    }

    fn position(&self, sender: MacAddr, receiver: MacAddr) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|slot| slot.link.sender == sender && slot.link.receiver == receiver)
        })
    }

    /// Finds the slot of the frame's link or makes one.
    fn slot_for(
        &mut self,
        frame: &ActionFrame,
        baseline: &Baseline<'_>,
        now_ms: u64,
    ) -> Option<usize> {
        if !frame.sender.is_valid_sender() {
            bump(&mut self.stats.not_stored);
            return None;
        }
        let kept = baseline.keeps(frame.sender, frame.receiver);
        let index = match self.position(frame.sender, frame.receiver) {
            Some(index) => index,
            None => {
                let index = match self.slots.iter().position(Option::is_none) {
                    Some(free) => free,
                    None => match self.victim(kept) {
                        Some(victim) => {
                            bump(&mut self.stats.evictions);
                            victim
                        }
                        None => {
                            bump(&mut self.stats.not_stored);
                            return None;
                        }
                    },
                };
                if let Some(slot) = self.slots.get_mut(index) {
                    *slot = Some(Slot::new(frame.sender, frame.receiver, now_ms));
                }
                index
            }
        };
        if let Some(Some(slot)) = self.slots.get_mut(index) {
            slot.link.kept = kept;
        }
        Some(index)
    }

    /// The slot that a new link may replace: links outside the baseline
    /// first, then the one seen least recently.
    fn victim(&self, new_is_kept: bool) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| slot.as_ref().map(|slot| (index, &slot.link)))
            .filter(|(_, link)| new_is_kept || !link.kept)
            .min_by_key(|(_, link)| (link.kept, link.last_seen_ms))
            .map(|(index, _)| index)
    }

    /// Gives a finding that belongs to no link, at most once per period.
    fn report_overall<const M: usize>(
        &mut self,
        kind: FindingKind,
        frame: &ActionFrame,
        meta: &RxMeta,
        out: &mut Findings<M>,
    ) {
        let finding = finding(kind, frame, meta);
        if !give(Some(&mut self.reported), finding, self.config.repeat_ms, out) {
            bump(&mut self.stats.suppressed);
        }
    }
}

/// Writes a finding to `out` unless it is held back; `false` if it is. Without
/// `reported` nothing is held back. A finding that does not fit into `out`
/// does not count as given.
fn give<const M: usize>(
    reported: Option<&mut Reported>,
    finding: Finding,
    repeat_ms: u64,
    out: &mut Findings<M>,
) -> bool {
    let Some(reported) = reported else {
        out.push(finding);
        return true;
    };
    let before = *reported;
    if !reported.allow(&finding.kind, finding.at_ms, repeat_ms) {
        return false;
    }
    if !out.push(finding) {
        *reported = before;
    }
    true
}

/// Baseline findings: unknown sender, unknown receiver or unexpected link.
fn check_lists(observation: &Observation, summary: &Summary, pending: &mut Pending) {
    if observation.sender == ListStatus::NotListed {
        pending.push(FindingKind::UnknownSender {
            receiver: observation.receiver,
            group: observation.frame.receiver.is_group(),
            protected: summary.protected,
        });
    } else if observation.receiver == ListStatus::NotListed {
        pending.push(FindingKind::UnknownReceiver);
    } else if observation.link == ListStatus::NotListed {
        pending.push(FindingKind::UnexpectedLink);
    }
}

/// Protection findings. Links between devices that are both outside the
/// baseline are left out: they are not the owner's, and the unknown sender is
/// reported already.
fn check_protection(
    observation: &Observation,
    summary: &Summary,
    baseline: &Baseline<'_>,
    earlier: Option<ProtectedGuess>,
    pending: &mut Pending,
) {
    if !summary.unprotected {
        return;
    }
    let concerns_owner = baseline.is_empty()
        || observation.sender != ListStatus::NotListed
        || observation.receiver == ListStatus::Listed;
    if !concerns_owner {
        return;
    }
    let frame = &observation.frame;
    let body_len = summary.body_len;
    let expected = baseline.protection(frame.sender, frame.receiver);
    let kind = match (expected, earlier) {
        (LinkProtection::Required, earlier) => FindingKind::ProtectionMissing { earlier },
        (_, Some(earlier)) => FindingKind::ProtectionDropped { earlier },
        (LinkProtection::UnprotectedAccepted, None) => return,
        (LinkProtection::Unspecified, None) if frame.receiver.is_group() => {
            FindingKind::UnprotectedGroup { body_len }
        }
        (LinkProtection::Unspecified, None) => FindingKind::UnprotectedUnicast { body_len },
    };
    pending.push(kind);
}

const fn finding(kind: FindingKind, frame: &ActionFrame, meta: &RxMeta) -> Finding {
    Finding {
        kind,
        sender: frame.sender,
        receiver: frame.receiver,
        at_ms: meta.now_ms,
        channel: meta.channel,
        rssi_dbm: meta.rssi_dbm,
    }
}

fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_starts_with_its_first_event() {
        let mut window = Window::EMPTY;
        assert_eq!(window.add(5_000, 1_000), 1);
        assert_eq!(window.add(5_999, 1_000), 2);
        assert_eq!(window.add(6_000, 1_000), 1);
        // The clock runs backwards: start again.
        assert_eq!(window.add(10, 1_000), 1);
        // A window of length 0 never collects anything.
        assert_eq!(window.add(10, 0), 1);
    }

    #[test]
    fn suppression_ends_after_the_period() {
        let mut reported = Reported::EMPTY;
        let kind = FindingKind::UnknownReceiver;
        assert!(reported.allow(&kind, 50_000, 60_000));
        assert!(!reported.allow(&kind, 109_999, 60_000));
        assert!(reported.allow(&FindingKind::UnexpectedLink, 109_999, 60_000));
        assert!(reported.allow(&kind, 110_000, 60_000));
        // Period 0 never holds anything back.
        assert!(reported.allow(&kind, 110_000, 0));
        assert!(reported.allow(&kind, 110_000, 0));
    }

    #[test]
    fn a_new_deviation_is_reported_within_the_period() {
        let malformed = |issues| FindingKind::Malformed {
            issues,
            trailing_len: 0,
        };
        let mut reported = Reported::EMPTY;
        assert!(reported.allow(&malformed(Issues::DS_BITS), 0, 60_000));
        assert!(!reported.allow(&malformed(Issues::DS_BITS), 1, 60_000));
        let both = Issues::DS_BITS.union(Issues::TRAILING_BYTES);
        assert!(reported.allow(&malformed(both), 2, 60_000));
        assert!(!reported.allow(&malformed(Issues::TRAILING_BYTES), 3, 60_000));
    }

    #[test]
    fn link_state() {
        let mut slot: Slot<1> = Slot::new(
            MacAddr::new([2, 0, 0, 0, 0, 1]),
            MacAddr::new([2, 0, 0, 0, 0, 2]),
            0,
        );
        assert_eq!(slot.link.state(), LinkState::Undetermined);
        slot.link.unprotected_frames = 1;
        assert_eq!(slot.link.state(), LinkState::Unprotected);
        slot.link.protected = Some(ProtectedGuess::Likely);
        assert_eq!(
            slot.link.state(),
            LinkState::Mixed(ProtectedGuess::Likely)
        );
        slot.link.unprotected_frames = 0;
        assert_eq!(
            slot.link.state(),
            LinkState::Protected(ProtectedGuess::Likely)
        );
    }
}
