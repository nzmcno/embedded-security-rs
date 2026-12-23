//! `timesyncd.conf`.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::Policy;
use crate::reader;
use crate::tables::Settings;
use crate::text;

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// Default of `RootDistanceMaxSec`, in milliseconds.
const MAX_DISTANCE: u64 = 5 * SECOND;

/// Smallest value of `PollIntervalMinSec`, and the default.
const MIN_POLL: u64 = 16 * SECOND;
const DEFAULT_MIN_POLL: u64 = 32 * SECOND;

/// Default of `PollIntervalMaxSec`.
const DEFAULT_MAX_POLL: u64 = 2048 * SECOND;

/// Reads a time span such as `5`, `1min 30s` or `infinity`, in milliseconds.
fn time_span(value: &[u8]) -> Option<u64> {
    let mut rest = text::trim(value);
    if rest == b"infinity" {
        return Some(u64::MAX);
    }
    if rest.is_empty() {
        return None;
    }
    let mut sum = 0_u64;
    while !rest.is_empty() {
        let is_number = |byte: &u8| byte.is_ascii_digit() || *byte == b'.';
        let (number, after) = split_while(rest, is_number)?;
        let number = u64::try_from(text::thousandths(number)?).ok()?;
        let is_unit = |byte: &u8| byte.is_ascii_alphabetic() || !byte.is_ascii();
        let (unit, after) = split_while(text::trim_start(after), is_unit)?;
        rest = text::trim_start(after);
        let factor = match unit {
            // Also with the Greek letter and with the micro sign, in UTF-8.
            b"us" | b"usec" | b"\xCE\xBCs" | b"\xC2\xB5s" => {
                // Less than a millisecond, unless there are many.
                sum = sum.checked_add(number / 1_000_000)?;
                continue;
            }
            b"ms" | b"msec" => 1,
            b"" | b"s" | b"sec" | b"second" | b"seconds" => SECOND,
            b"m" | b"min" | b"minute" | b"minutes" => MINUTE,
            b"h" | b"hr" | b"hour" | b"hours" => HOUR,
            b"d" | b"day" | b"days" => DAY,
            b"w" | b"week" | b"weeks" => 7 * DAY,
            // 30.44 and 365.25 days.
            b"M" | b"month" | b"months" => 2_630_016 * SECOND,
            b"y" | b"year" | b"years" => 31_557_600 * SECOND,
            _ => return None,
        };
        sum = sum.checked_add(number.checked_mul(factor)? / 1_000)?;
    }
    Some(sum)
}

/// Splits after the bytes at the start for which `is_part` holds.
fn split_while(text: &[u8], is_part: impl Fn(&u8) -> bool) -> Option<(&[u8], &[u8])> {
    let end = text.iter().take_while(|byte| is_part(*byte)).count();
    text.split_at_checked(end)
}

/// Whether the word can be the name or address of a server.
fn is_server(word: &[u8]) -> bool {
    word.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._:%[]".contains(byte))
}

#[derive(Default)]
struct State {
    /// Lines of `NTP=` since the last empty one.
    servers: Option<Tally>,
    /// The same for `FallbackNTP=`. `None` if there is no line at all.
    fallback: Option<Tally>,
    distance: Option<u64>,
    min_poll: Option<u64>,
    max_poll: Option<u64>,
}

pub(crate) fn audit(files: &[&[u8]], policy: &Policy, report: &mut dyn Report) {
    let mut settings = Settings::new(*policy);
    let mut state = State::default();
    let mut file = None;
    let mut is_time = false;
    // The setting that the next line continues. `Some(None)` if it is not known.
    let mut continued: Option<Option<&'static str>> = None;
    for (place, raw) in reader::lines(files) {
        if file != Some(place.file) {
            file = Some(place.file);
            is_time = false;
            continued = None;
        }
        let line = text::trim_start(raw.strip_suffix(b"\r").unwrap_or(raw));
        if let [b'#' | b';', ..] = line {
            continue;
        }
        let (line, is_continued) = match line.strip_suffix(b"\\") {
            Some(line) => (line, true),
            None => (line, false),
        };
        let line = text::trim(line);
        let name = if let Some(name) = continued.take() {
            if let Some(name) = name {
                state.value(place, name, line, true, report);
            }
            name
        } else if line.is_empty() {
            None
        } else if line.first() == Some(&b'[') {
            is_time = line == b"[Time]";
            if !is_time {
                report.add(wrong_section(place));
            }
            None
        } else if !is_time {
            report.add(wrong_section(place));
            None
        } else {
            let mut parts = line.splitn(2, |byte| *byte == b'=');
            let name = text::trim(parts.next().unwrap_or_default());
            let value = parts.next();
            let words = text::words(value.unwrap_or_default());
            let name = settings.find(place, name, words, report);
            match (name, value) {
                (Some(name), Some(value)) => {
                    let value = text::trim(value);
                    // An empty value that goes on in the next line clears nothing.
                    if !(value.is_empty() && is_continued) {
                        state.value(place, name, value, false, report);
                    }
                }
                (Some(name), None) => report.add(malformed(place, name)),
                (None, _) => {}
            }
            name
        };
        if is_continued {
            continued = Some(name);
        }
    }
    settings.report_newer(report);
    state.judge(&settings, report);
}

fn wrong_section(place: Place) -> Finding {
    Finding::new(Severity::Medium, FindingKind::WrongSection).at(Some(place))
}

fn malformed(place: Place, name: &'static str) -> Finding {
    Finding::new(Severity::Medium, FindingKind::ValueMalformed)
        .at(Some(place))
        .option(name)
}

impl State {
    /// Follows a value, or a further part of one.
    fn value(
        &mut self,
        place: Place,
        name: &'static str,
        value: &[u8],
        is_further: bool,
        report: &mut dyn Report,
    ) {
        if name == "NTP" || name == "FallbackNTP" {
            let list = if name == "NTP" {
                &mut self.servers
            } else {
                &mut self.fallback
            };
            let known = list.get_or_insert(Tally::NONE);
            if value.is_empty() && !is_further {
                *known = Tally::NONE;
            }
            let mut is_unknown = false;
            for word in text::words(value) {
                if is_server(word) {
                    known.add(place, name);
                } else {
                    is_unknown = true;
                }
            }
            if is_unknown {
                let finding = Finding::new(Severity::Medium, FindingKind::WordUnknown);
                report.add(finding.at(Some(place)).option(name));
            }
            return;
        }
        // Spans over two lines are not put together.
        let span = time_span(value).filter(|_| !is_further);
        let smallest = match name {
            "ConnectionRetrySec" => SECOND,
            "PollIntervalMinSec" => MIN_POLL,
            _ => 1,
        };
        let Some(span) = span.filter(|span| *span >= smallest) else {
            report.add(malformed(place, name));
            return;
        };
        match name {
            "RootDistanceMaxSec" => self.distance = Some(span),
            "PollIntervalMinSec" => self.min_poll = Some(span),
            "PollIntervalMaxSec" => self.max_poll = Some(span),
            _ => {}
        }
    }

    fn judge(&self, settings: &Settings, report: &mut dyn Report) {
        let is_set = |list: Option<Tally>| list.is_some_and(|list| !list.is_empty());
        let mut servers = Tally::NONE;
        if is_set(self.servers) {
            servers = self.servers.unwrap_or(Tally::NONE);
        } else if is_set(self.fallback) {
            servers = self.fallback.unwrap_or(Tally::NONE);
        } else if self.fallback.is_some() {
            // Servers from the network remain possible.
            report.add(
                Finding::new(Severity::Low, FindingKind::NoSource)
                    .at(settings.place("FallbackNTP"))
                    .option("FallbackNTP"),
            );
        } else {
            let finding = Finding::new(Severity::Info, FindingKind::VendorServers);
            report.add(finding.option("FallbackNTP"));
        }
        for (severity, kind) in [
            // It asks one server after the other and compares none.
            (Severity::Low, FindingKind::FewSources),
            (Severity::Medium, FindingKind::NoAuthentication),
        ] {
            if servers.is_empty() {
                report.add(Finding::new(severity, kind));
            } else {
                servers.report(severity, kind, report);
            }
        }
        report.add(Finding::new(Severity::Info, FindingKind::NetworkServers));
        report.add(Finding::new(Severity::Medium, FindingKind::StepAnytime));

        if self.distance.is_some_and(|limit| limit > MAX_DISTANCE) {
            let kind = FindingKind::RootDistance;
            settings.report("RootDistanceMaxSec", Severity::Low, kind, report);
        }
        let shortest = self.min_poll.unwrap_or(DEFAULT_MIN_POLL);
        let longest = self.max_poll.unwrap_or(DEFAULT_MAX_POLL);
        if longest <= shortest {
            let place = settings.place("PollIntervalMaxSec");
            let place = place.or(settings.place("PollIntervalMinSec"));
            report.add(
                Finding::new(Severity::Medium, FindingKind::ValueMalformed)
                    .at(place)
                    .option("PollIntervalMaxSec"),
            );
        }
        if !settings.policy().has_all_files() {
            report.add(Finding::new(Severity::Info, FindingKind::DropIns));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_spans() {
        for (text, milliseconds) in [
            ("5", Some(5_000)),
            ("0.5", Some(500)),
            ("2min 200ms", Some(120_200)),
            ("1h30m", Some(5_400_000)),
            ("1 y", Some(31_557_600_000)),
            ("1M", Some(2_630_016_000)),
            ("999us", Some(0)),
            ("2000us", Some(2)),
            ("1s 3000\u{3bc}s", Some(1_003)),
            ("4000 \u{b5}s", Some(4)),
            ("5\u{e9}", None),
            ("infinity", Some(u64::MAX)),
            ("", None),
            ("-5", None),
            ("5 parsecs", None),
            ("s", None),
            ("9999999999999y", None),
        ] {
            assert_eq!(time_span(text.as_bytes()), milliseconds, "{text}");
        }
    }

    #[test]
    fn server_names() {
        for good in ["a.example", "192.0.2.1", "2001:db8::1", "fe80::1%eth0"] {
            assert!(is_server(good.as_bytes()), "{good}");
        }
        for bad in ["#", "a,b", "\"a\"", "a;"] {
            assert!(!is_server(bad.as_bytes()), "{bad}");
        }
    }
}
