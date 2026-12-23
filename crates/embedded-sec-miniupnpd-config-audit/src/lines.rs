//! Judges each line on its own and collects the rules.

use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::names::Name;
use crate::rules::{self, Parsed, Reading, RuleSet};
use crate::setup::{Setup, Version};
use crate::text::{misleading_lines, number, trim_end, trim_start, Piece, Pieces};

/// What a line is.
pub(crate) enum Line<'a> {
    /// Blank or a comment.
    Nothing,
    /// Begins with `allow` or `deny`.
    Rule,
    /// A name, `=` and a value. The name may be unknown.
    Setting { name: &'a [u8], value: &'a [u8] },
    /// `set_learn_dscp`, a line that few builds know. It is not judged.
    Dscp,
    /// None of these.
    Unclear,
}

impl<'a> Line<'a> {
    pub(crate) fn of(text: &'a [u8]) -> Self {
        if text.is_empty() || text.starts_with(b"#") {
            return Self::Nothing;
        }
        if text.len() > 6 && (text.starts_with(b"allow") || text.starts_with(b"deny")) {
            return Self::Rule;
        }
        if text.len() > 15 && text.starts_with(b"set_learn_dscp") {
            return Self::Dscp;
        }
        let mut parts = text.splitn(2, |byte| *byte == b'=');
        match (parts.next(), parts.next()) {
            (Some(name), Some(value)) => Self::Setting {
                name: trim_end(name),
                value: trim_start(value),
            },
            _ => Self::Unclear,
        }
    }
}

/// Reports what is wrong with single lines. Rules that can be read go to `rules`.
pub(crate) fn check(text: &[u8], setup: &Setup<'_>, rules: &mut RuleSet, report: &mut dyn Report) {
    let mut characters = Tally::NONE;
    for line in misleading_lines(text) {
        characters.add(line);
    }
    characters.report(Severity::Medium, FindingKind::MisleadingCharacter, report);

    let mut long = Tally::NONE;
    let mut last_long = None;
    let mut build = Tally::NONE;
    for piece in Pieces::new(text) {
        if piece.is_rest && last_long != Some(piece.line) {
            last_long = Some(piece.line);
            long.add(piece.line);
        }
        let line = Some(piece.line);
        let medium = |kind| Finding::new(Severity::Medium, kind).at(line);
        match Line::of(piece.text) {
            Line::Nothing => {}
            Line::Rule => check_rule(piece, setup.version(), rules, report),
            Line::Dscp => build.add(piece.line),
            Line::Unclear => report.add(medium(FindingKind::LineInvalid)),
            Line::Setting { name, value } => match Name::find(name) {
                None => report.add(medium(FindingKind::OptionUnknown)),
                Some(name) if !name.exists_in(setup.version()) => {
                    report.add(medium(FindingKind::OptionNew).setting(name.text()));
                }
                Some(name) => {
                    let needs = name.needs();
                    match (needs.firewall(), setup.firewall()) {
                        (Some(needed), Some(stated)) if needed != stated => {
                            report.add(medium(FindingKind::OptionFirewall).setting(name.text()));
                            continue;
                        }
                        (Some(_), None) => build.add(piece.line),
                        _ if needs.is_option() => build.add(piece.line),
                        _ => {}
                    }
                    if !is_known_value(name, value) {
                        let severity = match name {
                            // The service does not start.
                            Name::ForceIgdDescV1 | Name::LogLevel => Severity::Medium,
                            _ => Severity::Low,
                        };
                        let finding = Finding::new(severity, FindingKind::ValueInvalid);
                        report.add(finding.at(line).setting(name.text()));
                    }
                }
            },
        }
    }
    long.report(Severity::Medium, FindingKind::LineLong, report);
    build.report(Severity::Info, FindingKind::OptionBuild, report);
}

fn check_rule(
    piece: Piece<'_>,
    version: Option<Version>,
    rules: &mut RuleSet,
    report: &mut dyn Report,
) {
    let line = Some(piece.line);
    let read = |reading| rules::parse(piece.text, piece.line, reading);
    let Some(parsed) = read(Reading::of(version)) else {
        report.add(Finding::new(Severity::Medium, FindingKind::RuleUnreadable).at(line));
        // An old version may accept it. The worst case is that it opens something.
        if version.is_none() {
            let old = [Reading::Short, Reading::Old].into_iter().find_map(read);
            if let Some(old) = old.filter(|old| old.rule.is_allow) {
                rules.push(old.rule);
            }
        }
        return;
    };
    let Parsed {
        rule,
        has_filter,
        lacks_mask,
        has_odd_mask,
        has_host_bits,
        has_leading_zero,
    } = parsed;
    // A rule that denies less than it seems to is worse than one that allows less.
    let less = if rule.is_allow {
        Severity::Low
    } else {
        Severity::Medium
    };
    for (applies, severity, kind) in [
        (lacks_mask, less, FindingKind::RuleMaskMissing),
        (has_odd_mask, Severity::Medium, FindingKind::RuleMaskOdd),
        (has_host_bits, Severity::Low, FindingKind::RuleHostBits),
        (has_leading_zero, Severity::Low, FindingKind::RuleOctal),
        (has_filter, Severity::Low, FindingKind::RuleText),
    ] {
        if applies {
            report.add(Finding::new(severity, kind).at(line));
        }
    }
    rules.push(rule);
}

/// Whether the program does what the value says. Values that are judged elsewhere,
/// and names and texts of any kind, count as known.
fn is_known_value(name: Name, value: &[u8]) -> bool {
    let is_yes_or_no = value == b"yes" || value == b"no";
    match name {
        Name::EnableUpnp
        | Name::SecureMode
        | Name::PcpAllowThirdparty
        | Name::ExtAllowPrivateIpv4
        | Name::Ipv6Disable
        | Name::SystemUptime
        | Name::PacketLog
        | Name::Quickrules
        | Name::ForceIgdDescV1 => is_yes_or_no,
        Name::EnableNatpmp | Name::EnablePcpPmp => is_yes_or_no || number(value).is_whole,
        Name::ExtPerformStun => is_yes_or_no || value == b"allow-filtered",
        Name::Port | Name::HttpPort | Name::HttpsPort | Name::ExtStunPort => {
            is_number_up_to(value, 65535)
        }
        Name::NotifyInterval
        | Name::MinLifetime
        | Name::MaxLifetime
        | Name::CleanRulesetInterval
        | Name::CleanRulesetThreshold => is_number_up_to(value, i64::from(i32::MAX)),
        Name::LogLevel => LOG_LEVELS
            .iter()
            .any(|level| level.as_bytes().eq_ignore_ascii_case(value)),
        _ => true,
    }
}

const LOG_LEVELS: [&str; 7] = ["err", "error", "warn", "warning", "notice", "info", "debug"];

fn is_number_up_to(value: &[u8], highest: i64) -> bool {
    let number = number(value);
    number.is_whole && (0..=highest).contains(&number.value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_of_lines() {
        assert!(matches!(Line::of(b""), Line::Nothing));
        assert!(matches!(Line::of(b"#allow 1"), Line::Nothing));
        assert!(matches!(Line::of(b"allowed=1"), Line::Rule));
        assert!(matches!(Line::of(b"deny 1"), Line::Unclear));
        assert!(matches!(Line::of(b"Deny 1 10.0.0.1 1"), Line::Unclear));
        assert!(matches!(Line::of(b"set_learn_dscp \"x\" 1"), Line::Dscp));
        let line = Line::of(b"a b \t=  c = d");
        assert!(matches!(line, Line::Setting { name: b"a b", value: b"c = d" }));
        assert!(matches!(Line::of(b"="), Line::Setting { name: b"", value: b"" }));
    }

    #[test]
    fn values() {
        for (name, value) in [
            (Name::SecureMode, "no"),
            (Name::EnableNatpmp, "1"),
            (Name::ExtPerformStun, "allow-filtered"),
            (Name::HttpPort, "0"),
            (Name::LogLevel, "Info"),
            (Name::Anchor, ""),
        ] {
            assert!(is_known_value(name, value.as_bytes()), "{value}");
        }
        for (name, value) in [
            (Name::SecureMode, "Yes"),
            (Name::SecureMode, "yes # on"),
            (Name::EnableUpnp, "1"),
            (Name::EnableNatpmp, "on"),
            (Name::HttpPort, "65536"),
            (Name::MinLifetime, "-1"),
            (Name::MaxLifetime, ""),
            (Name::LogLevel, "all"),
        ] {
            assert!(!is_known_value(name, value.as_bytes()), "{value}");
        }
    }
}
