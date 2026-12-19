use core::fmt;

/// Common severity scale used by [`crate::NormalizedRecord`].
///
/// The first eight levels are the RFC 5424 §6.2.1 (Table 2) severities;
/// `Trace` is added for ESP-IDF `V` (verbose) and logfmt `trace`. The derived
/// ordering sorts **more severe first** (`Emergency < Alert < ... < Trace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// 0: system is unusable.
    Emergency,
    /// 1: action must be taken immediately.
    Alert,
    /// 2: critical conditions.
    Critical,
    /// 3: error conditions.
    Error,
    /// 4: warning conditions.
    Warning,
    /// 5: normal but significant condition.
    Notice,
    /// 6: informational messages.
    Info,
    /// 7: debug-level messages.
    Debug,
    /// More verbose than debug (no syslog equivalent; maps to code 7).
    Trace,
}

impl Severity {
    /// Maps an RFC 5424 severity code (`0..=7`).
    #[must_use]
    pub const fn from_syslog(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Emergency,
            1 => Self::Alert,
            2 => Self::Critical,
            3 => Self::Error,
            4 => Self::Warning,
            5 => Self::Notice,
            6 => Self::Info,
            7 => Self::Debug,
            _ => return None,
        })
    }

    /// RFC 5424 severity code; `Trace` maps to 7 (debug).
    #[must_use]
    pub const fn syslog_code(self) -> u8 {
        match self {
            Self::Emergency => 0,
            Self::Alert => 1,
            Self::Critical => 2,
            Self::Error => 3,
            Self::Warning => 4,
            Self::Notice => 5,
            Self::Info => 6,
            Self::Debug | Self::Trace => 7,
        }
    }

    /// Maps an ESP-IDF level letter (`E`, `W`, `I`, `D`, `V`) as documented in
    /// Espressif's logging library reference ("Level Name").
    #[must_use]
    pub const fn from_esp_idf_letter(letter: u8) -> Option<Self> {
        Some(match letter {
            b'E' => Self::Error,
            b'W' => Self::Warning,
            b'I' => Self::Info,
            b'D' => Self::Debug,
            b'V' => Self::Trace,
            _ => return None,
        })
    }

    /// Maps a textual level name, ASCII case-insensitively.
    ///
    /// Accepted names: `emerg`, `emergency`, `panic`, `alert`, `crit`,
    /// `critical`, `fatal`, `err`, `error`, `warn`, `warning`, `notice`,
    /// `info`, `informational`, `debug`, `trace`, `verbose`. Unknown names
    /// return `None`.
    #[must_use]
    pub fn from_name(name: &[u8]) -> Option<Self> {
        const TABLE: &[(&[u8], Severity)] = &[
            (b"emerg", Severity::Emergency),
            (b"emergency", Severity::Emergency),
            (b"panic", Severity::Emergency),
            (b"alert", Severity::Alert),
            (b"crit", Severity::Critical),
            (b"critical", Severity::Critical),
            (b"fatal", Severity::Critical),
            (b"err", Severity::Error),
            (b"error", Severity::Error),
            (b"warn", Severity::Warning),
            (b"warning", Severity::Warning),
            (b"notice", Severity::Notice),
            (b"info", Severity::Info),
            (b"informational", Severity::Info),
            (b"debug", Severity::Debug),
            (b"trace", Severity::Trace),
            (b"verbose", Severity::Trace),
        ];
        TABLE
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|&(_, severity)| severity)
    }

    /// Stable lowercase name used in exports (syslog keyword style).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emergency => "emerg",
            Self::Alert => "alert",
            Self::Critical => "crit",
            Self::Error => "err",
            Self::Warning => "warning",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 5424 facility code (`0..=23`, §6.2.1 Table 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Facility(u8);

impl Facility {
    /// Creates a facility from its numeric code; `None` above 23.
    #[must_use]
    pub const fn new(code: u8) -> Option<Self> {
        if code <= 23 {
            Some(Self(code))
        } else {
            None
        }
    }

    /// Numeric facility code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self.0
    }

    /// Conventional short keyword for the facility (e.g. `auth`, `local4`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {
            0 => "kern",
            1 => "user",
            2 => "mail",
            3 => "daemon",
            4 => "auth",
            5 => "syslog",
            6 => "lpr",
            7 => "news",
            8 => "uucp",
            9 => "cron",
            10 => "authpriv",
            11 => "ftp",
            12 => "ntp",
            13 => "audit",
            14 => "alert",
            15 => "clock",
            16 => "local0",
            17 => "local1",
            18 => "local2",
            19 => "local3",
            20 => "local4",
            21 => "local5",
            22 => "local6",
            _ => "local7",
        }
    }
}

impl fmt::Display for Facility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Splits a validated PRIVAL (`0..=191`) into facility and severity
/// (RFC 5424 §6.2.1: PRIVAL = facility * 8 + severity).
pub(crate) fn split_pri(prival: u8) -> Option<(Facility, Severity)> {
    let facility = Facility::new(prival / 8)?;
    let severity = Severity::from_syslog(prival % 8)?;
    Some((facility, severity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_codes_round_trip() {
        for code in 0u8..=7 {
            let s = Severity::from_syslog(code);
            assert_eq!(s.map(Severity::syslog_code), Some(code));
        }
        assert_eq!(Severity::from_syslog(8), None);
        assert_eq!(Severity::from_syslog(u8::MAX), None);
        assert_eq!(Severity::Trace.syslog_code(), 7);
    }

    #[test]
    fn esp_letters() {
        assert_eq!(Severity::from_esp_idf_letter(b'E'), Some(Severity::Error));
        assert_eq!(Severity::from_esp_idf_letter(b'V'), Some(Severity::Trace));
        assert_eq!(Severity::from_esp_idf_letter(b'e'), None);
        assert_eq!(Severity::from_esp_idf_letter(b'X'), None);
    }

    #[test]
    fn names_case_insensitive() {
        assert_eq!(Severity::from_name(b"WARN"), Some(Severity::Warning));
        assert_eq!(Severity::from_name(b"Error"), Some(Severity::Error));
        assert_eq!(Severity::from_name(b""), None);
        assert_eq!(Severity::from_name(b"warnx"), None);
    }

    #[test]
    fn ordering_most_severe_first() {
        assert!(Severity::Emergency < Severity::Error);
        assert!(Severity::Debug < Severity::Trace);
    }

    #[test]
    fn pri_split_rfc5424_examples() {
        // RFC 5424 §6.5 example 1: <34> = 4 * 8 + 2 -> auth, critical.
        assert_eq!(split_pri(34), Some((Facility(4), Severity::Critical)));
        // Example 2: <165> = 20 * 8 + 5 -> local4, notice.
        assert_eq!(split_pri(165), Some((Facility(20), Severity::Notice)));
        assert_eq!(split_pri(191), Some((Facility(23), Severity::Debug)));
        assert_eq!(split_pri(192), None);
        assert_eq!(Facility::new(24), None);
        assert_eq!(Facility(23).name(), "local7");
    }
}
