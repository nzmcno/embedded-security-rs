//! `/etc/config/wireless`.

use crate::document::{Document, Entry, Flag, Value, Words};
use crate::finding::{Finding, FindingKind, Marked, Report, Severity, Silent};
use crate::text::Text;

/// Shorter keys are reported. This crate's own limits.
const SHORT_KEY: usize = 12;
const SHORT_NUMERIC_KEY: usize = 16;

/// Widespread words and patterns of at least eight characters, in lower case.
const COMMON_KEYS: &[&str] = &[
    "12341234",
    "12345678",
    "123456789",
    "1234567890",
    "87654321",
    "abcd1234",
    "abcdefgh",
    "admin123",
    "adminadmin",
    "administrator",
    "changeme",
    "changeme123",
    "iloveyou",
    "internet",
    "mypassword",
    "openwrt123",
    "password",
    "password1",
    "password123",
    "passw0rd",
    "qwerty123",
    "qwertyui",
    "qwertyuiop",
    "test1234",
    "testtest",
    "yourpassword",
    "your_password",
];

/// What the option `encryption` allows.
#[derive(Clone, Copy, Default)]
struct Encryption {
    open: bool,
    wep: bool,
    /// Encryption without a password.
    owe: bool,
    wpa1: bool,
    wpa2: bool,
    wpa3: bool,
    /// The password in `key` is used, not a login at a server.
    key: bool,
    tkip: bool,
    /// The main word is not known.
    unknown: bool,
    /// Another word is not known.
    unknown_part: bool,
}

impl Encryption {
    fn read(value: Value<'_>) -> Self {
        let mut encryption = Self::default();
        let text = match value {
            Value::Missing | Value::Empty => {
                encryption.open = true;
                return encryption;
            }
            Value::List => {
                encryption.unknown = true;
                return encryption;
            }
            Value::Text(text) => text,
        };
        let mut parts = text.split(|byte| byte == b'+');
        encryption.unknown = !parts.next().is_some_and(|part| encryption.add_mode(part));
        for part in parts {
            let is_cipher = ["ccmp", "aes", "ccmp256", "gcmp", "gcmp256"]
                .iter()
                .any(|cipher| part.is(cipher));
            let is_wep_mode = encryption.wep && (part.is("open") || part.is("shared"));
            if part.is("tkip") {
                encryption.tkip = true;
            } else if !is_cipher && !is_wep_mode && !encryption.add_mode(part) {
                encryption.unknown_part = true;
            }
        }
        // `psk2+` and `+psk2`: it is not known how the router reads them.
        let separators = text.bytes().filter(|byte| *byte == b'+').count();
        let count = text.split(|byte| byte == b'+').count();
        encryption.unknown_part |= count != separators.saturating_add(1);
        encryption
    }

    /// `false` if the mode is not known.
    fn add_mode(&mut self, part: Text<'_>) -> bool {
        // Name, WPA1, WPA2, WPA3, password.
        const MODES: &[(&str, bool, bool, bool, bool)] = &[
            ("psk", true, false, false, true),
            ("psk2", false, true, false, true),
            ("psk-mixed", true, true, false, true),
            ("sae", false, false, true, true),
            ("sae-mixed", false, true, true, true),
            ("sae-compat", false, true, true, true),
            ("wpa", true, false, false, false),
            ("wpa2", false, true, false, false),
            ("wpa-mixed", true, true, false, false),
            ("wpa3", false, false, true, false),
            ("wpa3-mixed", false, true, true, false),
            ("wpa3-192", false, false, true, false),
        ];
        if part.is("none") {
            self.open = true;
        } else if part.is("owe") {
            self.owe = true;
        } else if part.is("wep") || part.is("wep-open") || part.is("wep-shared") {
            self.wep = true;
        } else if let Some(mode) = MODES.iter().find(|mode| part.is(mode.0)) {
            self.wpa1 |= mode.1;
            self.wpa2 |= mode.2;
            self.wpa3 |= mode.3;
            self.key |= mode.4;
        } else {
            return false;
        }
        true
    }

    /// Whether every client has to use frame protection.
    const fn requires_frame_protection(self) -> bool {
        (self.wpa3 || self.owe) && !self.wpa1 && !self.wpa2
    }
}

pub(crate) fn audit<const N: usize>(document: &Document<'_, N>, report: &mut dyn Report) {
    // Once here, not again for every network of the radio.
    for radio in document.entries("wifi-device") {
        radio.flag("disabled", Words::Strict, report);
    }
    for network in document.entries("wifi-iface") {
        let is_off = network.flag("disabled", Words::Strict, report) == Flag::On;
        let mut report = Marked {
            report: &mut *report,
            inactive: is_off || radio_is_off(document, &network),
        };
        judge(&network, &mut report);
    }
    for station in document.entries("wifi-station") {
        rate_key(&station, true, report);
    }
}

/// Whether all radios of a network are known and switched off.
fn radio_is_off<const N: usize>(document: &Document<'_, N>, network: &Entry<'_, '_, N>) -> bool {
    let mut named = 0usize;
    network.words("device", &mut |_| named = named.saturating_add(1));
    // Each name fits at most one entry, since sections of one name are one.
    let mut off = 0usize;
    for radio in document.entries("wifi-device") {
        if radio.flag("disabled", Words::Strict, &mut Silent) != Flag::On {
            continue;
        }
        if let Some(radio) = radio.name() {
            network.words("device", &mut |name| {
                off = off.saturating_add(usize::from(radio.same(name)));
            });
        }
    }
    named > 0 && named == off
}

fn judge<const N: usize>(network: &Entry<'_, '_, N>, report: &mut dyn Report) {
    let (mode, mode_line) = network.single("mode");
    let is_mode = |names: &[&str]| {
        mode.text()
            .is_some_and(|mode| names.iter().any(|name| mode.is(name)))
    };
    let is_client = is_mode(&["sta", "sta-wds"]);
    let is_access_point = !is_client && !is_mode(&["adhoc", "mesh", "monitor"]);
    if is_mode(&["monitor"]) {
        // Only listens: there is no network to join.
        report.add(
            Finding::new(Severity::Info, FindingKind::ValueUnclear)
                .at(mode_line)
                .option("mode"),
        );
        return;
    }
    if is_access_point && !mode.is_absent() && !is_mode(&["ap", "ap-wds"]) {
        // Judged as an access point, the strictest case.
        report.add(
            Finding::new(Severity::Low, FindingKind::ValueUnclear)
                .at(mode_line)
                .option("mode"),
        );
    }

    let (value, line) = network.single("encryption");
    let encryption = Encryption::read(value);
    let mut add = |severity, kind| {
        report.add(Finding::new(severity, kind).at(line).option("encryption"));
    };
    // A client only joins; the network belongs to somebody else.
    let unprotected = if is_client {
        Severity::Medium
    } else {
        Severity::High
    };
    if encryption.unknown {
        add(Severity::High, FindingKind::WifiEncryptionUnclear);
    } else if encryption.unknown_part {
        add(Severity::Medium, FindingKind::WifiEncryptionUnclear);
    }
    if encryption.open {
        add(unprotected, FindingKind::WifiOpen);
    }
    if encryption.wep {
        add(unprotected, FindingKind::WifiWep);
    }
    if encryption.owe {
        add(Severity::Info, FindingKind::WifiNoPassword);
    }
    if encryption.wpa1 {
        add(Severity::Medium, FindingKind::WifiWpa1);
    }
    if encryption.tkip {
        add(Severity::Medium, FindingKind::WifiTkip);
    }
    if encryption.wpa3 && encryption.wpa2 {
        add(Severity::Info, FindingKind::WifiTransition);
    }

    judge_frame_protection(network, encryption, report);
    if encryption.key {
        // SAE alone does not allow guessing without the access point.
        rate_key(network, encryption.wpa1 || encryption.wpa2, report);
    }
    if is_access_point {
        judge_wps(network, report);
        let isolated = network.flag("isolate", Words::Strict, report) == Flag::On;
        if !isolated && (encryption.open || encryption.owe || is_for_guests(network)) {
            report.add(
                Finding::new(Severity::Low, FindingKind::WifiNoIsolation)
                    .at(network.line_of("isolate"))
                    .option("isolate"),
            );
        }
    }
}

/// Management frame protection, IEEE 802.11w.
fn judge_frame_protection<const N: usize>(
    network: &Entry<'_, '_, N>,
    encryption: Encryption,
    report: &mut dyn Report,
) {
    let (value, line) = network.single("ieee80211w");
    let level = match value {
        Value::Missing | Value::Empty => None,
        Value::Text(text) if text.is("0") => Some(0u8),
        Value::Text(text) if text.is("1") => Some(1),
        Value::Text(text) if text.is("2") => Some(2),
        Value::Text(_) | Value::List => {
            report.add(
                Finding::new(Severity::Low, FindingKind::ValueUnclear)
                    .at(line)
                    .option("ieee80211w"),
            );
            return;
        }
    };
    let result = if encryption.requires_frame_protection() {
        match level {
            Some(0) => Some((Severity::Medium, FindingKind::WifiFrameProtectionLow)),
            Some(1) => Some((Severity::Low, FindingKind::WifiFrameProtectionLow)),
            _ => None,
        }
    } else if encryption.wpa3 {
        // With WPA2 allowed: optional by default, required from WPA3 clients.
        (level == Some(0)).then_some((Severity::Medium, FindingKind::WifiFrameProtectionLow))
    } else if encryption.wpa1 || encryption.wpa2 {
        matches!(level, None | Some(0))
            .then_some((Severity::Low, FindingKind::WifiFrameProtectionOff))
    } else {
        None
    };
    if let Some((severity, kind)) = result {
        report.add(Finding::new(severity, kind).at(line).option("ieee80211w"));
    }
}

fn judge_wps<const N: usize>(network: &Entry<'_, '_, N>, report: &mut dyn Report) {
    for (option, severity, kind) in [
        ("wps_pushbutton", Severity::Low, FindingKind::WpsPushbutton),
        ("wps_label", Severity::Medium, FindingKind::WpsPin),
    ] {
        // An unclear value counts as on.
        let flag = network.flag(option, Words::Strict, report);
        if matches!(flag, Flag::On | Flag::Unclear) {
            report.add(
                Finding::new(severity, kind)
                    .at(network.line_of(option))
                    .option(option),
            );
        }
    }
    for (option, severity, kind) in [
        ("wps_pin", Severity::Medium, FindingKind::WpsPin),
        ("wps_config", Severity::Low, FindingKind::ValueUnclear),
    ] {
        let (value, line) = network.single(option);
        if !value.is_absent() {
            report.add(Finding::new(severity, kind).at(line).option(option));
        }
    }
}

fn is_for_guests<const N: usize>(network: &Entry<'_, '_, N>) -> bool {
    let mut found = network.name().is_some_and(|name| name.mentions("guest"))
        || network
            .value("ssid")
            .text()
            .is_some_and(|name| name.mentions("guest"));
    network.words("network", &mut |name| found |= name.mentions("guest"));
    found
}

/// Rates the password. `guessable` means that a recorded connection is enough to
/// test guesses.
fn rate_key<const N: usize>(entry: &Entry<'_, '_, N>, guessable: bool, report: &mut dyn Report) {
    let (value, line) = entry.single("key");
    let result = match value {
        Value::Missing | Value::Empty => Some((Severity::Low, FindingKind::WifiKeyMissing)),
        Value::List => Some((Severity::Medium, FindingKind::ValueUnclear)),
        Value::Text(key) => {
            let first = key.bytes().next();
            let is_repeated = key.bytes().all(|byte| Some(byte) == first);
            let is_common = COMMON_KEYS.iter().any(|common| key.is_ignoring_case(common));
            let is_ssid = entry
                .value("ssid")
                .text()
                .is_some_and(|ssid| ssid.same_ignoring_case(key));
            let is_hexadecimal =
                key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit());
            let is_numeric = key.bytes().all(|byte| byte.is_ascii_digit());
            if is_repeated || is_common || is_ssid {
                Some((Severity::High, FindingKind::WifiKeyExample))
            } else if guessable && !is_hexadecimal && !(8..=63).contains(&key.len()) {
                Some((Severity::Medium, FindingKind::WifiKeyInvalid))
            } else if key.len() < SHORT_KEY || (is_numeric && key.len() < SHORT_NUMERIC_KEY) {
                let severity = if guessable {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                Some((severity, FindingKind::WifiKeyShort))
            } else {
                None
            }
        }
    };
    if let Some((severity, kind)) = result {
        report.add(Finding::new(severity, kind).at(line).option("key"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_keys_are_lower_case_and_valid() {
        for key in COMMON_KEYS {
            assert!((8..=63).contains(&key.len()), "{key}");
            assert!(!key.bytes().any(|byte| byte.is_ascii_uppercase()), "{key}");
        }
    }

    #[test]
    fn encryption_words() {
        let read = |raw: &'static str| {
            let e = Encryption::read(Value::Text(Text::scan(raw.as_bytes()).text));
            (e.unknown || e.unknown_part, e.wpa1, e.wpa2, e.wpa3, e.tkip)
        };
        assert_eq!(read("psk2+ccmp"), (false, false, true, false, false));
        assert_eq!(read("psk+psk2"), (false, true, true, false, false));
        assert_eq!(read("psk-mixed+tkip+ccmp"), (false, true, true, false, true));
        assert_eq!(read("sae-mixed"), (false, false, true, true, false));
        assert_eq!(read("wep+shared"), (false, false, false, false, false));
        assert_eq!(read("psk2+open"), (true, false, true, false, false));
        assert_eq!(read("psk2+"), (true, false, true, false, false));
        assert_eq!(read("+psk2"), (true, false, true, false, false));
        assert_eq!(read("PSK2"), (true, false, false, false, false));
        assert_eq!(read("+"), (true, false, false, false, false));
        assert!(Encryption::read(Value::List).unknown);
        assert!(Encryption::read(Value::Missing).open);
    }
}
