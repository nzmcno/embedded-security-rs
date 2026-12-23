//! Audit of `hostapd.conf`.

use crate::field::Field;
use crate::finding::{Finding, FindingKind};
use crate::names;
use crate::secret;
use crate::text::{self, Out};
use crate::value::{
    leading_number, parse_akms, parse_ciphers, Akms, CipherUse, Dialect, Value,
};

/// hostapd reads a line in pieces of this many bytes and takes each for a line.
const PIECE: usize = 4095;

/// Values of `driver` that do not stand for Wi-Fi.
const OTHER_DRIVERS: [&[u8]; 5] = [
    b"wired",
    b"none",
    b"macsec_linux",
    b"macsec_qca",
    b"roboswitch",
];

/// Operating classes of the 6 GHz band.
const CLASSES_6_GHZ: core::ops::RangeInclusive<i32> = 131..=137;

pub(crate) fn audit(input: &[u8], out: &mut Out<'_>) {
    let Some(input) = text::decode(input, out) else {
        return;
    };
    let mut audit = Audit {
        wifi: !last_value(input, b"driver").is_some_and(|name| OTHER_DRIVERS.contains(&name)),
        six_ghz: last_value(input, b"op_class")
            .is_some_and(|class| CLASSES_6_GHZ.contains(&leading_number(class).0)),
        op_class_seen: false,
        carriage_return_seen: false,
        number: 1,
        bss: Bss::new(0),
        out,
    };
    for line in text::lines(input) {
        audit.line(&line);
    }
    audit.judge();
    if !audit.wifi {
        audit.report(FindingKind::NotWifi, 0, 0);
    }
}

/// The value that counts for a setting of the whole file.
fn last_value<'a>(input: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    text::lines(input)
        .flat_map(|line| line.content.chunks(PIECE))
        .filter_map(|piece| text::split_setting(text::until_nul(piece)))
        .filter(|(name, _)| *name == key)
        .map(|(_, value)| value)
        .last()
}

/// Where the key for WPA with a passphrase comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Psk {
    Missing,
    Passphrase,
    /// 64 hexadecimal digits, which SAE cannot use.
    Computed,
    Unreadable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApPin {
    Example,
    Other,
}

/// What is known about one network.
struct Bss {
    /// The line of `bss=`, or 0 for the first network.
    line: u32,
    /// Settings seen so far, one bit for each [`Field`].
    seen: u64,
    wpa: Value<i32>,
    akms: Value<Akms>,
    // For ciphers: whether TKIP is allowed.
    wpa_pairwise: Value<bool>,
    rsn_pairwise: Value<bool>,
    group: Value<bool>,
    dot1x: Value<i32>,
    mfp: Value<i32>,
    ocv: bool,
    psk: Psk,
    /// A file or RADIUS gives keys.
    psk_elsewhere: bool,
    sae_password: bool,
    sae_ignores_passphrase: bool,
    security_profiles: bool,
    wep: [Option<u32>; 4],
    wps: Option<u32>,
    wps_label: Option<u32>,
    ap_pin: Option<(ApPin, u32)>,
    ap_setup_locked: bool,
    isolated: bool,
    isolate_line: u32,
}

impl Bss {
    const fn new(line: u32) -> Self {
        Self {
            line,
            seen: 0,
            wpa: Value::Unset,
            akms: Value::Unset,
            wpa_pairwise: Value::Unset,
            rsn_pairwise: Value::Unset,
            group: Value::Unset,
            dot1x: Value::Unset,
            mfp: Value::Unset,
            ocv: false,
            psk: Psk::Missing,
            psk_elsewhere: false,
            sae_password: false,
            sae_ignores_passphrase: false,
            security_profiles: false,
            wep: [None; 4],
            wps: None,
            wps_label: None,
            ap_pin: None,
            ap_setup_locked: false,
            isolated: false,
            isolate_line: line,
        }
    }

    /// Whether there are settings that suggest a protected network.
    fn looks_protected(&self) -> bool {
        !self.akms.is_unset()
            || !self.wpa_pairwise.is_unset()
            || !self.rsn_pairwise.is_unset()
            || !self.group.is_unset()
            || !matches!(self.mfp, Value::Unset | Value::Set(0, _))
            || self.psk != Psk::Missing
            || self.psk_elsewhere
            || self.sae_password
            || self.security_profiles
    }
}

struct Audit<'o> {
    wifi: bool,
    six_ghz: bool,
    op_class_seen: bool,
    carriage_return_seen: bool,
    number: u32,
    bss: Bss,
    out: &'o mut Out<'o>,
}

impl Audit<'_> {
    fn report(&mut self, kind: FindingKind, line: u32, network: u32) {
        (self.out)(Finding::new(kind, line, network));
    }

    /// Reports something about the current network.
    fn note(&mut self, kind: FindingKind, line: u32) {
        self.report(kind, line, self.number);
    }

    fn line(&mut self, line: &text::Line<'_>) {
        if text::has_control(line.content) {
            self.note(FindingKind::ControlCharacter, line.number);
        }
        if line.content.len() > PIECE {
            self.note(FindingKind::LineTooLong, line.number);
        }
        if line.carriage_return
            && !line.content.starts_with(b"#")
            && !core::mem::replace(&mut self.carriage_return_seen, true)
        {
            self.report(FindingKind::CarriageReturn, line.number, 0);
        }
        for piece in line.content.chunks(PIECE) {
            self.piece(text::until_nul(piece), line.number);
        }
    }

    fn piece(&mut self, piece: &[u8], line: u32) {
        if piece.is_empty() || piece.starts_with(b"#") {
            return;
        }
        let Some((key, value)) = text::split_setting(piece) else {
            self.note(FindingKind::LineMalformed, line);
            return;
        };
        let name = key.trim_ascii();
        if name.is_empty() || name.starts_with(b"#") {
            self.note(FindingKind::LineMalformed, line);
        } else if name.len() != key.len() {
            self.note(FindingKind::KeySpaces, line);
        } else if key == b"bss" {
            self.next_bss(value, line);
        } else if let Some(field) = Field::hostapd(key) {
            self.setting(field, value, line);
        } else if key == b"ssid" {
            if value.starts_with(b"\"") {
                self.note(FindingKind::SsidQuotes, line);
            }
        } else if names::contains(names::HOSTAPD_NOT_JUDGED, key) {
            if key == b"security_profiles" {
                self.bss.security_profiles = true;
            }
            self.note(FindingKind::SettingNotJudged, line);
        } else if key != b"interface"
            && key != b"driver"
            && !names::contains(names::HOSTAPD_NEUTRAL, key)
        {
            self.note(FindingKind::KeyUnknown, line);
        }
    }

    fn next_bss(&mut self, value: &[u8], line: u32) {
        if value.is_empty() {
            self.note(FindingKind::ValueMalformed(Field::Bss), line);
            return;
        }
        self.judge();
        self.number = self.number.saturating_add(1);
        self.bss = Bss::new(line);
    }

    /// Reads a number and reports what is unusual about it.
    fn read_number(
        &mut self,
        field: Field,
        value: &[u8],
        documented: core::ops::RangeInclusive<i32>,
        line: u32,
    ) -> i32 {
        let (number, plain) = leading_number(value);
        if !plain {
            self.note(FindingKind::NumberUnclear(field), line);
        } else if !documented.contains(&number) {
            self.note(FindingKind::ValueOutOfRange(field), line);
        }
        number
    }

    fn malformed<T>(&mut self, field: Field, line: u32) -> Value<T> {
        self.note(FindingKind::ValueMalformed(field), line);
        Value::Unreadable
    }

    fn read_ciphers(
        &mut self,
        field: Field,
        value: &[u8],
        usage: CipherUse,
        line: u32,
    ) -> Value<bool> {
        match parse_ciphers(value, usage) {
            Some(tkip) => Value::Set(tkip, line),
            None => self.malformed(field, line),
        }
    }

    fn rate(&mut self, field: Field, secret: &[u8], line: u32) {
        if let Some(kind) = secret::rate(secret).finding(field) {
            self.note(kind, line);
        }
    }

    /// Reports a setting that was there before, if the later one replaces it.
    fn check_repeated(&mut self, field: Field, line: u32) {
        let bit = 1_u64 << (field as u32);
        let mut replaced = self.bss.seen & bit != 0;
        self.bss.seen |= bit;
        match field {
            // It is valid for the whole file.
            Field::OpClass => replaced = core::mem::replace(&mut self.op_class_seen, true),
            // Lists: every line adds something.
            Field::SaePassword
            | Field::SaePasswordFile
            | Field::AuthServerSharedSecret
            | Field::AcctServerSharedSecret => return,
            // Judged where they are read.
            Field::WepKey0 | Field::WepKey1 | Field::WepKey2 | Field::WepKey3 => return,
            // They replace each other.
            Field::WpaPassphrase | Field::WpaPsk => replaced = self.bss.psk != Psk::Missing,
            _ => {}
        }
        if replaced {
            self.note(FindingKind::SettingRepeated(field), line);
        }
    }

    fn setting(&mut self, field: Field, value: &[u8], line: u32) {
        self.check_repeated(field, line);
        match field {
            Field::OpClass => {
                self.read_number(field, value, 0..=255, line);
            }
            Field::Wpa => {
                self.bss.wpa = Value::Set(self.read_number(field, value, 0..=3, line), line);
            }
            Field::Ieee8021x => {
                self.bss.dot1x = Value::Set(self.read_number(field, value, 0..=1, line), line);
            }
            Field::Ieee80211w => {
                self.bss.mfp = Value::Set(self.read_number(field, value, 0..=2, line), line);
            }
            Field::Ocv => {
                self.bss.ocv = self.read_number(field, value, 0..=2, line) != 0;
                if self.bss.ocv && matches!(self.bss.mfp, Value::Unset | Value::Set(0, _)) {
                    self.bss.mfp = Value::Set(1, line);
                }
            }
            Field::WpaKeyMgmt => {
                self.bss.akms = match parse_akms(value, Dialect::Hostapd) {
                    None => self.malformed(field, line),
                    Some(akms) if akms == Akms::EMPTY || akms.has(Akms::OTHER) => {
                        self.note(FindingKind::ValueNotJudged(field), line);
                        if akms == Akms::EMPTY {
                            Value::Unreadable
                        } else {
                            Value::Set(akms, line)
                        }
                    }
                    Some(akms) => Value::Set(akms, line),
                };
            }
            Field::WpaPairwise => {
                self.bss.wpa_pairwise = self.read_ciphers(field, value, CipherUse::Pairwise, line);
            }
            Field::RsnPairwise => {
                self.bss.rsn_pairwise = self.read_ciphers(field, value, CipherUse::Pairwise, line);
            }
            Field::GroupCipher => {
                self.bss.group = self.read_ciphers(field, value, CipherUse::HostapdGroup, line);
            }
            Field::WpaPassphrase => {
                if (8..=63).contains(&value.len()) {
                    self.bss.psk = Psk::Passphrase;
                    self.rate(field, without_quotes(value), line);
                } else {
                    self.bss.psk = Psk::Unreadable;
                    self.note(FindingKind::ValueMalformed(field), line);
                }
            }
            Field::WpaPsk => {
                if let Some(rating) = secret::rate_key(value) {
                    self.bss.psk = Psk::Computed;
                    if let Some(kind) = rating.finding(field) {
                        self.note(kind, line);
                    }
                } else {
                    self.bss.psk = Psk::Unreadable;
                    self.note(FindingKind::ValueMalformed(field), line);
                }
            }
            Field::WpaPskFile => {
                self.bss.psk_elsewhere = true;
                self.note(FindingKind::SecretNotJudged(field), line);
            }
            Field::WpaPskRadius => {
                if self.read_number(field, value, 0..=3, line) != 0 {
                    self.bss.psk_elsewhere = true;
                    self.note(FindingKind::SecretNotJudged(field), line);
                }
            }
            Field::SaePassword => {
                self.bss.sae_password = true;
                self.rate(field, without_quotes(sae_password(value)), line);
            }
            Field::SaePasswordFile => {
                self.bss.sae_password = true;
                self.note(FindingKind::SecretNotJudged(field), line);
            }
            Field::SaePasswordPsk => {
                self.bss.sae_ignores_passphrase =
                    self.read_number(field, value, 0..=1, line) != 0;
            }
            Field::AuthServerSharedSecret | Field::AcctServerSharedSecret => {
                self.rate(field, value, line);
            }
            Field::WepKey0 => self.wep_key(0, field, value, line),
            Field::WepKey1 => self.wep_key(1, field, value, line),
            Field::WepKey2 => self.wep_key(2, field, value, line),
            Field::WepKey3 => self.wep_key(3, field, value, line),
            Field::WepKeyLenBroadcast | Field::WepKeyLenUnicast => {
                self.read_number(field, value, 0..=13, line);
            }
            Field::WpsState => {
                let state = self.read_number(field, value, 0..=2, line);
                self.bss.wps = (state != 0).then_some(line);
            }
            Field::ApSetupLocked => {
                self.bss.ap_setup_locked = self.read_number(field, value, 0..=2, line) != 0;
            }
            Field::ApPin => {
                let pin = if secret::is_example_pin(value) {
                    ApPin::Example
                } else {
                    ApPin::Other
                };
                // An empty value removes the PIN.
                self.bss.ap_pin = (!value.is_empty()).then_some((pin, line));
            }
            Field::ConfigMethods => {
                self.bss.wps_label = text::contains(value, b"label").then_some(line);
            }
            Field::ApIsolate => {
                self.bss.isolated = self.read_number(field, value, 0..=1, line) != 0;
                self.bss.isolate_line = line;
            }
            Field::CtrlInterface => {
                if value == b"udp" || text::contains(value, b"udp:") {
                    self.note(FindingKind::ControlUdp, line);
                }
            }
            Field::CtrlInterfaceGroup => {
                if !is_root(value) {
                    self.note(FindingKind::ControlGroup, line);
                }
            }
            // Settings of wpa_supplicant, and `bss`, never arrive here.
            _ => {}
        }
    }

    /// hostapd refuses a second value for the same key. An empty one removes it.
    fn wep_key(&mut self, index: usize, field: Field, value: &[u8], line: u32) {
        let Some(slot) = self.bss.wep.get_mut(index) else {
            return;
        };
        if value.is_empty() {
            *slot = None;
        } else if slot.replace(line).is_some() {
            self.note(FindingKind::ValueMalformed(field), line);
        }
    }

    /// Reports what follows from the settings of the current network together.
    fn judge(&mut self) {
        if !self.wifi {
            return;
        }
        let start = self.bss.line;
        let wpa_line = self.bss.wpa.line_or(start);
        let wpa = match self.bss.wpa {
            Value::Set(wpa, _) => wpa,
            Value::Unset | Value::Unreadable => 0,
        };
        let wep = self.bss.wep.iter().flatten().next().copied();
        let has_dot1x = !matches!(self.bss.dot1x, Value::Unset | Value::Set(0, _));

        if wpa != 0 {
            self.judge_wpa(wpa, wpa_line, has_dot1x);
            if let Some(line) = wep {
                self.note(FindingKind::WepWithWpa, line);
            }
        } else {
            if has_dot1x {
                self.note(FindingKind::Dot1xWithoutWpa, self.bss.dot1x.line_or(start));
            } else if let Some(line) = wep {
                self.note(FindingKind::Wep, line);
            } else if self.bss.looks_protected() {
                self.note(FindingKind::OpenDespiteSettings, wpa_line);
            } else {
                self.note(FindingKind::Open, wpa_line);
            }
            if self.six_ghz {
                self.note(FindingKind::SixGhzRefused, start);
            }
        }
        self.judge_wps();
        if !self.bss.isolated {
            self.note(FindingKind::ClientsNotIsolated, self.bss.isolate_line);
        }
    }

    fn judge_wpa(&mut self, wpa: i32, wpa_line: u32, has_dot1x: bool) {
        let start = self.bss.line;
        let wpa1 = wpa & 1 != 0;
        let rsn = wpa & 2 != 0;
        if wpa1 {
            self.note(FindingKind::Wpa1, wpa_line);
        }
        let tkip = self.judge_ciphers(wpa1, rsn, wpa_line);

        let akms = match self.bss.akms {
            Value::Set(akms, _) => Some(akms),
            // The methods then come from the profiles.
            Value::Unset if self.bss.security_profiles => None,
            Value::Unset => Some(Akms::PSK),
            Value::Unreadable => None,
        };
        let mfp_line = self.bss.mfp.line_or(start);
        let mfp = match self.bss.mfp {
            Value::Set(mfp, _) => mfp,
            Value::Unset | Value::Unreadable => 0,
        };
        if let Some(akms) = akms {
            self.judge_akms(akms, self.bss.akms.line_or(wpa_line), has_dot1x);
        }
        if mfp != 2 {
            let needed = akms.is_some_and(|akms| akms.only(Akms::SAE.with(Akms::OWE)));
            let kind = if needed {
                FindingKind::MfpNotRequired
            } else if mfp == 0 {
                FindingKind::MfpOff
            } else {
                FindingKind::MfpOptional
            };
            self.note(kind, mfp_line);
        }
        let has_psk = akms.is_some_and(|akms| akms.has(Akms::PSK));
        if self.six_ghz && (wpa != 2 || mfp != 2 || tkip || has_psk) {
            self.note(FindingKind::SixGhzRefused, start);
        }
    }

    /// Reports TKIP and returns whether it is allowed, also for group traffic only.
    fn judge_ciphers(&mut self, wpa1: bool, rsn: bool, wpa_line: u32) -> bool {
        let mut tkip = false;
        // Without `rsn_pairwise`, WPA2 uses `wpa_pairwise`.
        if wpa1 || (rsn && self.bss.rsn_pairwise.is_unset()) {
            match self.bss.wpa_pairwise {
                Value::Unset => {
                    self.note(FindingKind::TkipByDefault, wpa_line);
                    tkip = true;
                }
                Value::Set(true, line) => {
                    self.note(FindingKind::Tkip, line);
                    tkip = true;
                }
                Value::Set(false, _) | Value::Unreadable => {}
            }
        }
        if rsn {
            if let Value::Set(true, line) = self.bss.rsn_pairwise {
                self.note(FindingKind::Tkip, line);
                tkip = true;
            }
        }
        if let Value::Set(true, line) = self.bss.group {
            self.note(FindingKind::Tkip, line);
            tkip = true;
        }
        tkip
    }

    fn judge_akms(&mut self, akms: Akms, line: u32, has_dot1x: bool) {
        let psk = akms.has(Akms::PSK);
        let sae = akms.has(Akms::SAE);
        if psk && sae {
            self.note(FindingKind::Transition, line);
        } else if psk {
            self.note(FindingKind::PskOnly, line);
        }
        if akms.has(Akms::OWE) {
            self.note(FindingKind::OweUnauthenticated, line);
        }
        if akms.has(Akms::EAP) && !has_dot1x {
            self.note(FindingKind::EapWithoutIeee8021x, line);
        }

        if self.bss.psk_elsewhere || self.bss.psk == Psk::Unreadable {
            return;
        }
        let from_passphrase =
            self.bss.psk == Psk::Passphrase && !self.bss.sae_ignores_passphrase;
        if psk && self.bss.psk == Psk::Missing {
            self.note(FindingKind::SecretMissing(Field::WpaPassphrase), line);
        } else if sae && !self.bss.sae_password && !from_passphrase {
            self.note(FindingKind::SecretMissing(Field::SaePassword), line);
        }
    }

    fn judge_wps(&mut self) {
        let Some(line) = self.bss.wps else {
            return;
        };
        self.note(FindingKind::Wps, line);
        if let Some(line) = self.bss.wps_label {
            self.note(FindingKind::WpsLabel, line);
        }
        if let Some((pin, line)) = self.bss.ap_pin {
            let kind = match pin {
                _ if self.bss.ap_setup_locked => FindingKind::ApPinLocked,
                ApPin::Example => FindingKind::ApPinExample,
                ApPin::Other => FindingKind::ApPinStatic,
            };
            self.note(kind, line);
        }
    }
}

/// The password in a value of `sae_password`. Options follow it, each after `|`.
fn sae_password(value: &[u8]) -> &[u8] {
    let options: [&[u8]; 4] = [b"|mac=", b"|vlanid=", b"|pk=", b"|id="];
    let end = options
        .iter()
        .filter_map(|option| {
            value
                .windows(option.len())
                .position(|window| window == *option)
        })
        .min();
    end.and_then(|end| value.get(..end)).unwrap_or(value)
}

/// Removes a pair of quotes, which hostapd takes as a part of the secret. They do
/// not make it better.
fn without_quotes(value: &[u8]) -> &[u8] {
    match value {
        [b'"', inner @ .., b'"'] => inner,
        _ => value,
    }
}

pub(crate) fn is_root(group: &[u8]) -> bool {
    matches!(group, b"" | b"0" | b"root")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_ends_at_the_first_option() {
        for (value, expected) in [
            (&b"secret"[..], &b"secret"[..]),
            (b"a|b", b"a|b"),
            (b"abc|vlanid=3|id=x", b"abc"),
            (b"abc|id=x|mac=02:00:00:00:00:01", b"abc"),
            (b"|id=x", b""),
        ] {
            assert_eq!(sae_password(value), expected);
        }
    }

    #[test]
    fn quotes_belong_together() {
        assert_eq!(without_quotes(b"\"ab\""), b"ab");
        assert_eq!(without_quotes(b"\"ab"), b"\"ab");
        assert_eq!(without_quotes(b"\""), b"\"");
    }
}
