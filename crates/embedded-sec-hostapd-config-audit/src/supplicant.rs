//! Audit of `wpa_supplicant.conf`.

use crate::field::Field;
use crate::finding::{Finding, FindingKind};
use crate::hostapd::is_root;
use crate::names;
use crate::secret;
use crate::text::{self, Out};
use crate::value::{parse_akms, parse_ciphers, whole_number, Akms, CipherUse, Dialect, Value};

// Bytes of a line that wpa_supplicant reads, depending on the place.
const GLOBAL_LINE: usize = 1023;
const NETWORK_LINE: usize = 1999;
const OTHER_LINE: usize = 255;

pub(crate) fn audit(input: &[u8], out: &mut Out<'_>) {
    let Some(input) = text::decode(input, out) else {
        return;
    };
    // `pmf` counts for all networks, also for those before it.
    let pmf = walk(input, Some(0), &mut |_| {});
    walk(input, pmf, out);
}

/// Reads the whole text once. `pmf` is the value for networks without
/// `ieee80211w`, `None` if it cannot be read. Returns the value found in the text.
fn walk(input: &[u8], pmf: Option<i32>, out: &mut Out<'_>) -> Option<i32> {
    let mut audit = Audit {
        place: Place::Global,
        block_line: 0,
        networks: 0,
        unclear_blocks: false,
        seen: 0,
        pmf,
        found_pmf: Some(0),
        network: Network::new(),
        out,
    };
    for line in text::lines(input) {
        audit.line(&line);
    }
    if audit.place != Place::Global {
        audit.close_unfinished();
    }
    if audit.networks == 0 && !audit.unclear_blocks {
        audit.report(FindingKind::NoNetworks, 0, 0);
    }
    audit.found_pmf
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Global,
    Network,
    /// `cred`, `identity` or `blob-base64-`.
    Other,
    /// After a line that looks like the start of a block and is none.
    Unclear,
}

/// Where the secret of a network comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Secret {
    Missing,
    Passphrase,
    /// 64 hexadecimal digits, which SAE cannot use.
    Computed,
    /// In another place, or not readable.
    Unknown,
}

/// The form of a text value.
enum Text<'a> {
    /// `NULL` or an empty text.
    Nothing,
    Quoted(&'a [u8]),
    /// With escapes or as hexadecimal digits.
    Encoded,
    Malformed,
}

struct Network {
    /// Settings seen so far, one bit for each [`Field`].
    seen: u64,
    akms: Value<Akms>,
    /// Whether WPA1 is allowed.
    proto: Value<bool>,
    // Whether TKIP is allowed.
    pairwise: Value<bool>,
    group: Value<bool>,
    mfp: Value<i32>,
    ocv: bool,
    psk: Secret,
    sae_password: Secret,
    wep: [Option<u32>; 4],
    /// Whether a login method needs the certificate of the server.
    certificate: Value<bool>,
    /// Something is set that only 802.1X uses.
    has_login: bool,
    ca_cert: Option<u32>,
    ca_path: Option<u32>,
    /// `ca_cert` names one certificate of a server.
    pinned: bool,
    /// The checks of the server name that are set, one bit for each [`Field`].
    names: u64,
    owe_only: Value<i32>,
}

impl Network {
    const fn new() -> Self {
        Self {
            seen: 0,
            akms: Value::Unset,
            proto: Value::Unset,
            pairwise: Value::Unset,
            group: Value::Unset,
            mfp: Value::Unset,
            ocv: false,
            psk: Secret::Missing,
            sae_password: Secret::Missing,
            wep: [None; 4],
            certificate: Value::Unset,
            has_login: false,
            ca_cert: None,
            ca_path: None,
            pinned: false,
            names: 0,
            owe_only: Value::Unset,
        }
    }

    fn looks_protected(&self) -> bool {
        self.psk != Secret::Missing
            || self.sae_password != Secret::Missing
            || self.has_login
            || !self.proto.is_unset()
            || !self.pairwise.is_unset()
            || !self.group.is_unset()
    }
}

const fn bit(field: Field) -> u64 {
    1 << (field as u32)
}

struct Audit<'o> {
    place: Place,
    /// Where the current block starts.
    block_line: u32,
    /// Number of `network` blocks so far.
    networks: u32,
    unclear_blocks: bool,
    /// Global settings seen so far.
    seen: u64,
    pmf: Option<i32>,
    found_pmf: Option<i32>,
    network: Network,
    out: &'o mut Out<'o>,
}

impl Audit<'_> {
    fn report(&mut self, kind: FindingKind, line: u32, network: u32) {
        (self.out)(Finding::new(kind, line, network));
    }

    /// Reports something at the current place.
    fn note(&mut self, kind: FindingKind, line: u32) {
        let network = if self.place == Place::Network {
            self.networks
        } else {
            0
        };
        self.report(kind, line, network);
    }

    fn line(&mut self, line: &text::Line<'_>) {
        let number = line.number;
        if text::has_control(line.content) {
            self.note(FindingKind::ControlCharacter, number);
        }
        let limit = match self.place {
            Place::Global | Place::Unclear => GLOBAL_LINE,
            Place::Network => NETWORK_LINE,
            Place::Other => OTHER_LINE,
        };
        let read = text::until_nul(line.content.get(..limit).unwrap_or(line.content));
        let content = text::without_comment(read);
        if content.is_empty() {
            if self.place == Place::Network {
                self.comment(text::trim(read), number);
            }
            return;
        }
        if line.content.len() > limit {
            self.note(FindingKind::LineTooLong, number);
        }

        if let Some(place) = block_start(content) {
            if matches!(self.place, Place::Network | Place::Other) {
                self.close_unfinished();
            }
            self.open(place, number);
            if place == Place::Other && !content.starts_with(b"blob-") {
                self.note(FindingKind::BlockNotJudged, number);
            }
            return;
        }
        match self.place {
            Place::Global => self.global(content, number),
            Place::Network if content == b"}" => {
                self.judge();
                self.place = Place::Global;
            }
            Place::Network => self.in_network(content, number),
            Place::Other | Place::Unclear => {
                if content == b"}" {
                    self.place = Place::Global;
                }
            }
        }
    }

    /// `wpa_passphrase` writes `#psk="..."` above the computed key.
    fn comment(&mut self, comment: &[u8], line: u32) {
        let text = text::trim(comment.strip_prefix(b"#").unwrap_or(comment));
        let Some(rest) = text.strip_prefix(b"psk=\"") else {
            return;
        };
        self.note(FindingKind::PassphraseInComment, line);
        let end = rest.iter().rposition(|byte| *byte == b'"');
        let passphrase = end.and_then(|end| rest.get(..end)).unwrap_or(rest);
        self.rate(Field::Psk, passphrase, line);
    }

    fn open(&mut self, place: Place, line: u32) {
        self.place = Place::Global;
        self.block_line = line;
        match place {
            Place::Network => {
                self.networks = self.networks.saturating_add(1);
                self.network = Network::new();
            }
            Place::Unclear => {
                self.unclear_blocks = true;
                self.note(FindingKind::BlockUnclear, line);
            }
            Place::Other | Place::Global => {}
        }
        self.place = place;
    }

    /// The text or the next block starts before the current block has ended.
    fn close_unfinished(&mut self) {
        self.note(FindingKind::BlockNotClosed, self.block_line);
        if self.place == Place::Network {
            self.judge();
        }
        self.place = Place::Global;
    }

    /// Splits a setting and reports a name that the program does not recognise.
    fn split<'a>(&mut self, content: &'a [u8], line: u32) -> Option<(&'a [u8], &'a [u8])> {
        let Some((key, value)) = text::split_setting(content) else {
            self.note(FindingKind::LineMalformed, line);
            return None;
        };
        let name = text::trim(key);
        if name.is_empty() {
            self.note(FindingKind::LineMalformed, line);
            None
        } else if name.len() != key.len() {
            self.note(FindingKind::KeySpaces, line);
            None
        } else {
            Some((key, value))
        }
    }

    fn global(&mut self, content: &[u8], line: u32) {
        let Some((key, value)) = self.split(content, line) else {
            return;
        };
        let Some(field) = Field::global(key) else {
            self.other_setting(key, names::GLOBAL_NOT_JUDGED, names::GLOBAL_NEUTRAL, line);
            return;
        };
        if self.seen & bit(field) != 0 {
            self.note(FindingKind::SettingRepeated(field), line);
        }
        self.seen |= bit(field);
        match field {
            Field::UpdateConfig => {
                let update = self.read_number(field, value, i32::MIN..=i32::MAX, line);
                if update.is_some_and(|update| update != 0) {
                    self.note(FindingKind::UpdateConfig, line);
                }
            }
            Field::Pmf => {
                // wpa_supplicant accepts every number here.
                let pmf = self.read_number(field, value, i32::MIN..=i32::MAX, line);
                self.found_pmf = pmf.filter(|pmf| (0..=2).contains(pmf));
                if pmf.is_some() && self.found_pmf.is_none() {
                    self.note(FindingKind::ValueOutOfRange(field), line);
                }
            }
            Field::CtrlInterface => {
                if value.starts_with(b"udp") {
                    self.note(FindingKind::ControlUdp, line);
                }
                let group = text::after(value, b" GROUP=");
                if group.is_some_and(|group| !is_root(group)) {
                    self.note(FindingKind::ControlGroup, line);
                }
            }
            Field::CtrlInterfaceGroup => {
                if !is_root(value) {
                    self.note(FindingKind::ControlGroup, line);
                }
            }
            // The other settings are not global.
            _ => {}
        }
    }

    fn other_setting(&mut self, key: &[u8], not_judged: &str, neutral: &str, line: u32) {
        if names::contains(not_judged, key) {
            self.note(FindingKind::SettingNotJudged, line);
        } else if !names::contains(neutral, key) {
            self.note(FindingKind::KeyUnknown, line);
        }
    }

    /// `None` if the program refuses the number.
    fn read_number(
        &mut self,
        field: Field,
        value: &[u8],
        allowed: core::ops::RangeInclusive<i32>,
        line: u32,
    ) -> Option<i32> {
        let number = whole_number(value).filter(|number| allowed.contains(number));
        if number.is_none() {
            self.note(FindingKind::ValueMalformed(field), line);
        }
        number
    }

    /// Reads a text and reports it if the program refuses it.
    fn read_text<'a>(&mut self, field: Field, value: &'a [u8], line: u32) -> Text<'a> {
        let text = parse_text(value);
        if matches!(text, Text::Malformed) {
            self.note(FindingKind::ValueMalformed(field), line);
        }
        text
    }

    /// Turns the result of a parser into a value and reports a failure.
    fn checked<T>(&mut self, field: Field, parsed: Option<T>, line: u32) -> Value<T> {
        match parsed {
            Some(value) => Value::Set(value, line),
            None => {
                self.note(FindingKind::ValueMalformed(field), line);
                Value::Unreadable
            }
        }
    }

    fn rate(&mut self, field: Field, secret: &[u8], line: u32) {
        if let Some(kind) = secret::rate(secret).finding(field) {
            self.note(kind, line);
        }
    }

    fn in_network(&mut self, content: &[u8], line: u32) {
        let Some((key, value)) = self.split(content, line) else {
            return;
        };
        let Some(field) = Field::network(key) else {
            self.other_setting(key, names::NETWORK_NOT_JUDGED, names::NETWORK_NEUTRAL, line);
            return;
        };
        if self.network.seen & bit(field) != 0 {
            self.note(FindingKind::SettingRepeated(field), line);
        }
        self.network.seen |= bit(field);
        match field {
            Field::KeyMgmt => {
                let akms = parse_akms(value, Dialect::Supplicant)
                    .filter(|akms| *akms != Akms::EMPTY);
                if akms.is_some_and(|akms| akms.has(Akms::OTHER)) {
                    self.note(FindingKind::ValueNotJudged(field), line);
                }
                self.network.akms = self.checked(field, akms, line);
            }
            Field::Proto => {
                self.network.proto = self.checked(field, parse_proto(value), line);
            }
            Field::Pairwise => {
                let tkip = parse_ciphers(value, CipherUse::Pairwise);
                self.network.pairwise = self.checked(field, tkip, line);
            }
            Field::Group => {
                let tkip = parse_ciphers(value, CipherUse::SupplicantGroup);
                self.network.group = self.checked(field, tkip, line);
            }
            Field::Psk => self.network.psk = self.read_psk(value, line),
            Field::SaePassword => {
                self.network.sae_password = self.read_sae_password(value, line);
            }
            Field::Ieee80211w => {
                let mfp = self.read_number(field, value, 0..=2, line);
                self.network.mfp = mfp.map_or(Value::Unreadable, |mfp| Value::Set(mfp, line));
            }
            Field::Ocv => {
                self.network.ocv = self.read_number(field, value, 0..=1, line) == Some(1);
                if self.network.ocv && matches!(self.network.mfp, Value::Set(0, _)) {
                    self.network.mfp = Value::Set(1, line);
                }
            }
            Field::WepKey0 => self.wep_key(0, field, value, line),
            Field::WepKey1 => self.wep_key(1, field, value, line),
            Field::WepKey2 => self.wep_key(2, field, value, line),
            Field::WepKey3 => self.wep_key(3, field, value, line),
            Field::Eap => self.eap(value, line),
            Field::Identity | Field::AnonymousIdentity | Field::Password => {
                // The password also has forms of its own, which are not judged.
                self.network.has_login |= value != b"NULL";
            }
            Field::CaCert => {
                let text = self.read_text(field, value, line);
                self.network.pinned = matches!(
                    text,
                    Text::Quoted(name) if name.starts_with(b"hash://server/")
                );
                self.network.ca_cert = is_given(&text).then_some(line);
            }
            Field::CaPath => {
                let text = self.read_text(field, value, line);
                self.network.ca_path = is_given(&text).then_some(line);
            }
            Field::DomainMatch
            | Field::DomainSuffixMatch
            | Field::SubjectMatch
            | Field::AltsubjectMatch
            | Field::CheckCertSubject => {
                if is_given(&self.read_text(field, value, line)) {
                    self.network.names |= bit(field);
                } else {
                    self.network.names &= !bit(field);
                }
            }
            Field::OweOnly => {
                let only = self.read_number(field, value, 0..=1, line);
                self.network.owe_only =
                    only.map_or(Value::Unreadable, |only| Value::Set(only, line));
            }
            Field::Mode => {
                if self.read_number(field, value, 0..=5, line).unwrap_or(0) != 0 {
                    self.note(FindingKind::NotStation, line);
                }
            }
            // The other settings are not in a network.
            _ => {}
        }
    }

    fn read_psk(&mut self, value: &[u8], line: u32) -> Secret {
        if value.starts_with(b"ext:") {
            self.note(FindingKind::SecretNotJudged(Field::Psk), line);
            return Secret::Unknown;
        }
        if let Some(rest) = value.strip_prefix(b"\"") {
            // What follows the last quote is ignored.
            let end = rest.iter().rposition(|byte| *byte == b'"');
            let passphrase = end.and_then(|end| rest.get(..end)).unwrap_or(b"");
            if (8..=63).contains(&passphrase.len()) && !passphrase.iter().any(u8::is_ascii_control)
            {
                self.rate(Field::Psk, passphrase, line);
                return Secret::Passphrase;
            }
        } else if let Some(rating) = secret::rate_key(value) {
            if let Some(kind) = rating.finding(Field::Psk) {
                self.note(kind, line);
            }
            return Secret::Computed;
        }
        self.note(FindingKind::ValueMalformed(Field::Psk), line);
        Secret::Unknown
    }

    fn read_sae_password(&mut self, value: &[u8], line: u32) -> Secret {
        match self.read_text(Field::SaePassword, value, line) {
            Text::Nothing => Secret::Missing,
            Text::Quoted(password) => {
                self.rate(Field::SaePassword, password, line);
                Secret::Passphrase
            }
            Text::Encoded => {
                self.note(FindingKind::SecretNotJudged(Field::SaePassword), line);
                Secret::Unknown
            }
            Text::Malformed => Secret::Unknown,
        }
    }

    fn wep_key(&mut self, index: usize, field: Field, value: &[u8], line: u32) {
        let text = self.read_text(field, value, line);
        // A key that is refused still shows what was meant.
        let given = !matches!(text, Text::Nothing);
        if let Some(slot) = self.network.wep.get_mut(index) {
            *slot = given.then_some(line);
        }
    }

    fn eap(&mut self, value: &[u8], line: u32) {
        let mut certificate = false;
        let mut weak = false;
        let mut not_judged = false;
        let mut count = 0_usize;
        for word in text::words(value) {
            match word {
                b"TLS" | b"UNAUTH-TLS" | b"TTLS" | b"PEAP" | b"FAST" | b"TEAP" => {
                    certificate = true;
                }
                b"MD5" | b"MSCHAPV2" | b"LEAP" | b"OTP" | b"GTC" => weak = true,
                b"PWD" | b"SIM" | b"AKA" | b"AKA'" | b"PSK" | b"GPSK" | b"SAKE" | b"EKE"
                | b"PAX" | b"IKEV2" => {}
                b"WSC" | b"TNC" | b"VENDOR-TEST" => not_judged = true,
                _ => {
                    self.network.has_login = true;
                    self.network.certificate = self.checked(Field::Eap, None, line);
                    return;
                }
            }
            count = count.saturating_add(1);
        }
        self.network.has_login = true;
        self.network.certificate = Value::Set(certificate, line);
        if weak {
            self.note(FindingKind::EapMethodWeak, line);
        }
        if not_judged || count == 0 {
            self.note(FindingKind::ValueNotJudged(Field::Eap), line);
        }
    }

    /// Reports what follows from the settings of the current network together.
    fn judge(&mut self) {
        let start = self.block_line;
        let line = self.network.akms.line_or(start);
        let akms = match self.network.akms {
            Value::Set(akms, _) => akms,
            Value::Unreadable => Akms::EMPTY,
            // The default is both. Which one works depends on the other settings.
            Value::Unset => {
                let has_psk = self.network.psk != Secret::Missing;
                match (self.network.has_login, has_psk) {
                    (true, false) => Akms::EAP,
                    (true, true) => Akms::EAP.with(Akms::PSK),
                    (false, _) => Akms::PSK,
                }
            }
        };
        let wep = self.network.wep.iter().flatten().next().copied();
        let wpa = akms.has(
            Akms::PSK
                .with(Akms::SAE)
                .with(Akms::EAP)
                .with(Akms::OWE)
                .with(Akms::OTHER),
        );
        let dot1x = akms.has(Akms::DOT1X);

        if akms.has(Akms::NONE) {
            if let Some(line) = wep {
                self.note(FindingKind::Wep, line);
            } else if self.network.looks_protected() {
                self.note(FindingKind::OpenDespiteSettings, line);
            } else {
                self.note(FindingKind::Open, line);
            }
        }
        if dot1x {
            self.note(FindingKind::Dot1xWithoutWpa, line);
        }
        if let Some(line) = wep {
            if wpa {
                self.note(FindingKind::WepWithWpa, line);
            } else if !akms.has(Akms::NONE) && !dot1x {
                self.note(FindingKind::Wep, line);
            }
        }
        if wpa {
            self.judge_wpa(akms, line);
        }
        if dot1x || akms.has(Akms::EAP) || (akms == Akms::EMPTY && self.network.has_login) {
            self.judge_login();
        }
    }

    fn judge_wpa(&mut self, akms: Akms, line: u32) {
        let start = self.block_line;
        let modern = akms.only(Akms::SAE.with(Akms::OWE));

        if let Value::Set(true, line) = self.network.proto {
            self.note(FindingKind::Wpa1, line);
        }
        for ciphers in [self.network.pairwise, self.network.group] {
            if let Value::Set(true, line) = ciphers {
                self.note(FindingKind::Tkip, line);
            }
        }
        let has_default = self.network.proto.is_unset()
            || self.network.pairwise.is_unset()
            || self.network.group.is_unset();
        if has_default && !modern {
            self.note(FindingKind::LegacyByDefault, start);
        }

        let psk = akms.has(Akms::PSK);
        let sae = akms.has(Akms::SAE);
        if psk && sae {
            self.note(FindingKind::Transition, line);
        } else if psk {
            self.note(FindingKind::PskOnly, line);
        }
        if psk && self.network.psk == Secret::Missing {
            self.note(FindingKind::SecretMissing(Field::Psk), line);
        } else if sae
            && self.network.sae_password == Secret::Missing
            && matches!(self.network.psk, Secret::Missing | Secret::Computed)
        {
            self.note(FindingKind::SecretMissing(Field::SaePassword), line);
        }
        if akms.has(Akms::OWE) {
            self.note(FindingKind::OweUnauthenticated, line);
            if matches!(self.network.owe_only, Value::Unset | Value::Set(0, _)) {
                let line = self.network.owe_only.line_or(line);
                self.note(FindingKind::OweFallback, line);
            }
        }

        let mfp = match self.network.mfp {
            Value::Set(mfp, _) => Some(mfp),
            Value::Unreadable => None,
            Value::Unset if self.network.ocv => self.pmf.map(|pmf| pmf.max(1)),
            Value::Unset => self.pmf,
        };
        let line = self.network.mfp.line_or(start);
        match mfp {
            None | Some(2) => {}
            Some(_) if modern => self.note(FindingKind::MfpNotRequired, line),
            Some(0) => self.note(FindingKind::MfpOff, line),
            Some(_) => {}
        }
    }

    /// Reports how the login server is verified.
    fn judge_login(&mut self) {
        // Without `eap`, all methods are allowed.
        if matches!(self.network.certificate, Value::Set(false, _)) {
            return;
        }
        let line = self.network.certificate.line_or(self.block_line);
        let Some(ca) = self.network.ca_cert.or(self.network.ca_path) else {
            self.note(FindingKind::CaMissing, line);
            return;
        };
        if self.network.names == 0 && !self.network.pinned {
            self.note(FindingKind::ServerNameMissing, ca);
        }
    }
}

/// Recognises the start of a block. `None` for all other lines.
fn block_start(content: &[u8]) -> Option<Place> {
    match content {
        b"network={" => return Some(Place::Network),
        b"cred={" | b"identity={" => return Some(Place::Other),
        _ => {}
    }
    let setting = text::split_setting(content);
    if content.starts_with(b"blob-base64-") {
        // wpa_supplicant looks only for the `=`.
        return Some(setting.map_or(Place::Unclear, |_| Place::Other));
    }
    let (key, value) = setting.unwrap_or((content, b""));
    let name = text::trim(key);
    let word = name.strip_suffix(b"{").map_or(name, text::trim);
    let is_block = word.eq_ignore_ascii_case(b"network")
        || word.eq_ignore_ascii_case(b"cred")
        || (word.eq_ignore_ascii_case(b"identity") && !value.starts_with(b"\""));
    let opens = text::trim(value).starts_with(b"{") || name.ends_with(b"{");
    ((is_block && opens) || content == b"{").then_some(Place::Unclear)
}

fn is_given(text: &Text<'_>) -> bool {
    matches!(text, Text::Quoted(_) | Text::Encoded)
}

fn parse_text(value: &[u8]) -> Text<'_> {
    if value == b"NULL" || value.is_empty() {
        return Text::Nothing;
    }
    if let Some(rest) = value.strip_prefix(b"\"") {
        return match rest.strip_suffix(b"\"") {
            Some(b"") => Text::Nothing,
            Some(text) => Text::Quoted(text),
            None => Text::Malformed,
        };
    }
    let escaped = value.len() >= 3 && value.starts_with(b"P\"") && value.ends_with(b"\"");
    let digits = value.len() % 2 == 0 && value.iter().all(u8::is_ascii_hexdigit);
    if escaped || digits {
        Text::Encoded
    } else {
        Text::Malformed
    }
}

/// Reads the versions of WPA. The result tells whether WPA1 is among them; `None`
/// if the program refuses the list.
fn parse_proto(value: &[u8]) -> Option<bool> {
    let mut wpa1 = None;
    for word in text::words(value) {
        match word {
            b"WPA" => wpa1 = Some(true),
            b"RSN" | b"WPA2" => wpa1 = wpa1.or(Some(false)),
            _ => return None,
        }
    }
    wpa1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_of_blocks() {
        for (line, expected) in [
            (&b"network={"[..], Some(Place::Network)),
            (b"cred={", Some(Place::Other)),
            (b"identity={", Some(Place::Other)),
            (b"blob-base64-ca={", Some(Place::Other)),
            (b"network = {", Some(Place::Unclear)),
            (b"network {", Some(Place::Unclear)),
            (b"Network={", Some(Place::Unclear)),
            (b"network={ ssid=\"x\" }", Some(Place::Unclear)),
            (b"{", Some(Place::Unclear)),
            (b"identity=\"{\"", None),
            (b"password=\"a{\"", None),
            (b"ssid=\"network={\"", None),
            (b"country=XX", None),
            (b"}", None),
        ] {
            assert!(block_start(line) == expected, "{line:?}");
        }
    }

    #[test]
    fn versions() {
        assert_eq!(parse_proto(b"RSN"), Some(false));
        assert_eq!(parse_proto(b"WPA RSN"), Some(true));
        assert_eq!(parse_proto(b"WPA2 WPA"), Some(true));
        assert_eq!(parse_proto(b"WPA3"), None);
        assert_eq!(parse_proto(b""), None);
    }

    #[test]
    fn forms_of_text() {
        assert!(matches!(parse_text(b"\"a\"b\""), Text::Quoted(b"a\"b")));
        assert!(matches!(parse_text(b"\"\""), Text::Nothing));
        assert!(matches!(parse_text(b"NULL"), Text::Nothing));
        assert!(matches!(parse_text(b"P\"a\\n\""), Text::Encoded));
        assert!(matches!(parse_text(b"6162"), Text::Encoded));
        for value in [&b"\"a"[..], b"\"", b"P\"", b"616", b"abcg", b"\"a\" "] {
            assert!(matches!(parse_text(value), Text::Malformed), "{value:?}");
        }
    }
}
