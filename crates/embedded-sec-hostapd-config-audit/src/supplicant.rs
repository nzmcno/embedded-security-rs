//! Audit of `wpa_supplicant.conf`.

use crate::eap::{Ca, Inner, Methods, Phase1, Phase2};
use crate::field::{Field, FieldSet};
use crate::finding::{Finding, FindingKind};
use crate::hostapd::is_root;
use crate::names;
use crate::secret;
use crate::text::{self, Decoded, Out};
use crate::value::{parse_akms, parse_ciphers, whole_number, Akms, CipherUse, Dialect, Value};

// Bytes of a line that wpa_supplicant reads, depending on the place.
const GLOBAL_LINE: usize = 1023;
const NETWORK_LINE: usize = 1999;
const OTHER_LINE: usize = 255;

/// The longest name of a network.
const SSID_LENGTH: usize = 32;

/// What counts for every network, also for those before the place where it stands.
#[derive(Clone, Copy)]
struct Shared {
    /// The value for networks without `ieee80211w`, `None` if it cannot be read.
    pmf: Option<i32>,
    /// The lowest `priority` of a protected network.
    protected: Option<i32>,
}

impl Shared {
    const DEFAULT: Self = Self {
        pmf: Some(0),
        protected: None,
    };
}

pub(crate) fn audit(input: &[u8], out: &mut Out<'_>) {
    let Some(input) = text::decode(input, out) else {
        return;
    };
    let shared = walk(input, Shared::DEFAULT, &mut |_| {});
    walk(input, shared, out);
}

/// Reads the whole text once and returns what was found for all networks.
fn walk(input: &[u8], shared: Shared, out: &mut Out<'_>) -> Shared {
    let mut audit = Audit {
        place: Place::Global,
        block_line: 0,
        networks: 0,
        unclear_blocks: false,
        has_credentials: false,
        seen: FieldSet::EMPTY,
        auto_interworking: None,
        interworking: false,
        shared,
        found: Shared::DEFAULT,
        network: Network::new(),
        out,
    };
    for line in text::lines(input) {
        audit.line(&line);
    }
    if audit.place != Place::Global {
        audit.close_unfinished();
    }
    // The program needs all three.
    if let (Some(line), true, true) = (
        audit.auto_interworking,
        audit.interworking,
        audit.has_credentials,
    ) {
        audit.report(FindingKind::JoinsByCredential, line, 0);
    }
    if audit.networks == 0 && !audit.unclear_blocks {
        audit.report(FindingKind::NoNetworks, 0, 0);
    }
    audit.found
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
    Encoded(Decoded<'a>),
    Malformed,
}

impl<'a> Text<'a> {
    /// What the program reads. Nothing if it refuses the value.
    fn decoded(&self) -> Decoded<'a> {
        match self {
            Self::Quoted(text) => Decoded::plain(text),
            Self::Encoded(text) => text.clone(),
            Self::Nothing | Self::Malformed => Decoded::plain(b""),
        }
    }

    /// Whether a C program sees more than an empty text.
    fn is_given(&self) -> bool {
        self.decoded().next().is_some()
    }
}

struct Network {
    /// Settings seen so far.
    seen: FieldSet,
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
    /// The methods that `eap` allows.
    methods: Value<Methods>,
    /// Something is set that only 802.1X uses.
    has_login: bool,
    ca_cert: Option<(Ca, u32)>,
    ca_path: Option<u32>,
    /// The checks of the server name that are set.
    names: FieldSet,
    phase1: Value<Phase1>,
    phase2: Value<Phase2>,
    // The certificates of the login inside a tunnel.
    ca_cert2: Option<(Ca, u32)>,
    ca_path2: Option<u32>,
    has_private_key2: bool,
    identity: Option<u32>,
    has_anonymous_identity: bool,
    owe_only: Value<i32>,
    /// There is an `ssid`, or something that was meant as one.
    has_ssid: bool,
    has_bssid: bool,
    priority: Value<i32>,
    disabled: bool,
    /// `mode` says that this is not a network to join.
    is_other_mode: bool,
}

impl Network {
    const fn new() -> Self {
        Self {
            seen: FieldSet::EMPTY,
            akms: Value::Unset,
            proto: Value::Unset,
            pairwise: Value::Unset,
            group: Value::Unset,
            mfp: Value::Unset,
            ocv: false,
            psk: Secret::Missing,
            sae_password: Secret::Missing,
            wep: [None; 4],
            methods: Value::Unset,
            has_login: false,
            ca_cert: None,
            ca_path: None,
            names: FieldSet::EMPTY,
            phase1: Value::Unset,
            phase2: Value::Unset,
            ca_cert2: None,
            ca_path2: None,
            has_private_key2: false,
            identity: None,
            has_anonymous_identity: false,
            owe_only: Value::Unset,
            has_ssid: false,
            has_bssid: false,
            priority: Value::Unset,
            disabled: false,
            is_other_mode: false,
        }
    }

    /// Whether an open network is accepted in place of an OWE one.
    fn has_owe_fallback(&self, akms: Akms) -> bool {
        akms.has(Akms::OWE) && matches!(self.owe_only, Value::Unset | Value::Set(0, _))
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

struct Audit<'o> {
    place: Place,
    /// Where the current block starts.
    block_line: u32,
    /// Number of `network` blocks so far.
    networks: u32,
    unclear_blocks: bool,
    /// There is a `cred` block.
    has_credentials: bool,
    /// Global settings seen so far.
    seen: FieldSet,
    /// The line of `auto_interworking`, if it is on.
    auto_interworking: Option<u32>,
    interworking: bool,
    /// Known from an earlier walk.
    shared: Shared,
    /// Collected in this walk.
    found: Shared,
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
            self.has_credentials |= content == b"cred={";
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
        // Each `load_dynamic_eap` loads another file.
        if !self.seen.insert(field) && field != Field::LoadDynamicEap {
            self.note(FindingKind::SettingRepeated(field), line);
        }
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
                self.found.pmf = pmf.filter(|pmf| (0..=2).contains(pmf));
                if pmf.is_some() && self.found.pmf.is_none() {
                    self.note(FindingKind::ValueOutOfRange(field), line);
                }
            }
            Field::AutoInterworking => {
                let is_on = self.read_number(field, value, 0..=1, line) == Some(1);
                self.auto_interworking = is_on.then_some(line);
            }
            Field::Interworking => {
                self.interworking = self.read_number(field, value, 0..=1, line) == Some(1);
            }
            Field::LoadDynamicEap
            | Field::OpenscEnginePath
            | Field::Pkcs11EnginePath
            | Field::Pkcs11ModulePath => {
                let kind = if others_can_write(value) {
                    FindingKind::LibraryPathWritable(field)
                } else {
                    FindingKind::LibraryPath(field)
                };
                self.note(kind, line);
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

    /// Reads a text of which only the presence matters. Returns the line if it is
    /// not empty.
    fn read_presence(&mut self, field: Field, value: &[u8], line: u32) -> Option<u32> {
        let text = self.read_text(field, value, line);
        text.is_given().then_some(line)
    }

    fn read_ca(&mut self, field: Field, value: &[u8], line: u32) -> Option<(Ca, u32)> {
        let text = self.read_text(field, value, line);
        text.is_given().then(|| (Ca::read(&text.decoded()), line))
    }

    /// Reads `phase1` or `phase2`. `parse` takes from it what matters.
    fn read_phase<T>(
        &mut self,
        field: Field,
        value: &[u8],
        parse: fn(&Decoded<'_>) -> T,
        line: u32,
    ) -> Value<T> {
        match self.read_text(field, value, line) {
            Text::Malformed => Value::Unreadable,
            text if text.is_given() => Value::Set(parse(&text.decoded()), line),
            _ => Value::Unset,
        }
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
        if !self.network.seen.insert(field) {
            self.note(FindingKind::SettingRepeated(field), line);
        }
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
            Field::Identity => {
                self.network.has_login |= value != b"NULL";
                self.network.identity = self.read_presence(field, value, line);
            }
            Field::AnonymousIdentity => {
                self.network.has_login |= value != b"NULL";
                // Also an empty one is sent in place of `identity`.
                self.network.has_anonymous_identity = value != b"NULL";
                self.read_text(field, value, line);
            }
            Field::Password => {
                // It also has forms of its own, which are not judged.
                self.network.has_login |= value != b"NULL";
            }
            Field::CaCert => self.network.ca_cert = self.read_ca(field, value, line),
            Field::CaPath => self.network.ca_path = self.read_presence(field, value, line),
            Field::CaCert2 => self.network.ca_cert2 = self.read_ca(field, value, line),
            Field::CaPath2 => self.network.ca_path2 = self.read_presence(field, value, line),
            Field::PrivateKey2 => {
                let key = self.read_presence(field, value, line);
                self.network.has_private_key2 = key.is_some();
            }
            Field::Phase1 => {
                self.network.phase1 = self.read_phase(field, value, Phase1::read, line);
            }
            Field::Phase2 => {
                self.network.phase2 = self.read_phase(field, value, Phase2::read, line);
            }
            Field::DomainMatch
            | Field::DomainSuffixMatch
            | Field::SubjectMatch
            | Field::AltsubjectMatch
            | Field::CheckCertSubject => {
                if self.read_presence(field, value, line).is_some() {
                    self.network.names.insert(field);
                } else {
                    self.network.names.remove(field);
                }
            }
            Field::OweOnly => {
                let only = self.read_number(field, value, 0..=1, line);
                self.network.owe_only =
                    only.map_or(Value::Unreadable, |only| Value::Set(only, line));
            }
            Field::Mode => {
                let mode = self.read_number(field, value, 0..=5, line).unwrap_or(0);
                self.network.is_other_mode = mode != 0;
                if mode != 0 {
                    self.note(FindingKind::NotStation, line);
                }
            }
            Field::Ssid => {
                let text = self.read_text(field, value, line);
                if text.decoded().count() > SSID_LENGTH {
                    self.note(FindingKind::ValueMalformed(field), line);
                }
                // A name may begin with a zero byte.
                self.network.has_ssid = !matches!(text, Text::Nothing);
            }
            Field::Bssid => {
                let is_any = matches!(value, b"" | b"\"\"" | b"any");
                if !is_any && !starts_with_address(value) {
                    self.note(FindingKind::ValueMalformed(field), line);
                }
                self.network.has_bssid = !is_any;
            }
            Field::Priority => {
                let priority = self.read_number(field, value, i32::MIN..=i32::MAX, line);
                self.network.priority =
                    priority.map_or(Value::Unreadable, |priority| Value::Set(priority, line));
            }
            Field::Disabled => {
                let disabled = self.read_number(field, value, 0..=2, line);
                self.network.disabled = disabled.is_some_and(|disabled| disabled != 0);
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
            Text::Encoded(_) => {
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
        let mut methods = Methods::NONE;
        let mut weak = false;
        let mut not_judged = false;
        let mut count = 0_usize;
        for word in text::words(value) {
            match word {
                b"TLS" | b"UNAUTH-TLS" => methods.certificate = true,
                b"TTLS" => methods.ttls = true,
                b"PEAP" => methods.peap = true,
                b"FAST" => methods.fast = true,
                b"TEAP" => methods.teap = true,
                b"MD5" | b"MSCHAPV2" | b"LEAP" | b"OTP" | b"GTC" => weak = true,
                b"PWD" | b"SIM" | b"AKA" | b"AKA'" | b"PSK" | b"GPSK" | b"SAKE" | b"EKE"
                | b"PAX" | b"IKEV2" => {}
                b"WSC" | b"TNC" | b"VENDOR-TEST" => not_judged = true,
                _ => {
                    self.network.has_login = true;
                    self.network.methods = self.checked(Field::Eap, None, line);
                    return;
                }
            }
            count = count.saturating_add(1);
        }
        methods.certificate |= methods.has_tunnel();
        self.network.has_login = true;
        self.network.methods = Value::Set(methods, line);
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
        let accepts_open = akms.has(Akms::NONE) && wep.is_none();
        if (accepts_open || dot1x || self.network.has_owe_fallback(akms))
            && !self.network.has_ssid
            && !self.network.has_bssid
            && !self.network.is_other_mode
        {
            self.note(FindingKind::SsidAny, start);
        }
        self.judge_priority(akms);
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
            if self.network.has_owe_fallback(akms) {
                let line = self.network.owe_only.line_or(line);
                self.note(FindingKind::OweFallback, line);
            }
        }

        let mfp = match self.network.mfp {
            Value::Set(mfp, _) => Some(mfp),
            Value::Unreadable => None,
            Value::Unset if self.network.ocv => self.shared.pmf.map(|pmf| pmf.max(1)),
            Value::Unset => self.shared.pmf,
        };
        let line = self.network.mfp.line_or(start);
        match mfp {
            None | Some(2) => {}
            Some(_) if modern => self.note(FindingKind::MfpNotRequired, line),
            Some(0) => self.note(FindingKind::MfpOff, line),
            Some(_) => {}
        }
    }

    /// Compares the priority of a network without WPA with the protected ones. A
    /// network that the program does not join by itself does not take part.
    fn judge_priority(&mut self, akms: Akms) {
        if self.network.disabled || self.network.is_other_mode {
            return;
        }
        let priority = match self.network.priority {
            Value::Set(priority, _) => priority,
            Value::Unset => 0,
            Value::Unreadable => return,
        };
        let wpa = Akms::PSK.with(Akms::SAE).with(Akms::EAP).with(Akms::OWE);
        if akms.has(Akms::NONE.with(Akms::DOT1X)) {
            if self.shared.protected.is_some_and(|lowest| priority > lowest) {
                let line = self.network.priority.line_or(self.block_line);
                self.note(FindingKind::WeakPreferred, line);
            }
        } else if akms.has(wpa) && !self.network.has_owe_fallback(akms) {
            let lowest = self.found.protected.map_or(priority, |lowest| lowest.min(priority));
            self.found.protected = Some(lowest);
        }
    }

    /// Reports what concerns the login with 802.1X.
    fn judge_login(&mut self) {
        let line = self.network.methods.line_or(self.block_line);
        let methods = match self.network.methods {
            Value::Set(methods, _) => methods,
            Value::Unset => Methods::DEFAULT,
            Value::Unreadable => Methods::UNKNOWN,
        };
        let is_verified = !methods.certificate || self.judge_server(line);
        if let Value::Set(phase1, line) = self.network.phase1 {
            self.judge_phase1(phase1, methods, line);
        }
        if methods.has_tunnel() {
            self.judge_inner(methods, is_verified, line);
            if let (Some(line), false) =
                (self.network.identity, self.network.has_anonymous_identity)
            {
                self.note(FindingKind::IdentityClear, line);
            }
        }
    }

    /// Reports how the login server is verified. `false` if anybody can pose as it.
    fn judge_server(&mut self, line: u32) -> bool {
        let source = match (self.network.ca_cert, self.network.ca_path) {
            (Some((Ca::Unusable, line)), _) => {
                self.note(FindingKind::CaUnusable(Field::CaCert), line);
                return true;
            }
            (Some((Ca::OneServer, _)), _) => return true,
            (Some((Ca::Authority, line)), _) | (None, Some(line)) => line,
            (None, None) => {
                self.note(FindingKind::CaMissing, line);
                return false;
            }
        };
        if self.network.names.is_empty() {
            self.note(FindingKind::ServerNameMissing, source);
        }
        true
    }

    fn judge_phase1(&mut self, phase1: Phase1, methods: Methods, line: u32) {
        if phase1.canned_success {
            self.note(FindingKind::CannedSuccess, line);
        }
        if methods.certificate && phase1.tls.is_old {
            self.note(FindingKind::TlsOld(Field::Phase1), line);
        }
        if methods.certificate && phase1.tls.is_relaxed {
            self.note(FindingKind::TlsCheckRelaxed(Field::Phase1), line);
        }
        if methods.peap && phase1.inner_auth_off {
            self.note(FindingKind::InnerAuthOff, line);
        }
        if (methods.fast && phase1.fast_unchecked) || (methods.teap && phase1.teap_unchecked) {
            self.note(FindingKind::PacUnauthenticated, line);
        }
        if phase1.has_more {
            self.note(FindingKind::SettingNotJudged, line);
        }
    }

    /// Reports what concerns the login inside a tunnel.
    fn judge_inner(&mut self, methods: Methods, is_verified: bool, line: u32) {
        let (phase2, line) = match self.network.phase2 {
            Value::Set(phase2, line) => (phase2, line),
            Value::Unset => (Phase2::UNSET, line),
            Value::Unreadable => return,
        };
        let mut is_refused = true;
        let mut plaintext = false;
        let mut tls = false;
        for (is_allowed, inner) in [
            (methods.peap || methods.fast || methods.teap, phase2.inner),
            (methods.ttls, phase2.ttls),
        ] {
            if !is_allowed {
                continue;
            }
            match inner {
                Inner::Refused => continue,
                Inner::Any => {
                    plaintext = true;
                    // Without a key, the program leaves out TLS.
                    tls |= self.network.has_private_key2;
                }
                Inner::Chosen {
                    plaintext: is_chosen,
                    tls: has_tls,
                } => {
                    plaintext |= is_chosen;
                    tls |= has_tls;
                }
            }
            is_refused = false;
        }
        if is_refused {
            self.note(FindingKind::ValueMalformed(Field::Phase2), line);
            return;
        }
        // TEAP also answers a request for name and password outside of EAP.
        plaintext |= methods.teap && phase2.inner != Inner::Refused;
        if plaintext {
            let kind = if is_verified {
                FindingKind::InnerPlaintext
            } else {
                FindingKind::InnerPlaintextUnverified
            };
            self.note(kind, line);
        }
        if tls {
            self.judge_inner_tls(phase2, line);
        }
        if phase2.has_more {
            self.note(FindingKind::SettingNotJudged, line);
        }
    }

    fn judge_inner_tls(&mut self, phase2: Phase2, line: u32) {
        match self.network.ca_cert2 {
            Some((Ca::Unusable, line)) => {
                self.note(FindingKind::CaUnusable(Field::CaCert2), line);
            }
            None if self.network.ca_path2.is_none() => {
                self.note(FindingKind::InnerCaMissing, line);
            }
            _ => {}
        }
        if phase2.tls.is_old {
            self.note(FindingKind::TlsOld(Field::Phase2), line);
        }
        if phase2.tls.is_relaxed {
            self.note(FindingKind::TlsCheckRelaxed(Field::Phase2), line);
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

/// Whether the value begins with six bytes such as `02:00:00:00:00:01`. The program
/// ignores what follows.
fn starts_with_address(value: &[u8]) -> bool {
    value.get(..17).is_some_and(|address| {
        address.iter().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                *byte == b':'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    })
}

/// Whether the path of a library is in a place where users other than root can
/// usually write. Only the text of the path is known, not the rights of the file.
fn others_can_write(path: &[u8]) -> bool {
    // The system looks for a name without `/` in its own directories.
    if !path.contains(&b'/') {
        return false;
    }
    let mut parts = path
        .split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".");
    if !path.starts_with(b"/") || parts.clone().any(|part| part == b"..") {
        return true;
    }
    matches!(
        (parts.next(), parts.next()),
        (Some(b"tmp" | b"home"), _)
            | (Some(b"var"), Some(b"tmp"))
            | (Some(b"dev"), Some(b"shm"))
            | (Some(b"run"), Some(b"user"))
    )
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
    let escaped = value
        .strip_prefix(b"P\"")
        .and_then(|rest| rest.strip_suffix(b"\""));
    match escaped {
        Some(b"") => Text::Nothing,
        Some(text) => Text::Encoded(Decoded::escapes(text)),
        None if value.len() % 2 == 0 && value.iter().all(u8::is_ascii_hexdigit) => {
            Text::Encoded(Decoded::digits(value))
        }
        None => Text::Malformed,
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
        assert!(matches!(parse_text(b"P\"\""), Text::Nothing));
        assert!(matches!(parse_text(b"P\"a\\n\""), Text::Encoded(_)));
        assert!(matches!(parse_text(b"6162"), Text::Encoded(_)));
        for value in [&b"\"a"[..], b"\"", b"P\"", b"616", b"abcg", b"\"a\" "] {
            assert!(matches!(parse_text(value), Text::Malformed), "{value:?}");
        }
        for value in [&b"\"ab\""[..], b"P\"\\x61b\"", b"6162"] {
            assert!(parse_text(value).decoded().eq(*b"ab"), "{value:?}");
        }
        // A zero byte ends the text.
        assert!(!parse_text(b"0061").is_given());
        assert!(!parse_text(b"\"a").is_given());
    }

    #[test]
    fn addresses() {
        for (value, expected) in [
            (&b"02:00:00:00:00:01"[..], true),
            (b"02:00:00:00:00:0A/ff", true),
            (b"02:00:00:00:00:1", false),
            (b"02-00-00-00-00-01", false),
            (b"2:000:00:00:00:01", false),
            (b"020000000001", false),
            (b"", false),
        ] {
            assert_eq!(starts_with_address(value), expected, "{value:?}");
        }
    }

    #[test]
    fn places_of_libraries() {
        for (path, expected) in [
            (&b"/usr/lib/example.so"[..], false),
            (b"/tmpfiles/example.so", false),
            (b"/var/lib/tmp/example.so", false),
            (b"/dev/example.so", false),
            (b"example.so", false),
            (b"", false),
            (b"/tmp/example.so", true),
            (b"//tmp//example.so", true),
            (b"/./tmp/example.so", true),
            (b"/var/tmp/example.so", true),
            (b"/dev/shm/example.so", true),
            (b"/run/user/1000/example.so", true),
            (b"/home/user/example.so", true),
            (b"/usr/lib/../../tmp/example.so", true),
            (b"/usr/lib/a..b/example.so", false),
            (b"lib/example.so", true),
            (b"./example.so", true),
        ] {
            assert_eq!(others_can_write(path), expected, "{path:?}");
        }
    }
}
