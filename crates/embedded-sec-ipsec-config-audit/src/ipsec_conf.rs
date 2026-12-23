//! Reads and judges `ipsec.conf`. `left` is taken as this device, unless the policy says
//! that it is `right`.

use crate::auth::{self, Connection, Method, Round, Rounds};
use crate::finding::{Finding, FindingKind, Once, Place, Report, Severity};
use crate::policy::{Format, Policy, Side, Source};
use crate::proposal::{self, Protocol};
use crate::reader;
use crate::strongswan::LEVELS;
use crate::table::{Section, Table, View, INHERITED, ROOT};
use crate::text::{self, Peers};
use crate::totals::{
    add, check_files, has_format, judge_replay_window, mark, report_cut, unknown, worse_switch,
    Totals,
};
use crate::traffic::{report_not_installed, Mode, Traffic};

/// Types of sections.
const TYPES: &[&str] = &["ca", "config", "conn"];

const SETUP: &[&str] = &[
    "also",
    "cachecrls",
    "charondebug",
    "strictcrlpolicy",
    "uniqueids",
];

const AUTHORITY: &[&str] = &[
    "also",
    "auto",
    "cacert",
    "certuribase",
    "crluri",
    "crluri1",
    "crluri2",
    "ocspuri",
    "ocspuri1",
    "ocspuri2",
];

const CONNECTION: &[&str] = &[
    "aaa_identity",
    "aggressive",
    "ah",
    "also",
    "authby",
    "auto",
    "closeaction",
    "compress",
    "dpdaction",
    "dpddelay",
    "dpdtimeout",
    "eap_identity",
    "esp",
    "forceencaps",
    "fragmentation",
    "ike",
    "ikedscp",
    "ikelifetime",
    "inactivity",
    "installpolicy",
    "keyexchange",
    "keyingtries",
    "lifebytes",
    "lifepackets",
    "lifetime",
    "marginbytes",
    "marginpackets",
    "margintime",
    "mark",
    "mark_in",
    "mark_out",
    "me_peerid",
    "mediated_by",
    "mediation",
    "mobike",
    "modeconfig",
    "reauth",
    "rekey",
    "rekeyfuzz",
    "replay_window",
    "reqid",
    "sha256_96",
    "tfc",
    "type",
    "xauth",
    "xauth_identity",
];

/// Settings that begin with `left` or `right`, without that.
const SIDE: &[&str] = &[
    "",
    "allowany",
    "auth",
    "auth2",
    "ca",
    "ca2",
    "cert",
    "cert2",
    "certpolicy",
    "dns",
    "firewall",
    "groups",
    "groups2",
    "hostaccess",
    "id",
    "id2",
    "ikeport",
    "protoport",
    "sendcert",
    "sigkey",
    "sourceip",
    "subnet",
    "updown",
];

// Not inlined, so that the table leaves the stack at the end.
#[inline(never)]
pub(crate) fn audit(
    sources: &[Source<'_>],
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    if !has_format(sources, Format::IpsecConf) {
        return;
    }
    let mut table = Table::new();
    for (file, source) in sources.iter().enumerate() {
        if source.format == Format::IpsecConf {
            read(&mut table, file, source.text, policy, report);
        }
    }
    let mut once = Once::new(report);
    let report: &mut dyn Report = &mut once;
    table.check(TYPES, report);
    for name in TYPES {
        if let Some(sections) = table.find(ROOT, name.as_bytes()) {
            check_also(&table, sections, report);
        }
    }

    let revocation = judge_setup(&table, report);
    if let Some(authorities) = table.find(ROOT, b"ca") {
        for (_, view) in table.children(table.view(authorities)) {
            check_names(&table, &view, |key| is_one_of(key, AUTHORITY), report);
            check_files(&table, &view, &["cacert"], report);
        }
    }

    let mut has_connection = false;
    let mut certificate = None;
    if let Some(connections) = table.find(ROOT, b"conn") {
        for (name, own) in table.children(table.view(connections)) {
            check_names(&table, &own, is_connection_setting, report);
            if name == b"%default" {
                continue;
            }
            has_connection = true;
            if !totals.spend(own.place, report) {
                break;
            }
            let view = inherit(&table, connections, name, own.place);
            report_cut(&view, report);
            let auto = table.get(&view, "auto");
            match auto.map(|setting| setting.value) {
                Some(b"add" | b"route" | b"start") => {}
                None | Some(b"ignore") => {
                    // Often only there for others to refer to.
                    if !is_referred_to(&table, connections, name) {
                        totals.not_loaded.add(own.place, "auto");
                    }
                    continue;
                }
                Some(_) => {
                    let place = auto.map_or(own.place, |setting| setting.place);
                    reader::malformed(place, "auto", report);
                }
            }
            let found = judge_connection(&table, &view, policy, totals, report);
            certificate = certificate.or(found);
        }
    }
    if !has_connection {
        report.add(Finding::new(Severity::Info, FindingKind::NoConnections).option("conn"));
    }
    if let Some(place) = certificate {
        match revocation {
            Revocation::Strict => {}
            Revocation::IfUri(place) => totals.if_uri.add(place, "strictcrlpolicy"),
            Revocation::Relaxed(set) => {
                totals.relaxed.add(set.unwrap_or(place), "strictcrlpolicy");
            }
        }
    }
}

fn is_one_of(key: &[u8], known: &[&str]) -> bool {
    known.iter().any(|name| name.as_bytes() == key)
}

fn is_connection_setting(key: &[u8]) -> bool {
    let side = key
        .strip_prefix(b"left")
        .or_else(|| key.strip_prefix(b"right"));
    is_one_of(key, CONNECTION) || side.is_some_and(|rest| is_one_of(rest, SIDE))
}

fn check_names(
    table: &Table<'_>,
    view: &View,
    is_known: impl Fn(&[u8]) -> bool,
    report: &mut dyn Report,
) {
    for setting in table.settings(*view) {
        if !is_known(setting.key) {
            unknown(setting.place, report);
        }
    }
}

// Reading.

fn read<'a>(
    table: &mut Table<'a>,
    file: usize,
    text: &'a [u8],
    policy: &Policy,
    report: &mut dyn Report,
) {
    let mut section = None;
    let mut lines = reader::lines(file, text);
    while let Some((place, raw)) = lines.next() {
        let line = without_comment(raw);
        let (word, rest) = text::first_word(line);
        if word.is_empty() {
            continue;
        }
        let mut malformed =
            || report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
        let is_indented = raw.first().is_some_and(|byte| text::is_blank(*byte));
        if word == b"include" && !rest.starts_with(b"=") {
            report.add(Finding::new(policy.further_file(), FindingKind::Include).at(place));
            continue;
        }
        if is_one_of(word, TYPES) && !rest.starts_with(b"=") {
            let is_one_word = !rest.is_empty() && !rest.iter().any(|byte| text::is_blank(*byte));
            if is_indented || !is_one_word {
                malformed();
            }
            section = open(table, word, rest, place, report);
            continue;
        }
        let Some(equals) = line.iter().position(|byte| *byte == b'=') else {
            malformed();
            continue;
        };
        let key = text::trim(line.get(..equals).unwrap_or(&[]));
        let value = text::trim(line.get(equals.saturating_add(1)..).unwrap_or(&[]));
        if key.is_empty() || key.iter().any(|byte| text::is_blank(*byte)) {
            malformed();
            continue;
        }
        if !is_indented {
            malformed();
        }
        if matches!(value, [b'"', quoted @ ..] if text::quote_end(quoted).is_none()) {
            skip_continued(raw, &mut lines);
        }
        let value = unquote(value, place, report);
        // Without a section, the start of it was malformed or did not fit.
        let Some(section) = section else {
            report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
            continue;
        };
        if key == b"also" {
            table.push(section, key, value, place);
        } else if let Some(earlier) = table.set(section, key, value, place) {
            // The manual does not say which one counts.
            report.add(
                Finding::new(Severity::Medium, FindingKind::SettingRepeated)
                    .at(place)
                    .related(earlier),
            );
        }
    }
}

/// The line up to a `#` at its start or after white space, outside of quotes.
fn without_comment(line: &[u8]) -> &[u8] {
    let mut is_quoted = false;
    let mut is_escaped = false;
    let mut previous = b' ';
    for (index, byte) in line.iter().enumerate() {
        match byte {
            _ if is_escaped => is_escaped = false,
            b'\\' if is_quoted => is_escaped = true,
            b'"' => is_quoted = !is_quoted,
            b'#' if !is_quoted && text::is_blank(previous) => {
                return line.get(..index).unwrap_or(line);
            }
            _ => {}
        }
        previous = *byte;
    }
    line
}

/// Skips the lines that continue a quoted value, so that they are not taken for
/// settings. By the manual, a backslash ends each line but the last. The parts cannot
/// be joined without a copy, so that such a value is reported as not judged completely.
fn skip_continued<'a>(mut raw: &'a [u8], lines: &mut impl Iterator<Item = (Place, &'a [u8])>) {
    while raw.strip_suffix(b"\r").unwrap_or(raw).ends_with(b"\\") {
        match lines.next() {
            Some((_, next)) if text::quote_end(next).is_none() => raw = next,
            _ => break,
        }
    }
}

/// Removes the quotes around a value.
fn unquote<'a>(value: &'a [u8], place: Place, report: &mut dyn Report) -> &'a [u8] {
    let mut add = |severity, kind| report.add(Finding::new(severity, kind).at(place));
    let [b'"', quoted @ ..] = value else {
        if value.contains(&b'"') {
            add(Severity::Medium, FindingKind::LineMalformed);
        }
        return value;
    };
    let Some(end) = text::quote_end(quoted) else {
        add(Severity::High, FindingKind::QuoteOpen);
        return text::trim(quoted.strip_suffix(b"\\").unwrap_or(quoted));
    };
    if end.saturating_add(1) != quoted.len() {
        add(Severity::Medium, FindingKind::LineMalformed);
    }
    text::trim(quoted.get(..end).unwrap_or(quoted))
}

/// Opens the section with this type and name.
fn open<'a>(
    table: &mut Table<'a>,
    kind: &'a [u8],
    name: &'a [u8],
    place: Place,
    report: &mut dyn Report,
) -> Option<Section> {
    let (parent, _) = table.open(ROOT, kind, place)?;
    if kind == b"config" && name != b"setup" {
        report.add(Finding::new(Severity::Medium, FindingKind::SectionUnused).at(place));
    }
    let (section, is_new) = table.open(parent, name, place)?;
    if !is_new {
        report.add(
            Finding::new(Severity::Low, FindingKind::SectionRepeated)
                .at(place)
                .related(table.place(section)),
        );
    }
    Some(section)
}

// Inheritance.

/// Reports sections that are referred to and do not exist.
fn check_also(table: &Table<'_>, sections: Section, report: &mut dyn Report) {
    for (_, view) in table.children(table.view(sections)) {
        for setting in table.settings(view) {
            if setting.key == b"also" && table.find(sections, setting.value).is_none() {
                let kind = FindingKind::ReferenceMissing;
                add(Severity::Medium, kind, setting.place, "also", report);
            }
        }
    }
}

fn is_referred_to(table: &Table<'_>, sections: Section, name: &[u8]) -> bool {
    table.children(table.view(sections)).any(|(_, view)| {
        table
            .settings(view)
            .any(|setting| setting.key == b"also" && setting.value == name)
    })
}

/// A connection with everything it inherits: its own settings count first, then those
/// of the last `also`, and `%default` at the end.
fn inherit(table: &Table<'_>, connections: Section, name: &[u8], place: Place) -> View {
    let mut view = View::new(place);
    for name in [name, b"%default"] {
        if let Some(section) = table.find(connections, name) {
            expand(table, connections, section, &mut view);
        }
    }
    view
}

/// Adds a section and those it refers to. The depth is limited by the size of the
/// view.
fn expand(table: &Table<'_>, connections: Section, section: Section, view: &mut View) {
    if !view.push(section) {
        return;
    }
    let mut targets = [None; INHERITED];
    let mut count = 0;
    for setting in table.settings_of(section) {
        if setting.key != b"also" {
            continue;
        }
        if let Some(target) = table.find(connections, setting.value) {
            if let Some(slot) = targets.get_mut(count) {
                *slot = Some(target);
                count += 1;
            } else {
                view.is_cut = true;
            }
        }
    }
    for target in targets.into_iter().flatten().rev() {
        expand(table, connections, target, view);
    }
}

// Judging.

/// Meaning of `strictcrlpolicy`, with its place.
enum Revocation {
    Strict,
    IfUri(Place),
    Relaxed(Option<Place>),
}

fn judge_setup(table: &Table<'_>, report: &mut dyn Report) -> Revocation {
    let setup = table
        .find(ROOT, b"config")
        .and_then(|config| table.find(config, b"setup"));
    let Some(setup) = setup else {
        return Revocation::Relaxed(None);
    };
    let view = table.view(setup);
    check_names(table, &view, |key| is_one_of(key, SETUP), report);
    if let Some(setting) = table.get(&view, "charondebug") {
        for entry in text::list(setting.value) {
            let (part, level) = text::first_word(entry);
            if is_one_of(part, &LEVELS) {
                reader::check_log_level(level, setting.place, "charondebug", report);
            } else {
                reader::malformed(setting.place, "charondebug", report);
            }
        }
    }
    let Some(setting) = table.get(&view, "strictcrlpolicy") else {
        return Revocation::Relaxed(None);
    };
    match setting.value {
        b"yes" => Revocation::Strict,
        b"ifuri" => Revocation::IfUri(setting.place),
        value => {
            if value != b"no" {
                reader::malformed(setting.place, "strictcrlpolicy", report);
            }
            Revocation::Relaxed(Some(setting.place))
        }
    }
}

/// Judges a connection that is loaded. Returns the place where it accepts
/// certificates of the peer that could have been revoked.
fn judge_connection(
    table: &Table<'_>,
    view: &View,
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) -> Option<Place> {
    let (own, peer) = match policy.own_side() {
        Some(Side::Right) => (&RIGHT, &LEFT),
        Some(Side::Left) => (&LEFT, &RIGHT),
        None => {
            if let Some(setting) = table.get(view, LEFT.address) {
                if text::peers(setting.value).have_host {
                    totals.assumed_side.add(setting.place, LEFT.address);
                }
            }
            (&LEFT, &RIGHT)
        }
    };
    let mut peers = table
        .get(view, peer.address)
        .map_or(Peers::ANY, |setting| text::peers(setting.value));
    peers.are_many |= worse_switch(table, view, peer.allow_any, true, report).is_some();
    let has_mark = |option: &str| {
        mark(table, view, "mark") == Some(true) || mark(table, view, option) == Some(true)
    };

    let kind = table.get(view, "type");
    let kind_place = kind.map_or(view.place, |setting| setting.place);
    let mode = match kind.map(|setting| setting.value) {
        None | Some(b"tunnel") => Mode::Tunnel,
        Some(b"transport" | b"transport_proxy") => Mode::Transport,
        Some(b"passthrough") => Mode::Pass,
        Some(b"drop") => Mode::Drop,
        Some(_) => {
            reader::malformed(kind_place, "type", report);
            Mode::Tunnel
        }
    };
    Traffic {
        place: kind_place,
        mode,
        mode_option: "type",
        local: (table.get(view, own.subnet), own.subnet),
        remote: (table.get(view, peer.subnet), peer.subnet),
        has_many_peers: peers.are_many,
        is_marked_in: has_mark("mark_in"),
        is_marked_out: has_mark("mark_out"),
    }
    .judge(report);
    // A connection without `auto` is not judged.
    let start = table
        .get(view, "auto")
        .filter(|setting| setting.value != b"route");
    if mode.is_shunt() {
        if start.is_some() {
            report_not_installed(mode, kind_place, "auto", report);
        }
        return None;
    }

    let authby = judge_authby(table, view, report);
    if authby.is_never {
        // No tunnel is ever negotiated.
        return None;
    }
    let local = judge_side(table, view, own, None, &authby, report);
    let remote = judge_side(table, view, peer, Some(peers), &authby, report);
    for round in local.iter().chain(remote.iter()) {
        if round.method == Method::Shared {
            totals.shared_key = totals.shared_key.or(Some(round.place));
        }
    }
    let is_pinned = [peer.cert, peer.sigkey]
        .iter()
        .any(|option| table.get(view, option).is_some());
    let certificate = remote
        .iter()
        .find(|round| matches!(round.method, Method::Key | Method::Any))
        .filter(|_| !is_pinned)
        .map(|round| round.place);

    let version = table.get(view, "keyexchange");
    let version_place = version.map_or(view.place, |setting| setting.place);
    let has_ikev1 = match version.map(|setting| setting.value) {
        Some(b"ikev2") => false,
        // The manual of all versions says that both are accepted.
        None | Some(b"ike" | b"ikev1") => true,
        Some(_) => {
            reader::malformed(version_place, "keyexchange", report);
            true
        }
    };
    Connection {
        place: view.place,
        ikev1: has_ikev1.then_some((version_place, "keyexchange")),
        aggressive: worse_switch(table, view, "aggressive", true, report),
        peers,
        local,
        remote,
    }
    .judge(report);

    judge_suites(table, view, "ike", Protocol::Ike, policy, report);
    let has_ah = table.get(view, "ah").is_some();
    if has_ah {
        judge_suites(table, view, "ah", Protocol::Ah, policy, report);
    }
    if !has_ah || table.get(view, "esp").is_some() {
        judge_suites(table, view, "esp", Protocol::Esp, policy, report);
    }
    judge_rest(table, view, totals, report);
    if let (Some(setting), true) = (start, peers.have_host) {
        // A mark only holds traffic back together with a suitable interface or firewall.
        let severity = if has_mark("mark_out") {
            Severity::Info
        } else {
            Severity::Low
        };
        add(severity, FindingKind::NoTrap, setting.place, "auto", report);
    }
    certificate
}

fn judge_rest(table: &Table<'_>, view: &View, totals: &mut Totals, report: &mut dyn Report) {
    if let Some(place) = worse_switch(table, view, "installpolicy", false, report) {
        add(Severity::Medium, FindingKind::PoliciesOff, place, "installpolicy", report);
    }
    if let Some(place) = worse_switch(table, view, "rekey", false, report) {
        add(Severity::Low, FindingKind::NoRekey, place, "rekey", report);
    }
    // The manual does not say what zero means, so nothing is known about the end.
    for option in ["ikelifetime", "lifetime"] {
        if let Some(setting) = table.get(view, option) {
            if text::is_zero(setting.value) == Some(true) {
                add(Severity::Low, FindingKind::NoRekey, setting.place, option, report);
            }
        }
    }
    judge_replay_window(table.get(view, "replay_window"), report);
    if let Some(place) = worse_switch(table, view, "mediation", true, report) {
        add(Severity::Info, FindingKind::NotJudged, place, "mediation", report);
    }
    for option in ["leftupdown", "rightupdown"] {
        if let Some(setting) = table.get(view, option) {
            totals.programs.add(setting.place, option);
        }
    }
    let files = [
        "leftupdown",
        "rightupdown",
        LEFT.cert,
        LEFT.cert2,
        LEFT.sigkey,
        RIGHT.cert,
        RIGHT.cert2,
        RIGHT.sigkey,
    ];
    check_files(table, view, &files, report);
}

/// Judges algorithms. Those of the daemon are added if there is no `!` at the end.
fn judge_suites(
    table: &Table<'_>,
    view: &View,
    option: &'static str,
    protocol: Protocol,
    policy: &Policy,
    report: &mut dyn Report,
) {
    let mut place = view.place;
    if let Some(setting) = table.get(view, option) {
        place = setting.place;
        let strict = setting.value.strip_suffix(b"!");
        let suites = strict.unwrap_or(setting.value);
        proposal::judge(suites, protocol, false, place, option, report);
        if strict.is_some() {
            return;
        }
    }
    let severity = policy.default_proposals().unwrap_or(Severity::Info);
    add(severity, FindingKind::NotStrict, place, option, report);
    if protocol != Protocol::Ike {
        add(Severity::Low, FindingKind::NoForwardSecrecy, place, option, report);
    }
}

/// Names of the settings of one side.
struct Names {
    address: &'static str,
    allow_any: &'static str,
    subnet: &'static str,
    auth: [&'static str; 2],
    id: [&'static str; 2],
    groups: [&'static str; 2],
    cert: &'static str,
    cert2: &'static str,
    cert_policy: &'static str,
    sigkey: &'static str,
}

const LEFT: Names = Names {
    address: "left",
    allow_any: "leftallowany",
    subnet: "leftsubnet",
    auth: ["leftauth", "leftauth2"],
    id: ["leftid", "leftid2"],
    groups: ["leftgroups", "leftgroups2"],
    cert: "leftcert",
    cert2: "leftcert2",
    cert_policy: "leftcertpolicy",
    sigkey: "leftsigkey",
};

const RIGHT: Names = Names {
    address: "right",
    allow_any: "rightallowany",
    subnet: "rightsubnet",
    auth: ["rightauth", "rightauth2"],
    id: ["rightid", "rightid2"],
    groups: ["rightgroups", "rightgroups2"],
    cert: "rightcert",
    cert2: "rightcert2",
    cert_policy: "rightcertpolicy",
    sigkey: "rightsigkey",
};

/// What `authby` says for sides without a setting of their own.
struct AuthBy {
    place: Place,
    method: Method,
    is_never: bool,
    has_xauth: bool,
    /// Whether this device checks the XAuth password, and not the peer.
    is_xauth_server: bool,
}

fn judge_authby(table: &Table<'_>, view: &View, report: &mut dyn Report) -> AuthBy {
    let mut result = AuthBy {
        place: view.place,
        method: Method::Key,
        is_never: false,
        has_xauth: false,
        is_xauth_server: false,
    };
    if let Some(setting) = table.get(view, "authby") {
        result.place = setting.place;
        match setting.value {
            b"pubkey" | b"rsasig" | b"ecdsasig" => {}
            b"psk" | b"secret" => result.method = Method::Shared,
            b"never" => {
                // A side with a setting of its own does not use this one.
                result.is_never = [LEFT.auth[0], RIGHT.auth[0]]
                    .iter()
                    .all(|option| table.get(view, option).is_none());
                result.method = Method::Any;
            }
            b"xauthrsasig" => result.has_xauth = true,
            b"xauthpsk" => {
                result.method = Method::Shared;
                result.has_xauth = true;
            }
            _ => {
                reader::malformed(setting.place, "authby", report);
                result.method = Method::Any;
            }
        }
    }
    if let Some(setting) = table.get(view, "xauth") {
        match setting.value {
            b"client" => {}
            b"server" => result.is_xauth_server = true,
            _ => reader::malformed(setting.place, "xauth", report),
        }
    }
    result
}

/// The rounds of authentication of one side. `peers` is `None` for this device.
fn judge_side(
    table: &Table<'_>,
    view: &View,
    side: &Names,
    peers: Option<Peers>,
    authby: &AuthBy,
    report: &mut dyn Report,
) -> Rounds {
    let mut rounds = Rounds::NONE;
    let is_set = |option: &str| table.get(view, option).is_some();
    let names = side.auth.into_iter().zip(side.id).zip(side.groups);
    let mut identity = None;
    for (index, ((option, id), groups)) in names.enumerate() {
        identity = table.get(view, id).or(identity);
        let has_certificate = if index == 0 {
            is_set(side.cert) || is_set(side.sigkey)
        } else {
            is_set(side.cert2)
        };
        let is_any_name = match identity {
            Some(setting) => {
                // A `%` in front only changes what is sent.
                let rest = setting.value.strip_prefix(b"%").unwrap_or(setting.value);
                text::is_any_identity(setting.value) || text::is_any_identity(rest)
            }
            // Otherwise the address or the subject of the certificate is the name.
            None => peers.is_some_and(|peers| peers.are_many) && !has_certificate,
        };
        let is_any_name =
            is_any_name && !has_certificate && !is_set(groups) && !is_set(side.cert_policy);
        let (method, place, option) = if let Some(setting) = table.get(view, option) {
            let mut auth = auth::parse(setting.value);
            if matches!(auth.method, Method::Never) {
                // A word for `authby`.
                auth.method = Method::Any;
                auth.is_clear = false;
            }
            auth::report_constraints(auth, setting.place, option, report);
            (auth.method, setting.place, option)
        } else if index == 0 {
            (authby.method, authby.place, "authby")
        } else if authby.has_xauth && authby.is_xauth_server == peers.is_some() {
            (Method::Xauth, authby.place, "authby")
        } else {
            continue;
        };
        let round = Round {
            method,
            place,
            option,
            is_any_name,
        };
        rounds.push(round, report);
    }
    rounds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::vec::Vec;

    /// Lines with the codes that reading them gives.
    fn codes(text: &str) -> Vec<(u32, &'static str)> {
        let mut table = Table::new();
        let mut findings = Findings::<16>::new();
        read(&mut table, 0, text.as_bytes(), &Policy::new(), &mut findings);
        findings
            .iter()
            .map(|finding| {
                let line = finding.place.map_or(0, |place| place.line);
                (line, finding.kind.code())
            })
            .collect()
    }

    #[test]
    fn well_formed_lines() {
        let text = "# comment\nconfig setup\n\tuniqueids = no # comment\n\nconn a\n  # comment\n\
                    \u{20} left=192.0.2.1\n  rightid=\"C=CH, CN=a # b\"\n  also=b\n  also=c\n\
                    conn a=b\n  auto=add\n";
        assert!(codes(text).is_empty());
    }

    #[test]
    fn malformed_lines() {
        for (text, line, code) in [
            ("conn a\nleft=1\n", 2, "IPS-LINE-MALFORMED"),
            (" conn a\n left=1\n", 1, "IPS-LINE-MALFORMED"),
            ("conn\n left=1\n", 1, "IPS-LINE-MALFORMED"),
            ("conn a b\n left=1\n", 1, "IPS-LINE-MALFORMED"),
            (" left=1\n", 1, "IPS-LINE-MALFORMED"),
            ("conn a\n left\n", 2, "IPS-LINE-MALFORMED"),
            ("conn a\n =1\n", 2, "IPS-LINE-MALFORMED"),
            ("conn a\n left right=1\n", 2, "IPS-LINE-MALFORMED"),
            ("conn a\n left=\"1\" 2\n", 2, "IPS-LINE-MALFORMED"),
            ("conn a\n left=1 \"2\"\n", 2, "IPS-LINE-MALFORMED"),
            ("conn a\n left=\"1\n", 2, "IPS-QUOTE-OPEN"),
            // Lines that belong to the value are not read as settings.
            ("conn a\n ike=\"1,\\\n2,\\\r\n3\"\n left=1\n", 2, "IPS-QUOTE-OPEN"),
            ("conn a\n ike=\"1,\\\n", 2, "IPS-QUOTE-OPEN"),
            ("conn a\n left=1\n left=2\n", 3, "IPS-SETTING-REPEATED"),
            ("conn a\nconn a\n", 2, "IPS-SECTION-REPEATED"),
            ("config other\n", 1, "IPS-SECTION-UNUSED"),
            ("include a.conf\n", 1, "IPS-INCLUDE"),
        ] {
            assert_eq!(codes(text), [(line, code)], "{text}");
        }
    }

    #[test]
    fn reading_goes_on_after_a_continued_value() {
        // The third line ends the value, with or without a backslash behind the quote.
        for end in ["2\"", "2\" \\"] {
            let text = std::format!("conn a\n ike=\"1,\\\n{end}\n left\n");
            assert_eq!(codes(&text), [(2, "IPS-QUOTE-OPEN"), (4, "IPS-LINE-MALFORMED")]);
        }
        // Without a backslash, the value ends with its line.
        let text = "conn a\n ike=\"1,\n left\n";
        assert_eq!(codes(text), [(2, "IPS-QUOTE-OPEN"), (3, "IPS-LINE-MALFORMED")]);
    }

    #[test]
    fn order_of_inheritance() {
        let text = b"conn %default\n a=default\n b=default\n c=default\n d=default\n\
                     conn one\n a=one\n b=one\n c=one\nconn two\n a=two\n b=two\n\
                     conn x\n a=x\n also=one\n also=two\n";
        let mut table = Table::new();
        let mut findings = Findings::<4>::new();
        read(&mut table, 0, text, &Policy::new(), &mut findings);
        assert!(findings.is_empty());
        let connections = table.find(ROOT, b"conn").expect("there are some");
        let view = inherit(&table, connections, b"x", Place { file: 0, line: 1 });
        let value = |key: &str| table.get(&view, key).map(|setting| setting.value);
        assert_eq!(value("a"), Some(&b"x"[..]));
        assert_eq!(value("b"), Some(&b"two"[..]));
        assert_eq!(value("c"), Some(&b"one"[..]));
        assert_eq!(value("d"), Some(&b"default"[..]));
        assert!(!view.is_cut);
        assert!(is_referred_to(&table, connections, b"one"));
        assert!(!is_referred_to(&table, connections, b"x"));
    }
}
