//! Judges `swanctl.conf`.

use crate::auth::{self, Auth, Connection, Method, Round, Rounds};
use crate::finding::{Finding, FindingKind, Once, Report, Severity};
use crate::policy::{Format, Policy, Source};
use crate::proposal::{self, Protocol};
use crate::reader;
use crate::secret::{self, Purpose};
use crate::syntax;
use crate::table::{Setting, Table, View, ROOT};
use crate::text::{self, Peers};
use crate::totals::{
    add, check_files, has_format, judge_replay_window, mark, report_cut, unknown, worse_switch,
    Totals,
};
use crate::traffic::{report_not_installed, Mode, Traffic};

/// Sections at the top. Others are only there to be referred to.
const TOP: &[&str] = &["authorities", "connections", "pools", "secrets"];

const CONNECTION: &[&str] = &[
    "aggressive",
    "childless",
    "dpd_delay",
    "dpd_timeout",
    "dscp",
    "encap",
    "fragmentation",
    "if_id_in",
    "if_id_out",
    "keyingtries",
    "local_addrs",
    "local_port",
    "mediated_by",
    "mediation",
    "mediation_peer",
    "mobike",
    "ocsp",
    "over_time",
    "pools",
    "ppk_id",
    "ppk_required",
    "proposals",
    "pull",
    "rand_time",
    "reauth_time",
    "rekey_time",
    "remote_addrs",
    "remote_port",
    "send_cert",
    "send_certreq",
    "unique",
    "version",
    "vips",
];

const LOCAL: &[&str] = &[
    "aaa_id", "auth", "certs", "eap_id", "id", "pubkeys", "round", "xauth_id",
];

const REMOTE: &[&str] = &[
    "auth",
    "ca_id",
    "cacerts",
    "cert_policy",
    "certs",
    "eap_id",
    "groups",
    "id",
    "pubkeys",
    "revocation",
    "round",
];

/// Certificates and keys that are named in a section of their own.
const STORED: &[&str] = &["file", "handle", "module", "slot"];

const CHILD: &[&str] = &[
    "ah_proposals",
    "close_action",
    "copy_df",
    "copy_dscp",
    "copy_ecn",
    "dpd_action",
    "esp_proposals",
    "hostaccess",
    "hw_offload",
    "icmp",
    "if_id_in",
    "if_id_out",
    "inactivity",
    "interface",
    "ipcomp",
    "label",
    "label_mode",
    "life_bytes",
    "life_packets",
    "life_time",
    "local_ts",
    "mark_in",
    "mark_in_sa",
    "mark_out",
    "mode",
    "per_cpu_sas",
    "policies",
    "policies_fwd_out",
    "priority",
    "rand_bytes",
    "rand_packets",
    "rand_time",
    "rekey_bytes",
    "rekey_packets",
    "rekey_time",
    "remote_ts",
    "replay_window",
    "reqid",
    "set_mark_in",
    "set_mark_out",
    "sha256_96",
    "start_action",
    "tfc_padding",
    "updown",
];

/// A number can stand for the type of an attribute, too.
const POOL: &[&str] = &[
    "addrs",
    "dhcp",
    "dns",
    "nbns",
    "netmask",
    "p_cscf",
    "server",
    "split_exclude",
    "split_include",
    "subnet",
];

const AUTHORITY: &[&str] = &[
    "cacert",
    "cert_uri_base",
    "crl_uris",
    "file",
    "handle",
    "module",
    "ocsp_uris",
    "slot",
];

/// Start of the name of a section below `secrets`, and what its secret is for.
const SECRETS: [(&str, Purpose); 11] = [
    ("eap", Purpose::Password),
    ("ecdsa", Purpose::Unlock),
    ("ike", Purpose::Shared),
    ("ntlm", Purpose::Hash),
    ("pkcs12", Purpose::Unlock),
    ("pkcs8", Purpose::Unlock),
    ("ppk", Purpose::PostQuantum),
    ("private", Purpose::Unlock),
    ("rsa", Purpose::Unlock),
    ("token", Purpose::Unlock),
    ("xauth", Purpose::Password),
];

// Not inlined, so that the table leaves the stack at the end.
#[inline(never)]
pub(crate) fn audit(
    sources: &[Source<'_>],
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    if !has_format(sources, Format::Swanctl) {
        return;
    }
    let mut table = Table::new();
    syntax::read(&mut table, sources, Format::Swanctl, policy, report);
    let mut once = Once::new(report);
    let report: &mut dyn Report = &mut once;
    table.check(TOP, report);
    let root = table.view(ROOT);
    check_names(&table, &root, &[], report);

    let mut has_connection = false;
    if let Some(connections) = table.child(&root, b"connections") {
        check_names(&table, &connections, &[], report);
        for (_, view) in table.children(connections) {
            has_connection = true;
            if !totals.spend(view.place, report) {
                break;
            }
            judge_connection(&table, &view, policy, totals, report);
        }
    }
    if !has_connection {
        report.add(Finding::new(Severity::Info, FindingKind::NoConnections).option("connections"));
    }
    if let Some(secrets) = table.child(&root, b"secrets") {
        check_names(&table, &secrets, &[], report);
        for (name, view) in table.children(secrets) {
            judge_secret(&table, name, &view, totals, report);
        }
    }
    for (section, known) in [("pools", POOL), ("authorities", AUTHORITY)] {
        if let Some(section) = table.child(&root, section.as_bytes()) {
            check_names(&table, &section, &[], report);
            for (_, view) in table.children(section) {
                check_names(&table, &view, known, report);
                check_files(&table, &view, &["cacert", "file"], report);
            }
        }
    }
}

/// Reports settings with other names, and a section that inherits too much. In pools,
/// a number can stand for the type of an attribute.
fn check_names(table: &Table<'_>, view: &View, known: &[&str], report: &mut dyn Report) {
    report_cut(view, report);
    for setting in table.settings(*view) {
        let is_known = known.iter().any(|name| name.as_bytes() == setting.key)
            || known == POOL && text::decimal(setting.key).is_some();
        if !is_known {
            unknown(setting.place, report);
        }
    }
}

/// Whether a time or number is there and not zero. `None` if it is missing.
fn is_positive(
    table: &Table<'_>,
    view: &View,
    option: &'static str,
    report: &mut dyn Report,
) -> Option<bool> {
    let setting = table.get(view, option)?;
    let is_zero = text::is_zero(setting.value);
    if is_zero.is_none() {
        reader::malformed(setting.place, option, report);
    }
    Some(is_zero == Some(false))
}

fn judge_connection(
    table: &Table<'_>,
    view: &View,
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    check_names(table, view, CONNECTION, report);
    let peers = table
        .get(view, "remote_addrs")
        .map_or(Peers::ANY, |setting| text::peers(setting.value));

    let mut has_shunt = false;
    let mut has_tunnel = false;
    if let Some(children) = table.child(view, b"children") {
        check_names(table, &children, &[], report);
        for (_, child) in table.children(children) {
            if !totals.spend(child.place, report) {
                break;
            }
            let mode = judge_child(table, &child, view, peers, policy, totals, report);
            has_shunt |= mode.is_shunt();
            has_tunnel |= !mode.is_shunt();
        }
    }
    if has_shunt && !has_tunnel {
        // Only rules for traffic that never meets a peer.
        return;
    }

    let mut local = Rounds::NONE;
    let mut remote = Rounds::NONE;
    for (name, section) in table.children(*view) {
        if name.starts_with(b"local") {
            local.push(judge_round(table, &section, false, policy, totals, report), report);
        } else if name.starts_with(b"remote") {
            remote.push(judge_round(table, &section, true, policy, totals, report), report);
        } else if name != b"children" {
            unknown(section.place, report);
        }
    }

    let version = table.get(view, "version");
    let place = version.map_or(view.place, |setting| setting.place);
    let has_ikev1 = match version.map(|setting| setting.value) {
        Some(b"2") => false,
        Some(b"0" | b"1") => true,
        Some(_) => {
            reader::malformed(place, "version", report);
            true
        }
        None => !policy.is_ikev2_default(),
    };
    Connection {
        place: view.place,
        ikev1: has_ikev1.then_some((place, "version")),
        aggressive: worse_switch(table, view, "aggressive", true, report),
        peers,
        local,
        remote,
    }
    .judge(report);

    judge_proposals(table, view, "proposals", Protocol::Ike, policy, report);
    let has_rekey = is_positive(table, view, "rekey_time", report) != Some(false);
    let has_reauth = is_positive(table, view, "reauth_time", report) == Some(true);
    if !has_rekey && !has_reauth {
        add(Severity::Low, FindingKind::NoRekey, view.place, "rekey_time", report);
    }
    if let Some(key) = table.get(view, "ppk_id") {
        let is_required = table
            .get(view, "ppk_required")
            .is_some_and(|setting| setting.value == b"yes");
        if !is_required {
            add(Severity::Low, FindingKind::PpkOptional, key.place, "ppk_required", report);
        }
    }
    if let Some(place) = worse_switch(table, view, "mediation", true, report) {
        add(Severity::Info, FindingKind::NotJudged, place, "mediation", report);
    }
}

/// Reports weak algorithms that the peer may choose. Without the setting, the word
/// `default` counts.
fn judge_proposals(
    table: &Table<'_>,
    view: &View,
    option: &'static str,
    protocol: Protocol,
    policy: &Policy,
    report: &mut dyn Report,
) {
    let (value, place) = table
        .get(view, option)
        .map_or((&b"default"[..], view.place), |setting| {
            (setting.value, setting.place)
        });
    let has_default = proposal::judge(value, protocol, true, place, option, report);
    if let (true, Some(severity)) = (has_default, policy.default_proposals()) {
        add(severity, FindingKind::ProposalDefault, place, option, report);
    }
}

fn judge_round(
    table: &Table<'_>,
    view: &View,
    is_remote: bool,
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) -> Round {
    check_names(table, view, if is_remote { REMOTE } else { LOCAL }, report);
    check_files(table, view, &["certs", "cacerts", "pubkeys"], report);
    let is_set = |option: &str| table.get(view, option).is_some();
    // A certificate or key that is named here is the only one.
    let mut is_pinned = is_set("certs") || is_set("pubkeys");
    for (name, section) in table.children(*view) {
        if name.starts_with(b"cert") || is_remote && name.starts_with(b"cacert") {
            check_names(table, &section, STORED, report);
            check_files(table, &section, &["file"], report);
            is_pinned |= name.starts_with(b"cert");
        } else {
            unknown(section.place, report);
        }
    }

    let setting = table.get(view, "auth");
    let place = setting.map_or(view.place, |setting| setting.place);
    let mut method = if is_remote && !policy.is_peer_key_default() {
        Method::Any
    } else {
        Method::Key
    };
    if let Some(setting) = setting {
        let mut auth: Auth = auth::parse(setting.value);
        if auth.method == Method::Never {
            // A word of the other format.
            auth.method = Method::Any;
            auth.is_clear = false;
        }
        auth::report_constraints(auth, place, "auth", report);
        method = auth.method;
    }
    if method == Method::Shared {
        totals.shared_key = totals.shared_key.or(Some(place));
    }
    if is_remote && !is_pinned && matches!(method, Method::Key | Method::Any) {
        let revocation = table.get(view, "revocation");
        let place = revocation.map_or(view.place, |setting| setting.place);
        match revocation.map(|setting| setting.value) {
            Some(b"strict") => {}
            Some(b"ifuri") => totals.if_uri.add(place, "revocation"),
            Some(b"relaxed") | None => totals.relaxed.add(place, "revocation"),
            Some(_) => {
                reader::malformed(place, "revocation", report);
                totals.relaxed.add(place, "revocation");
            }
        }
    }
    let is_any_name = table
        .get(view, "id")
        .map_or(true, |setting| text::is_any_identity(setting.value));
    Round {
        method,
        place,
        option: "auth",
        is_any_name: is_any_name && !is_pinned && !is_set("groups") && !is_set("cert_policy"),
    }
}

fn judge_child(
    table: &Table<'_>,
    view: &View,
    connection: &View,
    peers: Peers,
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) -> Mode {
    check_names(table, view, CHILD, report);
    let mode_setting = table.get(view, "mode");
    let mode_place = mode_setting.map_or(view.place, |setting| setting.place);
    let mode = match mode_setting.map(|setting| setting.value) {
        None | Some(b"tunnel" | b"beet" | b"iptfs") => Mode::Tunnel,
        Some(b"transport" | b"transport_proxy") => Mode::Transport,
        Some(b"pass") => Mode::Pass,
        Some(b"drop") => Mode::Drop,
        Some(_) => {
            reader::malformed(mode_place, "mode", report);
            Mode::Tunnel
        }
    };
    // The interface ID of the child replaces that of the connection.
    let has_id = |option: &str| {
        mark(table, view, option).or_else(|| mark(table, connection, option)) == Some(true)
    };
    let has_interface = has_id("if_id_out");
    let is_marked_out = mark(table, view, "mark_out") == Some(true);
    let selectors = |option: &'static str| (table.get(view, option), option);
    Traffic {
        place: mode_place,
        mode,
        mode_option: "mode",
        local: selectors("local_ts"),
        remote: selectors("remote_ts"),
        has_many_peers: peers.are_many,
        is_marked_in: has_id("if_id_in") || mark(table, view, "mark_in") == Some(true),
        is_marked_out: has_interface || is_marked_out,
    }
    .judge(report);
    if mode.is_shunt() {
        if !has_trap(table.get(view, "start_action"), report) {
            report_not_installed(mode, mode_place, "start_action", report);
        }
        return mode;
    }

    let has_ah = table.get(view, "ah_proposals").is_some();
    if has_ah {
        judge_proposals(table, view, "ah_proposals", Protocol::Ah, policy, report);
    }
    if !has_ah || table.get(view, "esp_proposals").is_some() {
        judge_proposals(table, view, "esp_proposals", Protocol::Esp, policy, report);
    }

    let start = table.get(view, "start_action");
    // An interface with an ID throws traffic away while there is no tunnel. A mark only
    // does that together with a suitable interface or firewall.
    if !has_trap(start, report) && peers.have_host && !has_interface {
        let severity = if is_marked_out {
            Severity::Info
        } else {
            Severity::Low
        };
        let place = start.map_or(view.place, |setting| setting.place);
        add(severity, FindingKind::NoTrap, place, "start_action", report);
    }
    if let Some(place) = worse_switch(table, view, "policies", false, report) {
        add(Severity::Medium, FindingKind::PoliciesOff, place, "policies", report);
    }
    judge_replay_window(table.get(view, "replay_window"), report);
    // Each of the two times follows from the other one if only that is set, so that a
    // zero may switch off both.
    let rekey = is_positive(table, view, "rekey_time", report);
    let life = is_positive(table, view, "life_time", report);
    let mut has_limit =
        rekey == Some(true) || life == Some(true) || (rekey.is_none() && life.is_none());
    for option in [
        "rekey_bytes",
        "life_bytes",
        "rekey_packets",
        "life_packets",
    ] {
        has_limit |= is_positive(table, view, option, report) == Some(true);
    }
    if !has_limit {
        add(Severity::Low, FindingKind::NoRekey, view.place, "rekey_time", report);
    }
    if let Some(setting) = table.get(view, "copy_dscp") {
        match setting.value {
            b"out" | b"no" => {}
            b"in" | b"yes" => {
                add(Severity::Info, FindingKind::RiskySwitch, setting.place, "copy_dscp", report);
            }
            _ => reader::malformed(setting.place, "copy_dscp", report),
        }
    }
    if let Some(setting) = table.get(view, "updown") {
        totals.programs.add(setting.place, "updown");
        reader::check_paths(setting.value, setting.place, "updown", Severity::Medium, report);
    }
    mode
}

/// Whether `start_action` installs policies when the settings are loaded.
fn has_trap(setting: Option<Setting<'_>>, report: &mut dyn Report) -> bool {
    let Some(setting) = setting else {
        return false;
    };
    match setting.value {
        b"trap" | b"trap|start" | b"start|trap" => true,
        b"none" | b"start" => false,
        _ => {
            reader::malformed(setting.place, "start_action", report);
            false
        }
    }
}

fn judge_secret(
    table: &Table<'_>,
    name: &[u8],
    view: &View,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    let kind = SECRETS
        .iter()
        .find(|(prefix, _)| name.starts_with(prefix.as_bytes()));
    let Some((prefix, purpose)) = kind else {
        unknown(view.place, report);
        return;
    };
    report_cut(view, report);
    let mut has_identity = false;
    let mut has_any_identity = false;
    for setting in table.settings(*view) {
        let is_known = match setting.key {
            b"secret" => *prefix != "token",
            b"file" => *purpose == Purpose::Unlock && *prefix != "token",
            b"handle" | b"module" | b"pin" | b"slot" => *prefix == "token",
            key => key.starts_with(b"id") && *purpose != Purpose::Unlock,
        };
        if !is_known {
            unknown(setting.place, report);
        }
        if setting.key.starts_with(b"id") {
            has_identity = true;
            has_any_identity |= text::is_any_identity(setting.value);
        }
    }
    let option = if *prefix == "token" { "pin" } else { "secret" };
    let setting = table.get(view, option);
    let (value, place) = setting.map_or((&b""[..], view.place), |setting| {
        (setting.value, setting.place)
    });
    secret::judge(value, *purpose, place, option, &mut totals.in_text, report);
    check_files(table, view, &["file"], report);
    if *purpose == Purpose::Shared {
        totals.has_shared_secret = true;
        if !has_identity || has_any_identity {
            let kind = FindingKind::SecretForEverybody;
            report.add(Finding::new(Severity::Low, kind).at(view.place));
        }
    }
}
