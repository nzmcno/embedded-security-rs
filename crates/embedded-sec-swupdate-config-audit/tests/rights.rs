//! `swupdate.cfg`: users of the processes, sockets, and groups for programs.

mod common;

use common::{at, config_after, config_at, in_config, setup, CONFIG, OPEN, SOCKETS};
use embedded_sec_swupdate_config_audit::{Setup, Signatures};

const NEWEST: (u16, u8, u8) = (2026, 12, 1);

/// Both sockets of [`CONFIG`] have a group that a process without one is not in.
const APART: &str = "medium SOCKET-GROUP(ctrl-socket-group) 2, \
    medium SOCKET-GROUP(progress-socket-group) 2";

#[test]
fn users_of_the_processes() {
    let sections = "suricatta = { };\ndownload = { userid = 0; };\nwebserver_x = { };";
    assert_eq!(
        config_after(sections),
        "medium SECTION-UNKNOWN 12, medium RUNS-AS-ROOT 10 x2"
    );
    for (rights, expected) in [
        ("userid = 1000; groupid = 1000;", ""),
        ("groupid = 1000;", "medium RUNS-AS-ROOT 10"),
        // SWUpdate ignores a text, and the process stays what it was.
        (
            "userid = \"1000\"; groupid = 1000;",
            "medium VALUE-INVALID(userid) 10, medium RUNS-AS-ROOT 10",
        ),
        ("userid = 4294967294; groupid = 1;", ""),
        (
            "userid = 4294967295; groupid = 1;",
            "medium VALUE-INVALID(userid) 10, medium RUNS-AS-ROOT 10",
        ),
        (
            "userid = -1; groupid = 1;",
            "medium VALUE-INVALID(userid) 10, medium RUNS-AS-ROOT 10",
        ),
    ] {
        let found = config_after(&format!("suricatta = {{ {rights} }};"));
        assert_eq!(found, expected, "{rights}");
    }
    for rights in ["userid = 1000;", "userid = 1000; groupid = 0;"] {
        let found = config_after(&format!("suricatta = {{ {rights} }};"));
        assert_eq!(found, format!("low ROOT-GROUP 10, {APART}"), "{rights}");
    }
}

/// No release reads a user in `globals` or `delta`.
#[test]
fn users_in_the_wrong_place() {
    assert_eq!(
        config_at(&[(8, "userid = 1000; groupid = 1000;"), (10, "suricatta = { };")]),
        "medium SETTING-NO-EFFECT(userid) 8, medium SETTING-NO-EFFECT(groupid) 8, \
         medium RUNS-AS-ROOT 10"
    );
    // The process for `delta` takes the user of `download`.
    let delta = "delta = { userid = 1000; groupid = 1000; };";
    let first = "medium SETTING-NO-EFFECT(userid) 10, medium SETTING-NO-EFFECT(groupid) 10";
    assert_eq!(config_after(delta), format!("{first}, medium RUNS-AS-ROOT 10"));
    assert_eq!(
        config_after(&format!("{delta}\ndownload = {{ }};")),
        format!("{first}, medium RUNS-AS-ROOT 10 x2")
    );
    assert_eq!(
        config_after("delta = { };\ndownload = { userid = 1; groupid = 1; };"),
        ""
    );
    assert_eq!(
        config_after("delta = { };\ndownload = { userid = 1; };"),
        format!("low ROOT-GROUP 10 x2, {APART}")
    );
    // These groups belong to the process of `suricatta`.
    for name in ["gservice", "thingsboard", "hawkbit", "wfx"] {
        assert_eq!(
            config_after(&format!("{name} = {{ user = \"update\"; }};")),
            "medium SETTING-NO-EFFECT(user) 10, medium RUNS-AS-ROOT 10",
            "{name}"
        );
        assert_eq!(
            config_after(&format!(
                "{name} = {{ }};\nsuricatta = {{ userid = 1; groupid = 1; }};"
            )),
            "",
            "{name}"
        );
        assert_eq!(
            config_after(&format!("{name} = {{ }};\nsuricatta = {{ }};")),
            "medium RUNS-AS-ROOT 11",
            "{name}"
        );
    }
}

/// A protection since 2026.12, if the system knows the name.
#[test]
fn users_by_name() {
    let names = "low USER-BY-NAME(user) 10, low USER-BY-NAME(group) 10";
    let text = "download = { user = \"update\"; group = \"update\"; };";
    assert_eq!(config_after(text), names);
    for name in ["root", "0", "1000"] {
        assert_eq!(
            config_after(&format!("download = {{ user = \"{name}\"; group = \"update\"; }};")),
            format!("{names}, medium RUNS-AS-ROOT 10"),
            "{name}"
        );
    }
    // The number counts, except for 0.
    assert_eq!(
        config_after("download = { userid = 1; user = \"update\"; groupid = 1; };"),
        "low SETTING-OVERRIDDEN(user) 10"
    );
    assert_eq!(
        config_after("download = { userid = 0; user = \"update\"; groupid = 1; };"),
        "low USER-BY-NAME(user) 10"
    );
    // Older versions do not read the names, and an unknown one may be older.
    let text = at(CONFIG, &[(2, "{"), (4, ""), (5, ""), (6, ""), (10, text)]);
    assert_eq!(
        in_config(&text, setup(Signatures::Rsa, (2026, 5, 2))),
        format!(
            "{OPEN}, medium SETTING-TOO-NEW(user) 10, medium SETTING-TOO-NEW(group) 10, \
             medium RUNS-AS-ROOT 10"
        )
    );
    assert_eq!(
        in_config(&text, Setup::new(Signatures::Rsa)),
        format!("{OPEN}, {names}, medium RUNS-AS-ROOT 10")
    );
}

#[test]
fn users_of_programs() {
    let first = "info PROCESSES(processes) 10";
    let programs = "processes = ( { name = \"one\"; exec = \"/usr/bin/one\"; },\n\
                    { name = \"two\"; exec = \"/usr/bin/two\"; } );";
    assert_eq!(
        config_after(programs),
        format!("{first}, low PROCESS-AS-ROOT(processes) 10 x2")
    );
    let group = "userid = 1; groupid = 1;";
    assert_eq!(
        config_after(&format!("{programs}\none = {{ {group} }};\ntwo = {{ {group} }};")),
        first
    );
    // The group may stand before the list.
    let text = at(
        CONFIG,
        &[(10, &format!("two = {{ {group} }};\nprocesses = ( {{ name = \"two\"; }} );"))],
    );
    assert_eq!(
        in_config(&text, common::CMS),
        "info REVOCATION-LIST-NEEDED 5, info PROCESSES(processes) 11"
    );
    assert_eq!(
        config_after(&format!("{programs}\none = {{ {group} }};\ntwo = {{ userid = 1; }};")),
        format!("{first}, low ROOT-GROUP 11")
    );
    assert_eq!(
        config_after(&format!("{programs}\none = {{ {group} }};\ntwo = {{ usrid = 1; }};")),
        format!("{first}, medium NAME-UNKNOWN 13, low PROCESS-AS-ROOT(processes) 11")
    );
    // A name that no program has.
    assert_eq!(
        config_after(&format!("{programs}\none = {{ {group} }};\ntow = {{ {group} }};")),
        format!("{first}, medium SECTION-UNKNOWN 13, low PROCESS-AS-ROOT(processes) 11")
    );
}

/// The crate compares 16 of each, and assumes the worst for others.
#[test]
fn many_programs() {
    let programs: String = (0..17).map(|index| format!("{{ name = \"p{index}\"; }},")).collect();
    let groups: String = (0..17)
        .map(|index| format!("p{index} = {{ userid = 1; groupid = 1; }};\n"))
        .collect();
    let programs = format!("processes = ( {} );", programs.trim_end_matches(','));
    assert_eq!(
        config_after(&format!("{programs}\n{groups}")),
        "info PROCESSES(processes) 10, medium SECTION-UNKNOWN 27, \
         low PROCESS-AS-ROOT(processes) 10"
    );
}

#[test]
fn rights_of_the_sockets() {
    let progress = "progress-socket-mode = \"0660\";";
    for (mode, expected) in [
        ("ctrl-socket-mode = \"0660\";", ""),
        ("ctrl-socket-mode = \"0600\";", ""),
        // Whoever may not write cannot connect.
        ("ctrl-socket-mode = \"0664\";", ""),
        ("ctrl-socket-mode = \"0666\";", "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 2"),
        ("ctrl-socket-mode = \"0662\";", "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 2"),
        ("ctrl-socket-mode = \"0606\";", "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 2"),
        ("ctrl-socket-mode = \"777\";", "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 2"),
        ("ctrl-socket-mode = \"0060\";", ""),
        ("", "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 0"),
        // A group alone locks nobody out.
        (
            "ctrl-socket-group = \"swupdate\";",
            "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 0",
        ),
        // SWUpdate does not start with these.
        ("ctrl-socket-mode = \"0680\";", "high VALUE-INVALID(ctrl-socket-mode) 2"),
        ("ctrl-socket-mode = \"rw-rw----\";", "high VALUE-INVALID(ctrl-socket-mode) 2"),
        ("ctrl-socket-mode = \"100000\";", "high VALUE-INVALID(ctrl-socket-mode) 2"),
    ] {
        let line = format!("{{ {mode} {progress}");
        assert_eq!(config_at(&[(2, &line)]), expected, "{mode}");
    }
    assert_eq!(config_at(&[(2, "{")]), OPEN);
    // Everybody can hand over images then.
    let text = at(CONFIG, &[(2, "{"), (3, "")]);
    let found = in_config(&text, setup(Signatures::NotRequired, NEWEST));
    assert!(found.contains("high CONTROL-SOCKET-OPEN(ctrl-socket-mode) 0"));
    // Without a version, the settings may do nothing.
    let text = format!("globals = {{ {SOCKETS} }};");
    let found = in_config(&text, Setup::new(Signatures::Rsa));
    assert!(found.contains("medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 1"));
    assert!(found.contains("low PROGRESS-SOCKET-OPEN(progress-socket-mode) 1"));
}

/// A closed socket can also stop the updates.
#[test]
fn processes_that_cannot_reach_a_socket() {
    let found = |control: &str, rights: &str| {
        let line = format!("{{ {control} progress-socket-mode = \"0666\";");
        let suricatta = format!("suricatta = {{ {rights} }};");
        let found = config_at(&[(2, &line), (10, &suricatta)]);
        let first = "low PROGRESS-SOCKET-OPEN(progress-socket-mode) 2";
        found.strip_prefix(first).unwrap().trim_start_matches(", ").to_string()
    };
    let own = "userid = 1; groupid = 1;";
    let group = "ctrl-socket-group = \"swupdate\";";
    let for_group = "ctrl-socket-mode = \"0660\";";
    let for_owner = "ctrl-socket-mode = \"0600\";";
    // Whether this is the group of the process is not judged.
    assert_eq!(found(&format!("{for_group} {group}"), own), "");
    assert_eq!(found(for_group, own), "medium SOCKET-GROUP(ctrl-socket-group) 2");
    assert_eq!(
        found(&format!("{for_owner} {group}"), own),
        "medium SOCKET-GROUP(ctrl-socket-mode) 2"
    );
    // The process still has the group of the socket.
    assert_eq!(found(for_group, "userid = 1;"), "low ROOT-GROUP 10");
    assert_eq!(found(for_owner, ""), "medium RUNS-AS-ROOT 10");
    // It has not when only the socket has one.
    assert_eq!(
        found(&format!("{for_group} {group}"), "userid = 1;"),
        "low ROOT-GROUP 10, medium SOCKET-GROUP(ctrl-socket-group) 2"
    );
    // The group of SWUpdate, written down.
    for root in ["root", "0"] {
        let control = format!("{for_group} ctrl-socket-group = \"{root}\";");
        assert_eq!(found(&control, own), "medium SOCKET-GROUP(ctrl-socket-group) 2", "{root}");
        assert_eq!(found(&control, "userid = 1;"), "low ROOT-GROUP 10", "{root}");
    }
}

/// An older version ignores these settings, whatever their value is or will be.
#[test]
fn unclear_rights_without_a_version() {
    let text = at(
        CONFIG,
        &[
            (2, "{ ctrl-socket-mode = \"@@MODE@@\"; progress-socket-mode = \"0680\";"),
            (4, ""),
            (5, ""),
            (6, ""),
            (10, "download = { user = \"@@USER@@\"; };"),
        ],
    );
    assert_eq!(
        in_config(&text, setup(Signatures::Rsa, NEWEST)),
        "high VALUE-INVALID(progress-socket-mode) 2, low ROOT-GROUP 10, \
         medium PLACEHOLDER 2 x2"
    );
    assert_eq!(
        in_config(&text, Setup::new(Signatures::Rsa)),
        "medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 2, \
         high VALUE-INVALID(progress-socket-mode) 2, \
         low PROGRESS-SOCKET-OPEN(progress-socket-mode) 2, \
         medium RUNS-AS-ROOT 10, medium PLACEHOLDER 2 x2"
    );
}

#[test]
fn limit_of_the_progress_socket() {
    let clients = |mode: &str, number: &str| {
        let line = format!(
            "{{ ctrl-socket-mode = \"0660\"; progress-socket-mode = \"{mode}\"; \
             progress-max-clients = {number};"
        );
        config_at(&[(2, &line)])
    };
    assert_eq!(clients("0660", "8"), "info PROGRESS-LIMIT(progress-max-clients) 2");
    assert_eq!(clients("0660", "0"), "");
    assert_eq!(
        clients("0660", "-1"),
        "medium VALUE-INVALID(progress-max-clients) 2"
    );
    // Any local user can take all places.
    assert_eq!(
        clients("0666", "8"),
        "low PROGRESS-SOCKET-OPEN(progress-socket-mode) 2, \
         low PROGRESS-LIMIT(progress-max-clients) 2"
    );
}
