//! Settings of the bus itself.

mod common;

use common::{in_drop_in, in_files, in_main, main_with, rules, MAIN};
use embedded_sec_dbus_policy_audit::{audit_files, Bus, ConfigFile, Findings};

fn check(cases: &[(&str, &str)]) {
    for (elements, expected) in cases {
        assert_eq!(in_main(elements), *expected, "{elements}");
    }
}

#[test]
fn addresses() {
    check(&[
        ("<listen>unix:runtime=yes</listen>", ""),
        ("<listen> systemd: </listen>", ""),
        (
            "<listen>tcp:host=0.0.0.0,port=5</listen>",
            "high LISTEN-REMOTE 0:23",
        ),
        (
            "<listen>tcp:<!-- x -->host=localhost,bind=*</listen>",
            "high LISTEN-REMOTE 0:23",
        ),
        (
            "<listen><![CDATA[nonce-tcp:host=127.0.0.1]]></listen>",
            "medium LISTEN-LOOPBACK 0:23",
        ),
        (
            "<listen>unix:abstract=/run/x</listen>",
            "low LISTEN-ABSTRACT 0:23",
        ),
        (
            "<listen>unix:path=/tmp/x</listen>",
            "medium PATH-TEMPORARY(listen) 0:23",
        ),
        (
            "<listen>unix:tmpdir=/tmp</listen>",
            "medium PATH-TEMPORARY(listen) 0:23",
        ),
        ("<listen>/run/x</listen>", "medium LISTEN-UNCLEAR 0:23"),
        ("<listen/>", "medium VALUE(listen) 0:23"),
        (
            "<listen>unix:path=/run/a;unix:abstract=b;tcp:host=example.com</listen>",
            "low LISTEN-ABSTRACT 0:23, high LISTEN-REMOTE 0:23",
        ),
    ]);
    let long = format!("<listen>unix:path=/{}</listen>", "x".repeat(512));
    assert_eq!(in_main(&long), "medium VALUE(listen) 0:23");
}

#[test]
fn authentication() {
    check(&[
        ("<auth>\n  EXTERNAL\n</auth>", ""),
        (
            "<auth>DBUS_COOKIE_SHA1</auth>",
            "low AUTH-COOKIE 0:23",
        ),
        ("<auth>PLAIN</auth>", "medium AUTH-UNKNOWN 0:23"),
        (
            "<auth>ANONYMOUS</auth>",
            "medium ANONYMOUS-PARTIAL 0:23",
        ),
        ("<allow_anonymous/>", "medium ANONYMOUS-PARTIAL 0:23"),
        (
            "<allow_anonymous/>\n<auth>ANONYMOUS</auth>",
            "high ANONYMOUS 0:23 < 0:24",
        ),
    ]);
    let without = MAIN.replace("  <auth>EXTERNAL</auth>\n", "\n");
    assert_eq!(in_files(&[&without], Bus::System), "low AUTH-MISSING -");
    // Without `auth`, ANONYMOUS is one of the allowed mechanisms.
    let open = without.replace("<fork/>", "<allow_anonymous/>");
    assert_eq!(
        in_files(&[&open], Bus::System),
        "high ANONYMOUS 0:7, low AUTH-MISSING -"
    );
    // The two halves can stand in two files.
    let half = "<busconfig><allow_anonymous/></busconfig>";
    let main = main_with("<auth>ANONYMOUS</auth>");
    assert_eq!(
        in_files(&[&main, half], Bus::System),
        "high ANONYMOUS 1:1 < 0:23"
    );
}

#[test]
fn user_and_type() {
    let with = |old: &str, new: &str, bus| in_files(&[&MAIN.replace(old, new)], bus);
    let user = "<user>bus</user>";
    assert_eq!(with(user, "", Bus::System), "medium BUS-AS-ROOT -");
    assert_eq!(with(user, "", Bus::Session), "medium TYPE 0:5, high SESSION-USERS 0:13");
    assert_eq!(
        with(user, "<user>root</user>", Bus::System),
        "medium BUS-AS-ROOT 0:6"
    );
    assert_eq!(
        with(user, "<user>&#48;</user>", Bus::System),
        "medium BUS-AS-ROOT 0:6"
    );
    let kind = "<type>system</type>";
    assert_eq!(
        with(kind, "<type>session</type>", Bus::System),
        "medium TYPE 0:5"
    );
    assert_eq!(with(kind, "<type>com.example.bus</type>", Bus::System), "");
}

#[test]
fn limits() {
    check(&[
        ("<limit name='max_message_size'>134217728</limit>", ""),
        (
            "<limit name='max_message_size'>134217729</limit>",
            "low LIMIT-HIGH(max_message_size) 0:23",
        ),
        ("<limit name='max_incoming_bytes'>536870912</limit>", ""),
        (
            "<limit name='max_incoming_bytes'>536870913</limit>",
            "low LIMIT-HIGH(max_incoming_bytes) 0:23",
        ),
        ("<limit name='max_replies_per_connection'>100000</limit>", ""),
        (
            "<limit name='max_replies_per_connection'>100001</limit>",
            "low LIMIT-HIGH(max_replies_per_connection) 0:23",
        ),
        ("<limit name='auth_timeout'>600000</limit>", ""),
        (
            "<limit name='auth_timeout'>600001</limit>",
            "low LIMIT-HIGH(auth_timeout) 0:23",
        ),
        ("<limit name='reply_timeout'>-1</limit>", ""),
        (
            "<limit name='auth_timeout'>-1</limit>",
            "medium VALUE(auth_timeout) 0:23",
        ),
        (
            "<limit name='auth_timeout'>5s</limit>",
            "medium VALUE(auth_timeout) 0:23",
        ),
        ("<limit name='auth_time'>5</limit>", "medium VALUE(name) 0:23"),
        ("<limit>5</limit>", "medium VALUE(name) 0:23"),
        (
            "<limit name='max_connections_per_user'>512</limit>",
            "low LIMIT-ONE-USER 0:23",
        ),
        ("<limit name='max_connections_per_user'>511</limit>", ""),
    ]);
    let without: String = MAIN
        .split_inclusive('\n')
        .filter(|line| !line.contains("<limit"))
        .collect();
    assert_eq!(in_files(&[&without], Bus::System), "info LIMITS-DEFAULT -");
}

#[test]
fn paths_and_modules() {
    check(&[
        ("<servicedir>/usr/share/x</servicedir>", ""),
        (
            "<servicedir>/tmp/x</servicedir>",
            "high PATH-TEMPORARY(servicedir) 0:23",
        ),
        (
            "<servicehelper>/var/tmp/x</servicehelper>",
            "high PATH-TEMPORARY(servicehelper) 0:23",
        ),
        (
            "<servicehelper>/usr/../tmp/x</servicehelper>",
            "medium VALUE(servicehelper) 0:23",
        ),
        ("<apparmor mode='required'/>", ""),
        ("<apparmor/>", ""),
        (
            "<apparmor mode='disabled'/>",
            "low APPARMOR-DISABLED 0:23",
        ),
        ("<apparmor mode='off'/>", "medium VALUE(mode) 0:23"),
        (
            "<selinux><associate own='a.b' context='x'/></selinux>",
            "",
        ),
        ("<syslog/><keep_umask/><pidfile>/run/x</pidfile>", ""),
        ("<standard_system_servicedirs/>", ""),
    ]);
}

#[test]
fn includes() {
    let main = main_with(
        "<includedir>system.d</includedir>\n<include ignore_missing='yes'>/etc/local.conf</include>",
    );
    let drop_in = rules("user='updater'", "<allow own='com.example.Updater'/>");
    assert_eq!(
        in_files(&[&main], Bus::System),
        "medium INCLUDE(includedir) 0:23, low INCLUDE(include) 0:24"
    );
    // The files of the test are in `/etc/system.d`.
    assert_eq!(
        in_files(&[&main, &drop_in], Bus::System),
        "low INCLUDE(include) 0:24"
    );
    check(&[
        (
            "<includedir>/etc/system.d</includedir>",
            "medium INCLUDE(includedir) 0:23",
        ),
        // The file does not supply itself.
        (
            "<include>/etc/x.conf</include>",
            "medium INCLUDE(include) 0:23",
        ),
        (
            "<include ignore_missing='true'>/etc/y.conf</include>",
            "medium VALUE(ignore_missing) 0:23, medium INCLUDE(include) 0:23",
        ),
        (
            "<includedir>/tmp/x</includedir>",
            "high PATH-TEMPORARY(includedir) 0:23, medium INCLUDE(includedir) 0:23",
        ),
    ]);
}

#[test]
fn rules_behind_an_include() {
    let behind = |policy: &str| {
        let main = main_with(&format!(
            "<includedir>system.d</includedir>\n<policy {policy}></policy>\n<policy {policy}/>"
        ));
        let drop_in = rules("user='updater'", "<allow own='com.example.Updater'/>");
        in_files(&[&main, &drop_in], Bus::System)
    };
    assert_eq!(behind("context='default'"), "low ORDER 0:24");
    assert_eq!(behind("context='mandatory'"), "");
}

#[test]
fn files() {
    let findings: Findings<8> = audit_files(&[], Bus::System);
    assert_eq!(common::found(&findings), "high NO-FILES -");

    let drop_in = rules("user='updater'", "<allow own='com.example.Updater'/>");
    let mut files = vec![ConfigFile::new("a.conf", MAIN.as_bytes())];
    files.resize(128, ConfigFile::new("b.conf", drop_in.as_bytes()));
    let findings: Findings<8> = audit_files(&files, Bus::System);
    assert_eq!(common::found(&findings), "");
    // The file that is left out is the one with the errors.
    files.push(ConfigFile::new("c.conf", b"<"));
    let findings: Findings<8> = audit_files(&files, Bus::System);
    assert_eq!(common::found(&findings), "high TOO-MANY-FILES 128:0");

    let named = [ConfigFile::new("a.conf~", drop_in.as_bytes())];
    let findings: Findings<8> = audit_files(&named, Bus::System);
    assert_eq!(
        common::found(&findings),
        "low NAME-NOT-READ 0:0, info NO-MAIN-FILE -"
    );
    assert_eq!(in_drop_in(b"<busconfig/>", Bus::System), "");
}
