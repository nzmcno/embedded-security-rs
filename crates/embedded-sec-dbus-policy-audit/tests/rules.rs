//! Rules for owning names, for messages and for connecting.

mod common;

use common::{for_all, for_one, found, in_drop_in, in_files, in_main, main_with, rules, MAIN};
use embedded_sec_dbus_policy_audit::{audit_files, Bus, ConfigFile, Findings};

fn check(rule: &str, all: &str, one: &str) {
    assert_eq!(for_all(rule), all, "for all: {rule}");
    assert_eq!(for_one(rule), one, "for one: {rule}");
}

#[test]
fn a_usual_system_bus_is_quiet() {
    assert_eq!(in_main(""), "");
}

#[test]
fn names() {
    check("<allow own='*'/>", "high OWN-ANY 0:3", "medium OWN-ANY 0:3");
    check("<allow own='&#42;'/>", "high OWN-ANY 0:3", "medium OWN-ANY 0:3");
    check("<allow own='com.example.Updater'/>", "high OWN-BY-ALL 0:3", "");
    check(
        "<allow own_prefix='com.example.Updater'/>",
        "high OWN-BY-ALL 0:3",
        "",
    );
    check(
        "<allow own_prefix='com.example'/>",
        "high OWN-BY-ALL 0:3",
        "medium OWN-PREFIX 0:3",
    );
    check("<deny own='com.example.Updater'/>", "", "");
}

#[test]
fn calls_without_a_destination() {
    for rule in [
        "<allow send_destination='*'/>",
        "<allow send_interface='*'/>",
        "<allow send_type='method_call'/>",
        "<allow send_type='*'/>",
        "<allow send_requested_reply='true'/>",
        "<allow send_error='com.example.Error'/>",
        "<allow send_broadcast='false'/>",
        "<allow send_destination='*' max_fds='0'/>",
    ] {
        check(rule, "high SEND-ANYWHERE 0:3", "medium SEND-ANYWHERE 0:3");
    }
    for rule in [
        "<allow send_interface='com.example.Updater'/>",
        "<allow send_destination='*' send_interface='com.example.Updater'/>",
        "<allow send_interface='com.example.Updater' send_member='Start'/>",
    ] {
        check(
            rule,
            "medium SEND-NO-DESTINATION 0:3",
            "low SEND-NO-DESTINATION 0:3",
        );
    }
    for rule in [
        "<allow send_path='/com/example/Updater'/>",
        "<allow send_interface='org.freedesktop.DBus.Properties'/>",
    ] {
        check(
            rule,
            "high SEND-NO-DESTINATION 0:3",
            "medium SEND-NO-DESTINATION 0:3",
        );
    }
}

#[test]
fn messages_that_are_no_calls() {
    for rule in [
        "<allow send_type='signal'/>",
        "<allow send_type='signal' send_interface='com.example.Updater'/>",
        "<allow send_broadcast='true'/>",
        "<allow send_type='method_return'/>",
        "<allow receive_type='signal'/>",
        "<allow receive_sender='com.example.Updater'/>",
    ] {
        check(rule, "", "");
    }
}

#[test]
fn calls_to_one_service() {
    check(
        "<allow send_destination='com.example.Updater'/>",
        "info WHOLE-SERVICE 0:3",
        "",
    );
    for rule in [
        "<allow send_destination='com.example.Updater' send_interface='com.example.Updater'/>",
        "<allow send_destination='com.example.Updater' send_path='/a' send_member='Get'/>",
    ] {
        check(rule, "", "");
    }
}

#[test]
fn prefixes() {
    check(
        "<allow send_destination_prefix='com.example.Updater'/>",
        "low PREFIX 0:3, info WHOLE-SERVICE 0:3",
        "low PREFIX 0:3",
    );
    check(
        "<allow send_destination_prefix='com.example' send_member='Get' send_path='/'/>",
        "medium PREFIX 0:3, medium SEND-PREFIX 0:3",
        "medium PREFIX 0:3, low SEND-PREFIX 0:3",
    );
    // One part covers nearly every service.
    check(
        "<allow send_destination_prefix='org'/>",
        "low PREFIX 0:3, high SEND-PREFIX 0:3",
        "low PREFIX 0:3, medium SEND-PREFIX 0:3",
    );
    check(
        "<allow send_destination_prefix='org' send_interface='com.example.Updater'/>",
        "medium PREFIX 0:3, medium SEND-PREFIX 0:3",
        "medium PREFIX 0:3, low SEND-PREFIX 0:3",
    );
    check(
        "<deny send_destination_prefix='com.example.Updater'/>",
        "medium PREFIX 0:3",
        "medium PREFIX 0:3",
    );
}

#[test]
fn messages_for_others() {
    check(
        "<allow eavesdrop='true'/>",
        "high EAVESDROP 0:3",
        "medium EAVESDROP 0:3",
    );
    check(
        "<allow receive_sender='com.example.Updater' eavesdrop='true'/>",
        "high EAVESDROP 0:3",
        "medium EAVESDROP 0:3",
    );
    check(
        "<allow send_destination='*' eavesdrop='true'/>",
        "high EAVESDROP 0:3, high SEND-ANYWHERE 0:3",
        "medium EAVESDROP 0:3, medium SEND-ANYWHERE 0:3",
    );
    check("<allow eavesdrop='false'/>", "", "");
    check("<deny eavesdrop='true'/>", "", "");
}

#[test]
fn replies_that_nobody_asked_for() {
    check(
        "<allow send_type='method_return' send_requested_reply='false'/>",
        "low UNREQUESTED-REPLY 0:3",
        "info UNREQUESTED-REPLY 0:3",
    );
    check(
        "<allow receive_requested_reply='false'/>",
        "low UNREQUESTED-REPLY 0:3",
        "info UNREQUESTED-REPLY 0:3",
    );
    check(
        "<allow receive_type='signal' receive_requested_reply='false'/>",
        "",
        "",
    );
}

#[test]
fn denies() {
    check(
        "<deny send_interface='com.example.Updater'/>",
        "medium DENY-NO-DESTINATION 0:3, info DENY-INTERFACE 0:3",
        "medium DENY-NO-DESTINATION 0:3, info DENY-INTERFACE 0:3",
    );
    check(
        "<deny send_destination='*' send_member='Erase' send_path='/'/>",
        "medium DENY-NO-DESTINATION 0:3",
        "medium DENY-NO-DESTINATION 0:3",
    );
    check(
        "<deny send_destination='com.example.Updater' send_interface='com.example.Updater'/>",
        "info DENY-INTERFACE 0:3",
        "info DENY-INTERFACE 0:3",
    );
    for rule in [
        "<deny send_destination='*'/>",
        "<deny send_type='signal' send_interface='com.example.Updater'/>",
        "<deny receive_interface='com.example.Updater'/>",
    ] {
        check(rule, "", "");
    }
}

#[test]
fn rules_that_the_bus_does_not_take() {
    for (rule, expected) in [
        ("<allow/>", "medium RULE-EMPTY 0:3"),
        ("<allow log='true'/>", "medium RULE-EMPTY 0:3"),
        (
            "<deny send_interface='a.b' receive_interface='a.b'/>",
            "medium RULE-CONFLICT 0:3",
        ),
        (
            "<allow own='*' send_destination='*'/>",
            "medium RULE-CONFLICT 0:3",
        ),
        (
            "<deny send_destination='com.example.Updater' send_member='Erase'/>",
            "medium MEMBER-ALONE 0:3",
        ),
        (
            "<allow own='com.example.*'/>",
            "medium VALUE(own) 0:3, high OWN-BY-ALL 0:3",
        ),
        (
            // A bus may leave out only the value that it does not know.
            "<allow send_type='call'/>",
            "medium VALUE(send_type) 0:3, high SEND-ANYWHERE 0:3",
        ),
        (
            "<deny eavesdrop='TRUE'/>",
            "medium VALUE(eavesdrop) 0:3",
        ),
        (
            "<allow send_destnation='com.example.Updater' send_type='method_call'/>",
            "medium ATTRIBUTE-UNKNOWN 0:3, high SEND-ANYWHERE 0:3",
        ),
        (
            "<deny own='a.b' context='default'/>",
            "medium ATTRIBUTE-MISPLACED(context) 0:3",
        ),
    ] {
        assert_eq!(for_all(rule), expected, "{rule}");
    }
    assert_eq!(for_one("<allow user='*'/>"), "medium RULE-CONFLICT 0:3");
}

/// A bus may leave out such an attribute, and the rest of the rule holds.
#[test]
fn an_attribute_without_a_meaning_does_not_hide_the_rule() {
    for (rule, expected) in [
        (
            "<allow own='*' eavesdrop='true'/>",
            "medium ATTRIBUTE-MISPLACED(eavesdrop) 0:3, high OWN-ANY 0:3",
        ),
        (
            "<allow own='com.example.Updater' min_fds='0' max_fds='x'/>",
            "medium ATTRIBUTE-MISPLACED(min_fds) 0:3, medium ATTRIBUTE-MISPLACED(max_fds) 0:3, \
             high OWN-BY-ALL 0:3",
        ),
        (
            "<allow user='*' eavesdrop='true'/>",
            "medium ATTRIBUTE-MISPLACED(eavesdrop) 0:3",
        ),
        (
            "<allow send_destination='*' send_destination_prefix='com.example.Updater'/>",
            "medium ATTRIBUTE-MISPLACED(send_destination_prefix) 0:3, high SEND-ANYWHERE 0:3",
        ),
        (
            "<deny send_destination='*' send_destination_prefix='com.example.Updater' \
             send_interface='com.example.Updater'/>",
            "medium ATTRIBUTE-MISPLACED(send_destination_prefix) 0:3, \
             medium DENY-NO-DESTINATION 0:3, info DENY-INTERFACE 0:3",
        ),
    ] {
        assert_eq!(for_all(rule), expected, "{rule}");
    }
}

#[test]
fn policies() {
    let own = "<allow own='com.example.Updater'/>";
    for (policy, expected) in [
        ("context='mandatory'", "high OWN-BY-ALL 0:3"),
        ("group='users'", "high OWN-BY-ALL 0:3"),
        ("user='nobody'", "high OWN-BY-ALL 0:3"),
        ("user='updater'", ""),
        ("group='updater'", ""),
        ("user='root'", ""),
        ("user='0'", ""),
        ("at_console='true'", "low AT-CONSOLE 0:2, high OWN-BY-ALL 0:3"),
        ("", "medium POLICY-UNCLEAR 0:2, high OWN-BY-ALL 0:3"),
        (
            "user='updater' group='updater'",
            "medium POLICY-UNCLEAR 0:2, high OWN-BY-ALL 0:3",
        ),
        (
            "contxt='default'",
            "medium ATTRIBUTE-UNKNOWN 0:2, medium POLICY-UNCLEAR 0:2, high OWN-BY-ALL 0:3",
        ),
        (
            "user='updater' own='a.b'",
            "medium ATTRIBUTE-MISPLACED(own) 0:2",
        ),
    ] {
        let text = rules(policy, own);
        assert_eq!(in_drop_in(text.as_bytes(), Bus::System), expected, "{policy}");
    }
    // Root needs no bus for this.
    let text = rules("user='root'", "<allow own='*'/><allow eavesdrop='true'/>");
    assert_eq!(in_drop_in(text.as_bytes(), Bus::System), "");
}

#[test]
fn a_later_rule_wins() {
    let deny = "<deny send_destination='com.example.Updater' send_member='Erase' send_path='/'/>";
    let allow = "<allow send_destination='com.example.Updater'/>";
    assert_eq!(
        for_all(&format!("{deny}\n{allow}")),
        "info WHOLE-SERVICE 0:4, medium DENY-LIFTED 0:4 < 0:3"
    );
    assert_eq!(
        for_all(&format!("{allow}\n{deny}")),
        "info WHOLE-SERVICE 0:3"
    );
    // The usual exception.
    let text = format!(
        "<busconfig><policy context='default'>{deny}</policy>\
         <policy user='updater'>{allow}</policy></busconfig>"
    );
    assert_eq!(in_drop_in(text.as_bytes(), Bus::System), "");
    // The mandatory rules come last, wherever they stand.
    let text = format!(
        "<busconfig>\n<policy context='mandatory'>\n{allow}</policy>\n\
         <policy user='guest'>\n{deny}</policy></busconfig>"
    );
    assert_eq!(
        in_drop_in(text.as_bytes(), Bus::System),
        "info WHOLE-SERVICE 0:3, medium DENY-LIFTED 0:3 < 0:5"
    );
    // So do those for the console, and the guest may sit there.
    let text = format!(
        "<busconfig>\n<policy user='guest'>\n{deny}</policy>\n\
         <policy at_console='true'>\n{allow}</policy></busconfig>"
    );
    assert_eq!(
        in_drop_in(text.as_bytes(), Bus::System),
        "low AT-CONSOLE 0:4, info WHOLE-SERVICE 0:5, medium DENY-LIFTED 0:5 < 0:3"
    );
}

/// All of these allow the call again that the deny forbids.
#[test]
fn a_deny_is_lifted_in_many_spellings() {
    for more in [
        "send_type='method_call'",
        "send_broadcast='false'",
        "min_fds='0'",
        "max_fds='0'",
        "send_error='com.example.Error'",
        "send_interface='*'",
    ] {
        assert_eq!(
            for_all(&format!(
                "<deny send_destination='com.example.Updater' send_member='Erase' \
                 send_path='/' send_type='*'/>\n\
                 <allow send_destination='com.example.Updater' {more}/>"
            )),
            "info WHOLE-SERVICE 0:4, medium DENY-LIFTED 0:4 < 0:3",
            "{more}"
        );
    }
}

#[test]
fn order_of_files() {
    let deny = rules("context='default'", "<deny send_destination='com.example.Updater'/>");
    let allow = rules("context='default'", "<allow send_destination='com.example.Updater'/>");
    assert_eq!(
        in_files(&[MAIN, &deny, &allow], Bus::System),
        "info WHOLE-SERVICE 2:3, medium DENY-LIFTED 2:3 < 1:3"
    );
    assert_eq!(
        in_files(&[MAIN, &allow, &deny], Bus::System),
        "info WHOLE-SERVICE 1:3, low DENY-ORDER 1:3 < 2:3"
    );
    // A file for a service does not become the main file by a stray setting.
    let with_type = allow.replace("<busconfig>", "<busconfig><type>system</type>");
    assert_eq!(
        in_files(&[MAIN, &with_type, &deny], Bus::System),
        "info WHOLE-SERVICE 1:3, low DENY-ORDER 1:3 < 2:3"
    );
    // The main file is always read first.
    let main = main_with(
        "<policy context='default'>\n<allow send_destination='com.example.Updater'/>\n</policy>",
    );
    assert_eq!(
        in_files(&[&main, &deny], Bus::System),
        "info WHOLE-SERVICE 0:24"
    );
    // Also if it was supplied last. Then this deny is read first.
    let main = main_with(
        "<policy context='default'>\n<deny send_destination='com.example.Updater'/>\n</policy>",
    );
    assert_eq!(
        in_files(&[&allow, &main], Bus::System),
        "info WHOLE-SERVICE 0:3, low DENY-ORDER 0:3 < 1:24"
    );
}

/// The includes of the main file decide which directory comes first.
#[test]
fn files_of_different_directories_keep_their_order() {
    let deny = rules("context='default'", "<deny send_destination='com.example.Updater'/>");
    let allow = rules("context='default'", "<allow send_destination='com.example.Updater'/>");
    for (second, expected) in [
        ("/etc/dbus-1/system.d/a.conf", "info WHOLE-SERVICE 1:3"),
        (
            "/usr/share/dbus-1/system.d/b.conf",
            "info WHOLE-SERVICE 1:3, low DENY-ORDER 1:3 < 2:3",
        ),
        // Without a directory it is not known.
        ("", "info WHOLE-SERVICE 1:3, low DENY-ORDER 1:3 < 2:3"),
    ] {
        let files = [
            ConfigFile::new("/usr/share/dbus-1/system.conf", MAIN.as_bytes()),
            ConfigFile::new("/usr/share/dbus-1/system.d/a.conf", allow.as_bytes()),
            ConfigFile::new(second, deny.as_bytes()),
        ];
        let findings: Findings<16> = audit_files(&files, Bus::System);
        assert_eq!(found(&findings), expected, "{second}");
    }
}

#[test]
fn many_denies() {
    let text = "<deny own='com.example.Updater'/>\n".repeat(34);
    assert_eq!(for_all(&text), "medium DENIES-NOT-COMPARED 0:35 x2");
}

#[test]
fn session_bus() {
    let text = rules(
        "context='default'",
        "<allow send_destination='*' eavesdrop='true'/>\n<allow eavesdrop='true'/>\n<allow own='*'/>",
    );
    assert_eq!(
        in_drop_in(text.as_bytes(), Bus::Session),
        "info SESSION-OPEN 0:3"
    );
    for (rule, expected) in [
        ("<allow user='*'/>", "high SESSION-USERS 0:3"),
        ("<allow group='users'/>", "medium SESSION-USERS 0:3"),
        ("<allow user='root'/>", ""),
        ("<allow own='com.example.Updater'/>", ""),
        ("<allow send_destination='com.example.Updater'/>", ""),
    ] {
        let text = rules("context='default'", rule);
        assert_eq!(in_drop_in(text.as_bytes(), Bus::Session), expected, "{rule}");
    }
}
