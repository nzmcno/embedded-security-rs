//! Encodings, XML, places of elements, and what is searched in the whole text.

mod common;

use common::{for_all, in_drop_in};
use embedded_sec_dbus_policy_audit::Bus;

fn check(cases: &[(&str, &str)]) {
    for (text, expected) in cases {
        assert_eq!(in_drop_in(text.as_bytes(), Bus::System), *expected, "{text}");
    }
}

#[test]
fn encodings() {
    let cases: [(&[u8], &str); 4] = [
        (b"\xFF\xFE<\0", "high ENCODING 0:0"),
        (b"<busconfig>\0</busconfig>", "high ENCODING 0:0"),
        (b"<busconfig>\n<!-- \xE4 --></busconfig>", "high ENCODING 0:2"),
        (b"\xEF\xBB\xBF<busconfig/>", ""),
    ];
    for (bytes, expected) in cases {
        assert_eq!(in_drop_in(bytes, Bus::System), expected, "{bytes:?}");
    }
    check(&[
        ("<?xml version='1.0' encoding='UTF-8'?><busconfig/>", ""),
        (
            "<?xml version='1.0' encoding='UTF-7'?><busconfig/>",
            "medium ENCODING-DECLARED 0:1",
        ),
    ]);
}

#[test]
fn broken_xml() {
    check(&[
        ("", "high SYNTAX 0:1"),
        ("own=*", "high SYNTAX 0:1"),
        (
            "<busconfig>\n<policy context='default'></policy",
            "high SYNTAX 0:2",
        ),
        ("<busconfig>\n<policy context='default'>\n", "high SYNTAX 0:2"),
        // What stands before the error is evaluated.
        (
            "<busconfig>\n<policy context='default'>\n<allow own='*'/>\n<deny own='*'>\n</policy>",
            "high OWN-ANY 0:3, high SYNTAX 0:5",
        ),
        (
            "<busconfig><policy context='default'>\n<deny own='a.b' own='a.c'/></policy></busconfig>",
            "high SYNTAX 0:2",
        ),
        ("<policy context='default'><allow own='*'/></policy>", "high NOT-BUSCONFIG 0:1"),
    ]);
}

#[test]
fn entities_and_declarations() {
    assert_eq!(
        for_all("<allow own='&all;'/>"),
        "high ENTITY 0:3, medium VALUE(own) 0:3, high OWN-BY-ALL 0:3"
    );
    check(&[
        (
            "<!DOCTYPE busconfig [\n<!ENTITY all '*'>\n]>\n<busconfig/>",
            "medium DECLARATIONS 0:1",
        ),
        ("<!DOCTYPE busconfig SYSTEM 'x.dtd'>\n<busconfig/>", ""),
        // Not an element, only text that looks like one.
        (
            "<busconfig>&lt;deny own='a.b'/&gt;</busconfig>",
            "medium STRAY-TEXT 0:1",
        ),
    ]);
}

#[test]
fn elements_without_a_meaning() {
    check(&[
        (
            "<busconfig><polcy context='default'><deny own='a.b'/></polcy></busconfig>",
            "medium ELEMENT-UNKNOWN 0:1",
        ),
        (
            "<busconfig><deny own='a.b'/></busconfig>",
            "medium ELEMENT-MISPLACED(deny) 0:1",
        ),
        (
            "<busconfig><policy context='default'><listen>tcp:host=*</listen></policy></busconfig>",
            "medium ELEMENT-MISPLACED(listen) 0:1",
        ),
        (
            "<busconfig><x:policy xmlns:x='y'/></busconfig>",
            "medium ELEMENT-UNKNOWN 0:1",
        ),
        (
            "<busconfig version='1' name='x'/>",
            "medium ATTRIBUTE-UNKNOWN 0:1, medium ATTRIBUTE-MISPLACED(name) 0:1",
        ),
    ]);
}

#[test]
fn nesting() {
    let text = |levels: usize| {
        format!(
            "<busconfig>\n{}{}</busconfig>",
            "<x>".repeat(levels),
            "</x>".repeat(levels)
        )
    };
    check(&[
        (&text(15), "medium ELEMENT-UNKNOWN 0:2"),
        (
            &text(16),
            "medium ELEMENT-UNKNOWN 0:2, high TOO-DEEP 0:2",
        ),
        (
            &text(5000),
            "medium ELEMENT-UNKNOWN 0:2, high TOO-DEEP 0:2",
        ),
    ]);
}

#[test]
fn characters_secrets_and_comments() {
    check(&[
        (
            "<busconfig>\n<!-- \u{202e} -->\n<!-- \u{200b} --></busconfig>",
            "medium MISLEADING-CHAR 0:2 x2",
        ),
        (
            "<busconfig>\n<!-- password: x1 --></busconfig>",
            "medium SECRET 0:2",
        ),
        (
            "<busconfig>\n<!-- <deny own='a.b'/> -->\n<!--\n<auth>EXTERNAL</auth> --></busconfig>",
            "low COMMENT 0:2 x2",
        ),
        ("<busconfig><!-- <allow own='a.b'/> --></busconfig>", ""),
    ]);
    // A name with an invisible character is not the name that it looks like.
    assert_eq!(
        for_all("<deny own='com.example\u{200b}.Updater'/>"),
        "medium MISLEADING-CHAR 0:3, medium VALUE(own) 0:3"
    );
}
