//! `GOTO` and `LABEL`.

mod common;

use common::check;

#[test]
fn a_jump_restricts() {
    let text = "SUBSYSTEM!=\"usb\", GOTO=\"end\"
MODE=\"0666\"
LABEL=\"end\"
MODE=\"0666\"
";
    assert_eq!(
        check(text),
        "high WRITABLE-BY-ALL(Usb) 2, high WRITABLE-BY-ALL(AllDevices) 4"
    );
    // The rule with the label is no longer skipped.
    let text = "SUBSYSTEM!=\"usb\", GOTO=\"end\"\nLABEL=\"end\", MODE=\"0666\"\n";
    assert_eq!(check(text), "high WRITABLE-BY-ALL(AllDevices) 2");
}

#[test]
fn a_jump_by_attribute() {
    let rest = "ATTR{idVendor}!=\"1209\", GOTO=\"end\"\nMODE=\"0666\"\nLABEL=\"end\"\n";
    // The condition is false for a device without the attribute, so it stays.
    assert_eq!(check(rest), "high WRITABLE-BY-ALL(AllDevices) 2");
    // All USB devices have it.
    let text = format!("SUBSYSTEM!=\"usb\", GOTO=\"end\"\n{rest}");
    assert_eq!(check(&text), "medium WRITABLE-BY-ALL(Usb) 3");
}

#[test]
fn several_conditions() {
    // USB and hidraw are left.
    let text = "SUBSYSTEM!=\"usb\", KERNEL!=\"hidraw*\", GOTO=\"end\"
MODE=\"0666\"
LABEL=\"end\"
";
    assert_eq!(check(text), "high WRITABLE-BY-ALL(RawInput) 2");
    let text = "ACTION!=\"remove\", GOTO=\"end\"\nMODE=\"0666\"\nLABEL=\"end\"\n";
    assert_eq!(check(text), "low NO-EFFECT-ON-REMOVE 2");
}

#[test]
fn without_a_label() {
    let expected = "medium LABEL-MISSING 1, high WRITABLE-BY-ALL(AllDevices) 2";
    for text in [
        "SUBSYSTEM!=\"usb\", GOTO=\"end\"\nMODE=\"0666\"\nLABEL=\"other\"\n",
        // udev ignores the rule with the label.
        "SUBSYSTEM!=\"usb\", GOTO=\"end\"\nMODE=\"0666\"\nLABEL=\"end\", x\n",
        "SUBSYSTEM!=\"usb\", GOTO=\"end\"\nMODE=\"0666\"\nLABEL=\"end\"\\",
    ] {
        assert!(check(text).starts_with(expected), "{text}");
    }
    // The label stands in front.
    let text = "LABEL=\"end\"\nSUBSYSTEM!=\"usb\", GOTO=\"end\"\nMODE=\"0666\"\n";
    assert_eq!(
        check(text),
        "medium LABEL-MISSING 2, high WRITABLE-BY-ALL(AllDevices) 3"
    );
    // udev ignores the rule with the jump.
    let text = "SUBSYSTEM!=\"usb\", GOTO==\"end\"\nMODE=\"0666\"\nLABEL=\"end\"\n";
    assert_eq!(
        check(text),
        "medium OPERATOR-WRONG 1, high WRITABLE-BY-ALL(AllDevices) 2"
    );
}

#[test]
fn a_jump_past_a_jump() {
    let text = "SUBSYSTEM==\"block\", GOTO=\"a\"
SUBSYSTEM!=\"usb\", GOTO=\"end\"
LABEL=\"a\"
MODE=\"0666\"
LABEL=\"end\"
";
    assert_eq!(check(text), "high WRITABLE-BY-ALL(AllDevices) 4");
}

#[test]
fn a_section_for_a_jump() {
    let text = "SUBSYSTEM==\"usb\", GOTO=\"usb\"
KERNEL==\"rtc0\", GOTO=\"clock\"
GOTO=\"end\"
LABEL=\"usb\"
MODE=\"0666\"
GOTO=\"end\"
LABEL=\"clock\"
MODE=\"0666\"
LABEL=\"end\"
MODE=\"0600\"
";
    assert_eq!(
        check(text),
        "high WRITABLE-BY-ALL(Usb) 5, medium WRITABLE-BY-ALL(Clock) 8"
    );
}

#[test]
fn rules_that_are_always_skipped() {
    let text = "GOTO=\"end\"\nMODE=\"0666\"\nMODE=\"0666\"\nLABEL=\"end\"\n";
    assert_eq!(
        check(text),
        "low RULE-SKIPPED 2>1, high WRITABLE-BY-ALL(AllDevices) 2, \
         high WRITABLE-BY-ALL(AllDevices) 3"
    );
}

#[test]
fn too_many() {
    let labels = "LABEL=\"x\"\n".repeat(64);
    let text = format!("SUBSYSTEM!=\"usb\", GOTO=\"end\"\nMODE=\"0666\"\nLABEL=\"end\"\n{labels}");
    assert_eq!(
        check(&text),
        "medium TOO-MANY-LABELS 67, high WRITABLE-BY-ALL(AllDevices) 2"
    );

    let jump = "SUBSYSTEM!=\"usb\", GOTO=\"end\"\n";
    let rest = "MODE=\"0666\"\nLABEL=\"end\"\n";
    let text = jump.repeat(32) + rest;
    assert_eq!(check(&text), "high WRITABLE-BY-ALL(Usb) 33");
    let text = jump.repeat(33) + rest;
    assert_eq!(
        check(&text),
        "medium TOO-MANY-LABELS 33, high WRITABLE-BY-ALL(AllDevices) 34"
    );
}
