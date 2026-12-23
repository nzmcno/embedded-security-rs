//! Rule text: accepted forms and error positions.

use embedded_sec_flow_acl::{
    Action, Direction, Error, IpProtocol, Net, ParseErrorKind, PortRange, Rule, RuleSet,
};

type Set = RuleSet<4>;

#[track_caller]
fn fails(text: &str, line: usize, column: usize, kind: ParseErrorKind) {
    let error = Set::parse(text).unwrap_err();
    assert_eq!((error.line, error.column, error.kind), (line, column, kind));
}

#[test]
fn full_rule_equals_builder() {
    let set = Set::parse(
        "deny dport 22-23 sport 1024-65535 dst 192.0.2.0/24 src 198.51.100.7 proto tcp dir in",
    )
    .unwrap();
    let expected = Rule::builder(Action::Deny)
        .direction(Direction::In)
        .protocol(IpProtocol::TCP)
        .src(Net::parse("198.51.100.7/32").unwrap())
        .dst(Net::parse("192.0.2.0/24").unwrap())
        .src_ports(PortRange::new(1024, 65535).unwrap())
        .dst_ports(PortRange::new(22, 23).unwrap())
        .build()
        .unwrap();
    assert_eq!(set.get(0), Some(&expected));
    assert_eq!(set.len(), 1);
}

#[test]
fn any_is_the_same_as_omitting_the_clause() {
    let explicit = Set::parse("allow dir any proto any src any dst any sport any dport any");
    assert_eq!(explicit, Set::parse("allow"));
}

#[test]
fn blank_lines_comments_tabs_and_crlf() {
    let set = Set::parse(
        "\r\n# comment only\r\n\tdefault\tallow # trailing\r\n\r\n  deny proto udp#glued\r\n",
    )
    .unwrap();
    assert_eq!(set.default_action(), Action::Allow);
    assert_eq!(set.len(), 1);
    assert_eq!(set.get(0).and_then(Rule::protocol), Some(IpProtocol::UDP));
}

#[test]
fn misleading_characters_cannot_hide_a_statement() {
    use ParseErrorKind::MisleadingCharacter;
    // "default allow" is 13 bytes, a space, "# note" is columns 15..=20.
    fails("default allow # note\rdeny proto tcp", 1, 21, MisleadingCharacter);
    fails("deny\nallow\rdeny", 2, 6, MisleadingCharacter);
    // Only one CR belongs to the line ending.
    fails("deny\r\r\n", 1, 5, MisleadingCharacter);
    for c in [
        // Line breaks.
        '\u{0B}', '\u{0C}', '\u{85}', '\u{2028}', '\u{2029}',
        // Other controls: NUL, backspace, ESC, DEL, and U+009B, a one-character "ESC [".
        '\0', '\u{08}', '\u{1B}', '\u{1F}', '\u{7F}', '\u{80}', '\u{9B}', '\u{9F}',
        // Unicode Bidi_Control.
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
    ] {
        // "# a" is columns 1..=3.
        fails(&format!("# a{c}deny"), 1, 4, MisleadingCharacter);
        fails(&format!("deny{c}"), 1, 5, MisleadingCharacter);
    }
    // Neighbours of the rejected ranges, and other text, stay allowed in comments.
    for c in [
        '\t', '~', '\u{A0}', '\u{061B}', '\u{200D}', '\u{2010}', '\u{2027}', '\u{202F}',
        '\u{2065}', '\u{206A}', 'é', '中',
    ] {
        assert_eq!(Set::parse(&format!("deny # a{c}b")), Set::parse("deny"));
    }
    // CR at the end of the text, without LF, hides nothing.
    assert_eq!(Set::parse("deny\r"), Set::parse("deny"));
}

#[test]
fn default_is_deny_and_may_come_last() {
    assert_eq!(Set::parse("").unwrap().default_action(), Action::Deny);
    let set = Set::parse("allow proto icmp\ndefault allow").unwrap();
    assert_eq!(set.default_action(), Action::Allow);
}

#[test]
fn statement_errors() {
    use ParseErrorKind::*;
    fails("permit proto tcp", 1, 1, UnknownStatement);
    fails("allow\n  Deny", 2, 3, UnknownStatement);
    fails("default", 1, 1, MissingValue);
    fails("default drop", 1, 9, InvalidAction);
    fails("default deny now", 1, 14, UnexpectedToken);
    fails("default deny\nallow\ndefault deny", 3, 1, DuplicateDefault);
}

#[test]
fn clause_errors() {
    use ParseErrorKind::*;
    fails("allow port 22", 1, 7, UnknownClause);
    fails("allow proto", 1, 7, MissingValue);
    fails("allow proto # tcp", 1, 7, MissingValue);
    fails("allow dir in dir in", 1, 14, DuplicateClause);
    // `any` counts as a use of the clause.
    fails("allow dir any dir in", 1, 15, DuplicateClause);
    fails("allow dir inbound", 1, 11, InvalidDirection);
    fails("allow proto sctpx", 1, 13, InvalidProtocol);
    fails("allow proto 256", 1, 13, InvalidProtocol);
}

#[test]
fn value_errors_point_at_the_value() {
    use ParseErrorKind::Invalid;
    fails("allow src 192.0.2", 1, 11, Invalid(Error::InvalidAddress));
    fails("allow src 192.0.2.0/33", 1, 11, Invalid(Error::InvalidPrefix));
    fails("allow dst 2001:db8::/129", 1, 11, Invalid(Error::InvalidPrefix));
    fails("allow src 192.0.2.1/24", 1, 11, Invalid(Error::HostBitsSet));
    fails("allow dst 2001:db8::1/64", 1, 11, Invalid(Error::HostBitsSet));
    fails("allow proto tcp dport 65536", 1, 23, Invalid(Error::InvalidPort));
    fails("allow proto tcp sport 9-1", 1, 23, Invalid(Error::PortRangeInverted));
    // "é" is two bytes long: columns count bytes.
    fails("allow src é dst x", 1, 11, Invalid(Error::InvalidAddress));
    fails("allow é x", 1, 7, ParseErrorKind::UnknownClause);
}

#[test]
fn rule_errors_point_at_the_action() {
    use ParseErrorKind::Invalid;
    fails("\n allow dport 22", 2, 2, Invalid(Error::PortsRequireTcpOrUdp));
    fails("allow proto icmp dport 22", 1, 1, Invalid(Error::PortsRequireTcpOrUdp));
    fails(
        "allow src 192.0.2.1 dst 2001:db8::1",
        1,
        1,
        Invalid(Error::AddressFamilyMismatch),
    );
}

#[test]
fn capacity_is_reported_at_the_first_rule_too_many() {
    assert_eq!(Set::parse("deny\ndeny\ndeny\ndeny\n").unwrap().len(), 4);
    fails(
        "deny\ndeny\ndeny\ndeny\n  deny",
        5,
        3,
        ParseErrorKind::Invalid(Error::CapacityExceeded),
    );
}

#[test]
fn error_text_names_the_position() {
    let error = Set::parse("allow src 192.0.2.1/24").unwrap_err();
    assert_eq!(
        error.to_string(),
        "line 1, column 11: host bits set below the prefix length"
    );
}

#[test]
fn rule_display_parses_back() {
    for text in [
        "allow",
        "deny dir out",
        "allow proto 47",
        "allow dir in proto tcp src 198.51.100.0/24 dst 0.0.0.0/0 sport 0 dport 22-65535",
        "deny src ::ffff:192.0.2.0/120 dst ::/0",
        "deny src 2001:db8::4/127 dst 2001:db8::5/128",
    ] {
        let set = Set::parse(text).unwrap();
        let shown = set.get(0).unwrap().to_string();
        assert_eq!(shown, text);
    }
}
