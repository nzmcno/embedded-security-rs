//! Communities, and the lines that together give them access.

mod common;

use common::{after, config};

/// A complete chain, lines 3 to 6.
const CHAIN: [&str; 4] = [
    "com2sec ops 192.0.2.0/24 example",
    "group writers v2c ops",
    "access writers \"\" any noauth exact all all none",
    "view all included .1",
];

/// The chain with another line at `index`. An empty one leaves it out.
fn chain_with(index: usize, line: &str) -> String {
    let mut lines = CHAIN;
    lines[index] = line;
    after(&lines.join("\n"))
}

#[test]
fn quiet_lines() {
    assert_eq!(config(common::QUIET), "info USER-READ 2");
}

#[test]
fn community_lines() {
    let cases = [
        (
            "rwcommunity example",
            "high COMMUNITY-WRITE 3, medium SOURCE-EVERYONE 3, low WHOLE-TREE 3",
        ),
        (
            "rwcommunity6 example default .1.3.6.1.2",
            "high COMMUNITY-WRITE 3, medium SOURCE-EVERYONE 3",
        ),
        (
            "rocommunity example 0.0.0.0/0 .1.3.6.1.2",
            "medium COMMUNITY-READ 3, medium SOURCE-EVERYONE 3",
        ),
        (
            "rocommunity example 0/0 .1.3.6.1.2",
            "medium COMMUNITY-READ 3, medium SOURCE-EVERYONE 3",
        ),
        (
            "rocommunity example station .1.3.6.1.2",
            "medium COMMUNITY-READ 3, medium SOURCE-HOST-NAME 3",
        ),
        ("rocommunity example 192.0.2.1 .1.3.6.1.2", "medium COMMUNITY-READ 3"),
        ("rocommunity -v 2c example 192.0.2.1 .1.3.6.1.2", "medium COMMUNITY-READ 3"),
        ("rwcommunity example 127.0.0.1", "medium COMMUNITY-WRITE 3, info WHOLE-TREE 3"),
        ("rocommunity example 0.0.0.0", "low SOURCE-NOBODY 3"),
        ("rocommunity example !192.0.2.1", "info SOURCE-DENIED 3"),
        ("rocommunity6 example 192.0.2.1", "medium LINE-REFUSED 3"),
        ("rocommunity example 192.0.2.1/24", "medium LINE-REFUSED 3"),
        ("rocommunity example 192.0.2.1 -V", "medium LINE-REFUSED 3"),
        ("rocommunity 'a\"b' 192.0.2.1 .1.3.6.1.2", "medium COMMUNITY-READ 3"),
        (
            "rocommunity \"it's\" 192.0.2.1 .1.3.6.1.2",
            "medium NOT-JUDGED 3, medium COMMUNITY-READ 3",
        ),
    ];
    for (line, expected) in cases {
        assert_eq!(after(line), expected, "{line}");
    }
}

#[test]
fn types_of_authcommunity() {
    let cases = [
        ("read,write example", "high COMMUNITY-WRITE 3"),
        ("read example", "medium COMMUNITY-READ 3"),
        ("log,execute,net example", ""),
        ("read,other example", "medium NOT-JUDGED 3, medium COMMUNITY-READ 3"),
    ];
    for (start, expected) in cases {
        let line = format!("authcommunity {start} 192.0.2.1 .1.3.6.1.2");
        assert_eq!(after(&line), expected, "{line}");
    }
    assert_eq!(after("authcommunity read"), "medium LINE-REFUSED 3");
}

#[test]
fn published_names() {
    let cases = [
        (
            "rocommunity public default .1.3.6.1.2",
            "medium COMMUNITY-READ 3, high COMMUNITY-PUBLISHED 3, medium SOURCE-EVERYONE 3",
        ),
        (
            "rwcommunity private 192.0.2.1 .1.3.6.1.2",
            "high COMMUNITY-WRITE 3, medium COMMUNITY-PUBLISHED 3",
        ),
        (
            "rocommunity p\\ublic 127.0.0.1 .1.3.6.1.2",
            "low COMMUNITY-READ 3, low COMMUNITY-PUBLISHED 3",
        ),
        // The agent compares exactly.
        ("rocommunity Public 192.0.2.1 .1.3.6.1.2", "medium COMMUNITY-READ 3"),
        ("rocommunity public1 192.0.2.1 .1.3.6.1.2", "medium COMMUNITY-READ 3"),
    ];
    for (line, expected) in cases {
        assert_eq!(after(line), expected, "{line}");
    }
}

#[test]
fn repeated_communities() {
    let read = "rocommunity example 192.0.2.1 .1.3.6.1.2";
    assert_eq!(
        after(&format!("{read}\nrwcommunity example 192.0.2.0/24 .1.3.6.1.2")),
        "medium COMMUNITY-READ 3, low COMMUNITY-REPEATED 4>3, high COMMUNITY-WRITE 4"
    );
    // A denial after the line that it should limit.
    assert_eq!(
        after(&format!("{read}\nrocommunity example !192.0.2.1")),
        "medium COMMUNITY-READ 3, low COMMUNITY-REPEATED 4>3, info SOURCE-DENIED 4"
    );
    // IPv4 and IPv6 have separate lists.
    assert_eq!(
        after(&format!("{read}\nrocommunity6 example 2001:db8::1 .1.3.6.1.2")),
        "medium COMMUNITY-READ 3, medium COMMUNITY-READ 4"
    );
}

#[test]
fn a_chain_and_its_missing_links() {
    assert_eq!(after(&CHAIN.join("\n")), "high COMMUNITY-WRITE 3>5, low WHOLE-TREE 3>5");
    assert_eq!(chain_with(0, ""), "low UNCONNECTED 4");
    assert_eq!(chain_with(1, ""), "low UNCONNECTED 3, medium UNCONNECTED 5");
    assert_eq!(chain_with(2, ""), "low UNCONNECTED 3");
    assert_eq!(chain_with(3, ""), "low VIEW-UNDEFINED 5");
}

#[test]
fn access_lines() {
    let read = "medium COMMUNITY-READ 3>5, low WHOLE-TREE 3>5";
    let write = "high COMMUNITY-WRITE 3>5, low WHOLE-TREE 3>5";
    let cases = [
        ("access writers \"\" any noauth exact all none none", read),
        ("access writers \"\" v2c noauth prefix _all_ none none", read),
        ("access writers \"\" any noauth exact none none none", ""),
        ("setaccess writers \"\" any noauth exact write all", write),
        ("setaccess writers \"\" any noauth exact read all", read),
        ("authaccess read,write writers -s v2c all", write),
        ("authaccess read writers all noauth", read),
        // Communities never reach this level.
        ("access writers \"\" any auth exact all all none", "low UNCONNECTED 3"),
        ("authaccess read writers all", "low UNCONNECTED 3"),
        // The group is only for version 2c.
        (
            "access writers \"\" v1 noauth exact all all none",
            "low UNCONNECTED 3, medium UNCONNECTED 5",
        ),
        (
            "access writers any noauth exact all all none",
            "low UNCONNECTED 3, medium LINE-REFUSED 5",
        ),
    ];
    for (line, expected) in cases {
        assert_eq!(chain_with(2, line), expected, "{line}");
    }
}

#[test]
fn views() {
    let open = "high COMMUNITY-WRITE 3>5";
    assert_eq!(chain_with(3, "view all included .1.3.6.1.2.1"), open);
    assert_eq!(
        chain_with(3, "view all included .1.3.6.1.2.1.2.2.1.0.3 ff:a0"),
        format!("{open}, low VIEW-MASK 6")
    );
    assert_eq!(chain_with(3, "view all excluded .1"), "info VIEW-EXCLUDES 6");
    assert_eq!(
        chain_with(
            3,
            "view all included .1\nview all excluded .1.3.6.1.6.3\nview all excluded .1.3.6.1.4"
        ),
        format!("{open}, low WHOLE-TREE 3>5, info VIEW-EXCLUDES 7*2")
    );
    // Order does not matter, and a comment makes the line invalid.
    assert_eq!(
        chain_with(3, "view all included .1 # everything"),
        "low VIEW-UNDEFINED 5, medium LINE-REFUSED 6"
    );
}

/// Findings with these lines after an address, from line 2 on, without a user.
fn alone(lines: &str) -> String {
    config(&format!("agentaddress udp:192.0.2.10:1161\n{lines}\n"))
}

#[test]
fn the_model_any_admits_users_too() {
    assert_eq!(
        chain_with(1, "group writers any ops"),
        "high COMMUNITY-WRITE 3>5, low WHOLE-TREE 3>5, \
         high USER-WRITE-NOAUTH 4>5, low WHOLE-TREE 4>5"
    );
    let with_access = |access: &str| {
        after(&format!(
            "com2sec ops 192.0.2.0/24 example\ngroup writers any ops\n{access}\n\
             view all included .1.3.6.1.2"
        ))
    };
    assert_eq!(
        with_access("access writers \"\" usm priv exact all none none"),
        "low UNCONNECTED 3, info USER-READ 4>5"
    );
    // Said once.
    assert_eq!(with_access(""), "low UNCONNECTED 3");
}

#[test]
fn a_line_that_changes_an_earlier_entry() {
    let chain = "com2sec ops 192.0.2.0/24 example\ngroup writers v2c ops";
    let read = "access writers \"\" any noauth exact all none none";
    let change = "setaccess writers \"\" usm priv exact write all";
    let view = "view all included .1.3.6.1.2";
    // The view for writing goes into the entry for everybody.
    assert_eq!(
        after(&format!("{chain}\n{read}\n{change}\n{view}")),
        "high COMMUNITY-WRITE 3>6"
    );
    // In front of it, it makes an entry of its own.
    assert_eq!(
        after(&format!("{chain}\n{change}\n{read}\n{view}")),
        "medium COMMUNITY-READ 3>6, medium UNCONNECTED 5"
    );
}

#[test]
fn the_view_none_is_a_name_like_any_other() {
    assert_eq!(
        alone("rocommunity example 192.0.2.1 .1.3.6.1.2\nview none included .1"),
        "high COMMUNITY-WRITE 2, low WHOLE-TREE 2"
    );
    assert_eq!(
        alone("rouser alice priv .1.3.6.1.2\nview none included .1.3.6.1.2"),
        "low USER-WRITE 2"
    );
    assert_eq!(
        alone("rouser alice priv .1.3.6.1.2\nview none excluded .1"),
        "info USER-READ 2, info VIEW-EXCLUDES 3"
    );
}

#[test]
fn names_that_the_agent_makes() {
    // `comm1` is the security name of line 3. Everybody can write with `other`.
    assert_eq!(
        after("rwcommunity example 127.0.0.1 .1.3.6.1.2\ncom2sec comm1 default other"),
        "medium COMMUNITY-WRITE 3, medium NOT-JUDGED 4"
    );
    assert_eq!(
        after("com2sec ops 192.0.2.1 example\ngroup grpcomm1 v2c ops"),
        "medium NOT-JUDGED 4"
    );
    assert_eq!(
        after("rocommunity example 192.0.2.1 -V viewComm9"),
        "medium NOT-JUDGED 3, medium COMMUNITY-READ 3"
    );
    // Not "no access".
    assert_eq!(alone("com2sec comm1 default other"), "medium NOT-JUDGED 2");
}

#[test]
fn a_user_line_can_complete_a_chain() {
    assert_eq!(
        after("com2sec ops 192.0.2.1 example\nrwuser -s v2c ops noauth .1.3.6.1.2"),
        "high COMMUNITY-WRITE 3>4"
    );
}

#[test]
fn no_access() {
    let address = "agentaddress udp:192.0.2.10:1161\n";
    assert_eq!(config(address), "info NO-ACCESS 0");
    let denied = format!("{address}rocommunity example !192.0.2.1\n");
    assert_eq!(config(&denied), "info SOURCE-DENIED 2, info NO-ACCESS 0");
    // Not said if another file may open something.
    assert_eq!(config(&format!("{address}includeDir /etc/example\n")), "high INCLUDE 2");
}
