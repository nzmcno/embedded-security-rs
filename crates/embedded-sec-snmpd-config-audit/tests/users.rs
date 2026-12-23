//! SNMPv3 users: their access, their keys and the persistent file.

mod common;

use common::{after, persistent};

#[test]
fn user_lines() {
    let cases = [
        // Without a level, authentication is enough.
        ("rouser alice", "info USER-READ 3, low USER-NO-PRIVACY 3, low WHOLE-TREE 3"),
        ("rwuser alice auth .1.3.6.1.2", "low USER-WRITE 3, low USER-NO-PRIVACY 3"),
        ("rwuser alice priv .1.3.6.1.2", "low USER-WRITE 3"),
        ("rwuser alice noauth", "high USER-WRITE-NOAUTH 3, low WHOLE-TREE 3"),
        ("rouser alice NoAuthNoPriv .1.3.6.1.2", "high USER-READ-NOAUTH 3"),
        ("authuser read,write alice priv .1.3.6.1.2", "low USER-WRITE 3"),
        ("authuser log alice priv", ""),
        ("rouser -s tsm alice priv .1.3.6.1.2", "info USER-READ 3, medium OTHER-MODEL 3"),
        ("rouser -s v2c alice noauth", "low UNCONNECTED 3"),
        ("rouser alice authPriv -V system", "low VIEW-UNDEFINED 3"),
        ("rouser alice priv -V system\nview system included .1.3.6.1.2.1.1", "info USER-READ 3"),
        ("rouser alice encrypted", "medium LINE-REFUSED 3"),
        // The agent reads the quoted words a second time, one by one.
        (
            "rouser alice \"noauth prefix _all_ _all_ _all_\"",
            "medium NOT-JUDGED 3, high USER-WRITE-NOAUTH 3, low WHOLE-TREE 3",
        ),
        // The second line writes into the entry of the first one.
        (
            "rouser alice noauth .1.3.6.1.2\nauthuser write alice priv .1.3.6.1.2",
            "high USER-WRITE-NOAUTH 3>4, high USER-WRITE-NOAUTH 4",
        ),
        ("rouser", "medium LINE-REFUSED 3"),
    ];
    for (lines, expected) in cases {
        assert_eq!(after(lines), expected, "{lines}");
    }
}

#[test]
fn the_lowest_level_of_several_lines_counts() {
    assert_eq!(
        after("rouser alice noauth .1.3.6.1.2\nrwuser alice priv .1.3.6.1.2"),
        "low USER-WRITE 3>4, high USER-READ-NOAUTH 3, \
         low USER-WRITE 4, high USER-READ-NOAUTH 4>3"
    );
}

#[test]
fn groups_of_users() {
    let group = "group admins usm alice";
    assert_eq!(after(group), "low UNCONNECTED 3");
    assert_eq!(
        after(&format!("{group}\nauthgroup read,write admins priv .1.3.6.1.2")),
        "low USER-WRITE 3>4"
    );
    assert_eq!(
        after(&format!("{group}\naccess admins \"\" any noauth exact _all_ none none")),
        "high USER-READ-NOAUTH 3>4, low WHOLE-TREE 3>4"
    );
    // The group that the agent makes for a user.
    assert_eq!(
        after("rouser alice priv .1.3.6.1.2\naccess grpalice \"\" usm priv exact none _all_ none"),
        "low USER-WRITE 3>4, low WHOLE-TREE 3>4"
    );
    assert_eq!(after("authgroup read admins priv"), "medium UNCONNECTED 3");
}

#[test]
fn created_users() {
    let cases = [
        ("alice", "low CREATED-NO-AUTH 3"),
        ("alice SHA-256 passphrase-1 AES passphrase-2", "medium SECRET-IN-FILE 3"),
        (
            "alice MD5 passphrase-1",
            "medium SECRET-IN-FILE 3, low CREATED-NO-PRIVACY 3, medium MD5 3",
        ),
        (
            "alice SHA passphrase-1 DES",
            "medium SECRET-IN-FILE 3, medium DES 3, low PASSPHRASE-SHARED 3",
        ),
        ("alice SHA short", "medium LINE-REFUSED 3"),
    ];
    for (rest, expected) in cases {
        assert_eq!(after(&format!("createUser {rest}")), expected, "{rest}");
    }
}

#[test]
fn the_persistent_file() {
    let protocols = ".1.3.6.1.6.3.10.1.1.2 0x01 .1.3.6.1.6.3.10.1.2.2 0x02 \"\"";
    let cases = [
        (
            "createUser alice SHA-256 passphrase-1 AES passphrase-2".to_string(),
            "info SECRET-IN-FILE 1",
        ),
        (
            format!("usmUser 1 3 0x0102 \"alice\" \"alice\" NULL {protocols}"),
            "info SECRET-IN-FILE 1, medium MD5 1, medium DES 1",
        ),
        ("usmUser 1 3 0x0102".to_string(), "medium NOT-JUDGED 1"),
        ("vacmGroup 1 3 3 \"alice\" \"admins\"".to_string(), "high STORED-ACCESS 1"),
        ("engineBoots 3\noldEngineID 0x0102".to_string(), ""),
        ("".to_string(), ""),
    ];
    for (text, expected) in cases {
        assert_eq!(persistent(&text), expected, "{text}");
    }
}
