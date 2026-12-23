//! Addresses, AgentX, commands, notifications and settings of the library.

mod common;

use common::{after, listening};

#[test]
fn addresses() {
    let cases = [
        ("", "low LISTENS-DEFAULT 0"),
        ("agentaddress udp:192.0.2.1:1161", ""),
        ("agentaddress udp:192.0.2.1", "info DEFAULT-PORT 2"),
        ("agentaddress unix:/run/snmpd", ""),
        ("agentaddress none", ""),
        (
            "agentaddress udp:161,udp6:[::1]:1161",
            "low LISTENS-EVERYWHERE 2, info DEFAULT-PORT 2",
        ),
        (
            "agentAddress udp:161,tcp:161",
            "low LISTENS-EVERYWHERE 2*2, low LISTENS-TCP 2, info DEFAULT-PORT 2*2",
        ),
        // The comment is a part of the address for snmpd.
        ("agentaddress udp:127.0.0.1:1161 # local", "medium LISTEN-UNCLEAR 2"),
        ("agentaddress gateway", "medium LISTEN-UNCLEAR 2"),
    ];
    for (lines, expected) in cases {
        assert_eq!(listening(lines), expected, "{lines}");
    }
}

#[test]
fn address_lines_are_joined() {
    let first = "agentaddress udp:192.0.2.1:1161";
    let second = "agentaddress udp:192.0.2.2:1161";
    assert_eq!(listening(&format!("{first}\n{second}")), "");
    assert_eq!(listening(&format!("{first},")), "");
    // The empty entry between two commas means all addresses.
    assert_eq!(
        listening(&format!("{first},\n{second}")),
        "low LISTENS-EVERYWHERE 3, info DEFAULT-PORT 3"
    );
    assert_eq!(listening("agentaddress none\nagentaddress udp:161"), "");
}

#[test]
fn agentx() {
    let cases = [
        ("master agentx", "low AGENTX 3"),
        ("master off", ""),
        ("master AgentX", "medium LINE-REFUSED 3"),
        ("agentXSocket /run/agentx", ""),
        ("agentXSocket tcp:localhost:705", "medium AGENTX-NETWORK 3"),
        ("agentXSocket /run/agentx,tcp:705", "high AGENTX-NETWORK 3"),
        ("agentXPerms 0777 0755", "medium AGENTX-OPEN-SOCKET 3"),
        ("agentXPerms 0660 0755", ""),
    ];
    for (line, expected) in cases {
        assert_eq!(after(line), expected, "{line}");
    }
}

#[test]
fn commands_and_code() {
    let cases = [
        ("extend name /bin/example", "COMMAND"),
        ("exec name /bin/example", "COMMAND"),
        ("sh name /bin/example", "COMMAND"),
        ("extendfix name /bin/example", "COMMAND-ON-WRITE"),
        ("procfix name /bin/example", "COMMAND-ON-WRITE"),
        ("pass .1.3.6.1.4.1.8072.9999 /bin/example", "PASS"),
        ("pass_persist .1.3.6.1.4.1.8072.9999 /bin/example", "PASS"),
        ("perl print 1", "CODE"),
        ("dlmod name /lib/example.so", "CODE"),
        ("smuxpeer .1.3.6.1.4.1.8072.9999 example", "SMUX"),
        ("proxy -v 2c -c example 192.0.2.9 .1.3.6.1.4", "PROXY"),
        ("injectHandler debug name", "NOT-JUDGED"),
        ("setEvent name .1.3.6.1.4.1.8072.9999.1 = 1", "INTERNAL-WRITE"),
        ("cron 0 0 * * * .1.3.6.1.4.1.8072.9999.1 = 1", "INTERNAL-WRITE"),
        ("at 0 0 1 1 * .1.3.6.1.4.1.8072.9999.1 = 1", "INTERNAL-WRITE"),
        ("repeat 60 .1.3.6.1.4.1.8072.9999.1 = 1", "INTERNAL-WRITE"),
        ("quit yes", "QUIT"),
        ("quit perhaps", "LINE-REFUSED"),
        ("override .1.3.6.1.2.1.1.1.0", "LINE-REFUSED"),
        ("sourceFilterType acceptlist", "NOT-JUDGED"),
        ("sourceFilterAddress 192.0.2.1", "NOT-JUDGED"),
        ("deliverByNotify 60 .1.3.6.1.2.1.1", "NOT-JUDGED"),
        ("notificationLogMax 10", "KEYWORD-UNKNOWN"),
    ];
    for (line, code) in cases {
        assert_eq!(after(line), format!("medium {code} 3"), "{line}");
    }
    assert_eq!(
        after("proxy -v 3 -u alice -A passphrase-1 192.0.2.9 .1.3.6.1.4"),
        "medium PROXY 3, medium SECRET-IN-FILE 3"
    );
    assert_eq!(
        after("proxy -v 2c -c example -Y \"rwcommunity example\" 192.0.2.9 .1.3.6.1.4"),
        "medium PROXY 3, medium NOT-JUDGED 3"
    );
    let fixed = "override -rw .1.3.6.1.2.1.1.1.0 octet_str example";
    assert_eq!(after(fixed), "low OVERRIDE 3");
    for silent in [
        "quit no",
        "dontRetainLogs yes",
        "agentSecName internal",
        "monitor -e name load .1.3.6.1.4.1.2021.10.1.5.1 > 1",
        "logmatch name /var/log/example 60 example",
        "file /var/log/example",
    ] {
        assert_eq!(after(silent), "", "{silent}");
    }
}

#[test]
fn notifications() {
    let cases = [
        ("trapsink 192.0.2.9 example", "low TRAP-CLEAR-TEXT 3"),
        ("trap2sink -name n 192.0.2.9 example", "low TRAP-CLEAR-TEXT 3"),
        ("trapsink -name n", "medium LINE-REFUSED 3"),
        ("trapsess -v 2c -c example 192.0.2.9", "low TRAP-CLEAR-TEXT 3"),
        ("trapsess -v 3 -u alice -l authPriv 192.0.2.9", ""),
        ("trapsess -v 3 -u alice -l authNoPriv 192.0.2.9", "low TRAP-NO-PRIVACY 3"),
        ("trapsess -v 3 -u alice 192.0.2.9", "medium NOT-JUDGED 3"),
        ("trapsess 192.0.2.9", "medium NOT-JUDGED 3"),
        // The option holds a whole line of its own.
        (
            "trapsess -v 2c -c example --rwcommunity=example 192.0.2.9",
            "low TRAP-CLEAR-TEXT 3, medium NOT-JUDGED 3",
        ),
        (
            "trapsess -v 3 -u alice -l authPriv -A passphrase-1 192.0.2.9",
            "medium SECRET-IN-FILE 3",
        ),
        ("trapcommunity example", ""),
    ];
    for (line, expected) in cases {
        assert_eq!(after(line), expected, "{line}");
    }
}

#[test]
fn notifications_with_a_community_that_gives_access() {
    let access = "rocommunity public 192.0.2.1 .1.3.6.1.2";
    let read = "medium COMMUNITY-READ 3, medium COMMUNITY-PUBLISHED 3";
    let shared = format!("{read}, low TRAP-CLEAR-TEXT 4, medium TRAP-SHARES-COMMUNITY 4>3");
    for sink in [
        // `public` is the default.
        "trapsink 192.0.2.9",
        "informsink 192.0.2.9 public 162",
        "trapsess -v 1 -c public 192.0.2.9",
    ] {
        assert_eq!(after(&format!("{access}\n{sink}")), shared, "{sink}");
    }
    assert_eq!(
        after(&format!("{access}\ntrapcommunity example\ntrapsink 192.0.2.9")),
        format!("{read}, low TRAP-CLEAR-TEXT 5")
    );
}

#[test]
fn settings_of_the_library() {
    let cases = [
        ("[snmp] disableSNMPv1 yes", "info VERSION-DISABLED 3"),
        ("[snmp]\ndisableSNMPv2c 1", "info VERSION-DISABLED 4"),
        ("[snmp] disableSNMPv2c no", ""),
        ("[snmp] disableSNMPv3 true", "medium VERSION3-DISABLED 3"),
        ("[snmp] disableSNMPv1 maybe", "medium LINE-REFUSED 3"),
        ("[snmp] defAuthPassphrase passphrase-1", "medium SECRET-IN-FILE 3"),
        ("[snmp] persistentDir /var/example", ""),
        ("disableSNMPv1 yes", "medium WRONG-SECTION 3"),
    ];
    for (lines, expected) in cases {
        assert_eq!(after(lines), expected, "{lines}");
    }
}
