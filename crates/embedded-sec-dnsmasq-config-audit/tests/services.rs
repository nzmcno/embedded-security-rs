//! DHCP details, TFTP, programs, rights, logs and further files.

mod common;

use common::{check, LAN, OPEN, POLICY};

#[test]
fn dhcp() {
    check(
        LAN,
        &POLICY,
        &[
            ("dhcp-range=192.168.1.100,192.168.1.200", &["low DMQ-CLIENT-NAMES 1:1"]),
            (
                "dhcp-range=192.168.1.100,192.168.1.200\ndhcp-ignore-names=tag:guest",
                &["info DMQ-CLIENT-NAMES 1:1"],
            ),
            ("dhcp-relay=192.168.1.1,192.0.2.5", &["low DMQ-RELAY-REPLIES 1:1"]),
            ("dhcp-relay=192.168.1.1,192.0.2.5#1067,eth1", &[]),
            ("dhcp-relay=192.168.1.1,eth1", &[]),
            // This names no interface.
            ("dhcp-relay=192.168.1.1,192.0.2.5,*", &["low DMQ-RELAY-REPLIES 1:1"]),
            ("leasequery", &["low DMQ-LEASEQUERY 1:1"]),
            ("leasequery=0.0.0.0/0", &["low DMQ-LEASEQUERY 1:1"]),
            // Half of all addresses.
            ("leasequery=128.0.0.0/1", &["low DMQ-LEASEQUERY 1:1"]),
            ("leasequery=10.0.0.0/7", &["low DMQ-LEASEQUERY 1:1"]),
            ("leasequery=10.0.0.0/8", &[]),
            ("leasequery=192.0.2.5", &[]),
            ("leasequery=any", &["medium DMQ-VALUE-MALFORMED 1:1"]),
            ("leasequery=10.0.0.0/x", &["medium DMQ-VALUE-MALFORMED 1:1"]),
        ],
    );
}

#[test]
fn options_for_clients() {
    let routing: &[&str] = &["info DMQ-CLIENT-ROUTING 1:1"];
    for text in [
        "dhcp-option=3,192.168.1.2",
        "dhcp-option=tag:a,tag:b,6,0.0.0.0,192.168.1.2",
        "dhcp-option-force=option:router,192.168.1.2",
        "dhcp-option=option6:dns-server,[2001:db8::1]",
        "dhcp-option=252,\"http://a.example/wpad.dat\"",
    ] {
        check(LAN, &POLICY, &[(text, routing)]);
    }
    for text in [
        // Nothing, this machine, another option, another meaning.
        "dhcp-option=3",
        "dhcp-option=option:dns-server,0.0.0.0",
        "dhcp-option=option6:23,[::],[fe80::]",
        "dhcp-option=option:ntp-server,192.168.1.2",
        "dhcp-option=vendor:PXEClient,6,192.168.1.2",
        "dhcp-option=252,\"\\n\"",
    ] {
        check(LAN, &POLICY, &[(text, &[])]);
    }
}

#[test]
fn tftp_files() {
    check(
        LAN,
        &POLICY,
        &[
            (
                "enable-tftp",
                &[
                    "high DMQ-TFTP-NO-ROOT 1:1",
                    "low DMQ-TFTP-NOT-SECURE 1:1",
                    "low DMQ-TFTP-CONTENT 1:1",
                ],
            ),
            (
                "enable-tftp\ntftp-secure",
                &["medium DMQ-TFTP-NO-ROOT 1:1", "low DMQ-TFTP-CONTENT 1:1"],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp",
                &["low DMQ-TFTP-CONTENT 1:1"],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp,br-lan",
                &["medium DMQ-TFTP-NO-ROOT 1:1", "low DMQ-TFTP-CONTENT 1:1"],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/",
                &["high DMQ-TFTP-ROOT-BROAD 1:3", "low DMQ-TFTP-CONTENT 1:1"],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/etc",
                &["medium DMQ-TFTP-ROOT-BROAD 1:3", "low DMQ-TFTP-CONTENT 1:1"],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp\nuser=root",
                &[
                    "medium DMQ-TFTP-AS-ROOT 1:1",
                    "low DMQ-TFTP-CONTENT 1:1",
                    "medium DMQ-RUNS-AS-ROOT 1:4",
                ],
            ),
            // As root, tftp-secure does not make a missing root directory better.
            (
                "enable-tftp\ntftp-secure\nno-daemon",
                &[
                    "high DMQ-TFTP-NO-ROOT 1:1",
                    "medium DMQ-TFTP-AS-ROOT 1:1",
                    "low DMQ-TFTP-CONTENT 1:1",
                    "medium DMQ-RUNS-AS-ROOT 1:3",
                ],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp\ntftp-no-fail\ntftp-unique-root",
                &[
                    "low DMQ-TFTP-NO-FAIL 1:4",
                    "info DMQ-TFTP-UNIQUE 1:5",
                    "low DMQ-TFTP-CONTENT 1:1",
                ],
            ),
        ],
    );
}

#[test]
fn tftp_outside() {
    let content = "low DMQ-TFTP-CONTENT 1:1";
    let outside = "high DMQ-TFTP-OUTSIDE 1:1";
    let dns = "high DMQ-DNS-OUTSIDE 1:4";
    check(
        OPEN,
        &POLICY,
        &[
            // Interfaces of its own decide alone.
            (
                "enable-tftp=wan0\ntftp-secure\ntftp-root=/srv/tftp\ninterface=br-lan",
                &[outside, content],
            ),
            (
                "enable-tftp=br-lan\ntftp-secure\ntftp-root=/srv/tftp\ninterface=wan0",
                &[dns, content],
            ),
            (
                "enable-tftp=eth5\ntftp-secure\ntftp-root=/srv/tftp\ninterface=br-lan",
                &["medium DMQ-INTERFACE-UNKNOWN 1:1", content],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp\ninterface=wan0",
                &[dns, outside, content],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp\ninterface=wan0\n\
                 no-dhcp-interface=wan0",
                &[dns, content],
            ),
            (
                "enable-tftp\ntftp-secure\ntftp-root=/srv/tftp\nlisten-address=198.51.100.7",
                &[dns, outside, content],
            ),
        ],
    );
    check(
        LAN,
        &POLICY.with_firewall(),
        &[(
            "enable-tftp=wan0\ntftp-secure\ntftp-root=/srv/tftp",
            &["low DMQ-TFTP-OUTSIDE 1:1", content],
        )],
    );
}

#[test]
fn programs_and_rights() {
    check(
        LAN,
        &POLICY,
        &[
            ("dhcp-script=/usr/sbin/lease", &["medium DMQ-SCRIPT-ROOT 1:1"]),
            ("dhcp-luascript=/usr/lib/lease.lua", &["medium DMQ-SCRIPT-ROOT 1:1"]),
            (
                "dhcp-script=/usr/sbin/lease\ndhcp-scriptuser=nobody",
                &["info DMQ-SCRIPT 1:1"],
            ),
            (
                "dhcp-script=/usr/sbin/lease\ndhcp-scriptuser=root",
                &["medium DMQ-SCRIPT-ROOT 1:1"],
            ),
            (
                "dhcp-script=/tmp/lease\ndhcp-scriptuser=nobody",
                &["high DMQ-PROGRAM-REPLACEABLE 1:1", "info DMQ-SCRIPT 1:1"],
            ),
            (
                "dhcp-script=//var/./tmp/lease\ndhcp-scriptuser=nobody",
                &["high DMQ-PROGRAM-REPLACEABLE 1:1", "info DMQ-SCRIPT 1:1"],
            ),
            (
                "conf-script=/usr/sbin/names /tmp/names.gz",
                &["medium DMQ-CONF-SCRIPT 1:1", "high DMQ-INCLUDE 1:1"],
            ),
            (
                "conf-script=\"/usr/sbin/../../tmp/names\"",
                &[
                    "high DMQ-PROGRAM-REPLACEABLE 1:1",
                    "medium DMQ-CONF-SCRIPT 1:1",
                    "high DMQ-INCLUDE 1:1",
                ],
            ),
            ("user=nobody\ngroup=nogroup", &[]),
            ("user=0", &["medium DMQ-RUNS-AS-ROOT 1:1"]),
            ("group=root", &["low DMQ-RUNS-AS-ROOT 1:1"]),
            // Without a value, the change is switched off.
            ("user=", &["medium DMQ-RUNS-AS-ROOT 1:1"]),
            ("group=", &["low DMQ-RUNS-AS-ROOT 1:1"]),
            (
                "enable-tftp\ntftp-secure\nuser=",
                &[
                    "high DMQ-TFTP-NO-ROOT 1:1",
                    "medium DMQ-TFTP-AS-ROOT 1:1",
                    "low DMQ-TFTP-CONTENT 1:1",
                    "medium DMQ-RUNS-AS-ROOT 1:3",
                ],
            ),
            ("no-daemon", &["medium DMQ-RUNS-AS-ROOT 1:1"]),
            ("dumpfile=/var/log/packets", &["medium DMQ-DUMPFILE 1:1"]),
            ("log-queries=extra", &["info DMQ-LOG-QUERIES 1:1"]),
            ("log-dhcp", &["info DMQ-LOG-DHCP 1:1"]),
        ],
    );
}

#[test]
fn further_files() {
    check(
        LAN,
        &POLICY,
        &[
            ("conf-file=/a", &["high DMQ-INCLUDE 1:1"]),
            ("conf-dir=/a,*.conf", &["high DMQ-INCLUDE 1:1"]),
            ("servers-file=/a", &["medium DMQ-INCLUDE 1:1"]),
            ("addn-hosts=/a", &["low DMQ-DATA-FILE 1:1"]),
            ("hostsdir=/a", &["low DMQ-DATA-FILE 1:1"]),
            ("dhcp-hostsfile=/a", &["low DMQ-DATA-FILE 1:1"]),
            ("dhcp-hostsdir=/a", &["low DMQ-DATA-FILE 1:1"]),
            ("dhcp-optsfile=/a", &["low DMQ-DATA-FILE 1:1"]),
            ("dhcp-optsdir=/a", &["low DMQ-DATA-FILE 1:1"]),
            ("read-ethers", &["low DMQ-DATA-FILE 1:1"]),
        ],
    );
    check(
        LAN,
        &POLICY.with_all_files(),
        &[
            ("conf-dir=/a", &["info DMQ-INCLUDE 1:1"]),
            ("servers-file=/a", &["info DMQ-INCLUDE 1:1"]),
        ],
    );
}
