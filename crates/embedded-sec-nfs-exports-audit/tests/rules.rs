//! What clients may do, how they are written, directories and comparisons.

mod common;

use common::{in_exports, in_text, known, with_clients, with_options, VERSION};
use embedded_sec_nfs_exports_audit::{audit_exports, FindingKind, Findings, Setup, Version};

/// Checks each text with one of the helpers.
fn check(audit: fn(&str) -> String, cases: &[(&str, &str)]) {
    for (text, expected) in cases {
        assert_eq!(audit(text), *expected, "{text}");
    }
}

#[test]
fn quiet() {
    check(
        with_clients,
        &[
            ("10.0.0.5(ro,sync,sec=krb5p)", ""),
            ("192.168.1.0/24(rw,sync,sec=krb5p)", ""),
            ("10.0.0.5(ro,sec=krb5p) fd00::5(rw,sec=krb5p)", ""),
            ("localhost(rw,sec=krb5p)", ""),
        ],
    );
}

#[test]
fn everybody() {
    check(
        with_clients,
        &[
            ("*(ro)", "medium EVERYONE-READ 0:1, low SEC-SYS 0:1"),
            ("*", "medium EVERYONE-READ 0:1, low SEC-SYS 0:1"),
            ("*(rw)", "high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1"),
            ("(rw)", "high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1"),
            ("0.0.0.0/0(rw)", "high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1"),
            ("0.0.0.0/1(rw)", "high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1"),
            ("::/0(rw)", "high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1"),
            (
                "10.0.0.5/0(rw)",
                "low HOST-BITS 0:1, high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1",
            ),
            // Users or machines that prove who they are: one step lower.
            ("*(ro,sec=krb5p)", "low EVERYONE-READ 0:1"),
            ("*(rw,sec=krb5p)", "medium EVERYONE-WRITE 0:1"),
            (
                "*(rw,xprtsec=mtls)",
                "medium EVERYONE-WRITE 0:1, info TLS-STATED-USER 0:1",
            ),
        ],
    );
}

#[test]
fn blank_before_the_bracket() {
    check(
        with_clients,
        &[
            (
                "10.0.0.5 (rw,sync)",
                "low SEC-SYS 0:1, high BLANK-BEFORE-BRACKET 0:1, high EVERYONE-WRITE 0:1, \
                 medium SEC-SYS 0:1",
            ),
            (
                "10.0.0.5 (ro)",
                "low SEC-SYS 0:1, medium BLANK-BEFORE-BRACKET 0:1, medium EVERYONE-READ 0:1, \
                 low SEC-SYS 0:1",
            ),
        ],
    );
}

#[test]
fn forms_of_clients() {
    check(
        with_clients,
        &[
            ("nas.example.com(ro,sec=krb5p)", "low CLIENT-NAME 0:1"),
            ("@group(ro,sec=krb5p)", "low NETGROUP 0:1"),
            ("*.example.com(ro)", "medium PATTERN 0:1, low SEC-SYS 0:1"),
            ("*.com(ro)", "medium PATTERN-OPEN 0:1, low SEC-SYS 0:1"),
            ("*.co.uk(rw)", "high PATTERN-OPEN 0:1, medium SEC-SYS 0:1"),
            ("node*(rw)", "high PATTERN-OPEN 0:1, medium SEC-SYS 0:1"),
            (
                "192.168.1.*(ro)",
                "medium PATTERN-ADDRESS 0:1, medium PATTERN-OPEN 0:1, low SEC-SYS 0:1",
            ),
            ("192.168.1.[0-9](ro,sec=krb5p)", "medium PATTERN-ADDRESS 0:1"),
            ("10.0.0.0/8(ro)", "low NETWORK-WIDE 0:1, low SEC-SYS 0:1"),
            ("10.0.0.0/8(rw)", "medium NETWORK-WIDE 0:1, medium SEC-SYS 0:1"),
            ("203.0.113.0/24(ro)", "medium NETWORK-PUBLIC 0:1, low SEC-SYS 0:1"),
            ("203.0.113.0/24(rw)", "medium NETWORK-PUBLIC 0:1, medium SEC-SYS 0:1"),
            ("192.168.1.5/24(ro,sec=krb5p)", "low HOST-BITS 0:1"),
            ("10.0.0.0/33(ro,sec=krb5p)", "medium CLIENT-UNCLEAR 0:1"),
            ("10.0.0.0/33(rw)", "medium CLIENT-UNCLEAR 0:1, medium SEC-SYS 0:1"),
            ("gss/krb5p", "medium GSS-CLIENT 0:1, low EVERYONE-READ 0:1"),
            (
                "gss/krb5(rw)",
                "medium GSS-CLIENT 0:1, medium EVERYONE-WRITE 0:1, low SEC-KRB5 0:1",
            ),
            (
                "10.0.0.5 rw,sync",
                "low SEC-SYS 0:1, medium OPTIONS-NO-BRACKETS 0:1, low SEC-SYS 0:1",
            ),
        ],
    );
}

/// Users or machines that prove who they are: one step lower, as for everybody.
#[test]
fn forms_of_clients_with_kerberos() {
    check(
        with_clients,
        &[
            ("*.example.com(ro,sec=krb5p)", "low PATTERN 0:1"),
            ("*.com(ro,sec=krb5p)", "low PATTERN-OPEN 0:1"),
            ("node*(rw,sec=krb5p)", "medium PATTERN-OPEN 0:1"),
            (
                "node*(rw,xprtsec=mtls)",
                "medium PATTERN-OPEN 0:1, info TLS-STATED-USER 0:1",
            ),
            (
                "node*(rw,sec=krb5p:sys)",
                "high PATTERN-OPEN 0:1, medium SEC-MIXED 0:1",
            ),
            (
                "192.168.1.*(ro,sec=krb5p)",
                "medium PATTERN-ADDRESS 0:1, low PATTERN-OPEN 0:1",
            ),
            ("10.0.0.0/8(ro,sec=krb5p)", "info NETWORK-WIDE 0:1"),
            ("10.0.0.0/8(rw,sec=krb5p)", "low NETWORK-WIDE 0:1"),
            ("203.0.113.0/24(ro,sec=krb5p)", "low NETWORK-PUBLIC 0:1"),
        ],
    );
}

/// A few of them cover all addresses.
#[test]
fn networks_of_many_owners() {
    check(
        with_clients,
        &[
            ("203.0.0.0/8(rw)", "high NETWORK-PUBLIC 0:1, medium SEC-SYS 0:1"),
            ("203.0.0.0/8(ro)", "medium NETWORK-PUBLIC 0:1, low SEC-SYS 0:1"),
            ("203.0.0.0/8(rw,sec=krb5p)", "medium NETWORK-PUBLIC 0:1"),
            ("203.0.0.0/16(rw)", "medium NETWORK-PUBLIC 0:1, medium SEC-SYS 0:1"),
            ("2001::/16(rw)", "high NETWORK-WIDE 0:1, medium SEC-SYS 0:1"),
            ("2001::/16(ro)", "medium NETWORK-WIDE 0:1, low SEC-SYS 0:1"),
            ("2001:db8::/32(rw)", "medium NETWORK-WIDE 0:1, medium SEC-SYS 0:1"),
        ],
    );
}

/// Not understood, but a program may read it as everybody.
#[test]
fn unclear_clients() {
    check(
        with_clients,
        &[
            ("0.0.0.0(rw)", "high CLIENT-UNCLEAR 0:1, medium SEC-SYS 0:1"),
            ("0.0.0.0(ro)", "medium CLIENT-UNCLEAR 0:1, low SEC-SYS 0:1"),
            ("10.0.0.0/0.0.0.255(rw)", "high CLIENT-UNCLEAR 0:1, medium SEC-SYS 0:1"),
            (
                "\"*\"(rw)",
                "medium QUOTE 0:1, high CLIENT-UNCLEAR 0:1, medium SEC-SYS 0:1",
            ),
            ("*,10.0.0.5(rw)", "high CLIENT-UNCLEAR 0:1, medium SEC-SYS 0:1"),
            ("0.0.0.0(rw,sec=krb5p)", "medium CLIENT-UNCLEAR 0:1"),
        ],
    );
}

#[test]
fn no_client() {
    check(
        in_text,
        &[
            (
                "/srv",
                "medium CLIENT-MISSING 0:1, medium EVERYONE-READ 0:1, low SEC-SYS 0:1",
            ),
            (
                "/srv -rw",
                "medium CLIENT-MISSING 0:1, high EVERYONE-WRITE 0:1, medium SEC-SYS 0:1",
            ),
        ],
    );
}

#[test]
fn root_of_a_client() {
    check(
        with_clients,
        &[
            ("10.0.0.5(ro,no_root_squash)", "low ROOT 0:1, low SEC-SYS 0:1"),
            (
                "10.0.0.5(rw,no_root_squash)",
                "medium ROOT 0:1, medium SEC-SYS 0:1",
            ),
            (
                "10.0.0.0/24(ro,no_root_squash)",
                "medium ROOT 0:1, low SEC-SYS 0:1",
            ),
            (
                "10.0.0.0/24(rw,no_root_squash)",
                "high ROOT 0:1, medium SEC-SYS 0:1",
            ),
            (
                "*(ro,no_root_squash)",
                "medium EVERYONE-READ 0:1, high ROOT 0:1, low SEC-SYS 0:1",
            ),
            (
                "localhost(rw,no_root_squash)",
                "low ROOT 0:1, low SEC-SYS 0:1",
            ),
            ("10.0.0.0/24(rw,no_root_squash,sec=krb5p)", "medium ROOT 0:1"),
            (
                "10.0.0.0/24(rw,no_root_squash,all_squash)",
                "high ROOT 0:1, medium OPTION-CONTRADICTION(no_root_squash) 0:1, low SEC-SYS 0:1",
            ),
        ],
    );
}

#[test]
fn anonymous_root() {
    check(
        with_clients,
        &[
            (
                "10.0.0.0/24(rw,anonuid=0)",
                "high ANONYMOUS-ROOT(anonuid) 0:1, medium SEC-SYS 0:1",
            ),
            (
                "10.0.0.5(ro,anonuid=0)",
                "low ANONYMOUS-ROOT(anonuid) 0:1, low SEC-SYS 0:1",
            ),
            // Now all users become root.
            (
                "10.0.0.5(ro,all_squash,anonuid=0)",
                "high ANONYMOUS-ROOT(anonuid) 0:1, low SEC-SYS 0:1",
            ),
            (
                "10.0.0.5(ro,anonuid=-0)",
                "medium OPTION-VALUE(anonuid) 0:1, low ANONYMOUS-ROOT(anonuid) 0:1, \
                 low SEC-SYS 0:1",
            ),
            // A name is no number. A program may read it as 0.
            (
                "10.0.0.5(ro,all_squash,anonuid=nobody)",
                "medium OPTION-VALUE(anonuid) 0:1, high ANONYMOUS-ROOT(anonuid) 0:1, \
                 low SEC-SYS 0:1",
            ),
            (
                "10.0.0.5(ro,sec=krb5p,anongid=0)",
                "low ANONYMOUS-ROOT(anongid) 0:1",
            ),
            (
                "10.0.0.0/24(ro,sec=krb5p,anongid=0)",
                "medium ANONYMOUS-ROOT(anongid) 0:1",
            ),
            ("10.0.0.5(ro,sec=krb5p,anonuid=1000,anongid=1000)", ""),
        ],
    );
}

#[test]
fn identity_of_users() {
    check(
        with_options,
        &[
            ("rw", "medium SEC-SYS 0:1"),
            ("ro", "low SEC-SYS 0:1"),
            ("rw,all_squash", "low SEC-SYS 0:1"),
            ("rw,sec=krb5p:sys", "medium SEC-MIXED 0:1"),
            ("ro,sec=krb5p:sys", "low SEC-MIXED 0:1"),
            ("sec=krb5p,rw,sec=sys,ro", "low SEC-MIXED 0:1"),
            ("sec=krb5p,ro,sec=sys,rw", "medium SEC-MIXED 0:1"),
            ("rw,sec=krb5", "low SEC-KRB5 0:1"),
            ("rw,sec=krb5i:krb5p", "low SEC-KRB5 0:1"),
            ("rw,sec=none", "medium SEC-NONE 0:1"),
            ("ro,sec=null", "low SEC-NONE 0:1"),
            ("ro,sec=none:krb5p", "low SEC-NONE 0:1, low SEC-MIXED 0:1"),
            ("rw,sec=other", "medium OPTION-VALUE(sec) 0:1, medium SEC-SYS 0:1"),
        ],
    );
    assert_eq!(with_clients("localhost(rw)"), "low SEC-SYS 0:1");
}

#[test]
fn tls() {
    check(
        with_options,
        &[
            ("rw,xprtsec=tls", "low TLS-ANY-CLIENT 0:1"),
            ("rw,xprtsec=tls:mtls", "low TLS-ANY-CLIENT 0:1"),
            ("rw,xprtsec=mtls", "info TLS-STATED-USER 0:1"),
            ("rw,xprtsec=none:mtls", "medium SEC-SYS 0:1"),
            ("rw,sec=krb5,xprtsec=tls", ""),
            ("rw,sec=krb5p:sys,xprtsec=tls", "medium SEC-MIXED 0:1"),
            ("rw,sec=krb5p:sys,xprtsec=mtls", "info TLS-STATED-USER 0:1"),
        ],
    );
    // Without a version that knows the option, it does not count.
    let text: &[u8] = b"/srv 10.0.0.5(rw,sync,xprtsec=mtls)";
    assert_eq!(
        in_exports(&[text], &Setup::new().with_file_system_roots(&["/srv"])),
        "info OPTION-VERSION(xprtsec) 0:1, medium SEC-SYS 0:1"
    );
    assert_eq!(
        in_exports(&[text], &known().with_version(Version::new(2, 6, 2))),
        "medium OPTION-VERSION(xprtsec) 0:1, medium SEC-SYS 0:1"
    );
}

#[test]
fn other_options() {
    check(
        with_options,
        &[
            ("ro,insecure", "low SEC-SYS 0:1, low INSECURE 0:1"),
            // Kerberos does not rely on ports.
            ("ro,sec=krb5p,insecure", ""),
            ("ro,sec=krb5p,async", "low ASYNC 0:1"),
            ("ro,sec=krb5p,no_auth_nlm", "low LOCKS 0:1"),
            ("ro,sec=krb5p,insecure_locks", "low LOCKS 0:1"),
            ("ro,sec=krb5p,crossmnt", "low CROSSMNT 0:1"),
            ("ro,sec=krb5p,pnfs", "low PNFS 0:1"),
            ("ro,sec=krb5p,security_label", ""),
            ("rw,sec=krb5p,security_label", "low SECURITY-LABEL 0:1"),
            ("ro,sec=krb5p,refer=/a@host", "info REFER(refer) 0:1"),
            ("ro,sec=krb5p,replicas=/a@host", "info REFER(replicas) 0:1"),
            ("ro,sec=krb5p,sign_fh", "medium OPTION-VERSION(sign_fh) 0:1"),
            ("ro,sec=krb5p,fsid=0", "info ROOT-OF-ALL 0:1"),
            (
                "ro,sec=krb5p,secure,sync,wdelay,no_acl,nohide,fsid=7,nordirplus",
                "",
            ),
        ],
    );
    assert_eq!(
        with_clients("*(ro,sec=krb5p,crossmnt)"),
        "low EVERYONE-READ 0:1, medium CROSSMNT 0:1"
    );
}

#[test]
fn defaults_of_a_line() {
    check(
        with_clients,
        &[
            ("-sync,rw 10.0.0.5(ro,sec=krb5p)", ""),
            ("-ro,sec=krb5p 10.0.0.5", "low SEC-IN-DEFAULTS 0:1"),
            // In some versions `ro` has no effect here.
            (
                "-sec=sys,rw 10.0.0.5(ro)",
                "low SEC-IN-DEFAULTS 0:1, medium OPTION-CONTRADICTION(ro) 0:1, medium SEC-SYS 0:1",
            ),
            (
                "-sec=sys,rw 10.0.0.5(sec=sys,ro)",
                "low SEC-IN-DEFAULTS 0:1, low SEC-SYS 0:1",
            ),
            (
                "-rw -async 10.0.0.5(ro,sec=krb5p)",
                "medium DEFAULTS-TWICE 0:1, low ASYNC 0:1",
            ),
            // Holds for every client behind it, and ends with the line.
            (
                "-rw 10.0.0.5 10.0.0.6\n/srv 10.0.0.7",
                "medium SEC-SYS 0:1, medium SEC-SYS 0:1, low SEC-SYS 0:2, \
                 low SHARE-TWICE 0:2 < 0:1",
            ),
        ],
    );
}

#[test]
fn directories() {
    let check = |options: &str, cases: &[(&str, &str)]| {
        for (path, expected) in cases {
            let text = format!("{path} 10.0.0.5({options},sec=krb5p)\n");
            assert_eq!(in_text(&text), *expected, "{text}");
        }
    };
    check(
        "ro",
        &[
            ("/srv/", ""),
            ("//srv/.", ""),
            ("/srv/data", "low SUBTREE 0:1"),
            ("\"/srv/my data\"", "low SUBTREE 0:1"),
            ("/", "medium PATH-SYSTEM 0:1"),
            ("/etc/app", "medium PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/\\145tc", "medium PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/usr/share", "low PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/home", "low PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/home/user", "low PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/home/user/music", "low SUBTREE 0:1"),
            ("/home/user/.ssh", "medium PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/var/lib/docker", "medium PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/srv/../etc", "high PATH-DOTS 0:1, low SUBTREE 0:1"),
            ("srv/data", "medium PATH-UNCLEAR 0:1, low SUBTREE 0:1"),
            ("/srv/a\\b", "medium ESCAPE 0:1, low SUBTREE 0:1"),
            ("/mnt/usb", "info NO-MOUNTPOINT 0:1, low SUBTREE 0:1"),
        ],
    );
    check(
        "rw",
        &[
            ("/", "high PATH-SYSTEM 0:1"),
            ("/etc/app", "high PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/usr/share", "high PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/home", "medium PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/home/user", "medium PATH-SYSTEM 0:1, low SUBTREE 0:1"),
            ("/var/lib/dpkg", "high PATH-SYSTEM 0:1, low SUBTREE 0:1"),
        ],
    );
    check("ro,subtree_check", &[("/srv/data", "")]);
    check("ro,mountpoint", &[("/mnt/usb", "info SUBTREE 0:1")]);
    check("ro,mp=/mnt", &[("/mnt/usb", "low SUBTREE 0:1")]);
}

#[test]
fn versions() {
    let audit = |text: &str, version: Option<Version>| {
        let setup = Setup::new();
        let setup = version.map_or(setup, |version| setup.with_version(version));
        in_exports(&[text.as_bytes()], &setup)
    };
    let text = "/srv 10.0.0.5(ro,sec=krb5p)\n/srv/a 10.0.0.6(ro,sec=krb5p)\n";
    assert_eq!(
        audit(text, None),
        "low SUBTREE 0:1, low SUBTREE 0:2, info SYNC-DEFAULT 0:1 x2, low SHARE-NESTED 0:2 < 0:1"
    );
    assert_eq!(
        audit(text, Some(VERSION)),
        "low SUBTREE 0:1, low SUBTREE 0:2, low SHARE-NESTED 0:2 < 0:1"
    );
    // Before 1.1.0 the server checked the subtree, and up to 1.0.0 it did not wait.
    assert_eq!(
        audit(text, Some(Version::new(1, 0, 12))),
        "low SHARE-NESTED 0:2 < 0:1"
    );
    assert_eq!(
        audit(text, Some(Version::new(1, 0, 0))),
        "low ASYNC 0:1, low ASYNC 0:2, low SHARE-NESTED 0:2 < 0:1"
    );
}

#[test]
fn shares_are_compared() {
    check(
        in_text,
        &[
            (
                "/srv 10.0.0.5(ro,sec=krb5p)\n/srv/ 10.0.0.6(ro,sec=krb5p)",
                "low SHARE-TWICE 0:2 < 0:1",
            ),
            (
                "/srv 10.0.0.5(ro,sec=krb5p)\n/srv/data 10.0.0.5(ro,sec=krb5p)",
                "low SUBTREE 0:2, low SHARE-NESTED 0:2 < 0:1",
            ),
            (
                "/srv 10.0.0.5(ro,sec=krb5p)\n/srv/data 10.0.0.5(rw,sec=krb5p)",
                "low SUBTREE 0:2, medium SHARE-NESTED 0:2 < 0:1",
            ),
            (
                "/srv/data 10.0.0.5(rw,sec=krb5p)\n/srv 10.0.0.5(ro,sec=krb5p)",
                "low SUBTREE 0:1, medium SHARE-NESTED 0:2 < 0:1",
            ),
            // `/srv` has a file system of its own.
            (
                "/ 10.0.0.5(ro,sec=krb5p)\n/srv 10.0.0.5(rw,sec=krb5p)",
                "medium PATH-SYSTEM 0:1, info SHARE-NESTED 0:2 < 0:1",
            ),
            (
                "/srv/a 10.0.0.5(ro,sec=krb5p)\n/srv/ab 10.0.0.5(rw,sec=krb5p)",
                "low SUBTREE 0:1, low SUBTREE 0:2",
            ),
        ],
    );
}

#[test]
fn clients_are_compared() {
    check(
        with_clients,
        &[
            (
                "10.0.0.5(ro,sec=krb5p) 10.0.0.5/32(ro,sec=krb5p)",
                "low CLIENT-TWICE 0:1 < 0:1",
            ),
            (
                "10.0.0.5(ro,sec=krb5p) \\\n 10.0.0.5(rw,sec=krb5p)",
                "medium CLIENT-TWICE 0:2 < 0:1",
            ),
            (
                "10.0.0.0/16(rw,sec=krb5p) 10.0.1.0/24(ro,sec=krb5p)",
                "medium CLIENT-COVERED 0:1 < 0:1",
            ),
            ("10.0.0.0/16(ro,sec=krb5p) 10.0.1.0/24(ro,sec=krb5p)", ""),
            ("10.0.1.0/24(ro,sec=krb5p) 10.0.0.0/16(rw,sec=krb5p)", ""),
            (
                "*.lan(rw,sec=krb5p) *.guest.lan(ro,sec=krb5p)",
                "low PATTERN 0:1, low PATTERN 0:1, medium CLIENT-COVERED 0:1 < 0:1",
            ),
            (
                "*.guest.lan(ro,sec=krb5p) *.lan(rw,sec=krb5p)",
                "low PATTERN 0:1, low PATTERN 0:1",
            ),
            // A single machine always comes first.
            ("10.0.0.0/16(rw,sec=krb5p) 10.0.1.5(ro,sec=krb5p)", ""),
        ],
    );
}

#[test]
fn files_are_compared() {
    assert_eq!(
        in_exports(
            &[
                b"/srv 10.0.0.5(ro,sec=krb5p)\n",
                b"\n/srv 10.0.0.5(rw,sec=krb5p)\n",
            ],
            &known()
        ),
        "low SHARE-TWICE 1:2 < 0:1, medium CLIENT-TWICE 1:2 < 0:1"
    );
}

#[test]
fn limits_of_comparisons() {
    let shares = |count: usize| {
        (0..count)
            .map(|index| format!("/srv/{index} 10.0.0.5(ro,sync,sec=krb5p)\n"))
            .collect::<String>()
    };
    let findings: Findings<256> = audit_exports(shares(64).as_bytes());
    assert!(!findings.contains(FindingKind::NotCompared));
    let findings: Findings<256> = audit_exports(shares(65).as_bytes());
    let place = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::NotCompared)
        .and_then(|finding| finding.place);
    assert_eq!(place.and_then(|place| place.line), Some(65));

    let clients = |count: usize| {
        let clients: String = (0..count)
            .map(|index| format!(" 10.0.0.{index}(ro,sec=krb5p)"))
            .collect();
        with_clients(&clients)
    };
    assert_eq!(clients(96), "");
    assert_eq!(clients(97), "medium NOT-COMPARED 0:1");
}
