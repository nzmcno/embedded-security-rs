//! Properties over arbitrary input.

mod common;

use common::known;
use embedded_sec_nfs_exports_audit::{
    audit_exports, audit_files, FindingKind, Findings, Setup, Severity, SourceFile, Version,
};
use proptest::prelude::*;

/// Compares the results for several capacities.
fn check(exports: &[u8], conf: &[u8], setup: &Setup<'_>) {
    let files = [
        SourceFile::exports("/etc/exports", exports),
        SourceFile::nfs_conf("/etc/nfs.conf", conf),
        SourceFile::exports("/etc/exports.d/a.exports", exports),
    ];
    let all: Findings<2048> = audit_files(&files, setup);
    for finding in all.iter() {
        for place in [finding.place, finding.related].into_iter().flatten() {
            let text = if place.file == 1 { conf } else { exports };
            let lines = text.split(|byte| *byte == b'\n').count();
            assert!(place.file < files.len());
            if let Some(line) = place.line {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        assert!(finding.count >= 1);
        assert!(finding.kind.code().starts_with("NFS-"));
        if let Some(item) = finding.kind.item() {
            assert!(finding.kind.to_string().starts_with(item.name()));
        }
    }
    let few: Findings<2> = audit_files(&files, setup);
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fn any_setup() -> impl Strategy<Value = Setup<'static>> {
    prop::option::of((1u16..4, 0u16..10, 0u16..10)).prop_map(|version| match version {
        Some((major, minor, patch)) => known().with_version(Version::new(major, minor, patch)),
        None => Setup::new(),
    })
}

/// Pieces that often make a valid text.
fn piece() -> impl Strategy<Value = String> {
    let word = prop::sample::select(vec![
        "/srv", "/", "/srv/a", "/etc", "\"/srv/a b\"", "/srv/..", "/a\\040b", "*", "10.0.0.0/8",
        "10.0.0.5", "::/0", "*.example.com", "@group", "host", "gss/krb5", "(rw)", "(ro)",
        "(rw,no_root_squash)", "(sec=krb5p,rw,sec=sys,ro)", "(xprtsec=mtls)", "(anonuid=0)", "(",
        ")", "-rw", "-sec=krb5", ",", "rw", "\"", "\\", "#", "[nfsd]", "[exports]", "vers3=n",
        "udp=y", "rootdir=/x", "host=$X", "=", "include=/x",
    ]);
    let gap = prop::sample::select(vec![" ", "\n", "\t", "\\\n", " \\\n", "\r\n"]);
    prop_oneof![
        6 => word.prop_map(String::from),
        6 => gap.prop_map(String::from),
        1 => any::<String>(),
    ]
}

/// One share with a client that gets some options.
fn share() -> impl Strategy<Value = String> {
    let path = prop::sample::select(vec!["/srv", "/srv/a", "/srv/b", "/mnt/c", "/home"]);
    let client = prop::sample::select(vec!["10.0.0.5", "10.0.0.0/8", "host", "@group", "*.lan"]);
    let option = prop::sample::select(vec![
        "rw", "ro", "sync", "async", "root_squash", "all_squash", "sec=krb5p", "sec=sys",
        "secure", "subtree_check", "fsid=0", "xprtsec=mtls", "crossmnt",
    ]);
    (path, client, prop::collection::vec(option, 0..5)).prop_map(|(path, client, options)| {
        format!("{path} {client}({})\n", options.join(","))
    })
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        exports in prop::collection::vec(any::<u8>(), 0..600),
        conf in prop::collection::vec(any::<u8>(), 0..300),
        setup in any_setup(),
    ) {
        check(&exports, &conf, &setup);
    }

    #[test]
    fn arbitrary_pieces_never_panic(
        exports in prop::collection::vec(piece(), 0..120),
        conf in prop::collection::vec(piece(), 0..40),
        setup in any_setup(),
    ) {
        check(exports.concat().as_bytes(), conf.concat().as_bytes(), &setup);
    }

    /// Whatever other shares there are, this one is seen.
    #[test]
    fn a_share_for_everybody_is_never_overlooked(
        before in prop::collection::vec(share(), 0..100),
        after in prop::collection::vec(share(), 0..20),
        client in prop::sample::select(vec!["*", "", "0.0.0.0/0", "0.0.0.0/1", "::/0", "10.0.0.5 "]),
    ) {
        let text = format!(
            "{}/srv/open {client}(rw,no_root_squash)\n{}",
            before.concat(),
            after.concat()
        );
        // Findings about lines come before the many comparisons.
        let findings: Findings<4096> = audit_exports(text.as_bytes());
        let has = |kind: FindingKind| {
            findings.iter().any(|finding| {
                finding.kind == kind
                    && finding.severity == Severity::High
                    && finding.place.and_then(|place| place.line)
                        == u32::try_from(before.len() + 1).ok()
            })
        };
        prop_assert!(has(FindingKind::EveryoneWrites));
        prop_assert!(has(FindingKind::RootRights));
    }

    /// The length of a network decides, not the bits of the address.
    #[test]
    fn a_short_length_means_everybody(address in any::<[u8; 4]>(), length in 0u8..7) {
        // Lengths below 7 cannot be within a private or the loopback network.
        let [a, b, c, d] = address;
        let text = format!("/srv {a}.{b}.{c}.{d}/{length}(rw)");
        let findings: Findings<16> = audit_exports(text.as_bytes());
        prop_assert!(findings.contains(FindingKind::EveryoneWrites));
    }

    /// Paths and names influence nothing but whether they are equal.
    #[test]
    fn output_does_not_depend_on_names(name in "[a-z]{1,20}") {
        let with = |name: &str| {
            let text = format!(
                "/srv/x-{name} x-{name}.example.com(rw)\n/srv/x-{name}/a @x-{name}(ro)\n"
            );
            let findings: Findings<32> = audit_exports(text.as_bytes());
            findings
        };
        prop_assert_eq!(with(&name), with("data"));
    }
}
