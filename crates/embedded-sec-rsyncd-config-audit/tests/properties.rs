//! Properties for arbitrary texts.

mod common;

use common::{list_with, CURRENT};
use embedded_sec_rsyncd_config_audit::{audit, FindingKind, Policy, SecretsText, Version};
use proptest::prelude::*;

/// Lines with a meaning, so that the texts reach the rules.
const LINES: [&str; 36] = [
    "[alpha]",
    "[beta]",
    "[global]",
    "path = /srv/alpha",
    "path = /",
    "path = /srv/./beta",
    "read only = no",
    "read only = yes",
    "write only = yes",
    "auth users = ann, bob:rw",
    "auth users = * eve:deny",
    "auth users =",
    "secrets file = /srv/alpha/s",
    "secrets file = /etc/s",
    "strict modes = no",
    "hosts allow = 192.0.2.0/24",
    "hosts allow = *",
    "hosts deny = *",
    "hosts deny = 192.0.2.1",
    "uid = root",
    "uid = nobody",
    "gid = 0",
    "use chroot = no",
    "use chroot = yes",
    "munge symlinks = no",
    "insecure links = yes",
    "max connections = -1",
    "max connections = 4",
    "refuse options = * !delete*",
    "incoming chmod = a+w",
    "pre-xfer exec = /srv/alpha/x %RSYNC_REQUEST%",
    "proxy protocol = yes",
    "proxy protocol hosts = 127.0.0.1",
    "auth digest = sha256",
    "# text \\",
    "text",
];

fn config() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(LINES.to_vec()), 0..40)
        .prop_map(|lines| lines.join("\n"))
}

fn version() -> impl Strategy<Value = Option<Version>> {
    let known = (2_u8..5, 0_u8..6, 0_u8..10).prop_map(|(a, b, c)| Version::new(a, b, c));
    prop::option::of(known)
}

fn policy(version: Option<Version>) -> Policy<'static> {
    let policy = Policy::new().with_public_modules(&["beta"]);
    version.map_or(policy, |version| policy.with_version(version))
}

const SECRETS: [SecretsText<'static>; 1] = [SecretsText::new("/etc/s", b"ann:secret\nzoe:x")];

proptest! {
    #[test]
    fn any_bytes_give_a_result(
        text in prop::collection::vec(any::<u8>(), 0..600),
        secrets in prop::collection::vec(any::<u8>(), 0..200),
        version in version(),
    ) {
        let lines = |text: &[u8]| text.split(|byte| *byte == b'\n').count();
        let files = [SecretsText::new("/etc/s", &secrets)];
        let findings = audit::<64>(&text, &files, &policy(version));
        for finding in findings.iter() {
            let count = if finding.secrets.is_some() {
                lines(&secrets)
            } else {
                lines(&text)
            };
            if let Some(line) = finding.line {
                prop_assert!(line >= 1 && line as usize <= count);
            }
            prop_assert!(finding.count >= 1);
        }
    }

    #[test]
    fn the_size_of_the_list_does_not_matter(text in config(), version in version()) {
        let policy = policy(version);
        let many = audit::<1024>(text.as_bytes(), &SECRETS, &policy);
        let few = audit::<2>(text.as_bytes(), &SECRETS, &policy);
        prop_assert_eq!(few.len() + few.dropped(), many.len() + many.dropped());
        prop_assert_eq!(few.highest_severity(), many.highest_severity());
        prop_assert!(few.iter().zip(many.iter()).all(|(few, many)| few == many));
        prop_assert!(many.iter().map(|finding| finding.severity).max() == many.highest_severity());
    }

    #[test]
    fn an_unknown_version_is_never_better(text in config()) {
        let unknown = audit::<1>(text.as_bytes(), &SECRETS, &policy(None));
        let current = audit::<1>(text.as_bytes(), &SECRETS, &policy(Some(CURRENT)));
        prop_assert!(unknown.highest_severity() >= current.highest_severity());
    }

    #[test]
    fn names_do_not_matter(text in config(), version in version()) {
        let other = text
            .replace("alpha", "omega-7")
            .replace("ann", "zed")
            .replace("192.0.2.", "198.51.100.");
        let secrets = [SecretsText::new("/etc/s", b"zed:secret\nzoe:x")];
        prop_assert_eq!(
            list_with(text.as_bytes(), &SECRETS, &policy(version)),
            list_with(other.as_bytes(), &secrets, &policy(version))
        );
    }

    #[test]
    fn open_writing_is_never_silent(before in config(), after in config()) {
        // A module that is clearly open to everybody, whatever stands around it.
        let text = format!(
            "{before}\n\n[open]\npath = /srv/open\nread only = no\nwrite only = no\n\
             auth users =\nhosts allow = *\nmax connections = 4\n\n[next]\n{after}"
        );
        let findings = audit::<2048>(text.as_bytes(), &[], &policy(None));
        prop_assert_eq!(findings.contains(FindingKind::OpenWrite), Some(true));
    }
}
