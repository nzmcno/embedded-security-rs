//! Helpers of the integration tests. All names and passwords are made up.

// Each test file uses only some of them.
#![allow(dead_code)]

use embedded_sec_rsyncd_config_audit::{audit, Finding, Policy, Reach, SecretsText, Version};

pub const CURRENT: Version = Version::new(3, 5, 2);

/// Seven lines after which nothing but the content of a module is missing. With
/// a path, only `low OPEN-READ 7` is found.
pub const HEAD: &str = "use chroot = yes\n\
                        max connections = 4\n\
                        list = no\n\
                        transfer logging = yes\n\
                        refuse options = delete\n\
                        hosts allow = 192.0.2.0/24\n\
                        [m]\n";

/// Line 8 for the head above.
pub const PATH: &str = "path = /srv/m\n";

/// A current version behind a tunnel, so that nothing is found about the daemon.
pub fn quiet() -> Policy<'static> {
    Policy::new()
        .with_version(CURRENT)
        .with_reach(Reach::Tunnel)
}

/// Severity, code without its prefix, and line. A line of a secrets text has the
/// number of the text before it.
pub fn short(finding: &Finding) -> String {
    let code = finding.kind.code().trim_start_matches("RSY-");
    let line = finding
        .line
        .map_or(String::from("-"), |line| line.to_string());
    let text = finding
        .secrets
        .map_or(String::new(), |number| format!("s{number}:"));
    format!("{} {code} {text}{line}", finding.severity)
}

pub fn list_with(config: &[u8], secrets: &[SecretsText<'_>], policy: &Policy<'_>) -> Vec<String> {
    let findings = audit::<1024>(config, secrets, policy);
    assert_eq!(findings.dropped(), 0);
    findings.iter().map(short).collect()
}

pub fn list(config: &str, policy: &Policy<'_>) -> Vec<String> {
    list_with(config.as_bytes(), &[], policy)
}

/// The findings whose code has one of these words.
pub fn some(config: &str, policy: &Policy<'_>, words: &[&str]) -> Vec<String> {
    let mut found = list(config, policy);
    found.retain(|line| words.iter().any(|word| line.contains(word)));
    found
}

/// Compares the complete result for each text behind `before`.
pub fn check(before: &str, cases: &[(&str, &[&str])]) {
    for (text, expected) in cases {
        let config = format!("{before}{text}");
        assert_eq!(list(&config, &quiet()), *expected, "{text}");
    }
}

/// A configuration with most findings.
pub const EVERYTHING: &str = "proxy protocol = yes
exclude = /zebrafish/cage
&include /quokka/burrow.conf
; hidden quagmire
unknown thing = marzipan-tower
[walrus-archive]
path = /home/walrus-keeper
read only = no
read only = no
uid = root
use chroot = no
munge symlinks = no
insecure links = yes
refuse options = !write-devices
incoming chmod = a+w
pre-xfer exec = /tmp/narwhal-hook %RSYNC_USER_NAME%
port = 8730
[Walrus-Archive]
hosts allow = 0.0.0.0/0, kestrel.example
gid = root
auth users = * falconer:deny
secrets file = /home/walrus-keeper/falcon.secrets
strict modes = no
max connections = lots
[ibex-depot]
path = /srv/%IBEX_FOLDER%
hosts deny = 198.51.100.77
auth users = pangolin:rw, lemming
secrets file = /var/tmp/ibex.secrets
[marmoset-box]
path = /srv/marmoset-box
hosts allow = 203.0.113.45
hosts deny = 203.0.113.0/24
auth users = marmoset-fan
secrets file = /etc/marmoset.secrets
[heron-lake]
path = /srv/heron-lake
auth users = , heron-keeper, bittern keeper:ro
[off-duty-gecko]
max connections = -1
[global]
uid = nobody
";

pub const EVERY_SECRET: [SecretsText<'static>; 3] = [
    SecretsText::new(
        "/home/walrus-keeper/falcon.secrets",
        b"falconer:changeme\nraccoon:racc-9\nno colon here\n",
    ),
    SecretsText::new(
        "/var/tmp/ibex.secrets",
        b"pangolin:Zk3-wombat-94-Tr\nstarling:Zk3-wombat-95-Tr\n",
    ),
    SecretsText::new("/unused/mongoose", b""),
];

/// Names, paths, hosts and passwords of the texts above and of the policy below.
pub const PRIVATE: [&str; 35] = [
    "/zebrafish/cage",
    "/quokka/burrow.conf",
    "hidden quagmire",
    "unknown thing",
    "marzipan-tower",
    "walrus-archive",
    "Walrus-Archive",
    "/home/walrus-keeper",
    "/tmp/narwhal-hook",
    "kestrel.example",
    "falconer",
    "/home/walrus-keeper/falcon.secrets",
    "ibex-depot",
    "/srv/%IBEX_FOLDER%",
    "198.51.100.77",
    "pangolin",
    "/var/tmp/ibex.secrets",
    "marmoset-box",
    "/srv/marmoset-box",
    "203.0.113.45",
    "203.0.113.0/24",
    "marmoset-fan",
    "/etc/marmoset.secrets",
    "heron-lake",
    "/srv/heron-lake",
    "heron-keeper",
    "bittern keeper",
    "off-duty-gecko",
    "changeme",
    "no colon here",
    "Zk3-wombat-94-Tr",
    "starling",
    "Zk3-wombat-95-Tr",
    "/unused/mongoose",
    "capybara-public",
];

pub const PUBLIC: &[&str] = &["capybara-public"];
