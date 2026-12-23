//! Forwarding, network, limits, log and algorithms.

mod common;

use common::{audit_file, before, found, found_in, version, with, QUIET};
use embedded_sec_sshd_config_audit::{FindingKind, Keyword};

fn check(cases: &[(&str, &str)]) {
    for (lines, expected) in cases {
        assert_eq!(before(lines), *expected, "{lines}");
    }
}

#[test]
fn forwarding() {
    check(&[
        ("DisableForwarding no", "info FORWARDING 0"),
        (
            "DisableForwarding no\nAllowTcpForwarding no\nAllowStreamLocalForwarding no\n\
             AllowAgentForwarding no",
            "",
        ),
        ("DisableForwarding no\nGatewayPorts yes", "info FORWARDING 0, medium GATEWAY-PORTS 2"),
        (
            "DisableForwarding no\nGatewayPorts clientspecified",
            "info FORWARDING 0, low GATEWAY-PORTS 2",
        ),
        (
            "DisableForwarding no\nGatewayPorts yes\nAllowTcpForwarding local",
            "info FORWARDING 3",
        ),
        ("DisableForwarding no\nX11Forwarding yes", "low X11 2, info FORWARDING 0"),
        ("DisableForwarding no\nPermitTunnel yes", "medium TUNNEL 2, info FORWARDING 0"),
        // `DisableForwarding yes` stays.
        ("GatewayPorts yes\nX11Forwarding yes\nPermitTunnel yes", ""),
    ]);
    let text = with("DisableForwarding no\nAllowTcpForwarding no");
    let findings = audit_file(&text, version(10, 6));
    let forwarding = findings.iter().find(|finding| finding.kind == FindingKind::ForwardingOn);
    assert_eq!(forwarding.map(|finding| finding.count), Some(2));
}

#[test]
fn disable_forwarding_by_version() {
    let text = with("X11Forwarding yes\nPermitTunnel yes");
    let kinds = [FindingKind::X11Forwarding, FindingKind::ForwardingOn, FindingKind::Tunnel];
    for (version, expected) in [
        (version(10, 4), [false, false, false]),
        (version(10, 3), [false, false, true]),
        (version(10, 0), [false, false, true]),
        (version(9, 9), [true, true, true]),
        (None, [true, true, true]),
    ] {
        let findings = audit_file(&text, version);
        assert_eq!(kinds.map(|kind| findings.contains(kind)), expected, "{version:?}");
    }
}

#[test]
fn limits_and_log() {
    check(&[
        ("MaxAuthTries 6", ""),
        ("MaxAuthTries 7", "low MANY-TRIES 1"),
        ("LoginGraceTime 0", "medium GRACE-UNLIMITED 1"),
        ("LoginGraceTime 2m", ""),
        ("LoginGraceTime 121", "low GRACE-LONG 1"),
        ("LogLevel VERBOSE", ""),
        ("LogLevel ERROR", "medium LOG-QUIET 1"),
        ("LogLevel DEBUG", "low LOG-DEBUG 1"),
    ]);
}

#[test]
fn addresses() {
    check(&[
        ("ListenAddress 0.0.0.0", "info LISTENS-EVERYWHERE 1"),
        ("ListenAddress 192.0.2.1\nListenAddress [::]:22", "info LISTENS-EVERYWHERE 2"),
        ("Port 22\nListenAddress 192.0.2.1:2222", "low PORT-IGNORED 1"),
        ("Port 22\nListenAddress 192.0.2.1:2222\nListenAddress 192.0.2.1", ""),
    ]);
    let text = QUIET.replace("ListenAddress 192.0.2.10", "");
    assert_eq!(found_in(&text), "info LISTENS-EVERYWHERE 0");
}

#[test]
fn protocol_1() {
    for (version, is_reported) in [(version(7, 3), true), (version(7, 4), false), (None, true)] {
        let findings = audit_file("Protocol 2,1\n", version);
        assert_eq!(findings.contains(FindingKind::ProtocolOne), is_reported, "{version:?}");
        assert!(!audit_file("Protocol 2\n", version).contains(FindingKind::ProtocolOne));
    }
}

#[test]
fn algorithms() {
    check(&[
        ("Ciphers aes256-gcm@openssh.com,aes256-ctr", ""),
        ("Ciphers aes256-ctr,3des-cbc", "medium ALGORITHM-WEAK 1"),
        ("Ciphers +aes128-cbc", "low ALGORITHM-LEGACY 1"),
        ("MACs hmac-new", "medium ALGORITHM-UNKNOWN 1"),
        ("KexAlgorithms curve25519-sha256,,diffie-hellman-group16-sha512", "low ALGORITHM-GAP 1"),
        ("Ciphers chacha*", "high ALGORITHM-LIST 1"),
        ("Ciphers aes256-ctr aes128-ctr", "high ARGUMENT-EXTRA 1"),
        ("PubkeyAcceptedKeyTypes +ssh-rsa", "medium ALGORITHM-WEAK 1"),
        ("HostKeyAlgorithms -ecdsa*", ""),
        ("MACs ,hmac-sha2-256", "high ALGORITHM-LIST 1, low ALGORITHM-GAP 1"),
        ("KexAlgorithms diffie-hellman-group15-sha512", "medium ALGORITHM-UNKNOWN 1"),
        ("CASignatureAlgorithms ssh-ed25519", ""),
        ("CASignatureAlgorithms ssh-ed25519-cert-v01@openssh.com", "high ALGORITHM-LIST 1"),
        ("CASignatureAlgorithms -*-cert-v01@openssh.com", ""),
    ]);
    let findings = audit_file("Ciphers 3des-cbc,arcfour,aes256-ctr\n", version(9, 9));
    let weak = FindingKind::WeakAlgorithm(Keyword::Ciphers);
    let weak = findings.iter().find(|finding| finding.kind == weak);
    assert_eq!(weak.map(|finding| finding.count), Some(2));
}

/// Names that OpenSSH 10.6 enables by default, as `sshd -T` prints them.
#[test]
fn current_defaults_are_known_and_acceptable() {
    check(&[
        (
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,\
             sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,\
             ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521",
            "",
        ),
        (
            "MACs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,\
             hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,\
             umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
            "",
        ),
        (
            "Ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,\
             aes128-ctr,aes192-ctr,aes256-ctr",
            "",
        ),
        (
            "HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519-cert,\
             ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,\
             sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,\
             webauthn-sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256,\
             ssh-mldsa44-ed25519",
            "",
        ),
    ]);
}

#[test]
fn defaults_with_weak_algorithms() {
    assert_eq!(
        found(&audit_file(QUIET, version(8, 7))),
        "info FORWARDING 0, medium DEFAULT-WEAK 0, medium DEFAULT-WEAK 0, \
         info DEFAULTS-ASSUMED 0"
    );
    let nothing_weak = "info FORWARDING 0, info DEFAULTS-ASSUMED 0";
    assert_eq!(found(&audit_file(QUIET, version(8, 8))), nothing_weak);
    let text = with("HostKeyAlgorithms -ssh-rsa*\nPubkeyAcceptedAlgorithms -ssh-rsa*");
    assert_eq!(found(&audit_file(&text, version(8, 7))), nothing_weak);

    // Without a version, a list that builds on the default counts like a missing
    // one.
    let text = "Ciphers -3des-cbc\nMACs hmac-sha2-256\n";
    let findings = audit_file(text, None);
    let defaults = findings.iter().find(|finding| finding.kind == FindingKind::AlgorithmDefaults);
    assert_eq!(defaults.map(|finding| (finding.line, finding.count)), Some((Some(1), 4)));
}
