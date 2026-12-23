//! Findings. Every test starts from an offer without findings.

mod common;

use common::{kexinit_payload, Lists, CLIENT, SERVER};
use embedded_sec_ssh_policy::{
    assess_identification, assess_offer, Finding, Identification, KexInit, Role, Severity,
    SshPolicy,
};

fn report(lists: Lists<'_>, sender: Role, policy: &SshPolicy<'_>) -> Vec<(Severity, String)> {
    let payload = lists.payload();
    let offer = KexInit::parse(&payload).unwrap();
    let mut findings = Vec::new();
    assess_offer(&offer, sender, policy, |finding| {
        findings.push((finding.severity(), finding.to_string()));
    });
    findings
}

fn server_report(lists: Lists<'_>) -> Vec<(Severity, String)> {
    report(lists, Role::Server, &SshPolicy::new())
}

/// Codes in alphabetical order.
fn codes(lists: Lists<'_>, policy: &SshPolicy<'_>) -> Vec<String> {
    let mut codes: Vec<String> = report(lists, Role::Server, policy)
        .into_iter()
        .filter_map(|(_, text)| text.split(':').next().map(str::to_owned))
        .collect();
    codes.sort();
    codes
}

fn server_codes(lists: Lists<'_>) -> Vec<String> {
    codes(lists, &SshPolicy::new())
}

#[test]
fn baseline_has_no_findings() {
    assert!(server_report(SERVER).is_empty());
    assert!(report(CLIENT, Role::Client, &SshPolicy::new()).is_empty());
}

#[test]
fn identification_findings() {
    let codes = |line: &[u8]| {
        let (identification, _) = Identification::parse(line, Role::Server).unwrap();
        let mut codes = Vec::new();
        assess_identification(&identification, |finding| codes.push(finding.code()));
        codes
    };
    assert!(codes(b"SSH-2.0-Example\r\n").is_empty());
    assert_eq!(codes(b"SSH-1.5-Example\n"), ["SSH-ID-V1"]);
    assert_eq!(codes(b"SSH-1.99-Example\r\n"), ["SSH-ID-V1-COMPAT"]);
    assert_eq!(codes(b"SSH-3.0-Example\r\n"), ["SSH-ID-VERSION-UNKNOWN"]);
    assert_eq!(codes(b"SSH-2.0-Example\n"), ["SSH-ID-NONCONFORMING"]);
    assert_eq!(Finding::Ssh1Only.severity(), Severity::High);
    assert_eq!(Finding::Ssh1Compatible.severity(), Severity::Medium);
}

#[test]
fn weak_name_next_to_good_ones() {
    let lists = Lists {
        key_exchange: "mlkem768x25519-sha256,diffie-hellman-group1-sha1,\
                       kex-strict-s-v00@openssh.com",
        ..SERVER
    };
    assert_eq!(
        server_report(lists),
        [(
            Severity::Medium,
            "SSH-ALG-WEAK: weak key exchange method diffie-hellman-group1-sha1 is offered \
             [RFC 9142 section 4]"
                .to_owned()
        )]
    );
}

#[test]
fn best_name_decides_about_the_list() {
    for (host_key, severity) in [
        ("ssh-rsa,ssh-dss", Severity::High),
        ("ssh-rsa,example", Severity::Low),
    ] {
        let found = server_report(Lists { host_key, ..SERVER });
        let summary: Vec<_> = found
            .iter()
            .filter(|(_, text)| text.starts_with("SSH-ALG-NONE-ACCEPTABLE"))
            .collect();
        assert_eq!(summary.len(), 1, "{host_key}");
        assert_eq!(summary[0].0, severity, "{host_key}");
    }
    assert_eq!(
        server_codes(Lists {
            compression: ["zlib"; 2],
            ..SERVER
        }),
        ["SSH-ALG-LEGACY", "SSH-ALG-NONE-ACCEPTABLE"]
    );
}

#[test]
fn sha1_signatures_have_their_own_code() {
    let lists = Lists {
        host_key: "ssh-ed25519,ssh-rsa",
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-HOSTKEY-SHA1"]);
    assert_eq!(server_report(lists)[0].0, Severity::Medium);
}

#[test]
fn unknown_names_are_reported_unless_reviewed() {
    let lists = Lists {
        host_key: "example@example.com",
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-ALG-NONE-ACCEPTABLE", "SSH-ALG-UNKNOWN"]);

    let mut policy = SshPolicy::new();
    policy.reviewed = &["example@example.com", "ssh-dss"];
    assert!(codes(lists, &policy).is_empty());
    // A review does not override a rating.
    let lists = Lists {
        host_key: "ssh-ed25519,ssh-dss",
        ..SERVER
    };
    assert_eq!(codes(lists, &policy), ["SSH-HOSTKEY-SHA1"]);
}

#[test]
fn prohibited_names_are_reported_whatever_their_rating() {
    let mut policy = SshPolicy::new();
    policy.prohibited = &["rsa-sha2-512", "zlib", "ext-info-s"];
    assert_eq!(
        codes(SERVER, &policy),
        ["SSH-ALG-PROHIBITED", "SSH-ALG-PROHIBITED"]
    );
    assert!(report(SERVER, Role::Server, &policy)
        .iter()
        .all(|(severity, _)| *severity == Severity::High));
}

#[test]
fn repeated_names_and_equal_directions_are_reported_once() {
    let lists = Lists {
        encryption: ["aes128-ctr,aes128-cbc,aes128-cbc"; 2],
        mac: ["hmac-sha2-256-etm@openssh.com"; 2],
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-ALG-LEGACY"]);
}

#[test]
fn different_directions_are_named() {
    let lists = Lists {
        encryption: ["aes128-ctr", "aes128-ctr,arcfour"],
        ..SERVER
    };
    assert_eq!(
        server_report(lists),
        [(
            Severity::Medium,
            "SSH-ALG-WEAK: weak cipher arcfour (server to client) is offered [RFC 8758]".to_owned()
        )]
    );
}

#[test]
fn none_cipher_and_none_mac() {
    let lists = Lists {
        encryption: ["aes128-ctr,none"; 2],
        mac: ["hmac-sha2-256,none"; 2],
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-CIPHER-NONE", "SSH-MAC-NONE"]);
    assert!(server_report(lists)
        .iter()
        .all(|(severity, _)| *severity == Severity::High));
}

#[test]
fn short_tags_depend_on_the_policy() {
    let lists = Lists {
        mac: ["hmac-sha2-256,umac-64@openssh.com"; 2],
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-MAC-SHORT"]);
    let mut policy = SshPolicy::new();
    policy.min_mac_tag_bits = 64;
    assert!(codes(lists, &policy).is_empty());
}

#[test]
fn macs_no_cipher_can_use_are_not_rated() {
    let lists = Lists {
        encryption: ["aes256-gcm@openssh.com"; 2],
        mac: ["hmac-md5-96,none,example"; 2],
        ..SERVER
    };
    assert!(server_codes(lists).is_empty());
    // An unknown cipher may need one of them.
    let lists = Lists {
        encryption: ["aes256-gcm@openssh.com,example"; 2],
        ..lists
    };
    let found = server_codes(lists);
    assert!(found.contains(&"SSH-MAC-NONE".to_owned()));
    assert!(found.contains(&"SSH-MAC-SHORT".to_owned()));
}

#[test]
fn cbc_with_encrypt_and_mac_needs_both_in_one_direction() {
    let lists = Lists {
        encryption: ["aes128-ctr,aes128-cbc", "aes128-ctr"],
        mac: ["hmac-sha2-256"; 2],
        ..SERVER
    };
    assert_eq!(
        server_codes(lists),
        ["SSH-ALG-LEGACY", "SSH-CBC-ENCRYPT-AND-MAC"]
    );
    let lists = Lists {
        mac: ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"],
        ..lists
    };
    assert_eq!(server_codes(lists), ["SSH-ALG-LEGACY"]);
}

#[test]
fn terrapin_modes_without_marker() {
    let key_exchange = "mlkem768x25519-sha256";
    let affected = |encryption: &str, mac: &str| {
        server_codes(Lists {
            key_exchange,
            encryption: [encryption; 2],
            mac: [mac; 2],
            ..SERVER
        })
        .contains(&"SSH-NO-STRICT-KEX".to_owned())
    };
    let etm = "hmac-sha2-256-etm@openssh.com";
    assert!(affected("chacha20-poly1305@openssh.com", "hmac-sha2-256"));
    assert!(affected("aes128-cbc", etm));
    assert!(!affected("aes128-cbc", "hmac-sha2-256"));
    assert!(!affected("aes128-ctr", etm));
    assert!(!affected("aes256-gcm@openssh.com", etm));
}

#[test]
fn only_the_marker_of_the_sender_counts() {
    let cases: [(&str, &[&str]); 4] = [
        ("mlkem768x25519-sha256,kex-strict-s", &[]),
        ("mlkem768x25519-sha256,kex-strict-s-v00@openssh.com", &[]),
        (
            "mlkem768x25519-sha256,kex-strict-c-v00@openssh.com",
            &["SSH-MARKER-ROLE", "SSH-NO-STRICT-KEX"],
        ),
        (
            "mlkem768x25519-sha256,kexguess2@matt.ucc.asn.au",
            &["SSH-NO-STRICT-KEX"],
        ),
    ];
    for (key_exchange, expected) in cases {
        assert_eq!(
            server_codes(Lists {
                key_exchange,
                ..SERVER
            }),
            expected,
            "{key_exchange}"
        );
    }
}

#[test]
fn missing_post_quantum_method() {
    let lists = Lists {
        key_exchange: "curve25519-sha256,kex-strict-s-v00@openssh.com",
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-NO-PQ-KEX"]);
    assert_eq!(server_report(lists)[0].0, Severity::Info);
    let mut policy = SshPolicy::new();
    policy.require_post_quantum = true;
    assert_eq!(report(lists, Role::Server, &policy)[0].0, Severity::Medium);
}

#[test]
fn empty_lists_and_reserved_field() {
    let payload = kexinit_payload([""; 10], 0, 7);
    let offer = KexInit::parse(&payload).unwrap();
    let mut codes = Vec::new();
    assess_offer(&offer, Role::Client, &SshPolicy::new(), |finding| {
        codes.push(finding.code());
    });
    codes.sort_unstable();
    // Five categories; both directions are equal.
    assert_eq!(
        codes,
        [
            "SSH-LIST-EMPTY",
            "SSH-LIST-EMPTY",
            "SSH-LIST-EMPTY",
            "SSH-LIST-EMPTY",
            "SSH-LIST-EMPTY",
            "SSH-NO-PQ-KEX",
            "SSH-RESERVED-SET",
        ]
    );
}

#[test]
fn markers_alone_are_no_method() {
    let lists = Lists {
        key_exchange: "ext-info-s,kex-strict-s-v00@openssh.com",
        ..SERVER
    };
    assert_eq!(server_codes(lists), ["SSH-LIST-EMPTY", "SSH-NO-PQ-KEX"]);
}
