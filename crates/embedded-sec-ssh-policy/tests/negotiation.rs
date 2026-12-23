//! Negotiation cases derived from RFC 4253 section 7.1 and the documents that
//! change it.

mod common;

use common::{Lists, CLIENT, SERVER};
use embedded_sec_ssh_policy::{negotiate, Choice, FailureReason, KexInit, KexMarker};

/// The parts of a negotiation the tests look at, without borrows.
#[derive(Debug, PartialEq)]
struct Outcome {
    key_exchange: String,
    host_key: String,
    encryption: [String; 2],
    mac: [String; 2],
    strict_kex: bool,
    relies_on_unknown_names: bool,
    successful: bool,
    terrapin_exposed: Option<bool>,
}

fn text(choice: Choice<'_>) -> String {
    match choice {
        Choice::Algorithm(name) => name.to_owned(),
        Choice::ImplicitMac => "implicit".to_owned(),
        Choice::Failed(reason) => format!("{reason:?}"),
        _ => unreachable!("new kind of choice"),
    }
}

fn run(client: Lists<'_>, server: Lists<'_>) -> Outcome {
    let (client, server) = (client.payload(), server.payload());
    let result = negotiate(
        &KexInit::parse(&client).unwrap(),
        &KexInit::parse(&server).unwrap(),
    );
    Outcome {
        key_exchange: text(result.key_exchange),
        host_key: text(result.host_key),
        encryption: [
            text(result.encryption.client_to_server),
            text(result.encryption.server_to_client),
        ],
        mac: [
            text(result.mac.client_to_server),
            text(result.mac.server_to_client),
        ],
        strict_kex: result.strict_kex,
        relies_on_unknown_names: result.relies_on_unknown_names,
        successful: result.is_successful(),
        terrapin_exposed: result.is_terrapin_exposed(),
    }
}

/// Runs with other key exchange and host key lists.
fn keys(client: [&str; 2], server: [&str; 2]) -> (String, String) {
    let outcome = run(
        Lists {
            key_exchange: client[0],
            host_key: client[1],
            ..CLIENT
        },
        Lists {
            key_exchange: server[0],
            host_key: server[1],
            ..SERVER
        },
    );
    (outcome.key_exchange, outcome.host_key)
}

/// Runs with other cipher and MAC lists, the same in both directions.
fn modes(client: [&str; 2], server: [&str; 2]) -> Outcome {
    run(
        Lists {
            encryption: [client[0]; 2],
            mac: [client[1]; 2],
            ..CLIENT
        },
        Lists {
            encryption: [server[0]; 2],
            mac: [server[1]; 2],
            ..SERVER
        },
    )
}

fn pair(first: &str, second: &str) -> (String, String) {
    (first.to_owned(), second.to_owned())
}

#[test]
fn modern_peers() {
    let outcome = run(CLIENT, SERVER);
    assert_eq!(outcome.key_exchange, "mlkem768x25519-sha256");
    assert_eq!(outcome.host_key, "rsa-sha2-512");
    assert_eq!(outcome.encryption, ["chacha20-poly1305@openssh.com"; 2]);
    assert_eq!(outcome.mac, ["implicit"; 2]);
    assert!(outcome.strict_kex && outcome.successful);
    assert!(!outcome.relies_on_unknown_names);
    assert_eq!(outcome.terrapin_exposed, Some(false));
}

#[test]
fn the_order_of_the_client_decides() {
    let (a, b) = ("curve25519-sha256", "diffie-hellman-group14-sha256");
    let (x, y) = ("ssh-ed25519", "rsa-sha2-256");
    assert_eq!(
        keys(
            [&format!("{a},{b}"), &format!("{x},{y}")],
            [&format!("{b},{a}"), &format!("{y},{x}")]
        ),
        pair(a, x)
    );
    let outcome = modes(
        ["aes128-ctr,aes256-ctr", "hmac-sha2-512,hmac-sha2-256"],
        ["aes256-ctr,aes128-ctr", "hmac-sha2-256,hmac-sha2-512"],
    );
    assert_eq!(outcome.encryption, ["aes128-ctr"; 2]);
    assert_eq!(outcome.mac, ["hmac-sha2-512"; 2]);
}

#[test]
fn directions_are_independent() {
    let outcome = run(
        Lists {
            encryption: ["aes128-ctr", "aes256-gcm@openssh.com"],
            ..CLIENT
        },
        SERVER,
    );
    assert_eq!(outcome.encryption, ["aes128-ctr", "aes256-gcm@openssh.com"]);
    assert_eq!(outcome.mac, ["hmac-sha2-256-etm@openssh.com", "implicit"]);
}

#[test]
fn a_method_without_usable_host_key_is_skipped() {
    // curve25519 needs a signature. The only common host key algorithm is
    // "null", so the next common method is chosen, which needs none.
    assert_eq!(
        keys(
            ["curve25519-sha256,gss-group14-sha256-x", "ssh-ed25519,null"],
            ["gss-group14-sha256-x,curve25519-sha256", "null"]
        ),
        pair("gss-group14-sha256-x", "null")
    );
}

#[test]
fn the_same_guess_is_binding() {
    // RFC 4253 section 7.1: "that algorithm MUST be used". The host key is then
    // looked for separately, and fails.
    assert_eq!(
        keys(
            ["curve25519-sha256,gss-group14-sha256-x", "ssh-ed25519,null"],
            ["curve25519-sha256,gss-group14-sha256-x", "null"]
        ),
        pair("curve25519-sha256", "NoSuitableHostKey")
    );
    assert_eq!(
        keys(
            ["curve25519-sha256", "ssh-ed25519"],
            ["curve25519-sha256", "rsa-sha2-512"]
        ),
        pair("curve25519-sha256", "NoCommonName")
    );
}

#[test]
fn no_method_has_a_usable_host_key() {
    assert_eq!(
        keys(
            ["curve25519-sha256,curve448-sha512", "ssh-ed25519"],
            ["curve448-sha512,curve25519-sha256", "rsa-sha2-512"]
        ),
        pair("NoSuitableHostKey", "DependsOnFailedChoice")
    );
}

#[test]
fn ecmqv_needs_an_ecdsa_key() {
    // RFC 5656 section 5
    let client = "ecmqv-sha2,curve25519-sha256";
    let server = "curve25519-sha256,ecmqv-sha2";
    assert_eq!(
        keys([client, "ssh-ed25519"], [server, "ssh-ed25519"]),
        pair("curve25519-sha256", "ssh-ed25519")
    );
    let host_keys = "ssh-ed25519,ecdsa-sha2-nistp256";
    assert_eq!(
        keys([client, host_keys], [server, host_keys]),
        pair("ecmqv-sha2", "ecdsa-sha2-nistp256")
    );
}

#[test]
fn a_marker_must_not_be_chosen() {
    // RFC 8308 section 2.2: a server that wrongly sends ext-info-c.
    let (key_exchange, host_key) = keys(
        ["curve448-sha512,ext-info-c", "ssh-ed25519"],
        ["curve25519-sha256,ext-info-c", "ssh-ed25519"],
    );
    let marker = KexMarker::ExtInfo(embedded_sec_ssh_policy::Role::Client);
    assert_eq!(key_exchange, format!("{:?}", FailureReason::MarkerChosen(marker)));
    assert_eq!(host_key, "DependsOnFailedChoice");
}

#[test]
fn aead_ciphers_ignore_disjoint_mac_lists() {
    // draft-miller-sshm-aes-gcm-01 section 2
    for cipher in ["aes128-gcm@openssh.com", "chacha20-poly1305"] {
        let outcome = modes([cipher, "hmac-sha2-256"], [cipher, "hmac-sha2-512"]);
        assert_eq!(outcome.mac, ["implicit"; 2]);
        assert!(outcome.successful);
    }
    let outcome = modes(["aes128-ctr", "hmac-sha2-256"], ["aes128-ctr", "hmac-sha2-512"]);
    assert_eq!(outcome.mac, ["NoCommonName"; 2]);
    assert!(!outcome.successful);
}

#[test]
fn rfc_5647_names_must_be_chosen_twice() {
    let gcm = "AEAD_AES_128_GCM";
    let outcome = modes([gcm, gcm], [gcm, gcm]);
    assert_eq!(outcome.mac, [gcm; 2]);
    assert!(outcome.successful);

    // Section 5.1, both directions of the rule.
    let macs = "hmac-sha2-256,AEAD_AES_128_GCM";
    assert_eq!(modes([gcm, macs], [gcm, macs]).mac, ["AeadMismatch"; 2]);
    let outcome = modes(["aes128-ctr", gcm], ["aes128-ctr", gcm]);
    assert_eq!(outcome.mac, ["AeadMismatch"; 2]);
    // The key sizes must agree as well.
    let other = "AEAD_AES_256_GCM";
    assert_eq!(modes([gcm, other], [gcm, other]).mac, ["AeadMismatch"; 2]);
}

#[test]
fn failed_cipher() {
    let outcome = modes(["aes128-ctr", "hmac-sha2-256"], ["aes256-ctr", "hmac-sha2-256"]);
    assert_eq!(outcome.encryption, ["NoCommonName"; 2]);
    assert_eq!(outcome.mac, ["DependsOnFailedChoice"; 2]);
    assert!(!outcome.successful);
    // Both sides signal strict KEX.
    assert_eq!(outcome.terrapin_exposed, Some(false));
}

#[test]
fn strict_kex_needs_the_same_form_on_both_sides() {
    // draft-ietf-sshm-strict-kex-03 section 3.1
    let (c, s) = ("kex-strict-c", "kex-strict-s");
    let (c00, s00) = ("kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com");
    for (client, server, expected) in [
        (c, s, true),
        (c00, s00, true),
        (c, s00, false),
        (c00, s, false),
        (c, c, false),
        (c00, "ext-info-s", false),
    ] {
        let client = format!("curve25519-sha256,{client}");
        let server = format!("curve25519-sha256,{server}");
        let outcome = run(
            Lists {
                key_exchange: &client,
                ..CLIENT
            },
            Lists {
                key_exchange: &server,
                ..SERVER
            },
        );
        assert_eq!(outcome.strict_kex, expected, "{client} {server}");
        // The common cipher is ChaCha20-Poly1305.
        assert_eq!(outcome.terrapin_exposed, Some(!expected), "{client} {server}");
    }
}

#[test]
fn terrapin_exposure_follows_the_chosen_modes() {
    let exposed = |encryption, mac| {
        run(
            Lists {
                key_exchange: "curve25519-sha256",
                encryption,
                mac,
                ..CLIENT
            },
            Lists {
                encryption,
                mac,
                ..SERVER
            },
        )
        .terrapin_exposed
    };
    let etm = "hmac-sha2-256-etm@openssh.com";
    let plain = "hmac-sha2-256";
    let unknown_mac = "example-etm@example.com";
    let unknown_cipher = "example@example.com";
    assert_eq!(exposed(["aes128-cbc"; 2], [etm; 2]), Some(true));
    assert_eq!(exposed(["aes128-cbc"; 2], [plain; 2]), Some(false));
    // ChaCha20-Poly1305 is offered by both, but not chosen.
    let both = "aes128-ctr,chacha20-poly1305@openssh.com";
    assert_eq!(exposed([both; 2], [plain; 2]), Some(false));

    // An unknown name leaves the question open, unless the MAC is irrelevant.
    assert_eq!(exposed(["aes128-cbc"; 2], [unknown_mac; 2]), None);
    assert_eq!(exposed(["aes128-ctr"; 2], [unknown_mac; 2]), Some(false));
    assert_eq!(exposed([unknown_cipher; 2], [plain; 2]), None);
    // One direction decides if it is open, but not if it is closed.
    assert_eq!(exposed(["aes128-cbc", unknown_cipher], [etm; 2]), Some(true));
    assert_eq!(exposed([unknown_cipher, "aes128-cbc"], [etm; 2]), Some(true));
    assert_eq!(exposed(["aes128-ctr", unknown_cipher], [etm; 2]), None);
}

#[test]
fn terrapin_exposure_is_open_without_a_cipher() {
    let outcome = run(
        Lists {
            key_exchange: "curve25519-sha256",
            encryption: ["aes128-ctr"; 2],
            ..CLIENT
        },
        Lists {
            encryption: ["aes256-ctr"; 2],
            ..SERVER
        },
    );
    assert_eq!(outcome.encryption, ["NoCommonName"; 2]);
    assert_eq!(outcome.terrapin_exposed, None);
}

#[test]
fn terrapin_exposure_without_a_mac_depends_on_the_cipher() {
    for (cipher, expected) in [("aes128-cbc", None), ("aes128-ctr", Some(false))] {
        let outcome = run(
            Lists {
                key_exchange: "curve25519-sha256",
                encryption: [cipher; 2],
                mac: ["hmac-sha2-256"; 2],
                ..CLIENT
            },
            Lists {
                encryption: [cipher; 2],
                mac: ["hmac-sha2-512"; 2],
                ..SERVER
            },
        );
        assert_eq!(outcome.mac, ["NoCommonName"; 2], "{cipher}");
        assert_eq!(outcome.terrapin_exposed, expected, "{cipher}");
    }
}

#[test]
fn unknown_names_are_flagged() {
    let unknown = "example@example.com";
    let relies = |lists: fn(&'static str, Lists<'static>) -> Lists<'static>| {
        run(lists(unknown, CLIENT), lists(unknown, SERVER)).relies_on_unknown_names
    };
    assert!(relies(|key_exchange, base| Lists { key_exchange, ..base }));
    assert!(relies(|host_key, base| Lists { host_key, ..base }));
    assert!(relies(|name, base| Lists { encryption: [name; 2], ..base }));
    // An unknown MAC is an ordinary choice.
    assert!(!relies(|name, base| Lists {
        encryption: ["aes128-ctr"; 2],
        mac: [name; 2],
        ..base
    }));
}
