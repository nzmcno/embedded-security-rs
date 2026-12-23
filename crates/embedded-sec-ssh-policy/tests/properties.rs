//! Property tests.

mod common;

use common::{kexinit_payload, packet};
use embedded_sec_ssh_policy::{
    assess_identification, assess_offer, negotiate, rate, Category, Choice, Identification,
    KexInit, NameList, Packet, Printable, Rating, Role, SshPolicy,
};
use proptest::prelude::*;

/// Known names of all categories, markers and unknown names.
const NAMES: &[&str] = &[
    "curve25519-sha256",
    "mlkem768x25519-sha256",
    "ecmqv-sha2",
    "gss-group14-sha256-x",
    "diffie-hellman-group1-sha1",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ssh-rsa",
    "null",
    "aes128-ctr",
    "aes128-cbc",
    "aes128-gcm@openssh.com",
    "chacha20-poly1305@openssh.com",
    "AEAD_AES_128_GCM",
    "hmac-sha2-256",
    "hmac-sha2-256-etm@openssh.com",
    "umac-64@openssh.com",
    "none",
    "zlib",
    "example@example.com",
];

/// Beginnings that lead arbitrary bytes into the identification parser.
const PREFIXES: &[&str] = &["", "SSH-", "SSH-2.0-", "hello\nSSH-1.99-"];

fn list() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(NAMES), 0..8).prop_map(|names| names.join(","))
}

fn lists() -> impl Strategy<Value = [String; 10]> {
    prop::array::uniform10(list())
}

fn payload(lists: &[String; 10]) -> Vec<u8> {
    kexinit_payload(lists.each_ref().map(String::as_str), 0, 0)
}

fn role() -> impl Strategy<Value = Role> {
    prop_oneof![Just(Role::Client), Just(Role::Server)]
}

fn is_printable(text: &str) -> bool {
    text.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}

proptest! {
    #[test]
    fn arbitrary_streams_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        prefix in prop::sample::select(PREFIXES),
        sender in role(),
    ) {
        let mut stream = prefix.as_bytes().to_vec();
        stream.extend(&bytes);
        if let Ok((identification, rest)) = Identification::parse(&stream, sender) {
            prop_assert!(stream.ends_with(rest));
            let debug = format!("{identification:?}");
            prop_assert!(is_printable(&debug));
            assess_identification(&identification, |finding| {
                assert!(is_printable(&finding.to_string()));
            });
        }
        let _ = Packet::parse(&bytes);
        let _ = NameList::parse(&bytes);
        let _ = KexInit::parse(&bytes);
    }

    #[test]
    fn altered_kexinit_never_panics(
        lists in lists(),
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        sender in role(),
    ) {
        let mut bytes = packet(&payload(&lists));
        for (index, value) in changes {
            let index = index.index(bytes.len());
            bytes[index] = value;
        }
        if let Ok((parsed, _)) = Packet::parse(&bytes) {
            if let Ok(offer) = KexInit::parse(parsed.payload()) {
                assess_offer(&offer, sender, &SshPolicy::new(), |finding| {
                    assert!(is_printable(&finding.to_string()));
                });
                let _ = negotiate(&offer, &offer).is_successful();
            }
        }
    }

    #[test]
    fn valid_messages_round_trip(lists in lists()) {
        let bytes = packet(&payload(&lists));
        let (parsed, rest) = Packet::parse(&bytes).unwrap();
        prop_assert!(rest.is_empty());
        let offer = KexInit::parse(parsed.payload()).unwrap();
        prop_assert_eq!(offer.key_exchange.as_str(), &lists[0]);
        prop_assert_eq!(offer.host_key.as_str(), &lists[1]);
        prop_assert_eq!(offer.languages.server_to_client.as_str(), &lists[9]);
        prop_assert_eq!(offer.host_key.iter().count(), offer.host_key.len());
    }

    /// Every host key name that is not acceptable leads to a finding.
    #[test]
    fn no_name_is_passed_over(lists in lists()) {
        let payload = payload(&lists);
        let offer = KexInit::parse(&payload).unwrap();
        let mut report = String::new();
        assess_offer(&offer, Role::Server, &SshPolicy::new(), |finding| {
            report.push_str(&finding.to_string());
            report.push('\n');
        });
        for name in offer.host_key.iter() {
            let named = report.contains(&format!("host key algorithm {name} "));
            prop_assert_eq!(named, rate(Category::HostKey, name) != Rating::Acceptable);
        }
    }

    /// Chosen names are offered by both sides, and for ciphers and compression
    /// no earlier name of the client is.
    #[test]
    fn choices_come_from_both_lists(client in lists(), server in lists()) {
        let (client, server) = (payload(&client), payload(&server));
        let client = KexInit::parse(&client).unwrap();
        let server = KexInit::parse(&server).unwrap();
        let result = negotiate(&client, &server);
        for (choice, client, server) in [
            (result.key_exchange, client.key_exchange, server.key_exchange),
            (result.host_key, client.host_key, server.host_key),
            (
                result.mac.client_to_server,
                client.mac.client_to_server,
                server.mac.client_to_server,
            ),
        ] {
            if let Choice::Algorithm(name) = choice {
                prop_assert!(client.contains(name) && server.contains(name));
            }
        }
        for (choice, client, server) in [
            (
                result.encryption.server_to_client,
                client.encryption.server_to_client,
                server.encryption.server_to_client,
            ),
            (
                result.compression.client_to_server,
                client.compression.client_to_server,
                server.compression.client_to_server,
            ),
        ] {
            let expected = client.iter().find(|name| server.contains(name));
            prop_assert_eq!(choice.algorithm(), expected);
        }
    }

    #[test]
    fn printable_output_is_bounded(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let text = Printable::new(&bytes).to_string();
        prop_assert!(is_printable(&text));
        prop_assert!(text.len() <= 4 * bytes.len());
    }
}
