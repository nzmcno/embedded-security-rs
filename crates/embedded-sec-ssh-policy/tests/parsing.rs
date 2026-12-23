//! Identification string, packet framing and KEXINIT.

mod common;

use common::{kexinit_payload, packet};
use embedded_sec_ssh_policy::{
    assess_offer, Error, Identification, KexInit, NameList, Packet, ProtocolVersion, Role,
    SshPolicy, MAX_IDENTIFICATION_LEN, MAX_NAMES, MAX_PACKET_LEN, MAX_PREAMBLE_LEN,
};

fn identification(input: &[u8]) -> Identification<'_> {
    Identification::parse(input, Role::Server).unwrap().0
}

#[test]
fn identification_fields() {
    let input = b"SSH-2.0-Example_1.0 synthetic test\r\nrest";
    let (parsed, rest) = Identification::parse(input, Role::Client).unwrap();
    assert_eq!(rest, b"rest");
    assert_eq!(parsed.protocol_version(), ProtocolVersion::V2);
    assert_eq!(parsed.software().as_bytes(), b"Example_1.0");
    assert_eq!(parsed.comments().unwrap().as_bytes(), b"synthetic test");
    assert_eq!(parsed.as_bytes(), b"SSH-2.0-Example_1.0 synthetic test");
    assert!(parsed.preamble().is_empty());
    assert!(parsed.is_conforming());
}

#[test]
fn only_servers_may_send_other_lines_first() {
    let input = b"Welcome\r\nSSH is spoken here\r\nSSH-2.0-Example\r\n";
    let parsed = identification(input);
    assert_eq!(
        parsed.preamble().to_string(),
        r"Welcome\x0d\x0aSSH is spoken here\x0d\x0a"
    );
    assert_eq!(parsed.software().to_string(), "Example");
    assert_eq!(
        Identification::parse(input, Role::Client),
        Err(Error::NotIdentification)
    );
}

#[test]
fn ssh_1_versions() {
    // RFC 4253 section 5.1: old peers may end the line without CR.
    let compatible = identification(b"SSH-1.99-Example\n");
    assert_eq!(compatible.protocol_version(), ProtocolVersion::V2WithV1);
    assert!(compatible.is_conforming());
    let old = identification(b"SSH-1.5-Example\n");
    assert_eq!(old.protocol_version(), ProtocolVersion::V1);
    assert!(old.is_conforming());
}

#[test]
fn tolerated_violations() {
    for input in [
        &b"SSH-2.0-Example\n"[..],         // no CR
        b"SSH-2.0-Example-1.25\r\n",       // minus sign in softwareversion
        b"SSH-2.0-\r\n",                   // empty softwareversion
        b"SSH--Example\r\n",               // empty protoversion
        b"SSH-2.0-Ex\x1b[2Jample\r\n",     // control character
        b"SSH-2.0-Ex\xc3\xa4mple note\r\n", // not US-ASCII
    ] {
        assert!(!identification(input).is_conforming());
    }
    assert_eq!(
        identification(b"SSH-2.0-Example-1.25\r\n").software().as_bytes(),
        b"Example-1.25"
    );
    assert_eq!(
        identification(b"SSH-2.0-Ex\x1b[2Jample\r\n").software().to_string(),
        r"Ex\x1b[2Jample"
    );
}

#[test]
fn malformed_identification() {
    for input in [&b"SSH-2.0\r\n"[..], b"SSH-\n", b"SSH-2.0-Ex\0ample\r\n"] {
        assert_eq!(
            Identification::parse(input, Role::Server),
            Err(Error::MalformedIdentification)
        );
    }
}

#[test]
fn identification_length_limit() {
    // "SSH-2.0-" has 8 bytes and CR LF 2, which leaves 245 for the software.
    let line = |software_len| format!("SSH-2.0-{}\r\n", "x".repeat(software_len));
    let longest = line(245);
    assert_eq!(longest.len(), MAX_IDENTIFICATION_LEN);
    assert_eq!(identification(longest.as_bytes()).software().as_bytes().len(), 245);
    let too_long = line(246);
    // The limit applies as soon as 255 bytes without a line end are there.
    for input in [too_long.as_bytes(), &too_long.as_bytes()[..255]] {
        assert_eq!(
            Identification::parse(input, Role::Server),
            Err(Error::IdentificationTooLong)
        );
    }
    assert_eq!(
        Identification::parse(&too_long.as_bytes()[..254], Role::Server),
        Err(Error::Truncated)
    );
}

#[test]
fn preamble_length_limit() {
    let one_line = |len: usize| "x".repeat(len - 1) + "\n";
    let many_lines = |len: usize| "\n".repeat(len);
    for preamble in [one_line(MAX_PREAMBLE_LEN), many_lines(MAX_PREAMBLE_LEN)] {
        let input = preamble + "SSH-2.0-Example\r\n";
        let parsed = identification(input.as_bytes());
        assert_eq!(parsed.preamble().as_bytes().len(), MAX_PREAMBLE_LEN);
    }
    for preamble in [one_line(MAX_PREAMBLE_LEN + 1), many_lines(MAX_PREAMBLE_LEN + 1)] {
        let input = preamble + "SSH-2.0-Example\r\n";
        assert_eq!(
            Identification::parse(input.as_bytes(), Role::Server),
            Err(Error::PreambleTooLong)
        );
    }
}

#[test]
fn packet_length_rules() {
    // Smallest packet: 4 + 12 = 16 bytes; 1 + 1 + 10 = 12.
    let mut smallest = vec![0, 0, 0, 12, 10, 21];
    smallest.resize(16, 0);
    let (parsed, rest) = Packet::parse(&smallest).unwrap();
    assert_eq!((parsed.message_number(), parsed.padding_len()), (21, 10));
    assert!(rest.is_empty());

    // Largest packet: 4 + 34 996 = 35 000 bytes; payload 34 996 - 1 - 4.
    let mut largest = 34_996_u32.to_be_bytes().to_vec();
    largest.push(4);
    largest.resize(MAX_PACKET_LEN, 0xAA);
    assert_eq!(Packet::parse(&largest).unwrap().0.payload().len(), 34_991);

    // Total of 8, 17 and 35 008 bytes, and extremes.
    for length in [0, 4, 13, 35_004, u32::MAX] {
        assert_eq!(
            Packet::parse(&length.to_be_bytes()),
            Err(Error::InvalidPacketLength(length))
        );
    }
}

#[test]
fn padding_rules() {
    let with_padding = |padding: u8| {
        let mut bytes = vec![0, 0, 0, 12, padding, 21];
        bytes.resize(16, 0);
        bytes
    };
    // packet_length 12 = 1 + payload + padding.
    for (padding, payload) in [(4, 7), (10, 1)] {
        let bytes = with_padding(padding);
        assert_eq!(Packet::parse(&bytes).unwrap().0.payload().len(), payload);
    }
    // Below 4, no payload, more than the packet.
    for padding in [0, 3, 11, 12, 255] {
        assert_eq!(
            Packet::parse(&with_padding(padding)),
            Err(Error::InvalidPaddingLength(padding))
        );
    }
}

/// A complete packet, spelled out byte by byte.
fn handmade_packet() -> Vec<u8> {
    let fields: [&[u8]; 23] = [
        // Names: 17 + 11 + 2 * 10 + 2 * 13 + 2 * 4 = 82 bytes.
        // Payload: 1 + 16 + 10 * 4 + 82 + 1 + 4 = 144 bytes.
        // 4 + 1 + 144 = 149; the next multiple of 8 with 4 bytes of padding is
        // 160, so padding is 11 and packet_length 156.
        &[0, 0, 0, 156, 11],
        &[20],
        b"0123456789abcdef",
        &[0, 0, 0, 17],
        b"curve25519-sha256",
        &[0, 0, 0, 11],
        b"ssh-ed25519",
        &[0, 0, 0, 10],
        b"aes128-ctr",
        &[0, 0, 0, 10],
        b"aes128-ctr",
        &[0, 0, 0, 13],
        b"hmac-sha2-256",
        &[0, 0, 0, 13],
        b"hmac-sha2-256",
        &[0, 0, 0, 4],
        b"none",
        &[0, 0, 0, 4],
        b"none",
        &[0, 0, 0, 0, 0, 0, 0, 0],
        &[0],
        &[0, 0, 0, 0],
        &[0; 11],
    ];
    fields.concat()
}

#[test]
fn handmade_kexinit() {
    let bytes = handmade_packet();
    assert_eq!(bytes.len(), 160);
    let (parsed, rest) = Packet::parse(&bytes).unwrap();
    assert!(rest.is_empty());
    assert_eq!(parsed.payload().len(), 144);
    let kexinit = KexInit::parse(parsed.payload()).unwrap();
    assert_eq!(kexinit.cookie, b"0123456789abcdef");
    assert_eq!(kexinit.key_exchange.as_str(), "curve25519-sha256");
    assert_eq!(kexinit.host_key.as_str(), "ssh-ed25519");
    assert_eq!(kexinit.mac.server_to_client.as_str(), "hmac-sha2-256");
    assert!(kexinit.languages.client_to_server.is_empty());
    assert!(!kexinit.first_kex_packet_follows);
    assert_eq!(kexinit.reserved, 0);
}

#[test]
fn field_order_is_that_of_the_rfc() {
    let payload = kexinit_payload(
        ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"],
        2, // any value but 0 is TRUE (RFC 4251 section 5)
        0x0102_0304,
    );
    let kexinit = KexInit::parse(&payload).unwrap();
    let order = [
        kexinit.key_exchange,
        kexinit.host_key,
        kexinit.encryption.client_to_server,
        kexinit.encryption.server_to_client,
        kexinit.mac.client_to_server,
        kexinit.mac.server_to_client,
        kexinit.compression.client_to_server,
        kexinit.compression.server_to_client,
        kexinit.languages.client_to_server,
        kexinit.languages.server_to_client,
    ];
    assert_eq!(order.map(NameList::as_str).concat(), "abcdefghij");
    assert!(kexinit.first_kex_packet_follows);
    assert_eq!(kexinit.reserved, 0x0102_0304);
}

#[test]
fn stream_truncated_at_every_byte() {
    let parse = |stream: &[u8]| -> Result<(), Error> {
        let (_, rest) = Identification::parse(stream, Role::Server)?;
        let (parsed, _) = Packet::parse(rest)?;
        KexInit::parse(parsed.payload()).map(drop)
    };
    let mut stream = b"Hello\r\nSSH-2.0-Example_1.0 synthetic\r\n".to_vec();
    stream.extend(handmade_packet());
    for len in 0..stream.len() {
        assert_eq!(parse(&stream[..len]), Err(Error::Truncated), "{len} bytes");
    }
    assert_eq!(parse(&stream), Ok(()));
}

#[test]
fn payload_cut_at_every_byte() {
    let bytes = handmade_packet();
    let payload = Packet::parse(&bytes).unwrap().0.payload();
    for len in 0..payload.len() {
        assert_eq!(KexInit::parse(&payload[..len]), Err(Error::FieldOverrun), "{len} bytes");
    }
    let mut longer = payload.to_vec();
    longer.push(0);
    assert_eq!(KexInit::parse(&longer), Err(Error::TrailingData));
}

#[test]
fn list_length_beyond_the_payload() {
    let mut payload = kexinit_payload([""; 10], 0, 0);
    // The first length field follows the message number and the cookie.
    payload[17..21].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(KexInit::parse(&payload), Err(Error::FieldOverrun));
}

#[test]
fn other_messages_are_refused() {
    // 2 is SSH_MSG_IGNORE.
    assert_eq!(KexInit::parse(&[2, 0, 0, 0, 0]), Err(Error::UnexpectedMessage(2)));
}

#[test]
fn name_rules_apply_to_every_algorithm_list() {
    let long = "x".repeat(65);
    for position in 0..10 {
        for (list, error) in [
            ("a,,b", Error::EmptyName),
            ("a b", Error::InvalidNameByte),
            (long.as_str(), Error::NameTooLong),
        ] {
            let mut lists = ["a"; 10];
            lists[position] = list;
            let payload = kexinit_payload(lists, 0, 0);
            // Language tags have no length limit.
            let expected = if position >= 8 && error == Error::NameTooLong {
                None
            } else {
                Some(error)
            };
            assert_eq!(KexInit::parse(&payload).err(), expected, "list {position}");
        }
    }
}

#[test]
fn largest_lists() {
    let names = |count: usize| {
        (0..count)
            .map(|index| format!("{index:012}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let list = names(MAX_NAMES);
    // 256 names of 12 bytes and 255 commas.
    assert_eq!(list.len(), 3_327);
    let bytes = packet(&kexinit_payload([list.as_str(); 10], 0, 0));
    assert!(bytes.len() <= MAX_PACKET_LEN);
    let (parsed, _) = Packet::parse(&bytes).unwrap();
    let kexinit = KexInit::parse(parsed.payload()).unwrap();
    assert_eq!(kexinit.key_exchange.len(), MAX_NAMES);

    let mut count = 0;
    assess_offer(&kexinit, Role::Server, &SshPolicy::new(), |_| count += 1);
    // Five categories with 256 unknown names and one summary each, because both
    // directions are equal, and no post-quantum key exchange.
    assert_eq!(count, 5 * (256 + 1) + 1);

    let too_many = names(MAX_NAMES + 1);
    let mut lists = [""; 10];
    lists[0] = &too_many;
    assert_eq!(
        KexInit::parse(&kexinit_payload(lists, 0, 0)),
        Err(Error::TooManyNames)
    );
}
