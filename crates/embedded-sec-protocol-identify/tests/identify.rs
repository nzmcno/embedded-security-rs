//! Integration tests with synthetic, hand-built byte vectors.
//!
//! For each positive vector the comment explains the decisive bytes; for the
//! uniqueness assertions the reasoning for why other matchers reject the bytes
//! is recorded next to the test.

use embedded_sec_protocol_identify::{
    check, identify, Confidence, Config, Identification, Input, MatcherSet, Protocol, Transport,
};

fn run(payload: &[u8], transport: Option<Transport>) -> Identification {
    let mut input = Input::new(payload);
    if let Some(t) = transport {
        input = input.with_transport(t);
    }
    identify(&input, &Config::DEFAULT)
}

/// Asserts exactly one candidate with the given protocol and confidence.
fn assert_only(id: &Identification, protocol: Protocol, confidence: Confidence) {
    let all: Vec<(Protocol, Confidence)> =
        id.candidates().map(|m| (m.protocol, m.confidence)).collect();
    assert_eq!(all, vec![(protocol, confidence)]);
}

// TLS 1.2-style record header (16 03 01, length 0x00C8) carrying a ClientHello
// (type 01, length 0x0000C4) with legacy_version 03 03; rest zero-filled.
const TLS_CLIENT_HELLO: [u8; 16] = [
    0x16, 0x03, 0x01, 0x00, 0xC8, 0x01, 0x00, 0x00, 0xC4, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn tls_client_hello() {
    // No transport given: DNS rejects (QDCOUNT = 0xC801), Modbus rejects
    // (protocol id 0x0100), STUN rejects (no magic cookie); the rest reject on
    // the first byte.
    let id = run(&TLS_CLIENT_HELLO, None);
    assert_only(&id, Protocol::Tls, Confidence::High);
    let best = id.best().unwrap();
    assert_eq!(best.evidence.value, Some(0x0303));
    assert_eq!((best.evidence.start, best.evidence.end), (0, 11));
}

#[test]
fn tls_record_header_only_is_medium() {
    // Application data record: 17 03 03 00 20.
    let id = run(&[0x17, 0x03, 0x03, 0x00, 0x20], Some(Transport::Tcp));
    assert_only(&id, Protocol::Tls, Confidence::Medium);
}

#[test]
fn tls_not_over_udp() {
    assert!(run(&TLS_CLIENT_HELLO, Some(Transport::Udp)).is_unknown());
}

#[test]
fn ssh_banner_and_coap_coincidence() {
    let banner = b"SSH-2.0-ExampleSSH_1.0\r\n";
    // Over TCP: only SSH.
    let id = run(banner, Some(Transport::Tcp));
    assert_only(&id, Protocol::Ssh, Confidence::Certain);
    let best = id.best().unwrap();
    assert_eq!(best.evidence.value, Some(200));
    // "SSH-2.0-" (8) + "ExampleSSH_1.0" (14) = 22.
    assert_eq!(best.evidence.end, 22);

    // Without a transport, 'S' (0x53) also reads as a CoAP header (version 1,
    // TKL 3, code class 2): a Low coincidence ranked below SSH.
    let id = run(banner, None);
    let ranked: Vec<(Protocol, Confidence)> =
        id.candidates().map(|m| (m.protocol, m.confidence)).collect();
    assert_eq!(
        ranked,
        vec![(Protocol::Ssh, Confidence::Certain), (Protocol::Coap, Confidence::Low)]
    );
}

#[test]
fn ssh_variants() {
    assert_eq!(
        check(Protocol::Ssh, &Input::new(b"SSH-1.99-Legacy\r\n")).map(|m| m.evidence.value),
        Some(Some(199))
    );
    assert_eq!(
        check(Protocol::Ssh, &Input::new(b"SSH-2.0-")).map(|m| m.confidence),
        Some(Confidence::High)
    );
    // Whitespace right after the prefix violates RFC 4253 §4.2.
    assert_eq!(check(Protocol::Ssh, &Input::new(b"SSH-2.0- x")), None);
    assert_eq!(check(Protocol::Ssh, &Input::new(b"SSH-3.0-x")), None);
}

#[test]
fn http1_request_and_response() {
    let request = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let id = run(request, Some(Transport::Tcp));
    assert_only(&id, Protocol::Http1, Confidence::High);
    // "GET " (4) + "/index.html" (11) + " HTTP/1.1" (9) = 24.
    assert_eq!(id.best().unwrap().evidence.end, 24);
    assert_eq!(id.best().unwrap().evidence.value, Some(1));

    let response = b"HTTP/1.0 404 Not Found\r\n";
    let id = run(response, Some(Transport::Tcp));
    assert_only(&id, Protocol::Http1, Confidence::High);
    assert_eq!(id.best().unwrap().evidence.value, Some(0));

    for method in ["POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"] {
        let line = format!("{method} * HTTP/1.1\r\n");
        assert!(
            check(Protocol::Http1, &Input::new(line.as_bytes())).is_some(),
            "{method}"
        );
    }
}

#[test]
fn http2_preface_full_and_truncated() {
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let id = run(preface, Some(Transport::Tcp));
    assert_only(&id, Protocol::Http2, Confidence::Certain);

    let truncated = &preface[..16];
    let id = run(truncated, Some(Transport::Tcp));
    assert_only(&id, Protocol::Http2, Confidence::High);

    // 13 bytes is below the 14-byte "PRI * HTTP/2.0" floor.
    assert!(run(&preface[..13], Some(Transport::Tcp)).is_unknown());
    // Corrupted final byte.
    let mut bad = *preface;
    bad[23] = b'X';
    assert!(run(&bad, Some(Transport::Tcp)).is_unknown());
}

// DNS query: ID 0x1234, flags 0x0100 (RD), QDCOUNT 1, other counts 0,
// QNAME example.com (07 "example" 03 "com" 00), QTYPE A (1), QCLASS IN (1).
const DNS_QUERY: [u8; 29] = [
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
    b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

#[test]
fn dns_query() {
    // STUN rejects (bytes 4..8 are not the magic cookie); CoAP/QUIC/DHCP reject
    // on the first byte; NTP needs 48 bytes.
    let id = run(&DNS_QUERY, Some(Transport::Udp));
    assert_only(&id, Protocol::Dns, Confidence::Medium);
    let best = id.best().unwrap();
    assert_eq!(best.evidence.end, 29);
    assert_eq!(best.evidence.value, Some(1));
}

#[test]
fn dns_rejections() {
    // Over TCP the (length-prefixed) DNS framing is not supported.
    assert!(run(&DNS_QUERY, Some(Transport::Tcp)).is_unknown());
    // Truncated question.
    assert!(check(Protocol::Dns, &Input::new(&DNS_QUERY[..27])).is_none());
    // QDCOUNT 2.
    let mut two = DNS_QUERY;
    two[5] = 2;
    assert!(check(Protocol::Dns, &Input::new(&two)).is_none());
    // Query with an answer count.
    let mut answers = DNS_QUERY;
    answers[7] = 1;
    assert!(check(Protocol::Dns, &Input::new(&answers)).is_none());
    // Compression pointer as first label.
    let mut pointer = DNS_QUERY;
    pointer[12] = 0xC0;
    assert!(check(Protocol::Dns, &Input::new(&pointer)).is_none());
    // QCLASS 2 (CSNET, obsolete).
    let mut class = DNS_QUERY;
    class[28] = 2;
    assert!(check(Protocol::Dns, &Input::new(&class)).is_none());
}

#[test]
fn dns_response_accepted() {
    // Same question, flags 0x8180 (QR, RD, RA), ANCOUNT 1 (answer bytes omitted:
    // only the header and question are inspected).
    let mut response = DNS_QUERY;
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    assert_eq!(
        check(Protocol::Dns, &Input::new(&response)).map(|m| m.confidence),
        Some(Confidence::Medium)
    );
}

#[test]
fn mqtt_connect_versions() {
    // MQTT 3.1.1: 10 10 | 00 04 "MQTT" 04 02 00 3C | 00 04 "test"
    // Remaining length 0x10 = 10 (variable header) + 6 (client id).
    let v311 = [
        0x10, 0x10, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3C, 0x00, 0x04, b't',
        b'e', b's', b't',
    ];
    let id = run(&v311, Some(Transport::Tcp));
    assert_only(&id, Protocol::Mqtt, Confidence::High);
    assert_eq!(id.best().unwrap().evidence.value, Some(4));
    assert_eq!(id.best().unwrap().evidence.end, 10);

    // MQTT 5.0: level 5, property length 0; remaining 0x11.
    let v5 = [
        0x10, 0x11, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x05, 0x02, 0x00, 0x3C, 0x00, 0x00, 0x04,
        b't', b'e', b's', b't',
    ];
    assert_eq!(
        check(Protocol::Mqtt, &Input::new(&v5)).map(|m| m.evidence.value),
        Some(Some(5))
    );

    // MQTT 3.1: "MQIsdp" level 3; remaining 0x12 = 12 + 6.
    let v31 = [
        0x10, 0x12, 0x00, 0x06, b'M', b'Q', b'I', b's', b'd', b'p', 0x03, 0x02, 0x00, 0x3C, 0x00,
        0x04, b't', b'e', b's', b't',
    ];
    assert_eq!(
        check(Protocol::Mqtt, &Input::new(&v31)).map(|m| m.evidence.value),
        Some(Some(3))
    );

    // Reserved connect-flag bit set.
    let mut reserved = v311;
    reserved[9] = 0x03;
    assert!(check(Protocol::Mqtt, &Input::new(&reserved)).is_none());
    // Will QoS without will flag.
    let mut will = v311;
    will[9] = 0x0A;
    assert!(check(Protocol::Mqtt, &Input::new(&will)).is_none());
    // Wrong level for "MQTT".
    let mut level = v311;
    level[8] = 3;
    assert!(check(Protocol::Mqtt, &Input::new(&level)).is_none());
}

#[test]
fn modbus_request_and_exception() {
    // Transaction 0x0001, protocol 0, length 6, unit 1, function 3 (read
    // holding registers), start 0, quantity 10.
    let request = [0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x0A];
    // SMB2 rejects (bytes 4..8 not 0xFE 'SMB'); STUN rejects (no cookie).
    let id = run(&request, Some(Transport::Tcp));
    assert_only(&id, Protocol::ModbusTcp, Confidence::Medium);
    assert_eq!(id.best().unwrap().evidence.value, Some(3));

    // Exception response: function 0x83, exception code 2, length 3.
    let exception = [0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x02];
    assert!(check(Protocol::ModbusTcp, &Input::new(&exception)).is_some());
    let mut bad_len = exception;
    bad_len[5] = 0x04;
    assert!(check(Protocol::ModbusTcp, &Input::new(&bad_len)).is_none());

    // Non-zero protocol id, unassigned function 0x29 (41), length 0x00FF.
    let mut wrong = request;
    wrong[3] = 0x01;
    assert!(check(Protocol::ModbusTcp, &Input::new(&wrong)).is_none());
    let mut function = request;
    function[7] = 41;
    assert!(check(Protocol::ModbusTcp, &Input::new(&function)).is_none());
    let mut long = request;
    long[5] = 0xFF;
    assert!(check(Protocol::ModbusTcp, &Input::new(&long)).is_none());
}

#[test]
fn coap_messages() {
    // CON GET, TKL 0, message id 0x1234, option Uri-Path (delta 11, len 4) "temp".
    let get = [0x40, 0x01, 0x12, 0x34, 0xB4, b't', b'e', b'm', b'p'];
    // DNS rejects (QDCOUNT 0xB474); STUN/QUIC reject (0x40 first byte).
    let id = run(&get, Some(Transport::Udp));
    assert_only(&id, Protocol::Coap, Confidence::Low);
    assert_eq!(id.best().unwrap().evidence.value, Some(1));

    // Empty ACK: exactly four bytes.
    let empty = [0x60, 0x00, 0x12, 0x34];
    assert!(check(Protocol::Coap, &Input::new(&empty)).is_some());
    assert!(check(Protocol::Coap, &Input::new(&[0x60, 0x00, 0x12, 0x34, 0x00])).is_none());
    // TKL 9 is reserved.
    assert!(check(Protocol::Coap, &Input::new(&[0x49, 0x01, 0x00, 0x01])).is_none());
    // Code class 3 is reserved.
    assert!(check(Protocol::Coap, &Input::new(&[0x40, 0x61, 0x00, 0x01])).is_none());
    // Token shorter than TKL.
    assert!(check(Protocol::Coap, &Input::new(&[0x42, 0x01, 0x00, 0x01, 0xAA])).is_none());
    // Not over TCP.
    assert!(check(Protocol::Coap, &Input::new(&get).with_transport(Transport::Tcp)).is_none());
}

#[test]
fn ntp_client_and_server() {
    // NTPv4 client: LI 0, VN 4, mode 3 -> 0x23; remaining 47 bytes zero.
    let mut client = [0u8; 48];
    client[0] = 0x23;
    let id = run(&client, Some(Transport::Udp));
    assert_only(&id, Protocol::Ntp, Confidence::Low);
    assert_eq!(id.best().unwrap().evidence.value, Some(4));

    // NTPv3 server: VN 3, mode 4 -> 0x1C; stratum 2.
    let mut server = [0u8; 48];
    server[0] = 0x1C;
    server[1] = 2;
    assert!(check(Protocol::Ntp, &Input::new(&server)).is_some());

    // Mode 6 (control) and stratum 17 are rejected; 47 bytes too short.
    let mut control = client;
    control[0] = 0x26;
    assert!(check(Protocol::Ntp, &Input::new(&control)).is_none());
    let mut stratum = client;
    stratum[1] = 17;
    assert!(check(Protocol::Ntp, &Input::new(&stratum)).is_none());
    assert!(check(Protocol::Ntp, &Input::new(&client[..47])).is_none());
}

#[test]
fn ssdp_requests() {
    // 239.255.255.250:1900 is the standard SSDP multicast group, not a host.
    let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
    // CoAP rejects 'M' (TKL 13), NTP rejects (version 1), DNS rejects (opcode 10).
    let id = run(search, Some(Transport::Udp));
    assert_only(&id, Protocol::Ssdp, Confidence::High);

    let notify = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNTS: ssdp:alive\r\n\r\n";
    let id = run(notify, Some(Transport::Udp));
    assert_only(&id, Protocol::Ssdp, Confidence::High);
}

#[test]
fn ssdp_response_is_http1() {
    let response = b"HTTP/1.1 200 OK\r\nST: ssdp:all\r\nUSN: uuid:00000000-0000-0000-0000-000000000001\r\n\r\n";
    let id = run(response, None);
    assert_eq!(id.best().map(|m| m.protocol), Some(Protocol::Http1));
    assert!(id.get(Protocol::Ssdp).is_none());
}

#[test]
fn smb2_negotiate() {
    // NetBIOS session (00, length 0x000066), FE 'S' 'M' 'B', StructureSize 64
    // (40 00), CreditCharge 0, Status 0, Command 0 (NEGOTIATE), Credits 0x1F.
    let header = [
        0x00, 0x00, 0x00, 0x66, 0xFE, b'S', b'M', b'B', 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x1F, 0x00,
    ];
    // Modbus rejects (protocol id 0x0066); STUN rejects (length 102 not /4).
    let id = run(&header, Some(Transport::Tcp));
    assert_only(&id, Protocol::Smb2, Confidence::High);
    assert_eq!(id.best().unwrap().evidence.value, Some(0));
    assert_eq!(id.best().unwrap().evidence.end, 18);

    let mut smb1 = header;
    smb1[4] = 0xFF;
    assert!(check(Protocol::Smb2, &Input::new(&smb1)).is_none());
    let mut command = header;
    command[16] = 0x13;
    assert!(check(Protocol::Smb2, &Input::new(&command)).is_none());
}

#[test]
fn rdp_variants() {
    // TPKT 03 00 0013, X.224 CR (LI 0x0E, E0, dst 0000, src 0000, class 00),
    // RDP_NEG_REQ (01, flags 00, length 0008, protocols 00000003).
    let neg = [
        0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    // STUN rejects (length 0x0013 not /4); Modbus rejects (protocol id 0x0013).
    let id = run(&neg, Some(Transport::Tcp));
    assert_only(&id, Protocol::Rdp, Confidence::High);
    assert_eq!(id.best().unwrap().evidence.end, 19);

    // Cookie form: total 11 + 17 + "lab\r\n" (5) = 33 (0x21), LI 28 (0x1C).
    let mut cookie = vec![0x03, 0x00, 0x00, 0x21, 0x1C, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00];
    cookie.extend_from_slice(b"Cookie: mstshash=lab\r\n");
    assert_eq!(cookie.len(), 33);
    assert_eq!(
        check(Protocol::Rdp, &Input::new(&cookie)).map(|m| m.confidence),
        Some(Confidence::High)
    );

    // ISO transport CR with TSAP parameters only (no RDP markers): Low.
    // 0x16 = 22 = 11 + C0 01 0A (3) + C1 02 01 00 (4) + C2 02 01 02 (4); LI 17.
    let tsap = [
        0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xC0, 0x01, 0x0A, 0xC1,
        0x02, 0x01, 0x00, 0xC2, 0x02, 0x01, 0x02,
    ];
    let id = run(&tsap, Some(Transport::Tcp));
    assert_only(&id, Protocol::Rdp, Confidence::Low);

    // Inconsistent LI.
    let mut bad = neg;
    bad[4] = 0x0D;
    assert!(check(Protocol::Rdp, &Input::new(&bad)).is_none());
}

#[test]
fn dhcp_discover() {
    // op 1, htype 1, hlen 6, hops 0, xid 0x3903F326, chaddr 02:00:00:00:00:01
    // (locally administered), magic cookie at 236, option 53 = 1, end 255.
    let mut packet = vec![0u8; 240];
    packet[0] = 1;
    packet[1] = 1;
    packet[2] = 6;
    packet[4..8].copy_from_slice(&[0x39, 0x03, 0xF3, 0x26]);
    packet[28..34].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, 1, 255]);
    // DNS rejects (QDCOUNT 0x3903); NTP rejects (version 0); STUN rejects (no
    // cookie at 4..8).
    let id = run(&packet, Some(Transport::Udp));
    assert_only(&id, Protocol::Dhcp, Confidence::High);
    assert_eq!(id.best().unwrap().evidence.value, Some(1));

    // BOOTP without the cookie, and a 239-byte truncation, are not DHCP.
    let mut bootp = packet.clone();
    bootp[236] = 0;
    assert!(check(Protocol::Dhcp, &Input::new(&bootp)).is_none());
    assert!(check(Protocol::Dhcp, &Input::new(&packet[..239])).is_none());
}

#[test]
fn stun_binding_request() {
    // Type 0x0001 (Binding request), length 0, magic cookie, transaction id
    // 01..0C (synthetic).
    let request = [
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C,
    ];
    let id = run(&request, Some(Transport::Udp));
    assert_only(&id, Protocol::Stun, Confidence::High);
    // STUN is also defined over TCP.
    assert!(check(Protocol::Stun, &Input::new(&request).with_transport(Transport::Tcp)).is_some());
    // Without the transaction id (19 bytes) it is not reported.
    assert!(check(Protocol::Stun, &Input::new(&request[..19])).is_none());
    // Length not a multiple of 4.
    let mut odd = request;
    odd[3] = 0x02;
    assert!(check(Protocol::Stun, &Input::new(&odd)).is_none());
}

#[test]
fn quic_v1_initial() {
    // C3: long header, fixed bit, Initial; version 00000001; DCID length 8;
    // DCID 8 synthetic bytes; SCID length 0; then token length etc. (zeros).
    let mut packet = [0u8; 32];
    packet[0] = 0xC3;
    packet[4] = 0x01;
    packet[5] = 8;
    packet[6..14].copy_from_slice(&[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]);
    // DNS rejects (QDCOUNT 0x0108); CoAP rejects (version 3); NTP needs 48.
    let id = run(&packet, Some(Transport::Udp));
    assert_only(&id, Protocol::Quic, Confidence::Medium);
    assert_eq!(id.best().unwrap().evidence.end, 15);

    // Version 2 (0x6b3343cf) is not claimed.
    let mut v2 = packet;
    v2[1..5].copy_from_slice(&[0x6B, 0x33, 0x43, 0xCF]);
    assert!(check(Protocol::Quic, &Input::new(&v2)).is_none());
}

// ------------------------------------------------------------ negatives

#[test]
fn port_alone_is_never_evidence() {
    for port in [22u16, 53, 80, 123, 443, 502, 1883, 3389, 5683] {
        let input = Input::new(&[]).with_port_hint(port);
        let id = identify(&input, &Config::DEFAULT);
        assert!(id.is_unknown());
        assert_eq!(id.port_hint(), Some(port));
    }
}

#[test]
fn zeros_are_unknown() {
    let zeros = [0u8; 300];
    for len in 0..=zeros.len() {
        assert!(run(&zeros[..len], None).is_unknown(), "len {len}");
    }
}

#[test]
fn ones_are_unknown() {
    let ones = [0xFFu8; 300];
    for len in 0..=ones.len() {
        assert!(run(&ones[..len], None).is_unknown(), "len {len}");
    }
}

#[test]
fn plain_text_is_unknown() {
    // 'h' = 0x68: CoAP version 1 but code 'e' (class 3) is reserved; NTP
    // version 5; DNS opcode 13; STUN/QUIC top bits 01.
    let text = b"hello world, this is plain text and not any supported protocol at all; it is long enough to pass length gates.";
    assert!(run(text, None).is_unknown());
}

#[test]
fn disabled_matcher_is_not_reported() {
    let input = Input::new(b"SSH-2.0-ExampleSSH_1.0\r\n").with_transport(Transport::Tcp);
    let config = Config::new(MatcherSet::ALL.without(Protocol::Ssh));
    assert!(identify(&input, &config).is_unknown());
    let none = Config::new(MatcherSet::NONE);
    assert!(identify(&input, &none).is_unknown());
    // check() runs a single matcher regardless of the configuration.
    assert!(check(Protocol::Ssh, &input).is_some());
}

#[test]
fn port_hint_consistency_is_reported_not_required() {
    let banner = b"SSH-2.0-ExampleSSH_1.0\r\n";
    let base = Input::new(banner).with_transport(Transport::Tcp);
    assert_eq!(
        check(Protocol::Ssh, &base).unwrap().port_hint_consistent,
        None
    );
    assert_eq!(
        check(Protocol::Ssh, &base.with_port_hint(22)).unwrap().port_hint_consistent,
        Some(true)
    );
    let unusual = check(Protocol::Ssh, &base.with_port_hint(2222)).unwrap();
    assert_eq!(unusual.port_hint_consistent, Some(false));
    assert_eq!(unusual.confidence, Confidence::Certain);
}
