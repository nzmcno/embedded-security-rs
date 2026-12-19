//! Policy assessment and session monitor tests through the public API.
//! Every packet is synthetic.

mod common;

use common::{publish, subscribe, ConnectSpec};
use embedded_sec_mqtt_policy::{
    assess_frame, parse_packet, ConnackStatus, ConnectionContext, FindingKind, Findings,
    MqttPolicy, ParseOptions, ProtocolVersion, SessionMonitor, Severity, Transport,
};

const V3: ProtocolVersion = ProtocolVersion::V3_1_1;

fn assess(bytes: &[u8], transport: Transport, policy: &MqttPolicy<'_>) -> Findings<32> {
    let ctx = ConnectionContext::new(transport, V3);
    let frame = parse_packet(bytes, V3, &ParseOptions::new()).expect("decodes");
    let mut findings = Findings::new();
    assess_frame(&frame, &ctx, policy, &mut findings);
    findings
}

#[test]
fn anonymous_plaintext_connect() {
    let bytes = ConnectSpec::v311().build();
    let f = assess(&bytes, Transport::Plaintext, &MqttPolicy::new());
    assert!(f.contains(FindingKind::PlaintextTransport));
    assert!(f.contains(FindingKind::AnonymousConnect));
    assert!(!f.contains(FindingKind::CredentialsOverPlaintext));
    assert_eq!(f.max_severity(), Some(Severity::Medium));
}

#[test]
fn credentials_over_plaintext_is_high() {
    let bytes = ConnectSpec {
        flags: 0x02 | 0x80 | 0x40,
        username: Some("svc"),
        password: Some("synthetic"),
        ..ConnectSpec::v311()
    }
    .build();
    let f = assess(&bytes, Transport::Plaintext, &MqttPolicy::new());
    assert!(f.contains(FindingKind::CredentialsOverPlaintext));
    assert!(!f.contains(FindingKind::AnonymousConnect));
    assert_eq!(f.max_severity(), Some(Severity::High));

    // Same packet over TLS: no transport findings.
    let f = assess(&bytes, Transport::Tls, &MqttPolicy::new());
    assert!(f.is_empty());
    // Unknown transport: no transport findings either.
    let f = assess(&bytes, Transport::Unknown, &MqttPolicy::new());
    assert!(f.is_empty());
}

#[test]
fn password_only_counts_as_credentials() {
    let bytes = ConnectSpec {
        flags: 0x02 | 0x40,
        password: Some("synthetic"),
        ..ConnectSpec::v311()
    }
    .build();
    let f = assess(&bytes, Transport::Plaintext, &MqttPolicy::new());
    assert!(f.contains(FindingKind::CredentialsOverPlaintext));
    assert!(f.contains(FindingKind::AnonymousConnect));
}

#[test]
fn keep_alive_rules() {
    let zero = ConnectSpec {
        keep_alive: 0,
        username: Some("u"),
        flags: 0x82,
        ..ConnectSpec::v311()
    }
    .build();
    assert!(assess(&zero, Transport::Tls, &MqttPolicy::new()).contains(FindingKind::KeepAliveDisabled));

    let big = ConnectSpec {
        keep_alive: 3_601,
        username: Some("u"),
        flags: 0x82,
        ..ConnectSpec::v311()
    }
    .build();
    assert!(assess(&big, Transport::Tls, &MqttPolicy::new())
        .contains(FindingKind::KeepAliveExcessive { secs: 3_601 }));

    let at_limit = ConnectSpec {
        keep_alive: 3_600,
        username: Some("u"),
        flags: 0x82,
        ..ConnectSpec::v311()
    }
    .build();
    assert!(assess(&at_limit, Transport::Tls, &MqttPolicy::new()).is_empty());

    let mut lenient = MqttPolicy::new();
    lenient.max_keep_alive_secs = None;
    lenient.flag_keep_alive_disabled = false;
    assert!(assess(&zero, Transport::Tls, &lenient).is_empty());
    assert!(assess(&big, Transport::Tls, &lenient).is_empty());
}

#[test]
fn broad_subscriptions() {
    let bytes = subscribe(
        1,
        false,
        &[("#", 0), ("+/#", 0), ("$SYS/#", 0), ("home/+/temp", 1), ("$share/g/#", 0)],
    );
    let f = assess(&bytes, Transport::Tls, &MqttPolicy::new());
    let all = f
        .iter()
        .filter(|x| x.kind == FindingKind::SubscribeAllTopics)
        .count();
    assert_eq!(all, 3, "#, +/# and $share/g/#");
    assert!(f.contains(FindingKind::SysTopicWildcardSubscription));

    let mut quiet = MqttPolicy::new();
    quiet.flag_broad_subscriptions = false;
    assert!(assess(&bytes, Transport::Tls, &quiet).is_empty());
}

#[test]
fn retained_on_sensitive_prefix() {
    let prefixes = ["config/", "credentials/"];
    let policy = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);

    let retained = publish(0b0001, "config/wifi", None, false, b"{}");
    assert!(assess(&retained, Transport::Tls, &policy).contains(FindingKind::RetainedOnSensitiveTopic));

    let not_retained = publish(0, "config/wifi", None, false, b"{}");
    assert!(assess(&not_retained, Transport::Tls, &policy).is_empty());

    let other_topic = publish(0b0001, "telemetry/t", None, false, b"1");
    assert!(assess(&other_topic, Transport::Tls, &policy).is_empty());

    // Without prefixes nothing is sensitive.
    assert!(assess(&retained, Transport::Tls, &MqttPolicy::new()).is_empty());
}

#[test]
fn retained_will_on_sensitive_prefix() {
    let prefixes = ["status/"];
    let policy = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);
    let bytes = ConnectSpec {
        flags: 0x82 | 0x04 | 0x20,
        username: Some("u"),
        will: Some(("status/dev-1", "offline")),
        ..ConnectSpec::v311()
    }
    .build();
    let f = assess(&bytes, Transport::Tls, &policy);
    assert!(f.contains(FindingKind::RetainedWillOnSensitiveTopic));
}

#[test]
fn oversized_packet() {
    let mut policy = MqttPolicy::new();
    policy.max_remaining_length = Some(4);
    let bytes = publish(0, "t", None, false, b"12345");
    assert!(assess(&bytes, Transport::Tls, &policy)
        .contains(FindingKind::OversizedPacket { remaining_length: 8 }));
}

#[test]
fn refused_connack() {
    let f = assess(&[0x20, 0x02, 0x00, 0x04], Transport::Tls, &MqttPolicy::new());
    assert!(f.contains(FindingKind::ConnectionRefused(ConnackStatus::BadCredentials)));
    assert_eq!(f.max_severity(), Some(Severity::Info));
    // Accepted: nothing.
    assert!(assess(&[0x20, 0x02, 0x00, 0x00], Transport::Tls, &MqttPolicy::new()).is_empty());
    // Invalid code: left to validation.
    assert!(assess(&[0x20, 0x02, 0x00, 0x09], Transport::Tls, &MqttPolicy::new()).is_empty());
}

#[test]
fn monitor_follows_connect_version_and_counts() {
    let ctx = ConnectionContext::new(Transport::Plaintext, V3);
    let mut monitor = SessionMonitor::new(ctx);
    let mut findings: Findings<16> = Findings::new();
    let policy = MqttPolicy::new();
    let opts = ParseOptions::new();

    let connect_v5 = ConnectSpec {
        level: 5,
        ..ConnectSpec::v311()
    }
    .build();
    monitor.observe(&connect_v5, 0, &policy, &opts, &mut findings).unwrap();
    assert_eq!(monitor.context().version, ProtocolVersion::V5);

    // A v5 PUBLISH (with property block) now decodes with the v5 layout.
    let pub_v5 = publish(0b0001, "t", None, true, b"x");
    monitor.observe(&pub_v5, 1, &policy, &opts, &mut findings).unwrap();

    let c = monitor.counters();
    assert_eq!(c.packets, 2);
    assert_eq!(c.connects, 1);
    assert_eq!(c.publish_qos0, 1);
    assert_eq!(c.retained_publishes, 1);
    assert_eq!(c.violations, 0);
    assert_eq!(c.policy_findings, 2); // PlaintextTransport + AnonymousConnect
    assert!(findings.contains(FindingKind::PlaintextTransport));
}

#[test]
fn findings_buffer_overflow_is_counted() {
    let bytes = subscribe(1, false, &[("#", 0); 10]);
    let ctx = ConnectionContext::new(Transport::Tls, V3);
    let frame = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let mut small: Findings<3> = Findings::new();
    let produced = assess_frame(&frame, &ctx, &MqttPolicy::new(), &mut small);
    assert_eq!(produced, 10);
    assert_eq!(small.len(), 3);
    assert_eq!(small.dropped(), 7);
}
