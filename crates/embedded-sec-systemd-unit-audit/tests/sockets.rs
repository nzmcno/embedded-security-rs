//! Socket units: who can reach them.

mod common;

use common::{findings, listen, socket, whole};
use embedded_sec_systemd_unit_audit::{FindingKind, IpVersions, UnitKind};

#[test]
fn network_addresses() {
    for (address, expected) in [
        ("8080", "low LISTEN-ALL"),
        ("0.0.0.0:8080", "low LISTEN-ALL"),
        ("[::]:8080", "low LISTEN-ALL"),
        ("[::]:8080%eth0", "low LISTEN-ALL"),
        ("192.0.2.1:8080", "low LISTEN-ADDRESS"),
        ("[2001:db8::1]:8080", "low LISTEN-ADDRESS"),
        ("127.0.0.1:8080", "info LISTEN-LOOPBACK"),
        ("127.1.2.3:8080", "info LISTEN-LOOPBACK"),
        ("[::1]:8080", "info LISTEN-LOOPBACK"),
        ("[::ffff:127.0.0.1]:8080", "info LISTEN-LOOPBACK"),
        ("vsock::8080", "low LISTEN-VSOCK"),
        ("vsock-stream:2:8080", "low LISTEN-VSOCK"),
        ("localhost:8080", "medium ADDRESS"),
        ("0", "medium ADDRESS"),
        ("65536", "medium ADDRESS"),
        ("80%i", "medium ADDRESS"),
        ("%i", "medium ADDRESS"),
        ("::1", "medium ADDRESS"),
    ] {
        for key in ["ListenStream", "ListenDatagram", "ListenSequentialPacket"] {
            let line = format!("{key}={address}");
            assert_eq!(listen(&line), [expected], "{line}");
        }
    }
}

#[test]
fn clear_text_port_on_loopback() {
    assert_eq!(
        listen("ListenStream=127.0.0.1:23"),
        ["info LISTEN-LOOPBACK", "high CLEAR-TEXT"]
    );
}

/// What a line about `BindIPv6Only` makes of an address.
fn versions(address: &str, setting: &str) -> Option<IpVersions> {
    let text = format!("[Socket]\nListenStream={address}\n{setting}\n");
    findings(UnitKind::Socket, &[&text])
        .iter()
        .find_map(|finding| match finding.kind {
            FindingKind::ListensOnAllAddresses(versions) => Some(versions),
            _ => None,
        })
}

#[test]
fn versions_of_ip() {
    for address in ["8080", "[::]:8080"] {
        for (setting, expected) in [
            ("", IpVersions::V6AndUsuallyV4),
            ("BindIPv6Only=default", IpVersions::V6AndUsuallyV4),
            ("BindIPv6Only=both", IpVersions::Both),
            ("BindIPv6Only=ipv6-only", IpVersions::V6),
            ("BindIPv6Only=ipv6-only\nBindIPv6Only=both", IpVersions::Both),
        ] {
            assert_eq!(versions(address, setting), Some(expected));
        }
    }
    assert_eq!(
        versions("0.0.0.0:8080", "BindIPv6Only=ipv6-only"),
        Some(IpVersions::V4)
    );
    assert_eq!(versions("127.0.0.1:8080", ""), None);
}

#[test]
fn local_sockets() {
    assert_eq!(listen("ListenStream=/run/x"), ["low LISTEN-LOCAL"]);
    assert_eq!(listen("ListenStream=%t/x"), ["low LISTEN-LOCAL"]);
    assert_eq!(listen("ListenFIFO=/run/x"), ["low LISTEN-LOCAL"]);
    assert_eq!(listen("ListenMessageQueue=/x"), ["low LISTEN-LOCAL"]);
    assert_eq!(listen("ListenStream=@x"), ["low LISTEN-ABSTRACT"]);
    assert_eq!(
        listen("ListenStream=/tmp/x"),
        ["low SOCKET-PLACE", "low LISTEN-LOCAL"]
    );
    for line in ["ListenNetlink=route 1", "ListenSpecial=/dev/x", "ListenUSBFunction=/etc/x"] {
        assert_eq!(listen(line), ["info LISTEN-OTHER"], "{line}");
    }
}

#[test]
fn mode_of_a_socket() {
    assert_eq!(
        listen("ListenStream=/run/x\nSocketMode=0660"),
        ["info LISTEN-LOCAL"]
    );
    assert_eq!(
        listen("SocketMode=0600\nListenStream=/run/x\nSocketMode=0666"),
        ["low LISTEN-LOCAL"]
    );
    assert_eq!(
        listen("SocketMode=rw\nListenStream=/run/x"),
        ["medium VALUE", "low LISTEN-LOCAL"]
    );
}

#[test]
fn an_empty_address_removes_all() {
    let unit = "[Socket]\nListenStream=23\nListenDatagram=69\n";
    assert_eq!(
        socket(&[unit, "[Socket]\nListenDatagram=\nListenStream=/run/x\n"]),
        ["info RESET 1:2", "low LISTEN-LOCAL 1:3"]
    );
    // For the others this is not described.
    assert_eq!(
        listen("ListenStream=8080\nListenFIFO="),
        ["medium VALUE", "low LISTEN-ALL"]
    );
}

#[test]
fn free_bind() {
    assert_eq!(
        socket(&["[Socket]\nFreeBind=yes\nListenStream=192.0.2.1:8080\n"]),
        ["low LISTEN-ADDRESS 0:3", "info FREE-BIND 0:2"]
    );
    assert_eq!(listen("FreeBind=yes\nFreeBind=no"), [""; 0]);
}

/// Whether the service is started for each connection.
fn per_connection(line: &str) -> Option<Option<bool>> {
    let text = format!("[Socket]\nListenStream=8080\n{line}\n");
    findings(UnitKind::Socket, &[&text])
        .iter()
        .find_map(|finding| match finding.kind {
            FindingKind::StartsService { per_connection } => Some(per_connection),
            _ => None,
        })
}

#[test]
fn started_service() {
    assert_eq!(per_connection(""), Some(Some(false)));
    assert_eq!(per_connection("Accept=yes"), Some(Some(true)));
    assert_eq!(per_connection("Accept=1\nAccept=off"), Some(Some(false)));
    assert_eq!(per_connection("Accept=maybe"), Some(None));
}

#[test]
fn socket_without_address() {
    assert_eq!(
        whole(UnitKind::Socket, &["[Socket]\nAccept=no\n"]),
        ["medium NO-ADDRESS", "info STARTS-SERVICE"]
    );
}

#[test]
fn commands_of_a_socket_unit() {
    for key in ["ExecStartPre", "ExecStartPost", "ExecStopPre", "ExecStopPost"] {
        let line = format!("{key}=/usr/sbin/telnetd");
        assert_eq!(listen(&line), ["high CLEAR-TEXT"], "{key}");
    }
    assert_eq!(listen("ExecStart=/usr/sbin/telnetd"), ["medium KEY"]);
}
