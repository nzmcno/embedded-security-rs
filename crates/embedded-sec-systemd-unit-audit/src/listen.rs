//! Addresses of socket units.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::exec::Auditor;
use crate::program::in_writable_place;
use crate::{ClearTextService, Finding, FindingKind, IpVersions, Severity};

/// The settings that name something to listen on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenKind {
    /// `ListenStream` and `ListenSequentialPacket`
    Stream,
    /// `ListenDatagram`
    Datagram,
    /// `ListenFIFO` and `ListenMessageQueue`
    File,
    /// `ListenSpecial`, `ListenNetlink` and `ListenUSBFunction`
    Other,
}

/// What a port is usually used for.
enum Port {
    ClearText(ClearTextService),
    Small,
    Other,
}

impl Port {
    /// The same ports as in `embedded-sec-init-service-audit`.
    const fn of(number: u16, udp: bool) -> Self {
        match (number, udp) {
            (21, _) => Self::ClearText(ClearTextService::Ftp),
            (23, _) => Self::ClearText(ClearTextService::Telnet),
            (69, _) => Self::ClearText(ClearTextService::Tftp),
            (79, _) => Self::ClearText(ClearTextService::Finger),
            (7 | 9 | 13 | 19 | 37, _) => Self::Small,
            // Ports 512 to 514 are other services over UDP.
            (512, false) => Self::ClearText(ClearTextService::Rexec),
            (513, false) => Self::ClearText(ClearTextService::Rlogin),
            (514, false) => Self::ClearText(ClearTextService::Rsh),
            _ => Self::Other,
        }
    }
}

/// Whether the address is a path. Some specifiers stand for directories.
fn is_path(value: &[u8]) -> bool {
    match value {
        [b'/', ..] => true,
        [b'%', letter, ..] => b"tTVSCLEh".contains(letter),
        _ => false,
    }
}

/// Reads a decimal port. `None` if it is not one.
fn port_number(text: &str) -> Option<u16> {
    // `parse` would accept a plus sign.
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|&port| port != 0)
}

/// Reads `port`, `a.b.c.d:port` or `[x:y::z]:port`, the last two also with
/// `%device`. The address is `None` for a port alone.
fn internet_address(value: &[u8]) -> Option<(Option<IpAddr>, u16)> {
    let text = core::str::from_utf8(value).ok()?;
    if let Some(port) = port_number(text) {
        return Some((None, port));
    }
    let text = match text.split_once('%') {
        Some((address, device)) => {
            // A single letter is a specifier and could be a part of the port.
            let device = device.strip_prefix('%').unwrap_or(device);
            if device.len() < 2 {
                return None;
            }
            address
        }
        None => text,
    };
    let (address, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (address, port) = rest.split_once("]:")?;
            let address: Ipv6Addr = address.parse().ok()?;
            let address = match address.to_ipv4_mapped() {
                Some(address) => IpAddr::V4(address),
                None => IpAddr::V6(address),
            };
            (address, port)
        }
        None => {
            let (address, port) = text.rsplit_once(':')?;
            let address: Ipv4Addr = address.parse().ok()?;
            (IpAddr::V4(address), port)
        }
    };
    Some((Some(address), port_number(port)?))
}

impl<F: FnMut(Finding)> Auditor<F> {
    /// Checks one address. `versions` is what `BindIPv6Only` says about all
    /// addresses, `open_to_all` what `SocketMode` says about files.
    pub(crate) fn check_listen(
        &mut self,
        kind: ListenKind,
        value: &[u8],
        versions: IpVersions,
        open_to_all: bool,
    ) {
        if kind == ListenKind::Other {
            self.report(Severity::Info, FindingKind::OtherListen);
        } else if kind == ListenKind::File || is_path(value) {
            if in_writable_place(value) {
                self.report(Severity::Low, FindingKind::SocketInWritablePlace);
            }
            let severity = if open_to_all {
                Severity::Low
            } else {
                Severity::Info
            };
            self.report(severity, FindingKind::LocalSocket { open_to_all });
        } else if value.starts_with(b"@") {
            self.report(Severity::Low, FindingKind::AbstractSocket);
        } else if value.starts_with(b"vsock:") || value.starts_with(b"vsock-") {
            self.report(Severity::Low, FindingKind::ListensOnVsock);
        } else if let Some((address, port)) = internet_address(value) {
            self.check_internet(address, port, versions, kind == ListenKind::Datagram);
        } else {
            self.report(Severity::Medium, FindingKind::AddressUnclear);
        }
    }

    fn check_internet(
        &mut self,
        address: Option<IpAddr>,
        port: u16,
        versions: IpVersions,
        udp: bool,
    ) {
        let (severity, kind) = match address {
            Some(IpAddr::V4(address)) if address.is_unspecified() => (
                Severity::Low,
                FindingKind::ListensOnAllAddresses(IpVersions::V4),
            ),
            Some(address) if address.is_loopback() => {
                (Severity::Info, FindingKind::ListensOnLoopback)
            }
            Some(address) if !address.is_unspecified() => {
                (Severity::Low, FindingKind::ListensOnAddress)
            }
            _ => (Severity::Low, FindingKind::ListensOnAllAddresses(versions)),
        };
        self.report(severity, kind);
        match Port::of(port, udp) {
            Port::ClearText(service) => self.service(service),
            Port::Small => {
                let severity = if udp { Severity::Medium } else { Severity::Low };
                self.report(severity, FindingKind::SmallService { udp });
            }
            Port::Other => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let read = |text: &str| internet_address(text.as_bytes());
        let v4 = |a, b, c, d| Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        assert_eq!(read("80"), Some((None, 80)));
        assert_eq!(read("65535"), Some((None, 65535)));
        assert_eq!(read("192.0.2.1:80"), Some((v4(192, 0, 2, 1), 80)));
        assert_eq!(
            read("[::1]:80"),
            Some((Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), 80))
        );
        assert_eq!(read("[::ffff:192.0.2.1]:80"), Some((v4(192, 0, 2, 1), 80)));
        let any = Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(read("[::]:80%eth0"), Some((any, 80)));
        assert_eq!(read("[::]:80%%eth0"), Some((any, 80)));
        for text in [
            "",
            "0",
            "65536",
            "+80",
            "80%i",
            "[::]:80%i",
            "[::]",
            "::1:80",
            "192.0.2.1",
            "192.0.2:80",
            "localhost:80",
            "192.0.2.1:",
        ] {
            assert_eq!(read(text), None);
        }
    }

    #[test]
    fn paths() {
        for path in [&b"/run/x"[..], b"%t/x", b"%T/x"] {
            assert!(is_path(path));
        }
        for other in [&b""[..], b"80", b"@x", b"%i", b"%"] {
            assert!(!is_path(other));
        }
    }
}
