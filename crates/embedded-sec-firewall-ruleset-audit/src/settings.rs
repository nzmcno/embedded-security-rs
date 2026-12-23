//! What the caller can choose.

use core::fmt;

/// Transport protocol of a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP
    Tcp,
    /// UDP
    Udp,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

/// A port that should not be open to everybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManagedPort {
    /// Transport protocol.
    pub transport: Transport,
    /// Port number.
    pub port: u16,
}

impl ManagedPort {
    /// A TCP port.
    #[must_use]
    pub const fn tcp(port: u16) -> Self {
        Self {
            transport: Transport::Tcp,
            port,
        }
    }

    /// A UDP port.
    #[must_use]
    pub const fn udp(port: u16) -> Self {
        Self {
            transport: Transport::Udp,
            port,
        }
    }
}

impl fmt::Display for ManagedPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} port {}", self.transport, self.port)
    }
}

/// At most this many ports of the settings are evaluated.
pub const MAX_PORTS: usize = 64;

/// The ports that are checked unless the caller supplies others.
///
/// Management, file and database services, and protocols without encryption. The
/// choice is this crate's own; the numbers are those of the IANA registry. HTTPS
/// (443) and MQTT over TLS (8883) are not in it, because gateways often serve them
/// on purpose.
pub const DEFAULT_PORTS: &[ManagedPort] = &[
    ManagedPort::tcp(21),    // FTP
    ManagedPort::tcp(22),    // SSH
    ManagedPort::tcp(23),    // Telnet
    ManagedPort::tcp(80),    // HTTP
    ManagedPort::tcp(445),   // SMB
    ManagedPort::tcp(502),   // Modbus
    ManagedPort::tcp(873),   // rsync
    ManagedPort::tcp(1883),  // MQTT
    ManagedPort::tcp(2375),  // Docker API without TLS
    ManagedPort::tcp(3306),  // MySQL
    ManagedPort::tcp(5432),  // PostgreSQL
    ManagedPort::tcp(5900),  // VNC
    ManagedPort::tcp(6379),  // Redis
    ManagedPort::tcp(8080),  // HTTP, alternative port
    ManagedPort::tcp(11211), // memcached
    ManagedPort::tcp(27017), // MongoDB
    ManagedPort::udp(69),    // TFTP
    ManagedPort::udp(161),   // SNMP
];

/// Work limit unless the caller sets another one.
pub const DEFAULT_WORK_LIMIT: u32 = 10_000_000;

/// Choices for an audit.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub(crate) ports: &'a [ManagedPort],
    pub(crate) outside: &'a [&'a str],
    pub(crate) work_limit: u32,
}

impl<'a> Settings<'a> {
    /// [`DEFAULT_PORTS`], no outside interfaces, [`DEFAULT_WORK_LIMIT`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ports: DEFAULT_PORTS,
            outside: &[],
            work_limit: DEFAULT_WORK_LIMIT,
        }
    }

    /// Replaces the table of ports. At most [`MAX_PORTS`] are evaluated.
    #[must_use]
    pub const fn with_ports(mut self, ports: &'a [ManagedPort]) -> Self {
        self.ports = ports;
        self
    }

    /// Names the interfaces that face untrusted networks, for example `["eth0"]`.
    ///
    /// Only packets that arrive there are then evaluated, and findings about them
    /// get their full severity. The names must be complete, without `+`. An empty
    /// list means that nothing is known about the interfaces.
    #[must_use]
    pub const fn with_outside_interfaces(mut self, names: &'a [&'a str]) -> Self {
        self.outside = names;
        self
    }

    /// Limits the work for each IP version and table, counted in rules that are
    /// compared with a packet or with another rule.
    #[must_use]
    pub const fn with_work_limit(mut self, limit: u32) -> Self {
        self.work_limit = limit;
        self
    }
}

impl Default for Settings<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Shows how many interfaces are set, not their names.
impl fmt::Debug for Settings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("ports", &self.ports)
            .field("outside", &self.outside.len())
            .field("work_limit", &self.work_limit)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn default_ports_are_distinct_and_fit() {
        assert!(DEFAULT_PORTS.len() <= MAX_PORTS);
        for (index, port) in DEFAULT_PORTS.iter().enumerate() {
            assert!(!DEFAULT_PORTS[..index].contains(port), "{port}");
        }
    }

    #[test]
    fn debug_hides_interface_names() {
        let ports = [ManagedPort::udp(161)];
        let settings = Settings::default()
            .with_ports(&ports)
            .with_outside_interfaces(&["wan-secret"])
            .with_work_limit(5);
        assert_eq!(
            format!("{settings:?}"),
            "Settings { ports: [ManagedPort { transport: Udp, port: 161 }], outside: 1, \
             work_limit: 5 }"
        );
    }
}
