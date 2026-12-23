//! Where the bus listens, and paths that every user can write to.

/// What an entry of `<listen>` opens, judged by its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Address {
    /// A socket with a path, or one that systemd or launchd hands over.
    Local,
    /// A socket in a directory where every user can create files.
    Temporary,
    /// A socket without a path, or perhaps without one.
    Abstract,
    /// TCP, for this machine only.
    Loopback,
    /// TCP, perhaps for others.
    Remote,
    Unclear,
}

/// The addresses in one `<listen>`. A text without any gives `Unclear`.
pub(crate) fn addresses(text: &str) -> impl Iterator<Item = Address> + '_ {
    let is_empty = text.split(';').all(|entry| entry.trim().is_empty());
    text.split(';')
        .filter(|entry| !entry.trim().is_empty())
        .map(|entry| judge(entry.trim()))
        .chain(is_empty.then_some(Address::Unclear))
}

/// The values of one key.
fn values<'t>(options: &'t str, key: &'t str) -> impl Iterator<Item = &'t str> + 't {
    options
        .split(',')
        .filter_map(|option| option.split_once('='))
        .filter(move |(name, _)| *name == key)
        .map(|(_, value)| value)
}

fn judge(address: &str) -> Address {
    let Some((transport, options)) = address.split_once(':') else {
        return Address::Unclear;
    };
    match transport {
        "unix" => unix(options),
        "tcp" | "nonce-tcp" => tcp(options),
        "systemd" | "launchd" => Address::Local,
        _ => Address::Unclear,
    }
}

fn unix(options: &str) -> Address {
    let mut result = None;
    for key in ["path", "dir", "tmpdir", "abstract", "runtime"] {
        for value in values(options, key) {
            if result.is_some() {
                // Only one of them is allowed.
                return Address::Unclear;
            }
            result = Some(match key {
                // Since dbus 1.15.2 the same as `dir`. On Linux, older versions choose a
                // socket without a path.
                "tmpdir" if is_temporary(value) == Some(true) => Address::Temporary,
                "abstract" | "tmpdir" => Address::Abstract,
                "runtime" => Address::Local,
                // `%` starts an escaped byte.
                _ if value.contains('%') => Address::Unclear,
                _ => match is_temporary(value) {
                    Some(true) => Address::Temporary,
                    Some(false) => Address::Local,
                    None => Address::Unclear,
                },
            });
        }
    }
    result.unwrap_or(Address::Unclear)
}

fn tcp(options: &str) -> Address {
    // Without `bind`, the bus listens at `host`.
    let key = if values(options, "bind").next().is_some() {
        "bind"
    } else {
        "host"
    };
    if values(options, key).next().is_none() {
        Address::Unclear
    } else if values(options, key).all(is_loopback) {
        Address::Loopback
    } else {
        Address::Remote
    }
}

/// Another way to write such an address counts as remote.
fn is_loopback(host: &str) -> bool {
    let mut numbers = host.split('.');
    let is_v4 = numbers.next() == Some("127")
        && numbers.clone().count() == 3
        && numbers.all(|number| {
            number.bytes().all(|byte| byte.is_ascii_digit()) && number.parse::<u8>().is_ok()
        });
    is_v4 || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

/// Whether every user can usually create files at this place. `None` if the text
/// does not show it: no absolute path, or one with `..`.
pub(crate) fn is_temporary(path: &str) -> Option<bool> {
    let parts = || {
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
    };
    if !path.starts_with('/') || parts().any(|part| part == "..") {
        return None;
    }
    let mut parts = parts();
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    // `/var/run` is usually another name of `/run`.
    let (first, second) = if first == "var" && second == "run" {
        ("run", parts.next().unwrap_or_default())
    } else {
        (first, second)
    };
    Some(
        first == "tmp"
            || matches!(
                (first, second),
                ("var" | "usr", "tmp") | ("dev" | "run", "shm") | ("var" | "run", "lock")
            ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Address {
        let mut all = addresses(text);
        let first = all.next();
        assert_eq!(all.next(), None, "{text}");
        first.unwrap_or(Address::Unclear)
    }

    #[test]
    fn sockets() {
        for (text, expected) in [
            ("unix:path=/run/dbus/system_bus_socket", Address::Local),
            ("unix:path=/run/x,guid=0", Address::Local),
            ("unix:dir=/tmp", Address::Temporary),
            ("unix:path=/var//tmp/./x", Address::Temporary),
            ("unix:path=/run/../tmp/x", Address::Unclear),
            ("unix:path=/%74mp/x", Address::Unclear),
            ("unix:path=x", Address::Unclear),
            ("unix:tmpdir=/run/x", Address::Abstract),
            ("unix:tmpdir=/tmp", Address::Temporary),
            ("unix:abstract=/run/x", Address::Abstract),
            ("unix:runtime=yes", Address::Local),
            ("unix:path=/run/x,abstract=x", Address::Unclear),
            ("unix:", Address::Unclear),
            ("systemd:", Address::Local),
            ("launchd:env=X", Address::Local),
            ("autolaunch:", Address::Unclear),
            ("/run/x", Address::Unclear),
            ("", Address::Unclear),
            (" ; ", Address::Unclear),
        ] {
            assert_eq!(one(text), expected, "{text}");
        }
    }

    #[test]
    fn network() {
        for (text, expected) in [
            ("tcp:host=localhost,port=0", Address::Loopback),
            ("nonce-tcp:host=127.0.0.1", Address::Loopback),
            ("tcp:host=::1", Address::Loopback),
            ("tcp:host=127.0.0.256", Address::Remote),
            ("tcp:host=127.0.0.1.example.com", Address::Remote),
            ("tcp:host=127.1", Address::Remote),
            ("tcp:host=%31", Address::Remote),
            ("tcp:host=localhost,bind=*", Address::Remote),
            ("tcp:host=example.com,bind=127.0.0.1", Address::Loopback),
            ("tcp:bind=127.0.0.1,bind=0.0.0.0", Address::Remote),
            ("tcp:port=5", Address::Unclear),
            ("TCP:host=localhost", Address::Unclear),
        ] {
            assert_eq!(one(text), expected, "{text}");
        }
    }

    #[test]
    fn several_addresses() {
        assert!(addresses("unix:path=/run/x; tcp:host=0.0.0.0;")
            .eq([Address::Local, Address::Remote]));
    }

    #[test]
    fn places() {
        for path in ["/tmp", "/tmp/x", "/dev/shm/x", "/var/lock/x", "/var/run/lock/x"] {
            assert_eq!(is_temporary(path), Some(true), "{path}");
        }
        for path in ["/", "/tmpx", "/run/tmp", "/etc/dbus-1", "/var/lib/tmp"] {
            assert_eq!(is_temporary(path), Some(false), "{path}");
        }
        for path in ["", "tmp", "./tmp", "/tmp/.."] {
            assert_eq!(is_temporary(path), None, "{path}");
        }
    }
}
