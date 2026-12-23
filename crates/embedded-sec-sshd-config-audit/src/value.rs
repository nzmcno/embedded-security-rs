//! Values of the judged keywords.

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::keyword::Keyword;
use crate::text::{Parts, Short, Token, Tokens};
use crate::Input;

/// A value as far as this crate judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value {
    /// sshd does not accept it.
    Invalid,
    /// Present; judged elsewhere or not at all.
    Opaque,
    Flag(bool),
    Root(Root),
    Rhosts(Rhosts),
    Forward(Forward),
    Gateway(Gateway),
    Log(Log),
    Number(u32),
    Methods(Methods),
}

/// `PermitRootLogin`, from strict to loose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Root {
    No,
    ForcedCommands,
    ProhibitPassword,
    /// The older name of `ProhibitPassword`.
    WithoutPassword,
    Yes,
}

/// `IgnoreRhosts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rhosts {
    Ignored,
    ShostsOnly,
    Used,
}

/// `AllowTcpForwarding` and `AllowStreamLocalForwarding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Forward {
    No,
    Local,
    Remote,
    Yes,
}

/// `GatewayPorts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gateway {
    No,
    ClientSpecified,
    Yes,
}

/// `LogLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Log {
    /// `INFO` and `VERBOSE`.
    Normal,
    Debug,
    /// Below `INFO`.
    Quiet,
}

/// Why a value cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    QuoteOpen,
    Missing,
    Extra,
    Invalid,
    /// Not for sshd, but for this crate.
    Unclear,
}

/// Reads the arguments of a judged keyword.
///
/// Lists of names and algorithms are [`Value::Opaque`]; their content is checked
/// elsewhere.
pub(crate) fn read(keyword: Keyword, rest: &[u8], input: Input) -> (Value, Option<Problem>) {
    match read_value(keyword, rest, input) {
        Ok(value) => (value, None),
        Err(Problem::Unclear) => (Value::Opaque, Some(Problem::Unclear)),
        Err(problem) => (Value::Invalid, Some(problem)),
    }
}

fn read_value(keyword: Keyword, rest: &[u8], input: Input) -> Result<Value, Problem> {
    let mut tokens = Tokens::new(rest);
    if !tokens.are_closed() {
        return Err(Problem::QuoteOpen);
    }
    let first = tokens.next().ok_or(Problem::Missing)?;
    if first.is_empty() {
        return Err(Problem::Missing);
    }
    let value = match keyword {
        // Lists.
        Keyword::AuthenticationMethods => {
            let methods = Methods::read(&first, tokens).ok_or(Problem::Invalid)?;
            return Ok(Value::Methods(methods));
        }
        Keyword::AuthorizedKeysFile => return keys_files(&first, tokens),
        Keyword::AllowUsers | Keyword::DenyUsers | Keyword::AllowGroups | Keyword::DenyGroups => {
            return if tokens.any(|token| token.is_empty()) {
                Err(Problem::Invalid)
            } else {
                Ok(Value::Opaque)
            };
        }
        Keyword::ListenAddress => return listen(rest).map(|_| Value::Opaque),
        // The rest of the line is a command.
        Keyword::AuthorizedKeysCommand | Keyword::AuthorizedPrincipalsCommand => {
            // sshd takes it as it stands, with quotation marks and comments.
            return if rest.starts_with(b"/") {
                Ok(Value::Flag(true))
            } else if rest.eq_ignore_ascii_case(b"none") {
                Ok(Value::Flag(false))
            } else {
                Err(Problem::Invalid)
            };
        }

        // One argument.
        Keyword::TrustedUserCaKeys => Value::Flag(!first.is_ignoring_case("none")),
        Keyword::Ciphers
        | Keyword::Macs
        | Keyword::KexAlgorithms
        | Keyword::HostKeyAlgorithms
        | Keyword::PubkeyAcceptedAlgorithms
        | Keyword::HostbasedAcceptedAlgorithms
        | Keyword::CaSignatureAlgorithms
        | Keyword::Protocol => Value::Opaque,
        // Every other text is a list of patterns.
        Keyword::PermitUserEnvironment => Value::Flag(!first.is("no")),
        Keyword::UsePam if input == Input::Effective && first.is("1") => Value::Flag(true),
        Keyword::UsePam if input == Input::Effective && first.is("0") => Value::Flag(false),
        Keyword::PermitTunnel => exact(
            &first,
            &[
                ("no", Value::Flag(false)),
                ("yes", Value::Flag(true)),
                ("point-to-point", Value::Flag(true)),
                ("ethernet", Value::Flag(true)),
            ],
        )?,
        Keyword::PermitRootLogin => choose(
            &first,
            &[
                ("no", Value::Root(Root::No)),
                ("forced-commands-only", Value::Root(Root::ForcedCommands)),
                ("prohibit-password", Value::Root(Root::ProhibitPassword)),
                ("without-password", Value::Root(Root::WithoutPassword)),
                ("yes", Value::Root(Root::Yes)),
            ],
        )?,
        Keyword::IgnoreRhosts => choose(
            &first,
            &[
                ("yes", Value::Rhosts(Rhosts::Ignored)),
                ("shosts-only", Value::Rhosts(Rhosts::ShostsOnly)),
                ("no", Value::Rhosts(Rhosts::Used)),
            ],
        )?,
        Keyword::AllowTcpForwarding | Keyword::AllowStreamLocalForwarding => choose(
            &first,
            &[
                ("no", Value::Forward(Forward::No)),
                ("local", Value::Forward(Forward::Local)),
                ("remote", Value::Forward(Forward::Remote)),
                ("yes", Value::Forward(Forward::Yes)),
                ("all", Value::Forward(Forward::Yes)),
            ],
        )?,
        Keyword::GatewayPorts => choose(
            &first,
            &[
                ("no", Value::Gateway(Gateway::No)),
                ("clientspecified", Value::Gateway(Gateway::ClientSpecified)),
                ("yes", Value::Gateway(Gateway::Yes)),
            ],
        )?,
        Keyword::LogLevel => choose(
            &first,
            &[
                ("quiet", Value::Log(Log::Quiet)),
                ("fatal", Value::Log(Log::Quiet)),
                ("error", Value::Log(Log::Quiet)),
                ("info", Value::Log(Log::Normal)),
                ("verbose", Value::Log(Log::Normal)),
                ("debug", Value::Log(Log::Debug)),
                ("debug1", Value::Log(Log::Debug)),
                ("debug2", Value::Log(Log::Debug)),
                ("debug3", Value::Log(Log::Debug)),
            ],
        )?,
        Keyword::Port => {
            let port = Short::copy(first.bytes());
            check_port(port.as_str().ok_or(Problem::Invalid)?)?;
            Value::Opaque
        }
        Keyword::MaxAuthTries => {
            let number = Short::copy(first.bytes());
            let number = number.as_str().and_then(number_of).ok_or(Problem::Invalid)?;
            Value::Number(number)
        }
        Keyword::LoginGraceTime => {
            let time = Short::copy(first.bytes());
            Value::Number(seconds(time.as_str().ok_or(Problem::Unclear)?)?)
        }
        Keyword::PasswordAuthentication
        | Keyword::KbdInteractiveAuthentication
        | Keyword::ChallengeResponseAuthentication
        | Keyword::UsePam
        | Keyword::PermitEmptyPasswords
        | Keyword::PubkeyAuthentication
        | Keyword::HostbasedAuthentication
        | Keyword::GssapiAuthentication
        | Keyword::StrictModes
        | Keyword::X11Forwarding
        | Keyword::AllowAgentForwarding
        | Keyword::DisableForwarding => {
            choose(&first, &[("yes", Value::Flag(true)), ("no", Value::Flag(false))])?
        }
    };
    if tokens.next().is_some() {
        return Err(Problem::Extra);
    }
    Ok(value)
}

/// Finds a word in any letter case. The words are in lower case.
fn choose(token: &Token<'_>, words: &[(&str, Value)]) -> Result<Value, Problem> {
    let found = words.iter().find(|(word, _)| token.is_ignoring_case(word));
    found.map(|(_, value)| *value).ok_or(Problem::Invalid)
}

fn exact(token: &Token<'_>, words: &[(&str, Value)]) -> Result<Value, Problem> {
    let found = words.iter().find(|(word, _)| token.is(word));
    found.map(|(_, value)| *value).ok_or(Problem::Invalid)
}

/// `none` must stand alone. `Flag(false)` for it.
fn keys_files(first: &Token<'_>, mut rest: Tokens<'_>) -> Result<Value, Problem> {
    if first.is_ignoring_case("none") {
        return match rest.next() {
            None => Ok(Value::Flag(false)),
            Some(_) => Err(Problem::Invalid),
        };
    }
    if rest.any(|token| token.is_empty() || token.is_ignoring_case("none")) {
        return Err(Problem::Invalid);
    }
    Ok(Value::Opaque)
}

/// A decimal number up to `i32::MAX`, with an optional plus sign.
fn number_of(text: &str) -> Option<u32> {
    let digits = text.strip_prefix('+').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number = digits.parse::<u32>().ok()?;
    (number <= i32::MAX.unsigned_abs()).then_some(number)
}

/// Seconds of a time such as `120`, `2m` or `1h30m`.
fn seconds(text: &str) -> Result<u32, Problem> {
    if text.contains('.') {
        // Newer versions accept decimals, and `0.5` becomes 0.
        return Err(Problem::Unclear);
    }
    let mut total: u32 = 0;
    let mut rest = text;
    let mut has_seconds = false;
    while !rest.is_empty() {
        let end = rest.bytes().position(|byte| !byte.is_ascii_digit()).unwrap_or(rest.len());
        let (digits, after) = rest.split_at_checked(end).ok_or(Problem::Invalid)?;
        let number: u32 = digits.parse().map_err(|_| Problem::Invalid)?;
        let mut unit = after.chars();
        let factor = match unit.next() {
            None | Some('s' | 'S') if has_seconds => return Err(Problem::Invalid),
            None | Some('s' | 'S') => {
                has_seconds = true;
                1
            }
            Some('m' | 'M') => 60,
            Some('h' | 'H') => 60 * 60,
            Some('d' | 'D') => 24 * 60 * 60,
            Some('w' | 'W') => 7 * 24 * 60 * 60,
            Some(_) => return Err(Problem::Invalid),
        };
        total = number
            .checked_mul(factor)
            .and_then(|part| total.checked_add(part))
            .filter(|total| *total <= i32::MAX.unsigned_abs())
            .ok_or(Problem::Invalid)?;
        rest = unit.as_str();
    }
    Ok(total)
}

/// Accepts a port. sshd also takes names of services.
fn check_port(text: &str) -> Result<(), Problem> {
    match number_of(text) {
        Some(1..=65535) => Ok(()),
        None if text.starts_with(|first: char| first.is_ascii_alphabetic()) => {
            Err(Problem::Unclear)
        }
        _ => Err(Problem::Invalid),
    }
}

/// Where a `ListenAddress` listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Listen {
    /// All addresses of the device.
    pub is_everywhere: bool,
    pub has_port: bool,
}

/// Reads the arguments of `ListenAddress`. Host names and unusual forms of
/// addresses are [`Problem::Unclear`].
pub(crate) fn listen(rest: &[u8]) -> Result<Listen, Problem> {
    let mut tokens = Tokens::new(rest);
    let first = tokens.next().ok_or(Problem::Missing)?;
    let is_plain = match tokens.next() {
        None => true,
        Some(word) => word.is("rdomain") && tokens.next().is_some() && tokens.next().is_none(),
    };
    if !is_plain {
        return Err(Problem::Invalid);
    }
    let text = Short::copy(first.bytes());
    let text = text.as_str().ok_or(Problem::Unclear)?;
    let (host, port) = split_host(text)?;
    if let Some(port) = port {
        check_port(port)?;
    }
    // A zone such as `%eth0` does not change what the address is.
    let address = host.split_once('%').map_or(host, |(address, _)| address);
    let is_everywhere = if let Ok(address) = address.parse::<Ipv4Addr>() {
        address.is_unspecified()
    } else if let Ok(address) = address.parse::<Ipv6Addr>() {
        address.is_unspecified()
            || address.to_ipv4_mapped().is_some_and(|address| address.is_unspecified())
    } else {
        return Err(Problem::Unclear);
    };
    Ok(Listen {
        is_everywhere,
        has_port: port.is_some(),
    })
}

fn split_host(text: &str) -> Result<(&str, Option<&str>), Problem> {
    if let Some(inner) = text.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or(Problem::Invalid)?;
        if after.is_empty() {
            return Ok((host, None));
        }
        let port = after.strip_prefix(':').ok_or(Problem::Invalid)?;
        return Ok((host, Some(port)));
    }
    // An IPv6 address without brackets has no port.
    if text.bytes().filter(|byte| *byte == b':').count() >= 2 {
        return Ok((text, None));
    }
    Ok(match text.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text, None),
    })
}

/// Methods of authentication as bits.
pub(crate) mod method {
    /// Lets in accounts with an empty password.
    pub const NONE: u8 = 1;
    pub const PUBLIC_KEY: u8 = 1 << 1;
    pub const PASSWORD: u8 = 1 << 2;
    pub const KEYBOARD: u8 = 1 << 3;
    pub const HOSTBASED: u8 = 1 << 4;
    pub const GSSAPI: u8 = 1 << 5;
    /// Methods that need nothing but a password.
    pub const BY_PASSWORD: u8 = NONE | PASSWORD | KEYBOARD;
}

/// `AuthenticationMethods`: bit `n` is set if there is a list whose methods are
/// the bits of `n`. No bit stands for `any`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Methods(u64);

impl Methods {
    pub const ANY: Self = Self(0);

    fn read(first: &Token<'_>, mut rest: Tokens<'_>) -> Option<Self> {
        if first.is("any") {
            return rest.next().is_none().then_some(Self::ANY);
        }
        let mut lists = 0;
        for token in core::iter::once(*first).chain(rest) {
            let mut list = 0;
            for name in Parts::new(token.bytes()) {
                let name = name.as_str()?;
                // `keyboard-interactive:pam` limits the method to a device.
                list |= match name.split_once(':').map_or(name, |(name, _)| name) {
                    "none" => method::NONE,
                    "publickey" => method::PUBLIC_KEY,
                    "password" => method::PASSWORD,
                    "keyboard-interactive" => method::KEYBOARD,
                    "hostbased" => method::HOSTBASED,
                    "gssapi-with-mic" => method::GSSAPI,
                    _ => return None,
                };
            }
            lists |= 1u64.checked_shl(u32::from(list))?;
        }
        Some(Self(lists))
    }

    /// The methods of each list.
    fn lists(self) -> impl Iterator<Item = u8> {
        (1..64u8).filter(move |list| self.0 & (1u64 << *list) != 0)
    }

    /// `true` if these methods are enough to log in.
    pub fn passes(self, methods: u8) -> bool {
        if self == Self::ANY {
            methods != 0
        } else {
            self.lists().any(|list| list & !methods == 0)
        }
    }

    /// `true` if one of these methods can take part in a login.
    pub fn uses(self, methods: u8) -> bool {
        self == Self::ANY || self.lists().any(|list| list & methods != 0)
    }
}

/// How weak a value is, for comparisons. Larger is weaker, 0 is the strictest.
pub(crate) fn looseness(keyword: Keyword, value: Value) -> u32 {
    match value {
        Value::Invalid | Value::Opaque => 0,
        Value::Flag(flag) => match keyword {
            Keyword::StrictModes | Keyword::DisableForwarding => u32::from(!flag),
            // Neither value is weaker.
            Keyword::PubkeyAuthentication | Keyword::AuthorizedKeysFile => 0,
            _ => u32::from(flag),
        },
        Value::Root(root) => match root {
            Root::No => 0,
            Root::ForcedCommands => 1,
            Root::ProhibitPassword | Root::WithoutPassword => 2,
            Root::Yes => 3,
        },
        Value::Rhosts(rhosts) => match rhosts {
            Rhosts::Ignored => 0,
            Rhosts::ShostsOnly => 1,
            Rhosts::Used => 2,
        },
        Value::Forward(forward) => match forward {
            Forward::No => 0,
            Forward::Local | Forward::Remote => 1,
            Forward::Yes => 2,
        },
        Value::Gateway(gateway) => match gateway {
            Gateway::No => 0,
            Gateway::ClientSpecified => 1,
            Gateway::Yes => 2,
        },
        Value::Log(log) => match log {
            Log::Normal => 0,
            Log::Debug => 1,
            Log::Quiet => 2,
        },
        // No limit.
        Value::Number(0) if keyword == Keyword::LoginGraceTime => u32::MAX,
        Value::Number(number) => number,
        Value::Methods(methods) => {
            if methods == Methods::ANY {
                2
            } else {
                u32::from(methods.passes(method::BY_PASSWORD))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(keyword: Keyword, rest: &str) -> Result<Value, Problem> {
        read_value(keyword, rest.as_bytes(), Input::File)
    }

    #[test]
    fn letter_case() {
        assert_eq!(value(Keyword::UsePam, "YES"), Ok(Value::Flag(true)));
        assert_eq!(value(Keyword::PermitRootLogin, "No"), Ok(Value::Root(Root::No)));
        assert_eq!(value(Keyword::PermitTunnel, "ethernet"), Ok(Value::Flag(true)));
        assert_eq!(value(Keyword::PermitTunnel, "No"), Err(Problem::Invalid));
        // Not `no`, therefore a pattern.
        assert_eq!(value(Keyword::PermitUserEnvironment, "No"), Ok(Value::Flag(true)));
        assert_eq!(value(Keyword::PermitUserEnvironment, "no"), Ok(Value::Flag(false)));
    }

    #[test]
    fn numbers_of_arguments() {
        assert_eq!(value(Keyword::UsePam, ""), Err(Problem::Missing));
        assert_eq!(value(Keyword::UsePam, "\"\""), Err(Problem::Missing));
        assert_eq!(value(Keyword::UsePam, "yes # no"), Ok(Value::Flag(true)));
        assert_eq!(value(Keyword::UsePam, "yes no"), Err(Problem::Extra));
        assert_eq!(value(Keyword::UsePam, "\"yes"), Err(Problem::QuoteOpen));
        assert_eq!(value(Keyword::UsePam, "1"), Err(Problem::Invalid));
        let dump = read(Keyword::UsePam, b"1", Input::Effective);
        assert_eq!(dump, (Value::Flag(true), None));
        assert_eq!(value(Keyword::Ciphers, "a, b"), Err(Problem::Extra));
        assert_eq!(value(Keyword::AuthorizedKeysCommand, "/bin/a b"), Ok(Value::Flag(true)));
        assert_eq!(value(Keyword::AuthorizedKeysCommand, "None"), Ok(Value::Flag(false)));
        for text in ["bin/a", "\"/bin/a\"", "\"none\"", "none # comment"] {
            let command = value(Keyword::AuthorizedPrincipalsCommand, text);
            assert_eq!(command, Err(Problem::Invalid), "{text}");
        }
        assert_eq!(value(Keyword::TrustedUserCaKeys, "None"), Ok(Value::Flag(false)));
        assert_eq!(value(Keyword::AuthorizedKeysFile, "a b"), Ok(Value::Opaque));
        assert_eq!(value(Keyword::AuthorizedKeysFile, "none"), Ok(Value::Flag(false)));
        assert_eq!(value(Keyword::AuthorizedKeysFile, "none b"), Err(Problem::Invalid));
        assert_eq!(value(Keyword::AuthorizedKeysFile, "a none"), Err(Problem::Invalid));
        assert_eq!(value(Keyword::AllowUsers, "a \"\""), Err(Problem::Invalid));
    }

    #[test]
    fn numbers() {
        for (text, number) in [("0", 0), ("6", 6), ("+06", 6), ("2147483647", 2_147_483_647)] {
            assert_eq!(value(Keyword::MaxAuthTries, text), Ok(Value::Number(number)));
        }
        for text in ["-1", "2147483648", "99999999999", "6x", "+", "0x6"] {
            assert_eq!(value(Keyword::MaxAuthTries, text), Err(Problem::Invalid), "{text}");
        }
    }

    #[test]
    fn times() {
        for (text, number) in [
            ("0", 0),
            ("120", 120),
            ("2m", 120),
            ("1H30m", 5400),
            ("1m30", 90),
            ("1w1d1s", 691_201),
            ("2147483647", 2_147_483_647),
        ] {
            assert_eq!(seconds(text), Ok(number), "{text}");
        }
        for text in ["m", "1x", "-1", "1s1s", "1s1", "2147483648", "9999999999", "4000w"] {
            assert_eq!(seconds(text), Err(Problem::Invalid), "{text}");
        }
        assert_eq!(seconds("0.5"), Err(Problem::Unclear));
    }

    #[test]
    fn ports() {
        for text in ["1", "22", "65535", "+022"] {
            assert_eq!(value(Keyword::Port, text), Ok(Value::Opaque), "{text}");
        }
        for text in ["0", "65536", "-22", "22x"] {
            assert_eq!(value(Keyword::Port, text), Err(Problem::Invalid), "{text}");
        }
        assert_eq!(value(Keyword::Port, "ssh"), Err(Problem::Unclear));
    }

    #[test]
    fn addresses() {
        for (text, is_everywhere, has_port) in [
            ("0.0.0.0", true, false),
            ("0.0.0.0:22", true, true),
            ("::", true, false),
            ("[::]:22", true, true),
            ("0:0:0:0:0:0:0:0", true, false),
            ("::%eth0", true, false),
            ("::ffff:0.0.0.0", true, false),
            ("192.0.2.1", false, false),
            ("192.0.2.1 rdomain x", false, false),
            ("[2001:db8::1]", false, false),
            ("2001:db8::1", false, false),
        ] {
            let expected = Listen {
                is_everywhere,
                has_port,
            };
            assert_eq!(listen(text.as_bytes()), Ok(expected), "{text}");
        }
        for text in ["host", "*", "0", "0.0:22", ":22", "192.0.2.1:ssh", "192.0.2.1/24"] {
            assert_eq!(listen(text.as_bytes()), Err(Problem::Unclear), "{text}");
        }
        for text in [
            "[::", "[::]22", "192.0.2.1:", "192.0.2.1:0", "192.0.2.1 x", "192.0.2.1 rdomain",
            "192.0.2.1 rdomain x y",
        ] {
            assert_eq!(listen(text.as_bytes()), Err(Problem::Invalid), "{text}");
        }
    }

    #[test]
    fn methods() {
        use method::{BY_PASSWORD, KEYBOARD, PASSWORD, PUBLIC_KEY};
        let read = |text| match value(Keyword::AuthenticationMethods, text) {
            Ok(Value::Methods(methods)) => Some(methods),
            _ => None,
        };
        assert_eq!(read("any"), Some(Methods::ANY));
        for text in ["any any", "any publickey", "publickey any", "Password", "a", "password,"] {
            assert_eq!(read(text), None, "{text}");
        }
        let both = read("publickey,password publickey,keyboard-interactive:pam").unwrap();
        assert!(!both.passes(PUBLIC_KEY));
        assert!(!both.passes(BY_PASSWORD));
        assert!(both.passes(PUBLIC_KEY | KEYBOARD));
        assert!(both.uses(PASSWORD));
        let either = read("publickey password").unwrap();
        assert!(either.passes(PUBLIC_KEY));
        assert!(either.passes(PASSWORD));
        assert!(!either.uses(KEYBOARD));
        assert!(Methods::ANY.passes(PASSWORD));
        assert!(!Methods::ANY.passes(0));
        // All six methods in one list are the highest bit.
        let all = "none,publickey,password,keyboard-interactive,hostbased,gssapi-with-mic";
        assert!(read(all).unwrap().passes(63));
    }

    #[test]
    fn comparison() {
        let weaker = |keyword, weak, strict| {
            looseness(keyword, value(keyword, weak).unwrap())
                > looseness(keyword, value(keyword, strict).unwrap())
        };
        assert!(weaker(Keyword::PermitRootLogin, "yes", "prohibit-password"));
        assert!(weaker(Keyword::StrictModes, "no", "yes"));
        assert!(weaker(Keyword::LoginGraceTime, "0", "600"));
        assert!(weaker(Keyword::MaxAuthTries, "7", "6"));
        assert!(weaker(Keyword::LogLevel, "QUIET", "DEBUG"));
        assert!(weaker(Keyword::AuthenticationMethods, "any", "publickey"));
        assert!(weaker(Keyword::AuthenticationMethods, "password", "publickey,password"));
        assert!(!weaker(Keyword::PubkeyAuthentication, "no", "yes"));
    }
}
