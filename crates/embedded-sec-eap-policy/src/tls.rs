//! The TLS version in the first message of a TLS handshake.

use core::fmt;

use crate::reader::Reader;

const CONTENT_HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;

/// A TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TlsVersion {
    /// SSL 3.0.
    Ssl3,
    /// TLS 1.0.
    Tls10,
    /// TLS 1.1.
    Tls11,
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl TlsVersion {
    const ALL: [Self; 5] = [
        Self::Ssl3,
        Self::Tls10,
        Self::Tls11,
        Self::Tls12,
        Self::Tls13,
    ];

    const fn from_wire(value: u16) -> Option<Self> {
        Some(match value {
            0x0300 => Self::Ssl3,
            0x0301 => Self::Tls10,
            0x0302 => Self::Tls11,
            0x0303 => Self::Tls12,
            0x0304 => Self::Tls13,
            _ => return None,
        })
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ssl3 => "SSL 3.0",
            Self::Tls10 => "TLS 1.0",
            Self::Tls11 => "TLS 1.1",
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        })
    }
}

/// A set of TLS versions.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct TlsVersionSet {
    known: u8,
    unrecognised: bool,
}

impl TlsVersionSet {
    /// Whether the version is in the set.
    #[must_use]
    pub const fn contains(self, version: TlsVersion) -> bool {
        self.known & version.bit() != 0
    }

    /// Whether no known version is in the set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.known == 0
    }

    /// Whether a value was seen that is neither a known version nor a GREASE
    /// value (RFC 8701).
    #[must_use]
    pub const fn has_unrecognised(self) -> bool {
        self.unrecognised
    }

    /// The known versions, lowest first.
    pub fn iter(self) -> impl Iterator<Item = TlsVersion> {
        TlsVersion::ALL
            .into_iter()
            .filter(move |version| self.contains(*version))
    }

    pub(crate) fn insert(&mut self, version: TlsVersion) {
        self.known |= version.bit();
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.known |= other.known;
        self.unrecognised |= other.unrecognised;
    }

    fn insert_wire(&mut self, value: u16) {
        match TlsVersion::from_wire(value) {
            Some(version) => self.insert(version),
            None if is_grease(value) => {}
            None => self.unrecognised = true,
        }
    }
}

impl fmt::Debug for TlsVersionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()?;
        if self.unrecognised {
            f.write_str(" and unrecognised")?;
        }
        Ok(())
    }
}

/// What the start of a TLS message says about the version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsHello {
    /// The data does not start with a hello message.
    NotSeen,
    /// There is a hello message, but the packet does not show its version, or
    /// the version is not known.
    Undetermined,
    /// The versions a client offers. Without the `supported_versions` extension
    /// this is only the highest one; the client may accept lower ones as well.
    Client(TlsVersionSet),
    /// The version the server chose.
    Server(TlsVersion),
}

/// The side that sent a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The EAP peer, which is the TLS client.
    Client,
    /// The EAP server, which is the TLS server.
    Server,
}

/// Reads the version from data that starts with a TLS record.
///
/// Only the first record is read. Nothing is put together from several records
/// or packets.
pub(crate) fn read_hello(data: &[u8], sender: Side) -> TlsHello {
    let mut data = Reader::new(data);
    if data.u8() != Some(CONTENT_HANDSHAKE) {
        return TlsHello::NotSeen;
    }
    read_handshake(data, sender).unwrap_or(TlsHello::Undetermined)
}

/// `None` if the version cannot be determined. `data` starts behind the content
/// type.
fn read_handshake(mut data: Reader<'_>, sender: Side) -> Option<TlsHello> {
    // The version of the record header is frozen and says nothing.
    data.u16()?;
    let record_length = data.u16()?;
    let (mut record, _) = data.up_to(usize::from(record_length));

    let expected = match sender {
        Side::Client => CLIENT_HELLO,
        Side::Server => SERVER_HELLO,
    };
    match record.u8()? {
        kind if kind == expected => {}
        // A hello of the wrong side.
        CLIENT_HELLO | SERVER_HELLO => return None,
        _ => return Some(TlsHello::NotSeen),
    }
    let hello_length = usize::try_from(record.u24()?).ok()?;
    let (mut hello, complete) = record.up_to(hello_length);

    let legacy_version = hello.u16()?;
    hello.take(32)?; // random
    let session_id_length = hello.u8()?;
    hello.take(usize::from(session_id_length))?;
    match sender {
        Side::Client => {
            let cipher_suites_length = hello.u16()?;
            hello.take(usize::from(cipher_suites_length))?;
            let compression_length = hello.u8()?;
            hello.take(usize::from(compression_length))?;
        }
        Side::Server => {
            hello.take(3)?; // cipher suite, compression method
        }
    }

    match find_supported_versions(hello, complete)? {
        Some(extension) => from_extension(extension, sender),
        None => from_legacy_field(legacy_version, sender),
    }
}

/// The content of the first `supported_versions` extension. `Some(None)` means
/// that the hello certainly has none, `None` that this cannot be told.
fn find_supported_versions(mut hello: Reader<'_>, complete: bool) -> Option<Option<&[u8]>> {
    if hello.is_empty() {
        return complete.then_some(None);
    }
    let length = hello.u16()?;
    let (mut extensions, complete) = hello.up_to(usize::from(length));
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let length = extensions.u16()?;
        let content = extensions.take(usize::from(length))?;
        if kind == EXTENSION_SUPPORTED_VERSIONS {
            return Some(Some(content));
        }
    }
    complete.then_some(None)
}

fn from_extension(content: &[u8], sender: Side) -> Option<TlsHello> {
    let mut content = Reader::new(content);
    match sender {
        Side::Client => {
            let length = content.u8()?;
            let list = content.take(usize::from(length))?;
            if list.is_empty() || list.len() % 2 != 0 || !content.is_empty() {
                return None;
            }
            let mut versions = TlsVersionSet::default();
            for pair in list.chunks_exact(2) {
                versions.insert_wire(Reader::new(pair).u16()?);
            }
            // A list of nothing but GREASE names no version.
            (!versions.is_empty() || versions.has_unrecognised())
                .then_some(TlsHello::Client(versions))
        }
        Side::Server => {
            // RFC 9846 section 4.3.1: the extension must not name an older
            // version.
            let version = TlsVersion::from_wire(content.u16()?)?;
            (version == TlsVersion::Tls13 && content.is_empty())
                .then_some(TlsHello::Server(version))
        }
    }
}

fn from_legacy_field(value: u16, sender: Side) -> Option<TlsHello> {
    match sender {
        Side::Client => {
            // Without the extension a server chooses at most TLS 1.2.
            let mut versions = TlsVersionSet::default();
            versions.insert_wire(value.min(0x0303));
            Some(TlsHello::Client(versions))
        }
        Side::Server => {
            let version = TlsVersion::from_wire(value)?;
            (version < TlsVersion::Tls13).then_some(TlsHello::Server(version))
        }
    }
}

/// Values such as 0x0A0A or 0xFAFA that a client sends on purpose (RFC 8701).
const fn is_grease(value: u16) -> bool {
    value & 0x0F0F == 0x0A0A && value >> 8 == value & 0xFF
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// A record with a hello. `extensions` includes its length field.
    fn hello(sender: Side, legacy: u16, extensions: &[u8]) -> Vec<u8> {
        let mut body = legacy.to_be_bytes().to_vec();
        body.extend([0x55; 32]);
        body.push(0);
        match sender {
            Side::Client => body.extend([0, 2, 0x13, 0x01, 1, 0]),
            Side::Server => body.extend([0x13, 0x01, 0]),
        }
        body.extend(extensions);
        let length = u8::try_from(body.len()).unwrap();
        let kind = match sender {
            Side::Client => 1,
            Side::Server => 2,
        };
        let mut record = vec![22, 3, 1, 0, length + 4, kind, 0, 0, length];
        record.extend(body);
        record
    }

    fn client_versions(data: &[u8]) -> Vec<TlsVersion> {
        match read_hello(data, Side::Client) {
            TlsHello::Client(versions) => versions.iter().collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn client_without_extensions() {
        for (legacy, version) in [
            (0x0300, TlsVersion::Ssl3),
            (0x0301, TlsVersion::Tls10),
            (0x0303, TlsVersion::Tls12),
            (0x0304, TlsVersion::Tls12),
        ] {
            assert_eq!(client_versions(&hello(Side::Client, legacy, &[])), [version]);
        }
    }

    #[test]
    fn client_list_with_grease_and_other_extension() {
        // Length 15: extension 23 without content (4 bytes), then extension 43
        // with 7 bytes: list length 6, 0x7A7A, 0x0304, 0x0301.
        let extensions = [0, 15, 0, 23, 0, 0, 0, 43, 0, 7, 6, 0x7A, 0x7A, 3, 4, 3, 1];
        let data = hello(Side::Client, 0x0303, &extensions);
        assert_eq!(client_versions(&data), [TlsVersion::Tls10, TlsVersion::Tls13]);
    }

    #[test]
    fn unrecognised_values_are_flagged() {
        // 0x7F1C is a draft number, 0x0A1A only resembles GREASE.
        let extensions = [0, 9, 0, 43, 0, 5, 4, 0x7F, 0x1C, 0x0A, 0x1A];
        match read_hello(&hello(Side::Client, 0x0303, &extensions), Side::Client) {
            TlsHello::Client(versions) => {
                assert!(versions.is_empty() && versions.has_unrecognised());
            }
            other => panic!("{other:?}"),
        }
        // Nothing but GREASE.
        let extensions = [0, 7, 0, 43, 0, 3, 2, 0x0A, 0x0A];
        assert_eq!(
            read_hello(&hello(Side::Client, 0x0303, &extensions), Side::Client),
            TlsHello::Undetermined
        );
        assert!(is_grease(0x0A0A) && is_grease(0xFAFA));
        assert!(!is_grease(0x0A1A) && !is_grease(0x0304));
    }

    #[test]
    fn server_versions() {
        let tls13 = [0, 6, 0, 43, 0, 2, 3, 4];
        assert_eq!(
            read_hello(&hello(Side::Server, 0x0303, &tls13), Side::Server),
            TlsHello::Server(TlsVersion::Tls13)
        );
        assert_eq!(
            read_hello(&hello(Side::Server, 0x0303, &[]), Side::Server),
            TlsHello::Server(TlsVersion::Tls12)
        );
        assert_eq!(
            read_hello(&hello(Side::Server, 0x0301, &[0, 0]), Side::Server),
            TlsHello::Server(TlsVersion::Tls10)
        );
    }

    #[test]
    fn contradictory_server_versions() {
        let tls12 = [0, 6, 0, 43, 0, 2, 3, 3];
        for data in [
            hello(Side::Server, 0x0303, &tls12),
            hello(Side::Server, 0x0304, &[]),
            hello(Side::Server, 0x0505, &[]),
        ] {
            assert_eq!(read_hello(&data, Side::Server), TlsHello::Undetermined);
        }
    }

    #[test]
    fn every_truncation_is_undetermined() {
        let tls13 = [0, 6, 0, 43, 0, 2, 3, 4];
        let data = hello(Side::Server, 0x0303, &tls13);
        for end in 1..data.len() {
            assert_eq!(
                read_hello(&data[..end], Side::Server),
                TlsHello::Undetermined,
                "{end}"
            );
        }
        assert_eq!(read_hello(&[], Side::Server), TlsHello::NotSeen);
    }

    #[test]
    fn extension_behind_the_first_record_is_not_guessed() {
        let tls13 = [0, 6, 0, 43, 0, 2, 3, 4];
        let mut data = hello(Side::Server, 0x0303, &tls13);
        data[4] -= 8; // The record ends before the extensions.
        assert_eq!(read_hello(&data, Side::Server), TlsHello::Undetermined);
    }

    #[test]
    fn other_content() {
        let alert = [21, 3, 3, 0, 2, 2, 40];
        assert_eq!(read_hello(&alert, Side::Server), TlsHello::NotSeen);
        // Handshake type 11, certificate.
        let certificate = [22, 3, 3, 0, 4, 11, 0, 0, 0];
        assert_eq!(read_hello(&certificate, Side::Client), TlsHello::NotSeen);
        let wrong_side = hello(Side::Client, 0x0303, &[]);
        assert_eq!(read_hello(&wrong_side, Side::Server), TlsHello::Undetermined);
    }
}
