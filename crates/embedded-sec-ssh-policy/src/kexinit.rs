//! `SSH_MSG_KEXINIT` (RFC 4253 section 7.1).

use crate::{Error, NameList};

/// Message number of `SSH_MSG_KEXINIT`.
pub const SSH_MSG_KEXINIT: u8 = 20;

/// A value for each direction of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Directional<T> {
    /// From the client to the server.
    pub client_to_server: T,
    /// From the server to the client.
    pub server_to_client: T,
}

impl<T> Directional<T> {
    pub(crate) fn map<U>(self, mut f: impl FnMut(T) -> U) -> Directional<U> {
        Directional {
            client_to_server: f(self.client_to_server),
            server_to_client: f(self.server_to_client),
        }
    }

    pub(crate) fn zip<U>(self, other: Directional<U>) -> Directional<(T, U)> {
        Directional {
            client_to_server: (self.client_to_server, other.client_to_server),
            server_to_client: (self.server_to_client, other.server_to_client),
        }
    }
}

/// The algorithm lists of one side.
///
/// A list says what the sender is willing to use, not what is used. See
/// [`negotiate`](crate::negotiate) for the latter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KexInit<'a> {
    /// Random bytes chosen by the sender.
    pub cookie: &'a [u8; 16],
    /// `kex_algorithms`. Also carries markers that are not methods, such as
    /// `ext-info-s`.
    pub key_exchange: NameList<'a>,
    /// `server_host_key_algorithms`.
    pub host_key: NameList<'a>,
    /// `encryption_algorithms_*`.
    pub encryption: Directional<NameList<'a>>,
    /// `mac_algorithms_*`.
    pub mac: Directional<NameList<'a>>,
    /// `compression_algorithms_*`.
    pub compression: Directional<NameList<'a>>,
    /// `languages_*`. Usually empty.
    pub languages: Directional<NameList<'a>>,
    /// A guessed key exchange packet follows.
    pub first_kex_packet_follows: bool,
    /// Reserved for extensions; must be 0.
    pub reserved: u32,
}

impl<'a> KexInit<'a> {
    /// Parses a packet payload that starts with the message number.
    ///
    /// Empty algorithm lists violate the RFC but are accepted here and reported
    /// by [`assess_offer`](crate::assess_offer).
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedMessage`] for another message,
    /// [`Error::FieldOverrun`] or [`Error::TrailingData`] if the size is wrong,
    /// or an error of [`NameList::parse`].
    pub fn parse(payload: &'a [u8]) -> Result<Self, Error> {
        let mut fields = Fields(payload);
        let [message] = *fields.array::<1>()?;
        if message != SSH_MSG_KEXINIT {
            return Err(Error::UnexpectedMessage(message));
        }
        // Struct fields are evaluated in the order written, which is the order
        // on the wire.
        let kexinit = Self {
            cookie: fields.array()?,
            key_exchange: fields.names()?,
            host_key: fields.names()?,
            encryption: fields.names_per_direction()?,
            mac: fields.names_per_direction()?,
            compression: fields.names_per_direction()?,
            languages: Directional {
                client_to_server: NameList::parse_language_tags(fields.string()?)?,
                server_to_client: NameList::parse_language_tags(fields.string()?)?,
            },
            first_kex_packet_follows: *fields.array::<1>()? != [0],
            reserved: fields.uint32()?,
        };
        if fields.0.is_empty() {
            Ok(kexinit)
        } else {
            Err(Error::TrailingData)
        }
    }
}

/// The part of the message that is not read yet.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        let (field, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(Error::FieldOverrun)?;
        self.0 = rest;
        Ok(field)
    }

    fn uint32(&mut self) -> Result<u32, Error> {
        self.array().map(|bytes| u32::from_be_bytes(*bytes))
    }

    fn string(&mut self) -> Result<&'a [u8], Error> {
        let length = usize::try_from(self.uint32()?).map_err(|_| Error::FieldOverrun)?;
        let (field, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(Error::FieldOverrun)?;
        self.0 = rest;
        Ok(field)
    }

    fn names(&mut self) -> Result<NameList<'a>, Error> {
        NameList::parse(self.string()?)
    }

    fn names_per_direction(&mut self) -> Result<Directional<NameList<'a>>, Error> {
        Ok(Directional {
            client_to_server: self.names()?,
            server_to_client: self.names()?,
        })
    }
}
