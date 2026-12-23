use core::fmt;

use crate::endpoint::{
    ApplicationType, CertificatePresence, EndpointDescription, SecurityMode, TokenSource, UserToken,
};
use crate::error::{DecodeError, DecodeErrorKind};
use crate::security_policy::SecurityPolicy;
use crate::transport::{TransportProfile, UrlScheme};
use crate::wire::Reader;

/// Encoded size of an endpoint description if all strings are null: URL 4,
/// server 25, certificate 4, mode 4, policy 4, tokens 4, transport 4, level 1.
/// The server part is six fields of four octets and one mask octet.
const SMALLEST_ENDPOINT: usize = 50;

/// Encoded size of a null string.
const SMALLEST_STRING: usize = 4;

/// Bits of the localized text mask that are defined: locale and text.
const TEXT_LOCALE: u8 = 0x01;
const TEXT_TEXT: u8 = 0x02;

/// Limits for [`EndpointList::decode`]. An input beyond a limit is an error,
/// never a shortened list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    max_endpoints: usize,
    max_tokens: usize,
    max_elements: usize,
}

impl DecodeLimits {
    /// 64 endpoints, 16 user token policies per endpoint, 1024 array elements
    /// in total. These numbers are this crate's own choice.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_endpoints: 64,
            max_tokens: 16,
            max_elements: 1024,
        }
    }

    /// For octets that were decoded within limits before.
    const NONE: Self = Self {
        max_endpoints: usize::MAX,
        max_tokens: usize::MAX,
        max_elements: usize::MAX,
    };

    /// Sets the largest number of endpoints.
    #[must_use]
    pub const fn with_max_endpoints(mut self, max: usize) -> Self {
        self.max_endpoints = max;
        self
    }

    /// Sets the largest number of user token policies in one endpoint.
    #[must_use]
    pub const fn with_max_tokens(mut self, max: usize) -> Self {
        self.max_tokens = max;
        self
    }

    /// Sets the work budget: endpoints, token policies and discovery URLs
    /// together.
    #[must_use]
    pub const fn with_max_elements(mut self, max: usize) -> Self {
        self.max_elements = max;
        self
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self::new()
    }
}

/// Counts array elements down.
struct Budget(usize);

impl Budget {
    fn spend(&mut self) -> Result<(), DecodeErrorKind> {
        self.0 = self
            .0
            .checked_sub(1)
            .ok_or(DecodeErrorKind::WorkBudgetExceeded)?;
        Ok(())
    }
}

/// The endpoint descriptions of one server, typed or encoded.
#[derive(Clone, Copy)]
pub struct EndpointList<'a>(Source<'a>);

#[derive(Clone, Copy)]
enum Source<'a> {
    Typed(&'a [EndpointDescription<'a>]),
    /// Exactly `count` encoded descriptions, decoded once without an error.
    Encoded { octets: &'a [u8], count: usize },
}

impl<'a> EndpointList<'a> {
    /// A list that the caller built.
    #[must_use]
    pub const fn new(endpoints: &'a [EndpointDescription<'a>]) -> Self {
        Self(Source::Typed(endpoints))
    }

    /// Decodes the field `Endpoints` of a GetEndpoints response in OPC UA
    /// Binary (OPC 10000-6, 5.2): an Int32 count followed by the endpoint
    /// descriptions, and nothing else.
    ///
    /// The response header in front of the field has to be skipped by the
    /// caller. The list borrows the input.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] if the input is malformed, has octets left over, or
    /// exceeds a limit. There is no partial result.
    pub fn decode(input: &'a [u8], limits: &DecodeLimits) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(input);
        let fail = |kind: DecodeErrorKind, remaining: usize, endpoint: Option<usize>| DecodeError {
            kind,
            offset: input.len().saturating_sub(remaining),
            endpoint,
        };

        let count = match reader.count(SMALLEST_ENDPOINT) {
            Ok(count) => count,
            Err(kind) => return Err(fail(kind, reader.remaining(), None)),
        };
        if count > limits.max_endpoints {
            return Err(fail(
                DecodeErrorKind::TooManyEndpoints,
                reader.remaining(),
                None,
            ));
        }

        let octets = reader.rest();
        let mut budget = Budget(limits.max_elements);
        for index in 0..count {
            let result = budget
                .spend()
                .and_then(|()| decode_endpoint(&mut reader, limits, &mut budget));
            if let Err(kind) = result {
                return Err(fail(kind, reader.remaining(), Some(index)));
            }
        }
        if reader.remaining() != 0 {
            return Err(fail(
                DecodeErrorKind::TrailingData,
                reader.remaining(),
                None,
            ));
        }
        Ok(Self(Source::Encoded { octets, count }))
    }

    /// Number of endpoints.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self.0 {
            Source::Typed(endpoints) => endpoints.len(),
            Source::Encoded { count, .. } => count,
        }
    }

    /// Whether the list is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The endpoints in the order of the server.
    #[must_use]
    pub fn iter(&self) -> Endpoints<'a> {
        Endpoints(match self.0 {
            Source::Typed(endpoints) => EndpointsInner::Typed(endpoints.iter()),
            Source::Encoded { octets, count } => EndpointsInner::Encoded {
                reader: Reader::new(octets),
                left: count,
            },
        })
    }
}

impl<'a> IntoIterator for &EndpointList<'a> {
    type Item = EndpointDescription<'a>;
    type IntoIter = Endpoints<'a>;

    fn into_iter(self) -> Endpoints<'a> {
        self.iter()
    }
}

impl fmt::Debug for EndpointList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Iterator over the endpoints of a list.
#[derive(Clone)]
pub struct Endpoints<'a>(EndpointsInner<'a>);

#[derive(Clone)]
enum EndpointsInner<'a> {
    Typed(core::slice::Iter<'a, EndpointDescription<'a>>),
    Encoded { reader: Reader<'a>, left: usize },
}

impl<'a> Iterator for Endpoints<'a> {
    type Item = EndpointDescription<'a>;

    fn next(&mut self) -> Option<EndpointDescription<'a>> {
        match &mut self.0 {
            EndpointsInner::Typed(endpoints) => endpoints.next().copied(),
            EndpointsInner::Encoded { reader, left } => {
                *left = left.checked_sub(1)?;
                // Cannot fail: the same octets were decoded before.
                decode_endpoint(reader, &DecodeLimits::NONE, &mut Budget(usize::MAX)).ok()
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = match &self.0 {
            EndpointsInner::Typed(endpoints) => endpoints.len(),
            EndpointsInner::Encoded { left, .. } => *left,
        };
        (left, Some(left))
    }
}

impl ExactSizeIterator for Endpoints<'_> {}

impl fmt::Debug for Endpoints<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoints({} left)", self.len())
    }
}

/// One EndpointDescription. Field order: OPC 10000-4, Table 135.
fn decode_endpoint<'a>(
    reader: &mut Reader<'a>,
    limits: &DecodeLimits,
    budget: &mut Budget,
) -> Result<EndpointDescription<'a>, DecodeErrorKind> {
    let url_scheme = UrlScheme::from_url_bytes(reader.bytes()?);
    let application_type = decode_application(reader, budget)?;
    let server_certificate = if reader.bytes()?.is_empty() {
        CertificatePresence::Missing
    } else {
        CertificatePresence::Present
    };
    let mode = SecurityMode::from_i32(reader.i32()?);
    let security_policy = SecurityPolicy::from_uri_bytes(reader.bytes()?);
    let tokens = decode_tokens(reader, limits, budget)?;
    let transport_profile = TransportProfile::from_uri_bytes(reader.bytes()?);
    let security_level = Some(reader.u8()?);
    Ok(EndpointDescription {
        mode,
        security_policy,
        url_scheme,
        transport_profile,
        application_type,
        server_certificate,
        security_level,
        tokens,
    })
}

/// ApplicationDescription (OPC 10000-4, Table 109). Only the type is kept.
fn decode_application(
    reader: &mut Reader<'_>,
    budget: &mut Budget,
) -> Result<ApplicationType, DecodeErrorKind> {
    reader.bytes()?; // application URI
    reader.bytes()?; // product URI
    let mask = reader.u8()?; // application name
    if mask & !(TEXT_LOCALE | TEXT_TEXT) != 0 {
        return Err(DecodeErrorKind::ReservedBits);
    }
    if mask & TEXT_LOCALE != 0 {
        reader.bytes()?;
    }
    if mask & TEXT_TEXT != 0 {
        reader.bytes()?;
    }
    let application_type = ApplicationType::from_i32(reader.i32()?);
    reader.bytes()?; // gateway server URI
    reader.bytes()?; // discovery profile URI
    for _ in 0..reader.count(SMALLEST_STRING)? {
        budget.spend()?;
        reader.bytes()?; // discovery URL
    }
    Ok(application_type)
}

fn decode_tokens<'a>(
    reader: &mut Reader<'a>,
    limits: &DecodeLimits,
    budget: &mut Budget,
) -> Result<TokenSource<'a>, DecodeErrorKind> {
    let count = reader.count(UserToken::SMALLEST)?;
    if count > limits.max_tokens {
        return Err(DecodeErrorKind::TooManyTokens);
    }
    let octets = reader.rest();
    for _ in 0..count {
        budget.spend()?;
        UserToken::decode(reader)?;
    }
    // `octets` may run on behind the last token policy; `count` ends it.
    Ok(TokenSource::Encoded { octets, count })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn null_and_empty_lists() {
        for input in [[0xFFu8; 4], [0u8; 4]] {
            let list = EndpointList::decode(&input, &DecodeLimits::new()).expect("valid");
            assert!(list.is_empty());
            assert_eq!(list.iter().count(), 0);
        }
    }

    #[test]
    fn smallest_endpoint_has_fifty_octets() {
        // Count 1, then only zeros: every string and array is empty.
        let mut input = [0u8; 4 + SMALLEST_ENDPOINT];
        input[0] = 1;
        let list = EndpointList::decode(&input, &DecodeLimits::new()).expect("valid");
        assert_eq!(list.len(), 1);
        let endpoint = list.iter().next().expect("one endpoint");
        assert_eq!(endpoint.mode(), SecurityMode::Invalid);
        assert_eq!(endpoint.security_policy(), SecurityPolicy::NotGiven);
        assert_eq!(endpoint.server_certificate(), CertificatePresence::Missing);
        assert_eq!(endpoint.application_type(), ApplicationType::Server);
        assert_eq!(endpoint.security_level(), Some(0));
        assert_eq!(endpoint.tokens().map(|tokens| tokens.len()), Some(0));

        // One octet less, and one more.
        assert_eq!(
            EndpointList::decode(&input[..53], &DecodeLimits::new()).map(|_| ()),
            Err(DecodeError {
                kind: DecodeErrorKind::LengthExceedsInput,
                offset: 0,
                endpoint: None
            })
        );
        let mut longer = [0u8; 5 + SMALLEST_ENDPOINT];
        longer[0] = 1;
        assert_eq!(
            EndpointList::decode(&longer, &DecodeLimits::new()).map(|_| ()),
            Err(DecodeError {
                kind: DecodeErrorKind::TrailingData,
                offset: 54,
                endpoint: None
            })
        );
    }

    #[test]
    fn budget_ends() {
        let mut budget = Budget(1);
        assert_eq!(budget.spend(), Ok(()));
        assert_eq!(budget.spend(), Err(DecodeErrorKind::WorkBudgetExceeded));
    }

    #[test]
    fn iterator_debug_shows_a_number_only() {
        let endpoints = [EndpointDescription::new(SecurityMode::None, "")];
        assert_eq!(
            format!("{:?}", EndpointList::new(&endpoints).iter()),
            "Endpoints(1 left)"
        );
    }
}
