use core::fmt;

/// What a budget measures. Used only for labelling errors and snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Resource {
    /// Discrete operations (probes, records, exports).
    Operations,
    /// Bytes (processed, stored, transmitted).
    Bytes,
    /// Milliseconds of caller-measured time.
    Milliseconds,
    /// Parser / algorithm steps.
    Steps,
    /// Application-defined resource.
    Other(u8),
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operations => f.write_str("operations"),
            Self::Bytes => f.write_str("bytes"),
            Self::Milliseconds => f.write_str("milliseconds"),
            Self::Steps => f.write_str("steps"),
            Self::Other(n) => write!(f, "resource {n}"),
        }
    }
}

/// A request exceeded the available amount of a resource.
///
/// `available` is what could still have been consumed at the time of the
/// request (for nested budgets: the minimum over the chain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Exhausted {
    /// The exhausted resource.
    pub resource: Resource,
    /// Amount requested.
    pub requested: u64,
    /// Amount that was available.
    pub available: u64,
}

impl Exhausted {
    /// Creates an exhaustion report.
    #[must_use]
    pub const fn new(resource: Resource, requested: u64, available: u64) -> Self {
        Self {
            resource,
            requested,
            available,
        }
    }
}

impl fmt::Display for Exhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} budget exhausted: requested {}, available {}",
            self.resource, self.requested, self.available
        )
    }
}

impl core::error::Error for Exhausted {}

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A budget, deadline or work meter ran out.
    Exhausted(Exhausted),
    /// The counter registry has no free slot.
    RegistryFull,
    /// A counter with this name is already registered.
    DuplicateName,
    /// Counter names must be 1..=32 bytes of `[a-z0-9_.-]`.
    InvalidName,
    /// The counter id does not belong to this registry.
    UnknownCounter,
    /// A constructor argument is out of range (e.g. zero capacity or interval).
    InvalidConfig,
    /// Not enough tokens; retry after approximately this many milliseconds
    /// (assuming a monotonic clock).
    RateLimited {
        /// Estimated wait until the request could succeed.
        retry_after_ms: u64,
    },
    /// More tokens were requested than the bucket can ever hold.
    RequestExceedsCapacity,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted(e) => fmt::Display::fmt(e, f),
            Self::RegistryFull => f.write_str("counter registry full"),
            Self::DuplicateName => f.write_str("duplicate counter name"),
            Self::InvalidName => f.write_str("invalid counter name"),
            Self::UnknownCounter => f.write_str("unknown counter id"),
            Self::InvalidConfig => f.write_str("invalid configuration"),
            Self::RateLimited { retry_after_ms } => {
                write!(f, "rate limited, retry after {retry_after_ms} ms")
            }
            Self::RequestExceedsCapacity => f.write_str("request exceeds bucket capacity"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Exhausted(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Exhausted> for Error {
    fn from(e: Exhausted) -> Self {
        Self::Exhausted(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_messages() {
        let e = Exhausted::new(Resource::Bytes, 10, 3);
        assert_eq!(e.to_string(), "bytes budget exhausted: requested 10, available 3");
        assert_eq!(Error::from(e).to_string(), e.to_string());
        assert_eq!(
            Error::RateLimited { retry_after_ms: 5 }.to_string(),
            "rate limited, retry after 5 ms"
        );
        assert_eq!(Resource::Other(7).to_string(), "resource 7");
    }

    #[test]
    fn source_chain() {
        use core::error::Error as _;
        let e = Error::from(Exhausted::new(Resource::Steps, 1, 0));
        assert!(e.source().is_some());
        assert!(Error::RegistryFull.source().is_none());
    }
}
