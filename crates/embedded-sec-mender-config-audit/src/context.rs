//! Which program reads the text, and in which version.

/// A version of `mender` or of `mender-connect`, such as 5.2.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    // The order of the fields is the order of comparison.
    major: u8,
    minor: u8,
    patch: u8,
}

impl Version {
    /// The oldest version of the update client that was compared.
    pub const OLDEST_CLIENT: Self = Self::new(2, 6, 1);
    /// The newest version of the update client that was compared.
    pub const NEWEST_CLIENT: Self = Self::new(5, 2, 1);
    /// The oldest version of `mender-connect` that was compared.
    pub const OLDEST_CONNECT: Self = Self::new(1, 0, 0);
    /// The newest version of `mender-connect` that was compared.
    pub const NEWEST_CONNECT: Self = Self::new(3, 1, 1);

    /// Creates a version.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// The program that reads the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Program {
    /// `mender.conf`
    Client,
    /// `mender-connect.conf`
    Connect,
}

/// How the program reads JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    /// The update client up to 3.5 and `mender-connect`, both written in Go.
    Go,
    /// The update client from 4.0 on, written in C++.
    Cpp,
    /// The version is unknown: whatever is worse.
    Unknown,
}

/// Whether the program knows a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Known {
    Yes,
    No,
    /// Some versions know it, and the version is unknown.
    Depends,
}

/// The first version that has a setting, and the first one that no longer has it.
/// `None` if no version of the program has it.
pub(crate) type Span = Option<(Version, Version)>;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Context {
    pub(crate) program: Program,
    pub(crate) version: Option<Version>,
}

impl Context {
    pub(crate) fn dialect(self) -> Dialect {
        match (self.program, self.version) {
            (Program::Connect, _) => Dialect::Go,
            (Program::Client, None) => Dialect::Unknown,
            (Program::Client, Some(version)) if version < Version::new(4, 0, 0) => Dialect::Go,
            (Program::Client, Some(_)) => Dialect::Cpp,
        }
    }

    /// `true` if the version is older than this one or unknown.
    pub(crate) fn may_be_before(self, major: u8, minor: u8, patch: u8) -> bool {
        self.version
            .map_or(true, |version| version < Version::new(major, minor, patch))
    }

    pub(crate) fn knows(self, span: Span) -> Known {
        let Some((since, until)) = span else {
            return Known::No;
        };
        match self.version {
            Some(version) if since <= version && version < until => Known::Yes,
            Some(_) => Known::No,
            None if (since, until) == ALL_VERSIONS => Known::Yes,
            None => Known::Depends,
        }
    }

    pub(crate) fn is_version_compared(self) -> bool {
        let range = match self.program {
            Program::Client => Version::OLDEST_CLIENT..=Version::NEWEST_CLIENT,
            Program::Connect => Version::OLDEST_CONNECT..=Version::NEWEST_CONNECT,
        };
        self.version.map_or(true, |version| range.contains(&version))
    }
}

const ALL_VERSIONS: (Version, Version) = (
    Version::new(0, 0, 0),
    Version::new(u8::MAX, u8::MAX, u8::MAX),
);

pub(crate) const ALL: Span = Some(ALL_VERSIONS);
pub(crate) const NONE: Span = None;

pub(crate) const fn since(major: u8, minor: u8, patch: u8) -> Span {
    Some((Version::new(major, minor, patch), ALL_VERSIONS.1))
}

pub(crate) const fn before(major: u8, minor: u8, patch: u8) -> Span {
    Some((ALL_VERSIONS.0, Version::new(major, minor, patch)))
}

/// From one minor version on, up to but not including another version.
pub(crate) const fn between(since: (u8, u8), until: (u8, u8)) -> Span {
    Some((
        Version::new(since.0, since.1, 0),
        Version::new(until.0, until.1, 0),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(program: Program, version: Option<(u8, u8, u8)>) -> Context {
        Context {
            program,
            version: version.map(|(major, minor, patch)| Version::new(major, minor, patch)),
        }
    }

    #[test]
    fn order() {
        assert!(Version::new(3, 9, 9) < Version::new(3, 10, 0));
        assert!(Version::new(5, 2, 0) < Version::NEWEST_CLIENT);
        assert!(Version::OLDEST_CONNECT < Version::NEWEST_CONNECT);
    }

    #[test]
    fn dialects() {
        let dialect = |version| context(Program::Client, version).dialect();
        assert_eq!(dialect(Some((3, 5, 3))), Dialect::Go);
        assert_eq!(dialect(Some((4, 0, 0))), Dialect::Cpp);
        assert_eq!(dialect(None), Dialect::Unknown);
        assert_eq!(context(Program::Connect, None).dialect(), Dialect::Go);
    }

    #[test]
    fn known_settings() {
        let knows = |version, span| context(Program::Client, version).knows(span);
        assert_eq!(knows(None, ALL), Known::Yes);
        assert_eq!(knows(None, NONE), Known::No);
        assert_eq!(knows(None, since(3, 5, 0)), Known::Depends);
        assert_eq!(knows(Some((3, 4, 9)), since(3, 5, 0)), Known::No);
        assert_eq!(knows(Some((3, 5, 0)), since(3, 5, 0)), Known::Yes);
        assert_eq!(knows(Some((3, 5, 3)), before(4, 0, 0)), Known::Yes);
        assert_eq!(knows(Some((4, 0, 0)), before(4, 0, 0)), Known::No);
        assert_eq!(knows(Some((3, 0, 0)), between((3, 1), (4, 0))), Known::No);
        assert_eq!(knows(Some((3, 1, 0)), between((3, 1), (4, 0))), Known::Yes);
    }

    #[test]
    fn compared_versions() {
        let is_compared =
            |program, version| context(program, Some(version)).is_version_compared();
        assert!(is_compared(Program::Client, (5, 2, 1)));
        assert!(!is_compared(Program::Client, (6, 1, 0)));
        assert!(!is_compared(Program::Client, (2, 6, 0)));
        assert!(!is_compared(Program::Connect, (3, 1, 2)));
        assert!(context(Program::Connect, None).is_version_compared());
    }

    #[test]
    fn older_or_unknown() {
        assert!(context(Program::Connect, None).may_be_before(3, 0, 0));
        assert!(context(Program::Connect, Some((2, 3, 4))).may_be_before(3, 0, 0));
        assert!(!context(Program::Connect, Some((3, 0, 0))).may_be_before(3, 0, 0));
    }
}
