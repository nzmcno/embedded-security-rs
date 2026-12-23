//! The `ietf-mud:mud` container together with the access lists it refers to.

use core::fmt;

use crate::acl::{Acl, Direction};
use crate::evaluate::Reason;

/// The MUD version this crate implements (RFC 8520 section 3.1).
pub const SUPPORTED_VERSION: u32 = 1;

/// `cache-validity` in hours if a file does not give it (RFC 8520 section 7).
pub const DEFAULT_CACHE_VALIDITY_HOURS: u32 = 48;

/// Most access lists a file may have to be evaluated.
pub const MAX_ACLS: usize = 64;

/// Most access lists a policy may refer to, per direction.
pub const MAX_REFERENCES: usize = 64;

/// Most entries an access list may have.
pub const MAX_ACES: usize = 256;

/// A size limit of this crate. A file that exceeds one is not evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limit {
    /// More than [`MAX_ACLS`] access lists.
    Acls,
    /// More than [`MAX_REFERENCES`] references in one policy.
    References,
    /// More than [`MAX_ACES`] entries in one access list.
    Aces,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acls => write!(f, "more than {MAX_ACLS} access lists"),
            Self::References => write!(f, "more than {MAX_REFERENCES} references in a policy"),
            Self::Aces => write!(f, "more than {MAX_ACES} entries in an access list"),
        }
    }
}

/// A MUD file as borrowed records. The caller fills it from the JSON text.
///
/// The descriptive nodes `mfg-name`, `model-name`, `firmware-rev`, `software-rev` and
/// `documentation` are not modelled; they have no effect on evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MudFile<'a> {
    /// `mud-version`. Wider than the YANG type so that any number can be reported.
    pub mud_version: u32,
    /// `mud-url`.
    pub mud_url: &'a str,
    /// `last-update`, a `yang:date-and-time`.
    pub last_update: &'a str,
    /// `mud-signature`: where the detached CMS signature is stored.
    pub mud_signature: Option<&'a str>,
    /// `cache-validity` in hours. Wider than the YANG type so that any number can be
    /// reported.
    pub cache_validity: Option<u32>,
    /// `is-supported`.
    pub is_supported: bool,
    /// `systeminfo`.
    pub systeminfo: Option<&'a str>,
    /// `extensions`.
    pub extensions: &'a [&'a str],
    /// Names in `from-device-policy/access-lists/access-list`.
    pub from_device_policy: &'a [&'a str],
    /// Names in `to-device-policy/access-lists/access-list`.
    pub to_device_policy: &'a [&'a str],
    /// The access lists of `ietf-access-control-list:acls`.
    pub acls: &'a [Acl<'a>],
}

impl<'a> MudFile<'a> {
    /// Creates a file from its four mandatory nodes. Policies and access lists are empty.
    #[must_use]
    pub const fn new(
        mud_version: u32,
        mud_url: &'a str,
        last_update: &'a str,
        is_supported: bool,
    ) -> Self {
        Self {
            mud_version,
            mud_url,
            last_update,
            mud_signature: None,
            cache_validity: None,
            is_supported,
            systeminfo: None,
            extensions: &[],
            from_device_policy: &[],
            to_device_policy: &[],
            acls: &[],
        }
    }

    /// Sets `mud-signature`.
    #[must_use]
    pub const fn with_signature(mut self, uri: &'a str) -> Self {
        self.mud_signature = Some(uri);
        self
    }

    /// Sets `cache-validity`.
    #[must_use]
    pub const fn with_cache_validity(mut self, hours: u32) -> Self {
        self.cache_validity = Some(hours);
        self
    }

    /// Sets `systeminfo`.
    #[must_use]
    pub const fn with_systeminfo(mut self, text: &'a str) -> Self {
        self.systeminfo = Some(text);
        self
    }

    /// Sets the declared extensions.
    #[must_use]
    pub const fn with_extensions(mut self, names: &'a [&'a str]) -> Self {
        self.extensions = names;
        self
    }

    /// Sets the access list names of `from-device-policy`.
    #[must_use]
    pub const fn with_from_device_policy(mut self, names: &'a [&'a str]) -> Self {
        self.from_device_policy = names;
        self
    }

    /// Sets the access list names of `to-device-policy`.
    #[must_use]
    pub const fn with_to_device_policy(mut self, names: &'a [&'a str]) -> Self {
        self.to_device_policy = names;
        self
    }

    /// Sets the access lists.
    #[must_use]
    pub const fn with_acls(mut self, acls: &'a [Acl<'a>]) -> Self {
        self.acls = acls;
        self
    }

    /// `cache-validity` in hours, or the default of 48. The value is not checked.
    #[must_use]
    pub const fn cache_validity_hours(&self) -> u32 {
        match self.cache_validity {
            Some(hours) => hours,
            None => DEFAULT_CACHE_VALIDITY_HOURS,
        }
    }

    /// Names of the access lists that apply to `direction`.
    #[must_use]
    pub const fn policy(&self, direction: Direction) -> &'a [&'a str] {
        match direction {
            Direction::FromDevice => self.from_device_policy,
            Direction::ToDevice => self.to_device_policy,
        }
    }

    /// Finds the only access list called `name`.
    pub(crate) fn find_acl(&self, name: &'a str) -> Result<(usize, &'a Acl<'a>), Reason<'a>> {
        let mut found = self
            .acls
            .iter()
            .enumerate()
            .filter(|(_, acl)| acl.name == name);
        match (found.next(), found.next()) {
            (Some(acl), None) => Ok(acl),
            (None, _) => Err(Reason::MissingAcl(name)),
            (Some(_), Some(_)) => Err(Reason::AmbiguousAcl(name)),
        }
    }

    /// The first size limit that this file exceeds.
    pub(crate) fn exceeded_limit(&self) -> Option<Limit> {
        if self.acls.len() > MAX_ACLS {
            Some(Limit::Acls)
        } else if Direction::ALL
            .into_iter()
            .any(|direction| self.policy(direction).len() > MAX_REFERENCES)
        {
            Some(Limit::References)
        } else if self.acls.iter().any(|acl| acl.aces.len() > MAX_ACES) {
            Some(Limit::Aces)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{Ace, Action};

    const FILE: MudFile<'static> =
        MudFile::new(1, "https://bulb.example.com/a", "2026-01-01T00:00:00Z", true);

    #[test]
    fn cache_validity_defaults_to_48_hours() {
        assert_eq!(FILE.cache_validity_hours(), 48);
        assert_eq!(FILE.with_cache_validity(0).cache_validity_hours(), 0);
    }

    #[test]
    fn acl_lookup() {
        let acls = [
            Acl::new("a", None, &[]),
            Acl::new("b", None, &[]),
            Acl::new("b", None, &[]),
        ];
        let file = FILE.with_acls(&acls);
        assert_eq!(file.find_acl("a"), Ok((0, &acls[0])));
        assert_eq!(file.find_acl("b"), Err(Reason::AmbiguousAcl("b")));
        assert_eq!(file.find_acl("c"), Err(Reason::MissingAcl("c")));
        assert_eq!(file.find_acl("A"), Err(Reason::MissingAcl("A")));
    }

    #[test]
    fn limits_at_max_and_max_plus_one() {
        let acls = [Acl::new("a", None, &[]); MAX_ACLS + 1];
        assert_eq!(FILE.with_acls(&acls[..MAX_ACLS]).exceeded_limit(), None);
        assert_eq!(FILE.with_acls(&acls).exceeded_limit(), Some(Limit::Acls));

        let names = ["a"; MAX_REFERENCES + 1];
        let at_max = &names[..MAX_REFERENCES];
        assert_eq!(
            FILE.with_from_device_policy(at_max)
                .with_to_device_policy(at_max)
                .exceeded_limit(),
            None
        );
        for file in [
            FILE.with_from_device_policy(&names),
            FILE.with_to_device_policy(&names),
        ] {
            assert_eq!(file.exceeded_limit(), Some(Limit::References));
        }

        let aces = [Ace::new("e", Action::Accept); MAX_ACES + 1];
        let at_max = [Acl::new("a", None, &aces[..MAX_ACES])];
        assert_eq!(FILE.with_acls(&at_max).exceeded_limit(), None);
        let above = [Acl::new("a", None, &aces)];
        assert_eq!(FILE.with_acls(&above).exceeded_limit(), Some(Limit::Aces));
    }
}
