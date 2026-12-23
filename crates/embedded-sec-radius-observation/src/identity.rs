//! The form of User-Name (RFC 7542). The name itself is never kept.

/// What the form of the User-Name attributes says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Identity {
    /// No User-Name in the packet.
    #[default]
    Absent,
    /// Every User-Name is `@realm`, `anonymous` or `anonymous@realm`. The realm
    /// stays visible and is not judged.
    Anonymised,
    /// There is another name, together with a method that has no inner identity.
    /// So it is the name that logs in.
    NotAnonymised,
    /// There is another name. It can be real or a pseudonym; only the home realm
    /// can tell (RFC 7542 section 2.4).
    Unknown,
}

/// True for a name whose form hides the user.
///
/// The user part is empty or `anonymous` in any letter case, and the realm, if
/// there is an `@`, follows RFC 7542 section 2.2.
pub(crate) fn is_anonymised(name: &[u8]) -> bool {
    let mut parts = name.split(|&byte| byte == b'@');
    let user = parts.next().unwrap_or_default();
    let realm = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let anonymous = user.eq_ignore_ascii_case(b"anonymous");
    match realm {
        Some(realm) => (user.is_empty() || anonymous) && is_realm(realm),
        None => anonymous,
    }
}

/// At least two labels of letters, digits, non-ASCII characters and inner
/// hyphens.
fn is_realm(realm: &[u8]) -> bool {
    let Ok(realm) = core::str::from_utf8(realm) else {
        return false;
    };
    realm.contains('.') && realm.split('.').all(is_label)
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || !byte.is_ascii())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymised_forms() {
        let names: [&[u8]; 7] = [
            b"@example.org",
            b"anonymous",
            b"Anonymous",
            b"anonymous@example.org",
            b"ANONYMOUS@sub.example.org",
            b"@ex-ample.org",
            "@b\u{fc}ro.example".as_bytes(),
        ];
        for name in names {
            assert!(is_anonymised(name), "{name:?}");
        }
    }

    #[test]
    fn everything_else_is_not() {
        let names: [&[u8]; 17] = [
            b"",
            b"@",
            b"@localhost",
            b"@example.",
            b"@.org",
            b"@-a.org",
            b"@a-.org",
            b"@example.org\0",
            b"@example .org",
            b"@\xff.org",
            b"anonymous@",
            b"anonymous@@example.org",
            b"anonymous1@example.org",
            b"nemo",
            b"nemo@example.org",
            b"nemo@@example.org",
            b"EXAMPLE\\anonymous",
        ];
        for name in names {
            assert!(!is_anonymised(name), "{name:?}");
        }
    }
}
