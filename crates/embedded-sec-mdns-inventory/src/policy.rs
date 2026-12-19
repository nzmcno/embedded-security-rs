//! Caller-supplied analysis policy.

/// Maximum number of watchlist keys considered (keys beyond this are ignored).
pub const MAX_WATCHLIST: usize = 32;

/// Explicit policy for [`crate::Inventory::observe`].
///
/// The crate does not guess which TXT keys are sensitive; the caller lists
/// them in `txt_key_watchlist` (compared case-insensitively, RFC 6763 §6.4).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MdnsPolicy<'w> {
    /// TXT keys to report. Only the first [`MAX_WATCHLIST`] are used.
    pub txt_key_watchlist: &'w [&'w [u8]],
    /// Records whose RDLENGTH exceeds this produce `OversizedRecord`.
    /// Default 1300, the TXT size RFC 6763 §6.2 says should not be exceeded.
    pub max_rdata_len: u16,
    /// Delay before an entry announced with TTL 0 is removed. RFC 6762
    /// §10.1 asks receivers to keep goodbye records for one second; default
    /// 1000 ms. Zero removes immediately.
    pub goodbye_grace_ms: u64,
    /// Report `NameNotLocal` for owner names and PTR/SRV targets outside
    /// the mDNS link-local scopes. Default `true`.
    pub require_local_names: bool,
}

impl MdnsPolicy<'static> {
    /// Policy with defaults and an empty watchlist.
    pub const fn new() -> Self {
        Self {
            txt_key_watchlist: &[],
            max_rdata_len: 1300,
            goodbye_grace_ms: 1000,
            require_local_names: true,
        }
    }
}

impl<'w> MdnsPolicy<'w> {
    /// Replaces the TXT key watchlist.
    pub const fn with_txt_key_watchlist<'n>(self, watchlist: &'n [&'n [u8]]) -> MdnsPolicy<'n>
    where
        'w: 'n,
    {
        MdnsPolicy {
            txt_key_watchlist: watchlist,
            max_rdata_len: self.max_rdata_len,
            goodbye_grace_ms: self.goodbye_grace_ms,
            require_local_names: self.require_local_names,
        }
    }

    /// Sets the RDLENGTH threshold.
    pub const fn with_max_rdata_len(self, max_rdata_len: u16) -> Self {
        Self {
            max_rdata_len,
            ..self
        }
    }

    /// Sets the goodbye grace period.
    pub const fn with_goodbye_grace_ms(self, goodbye_grace_ms: u64) -> Self {
        Self {
            goodbye_grace_ms,
            ..self
        }
    }

    /// Enables or disables `NameNotLocal`.
    pub const fn with_require_local_names(self, require_local_names: bool) -> Self {
        Self {
            require_local_names,
            ..self
        }
    }

    /// Index of the first watchlist key equal to `key` (ASCII case-insensitive).
    pub fn watch_index(&self, key: &[u8]) -> Option<u8> {
        self.txt_key_watchlist
            .iter()
            .take(MAX_WATCHLIST)
            .position(|w| key.eq_ignore_ascii_case(w))
            .and_then(|i| u8::try_from(i).ok())
    }
}

impl Default for MdnsPolicy<'static> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchlist_is_case_insensitive() {
        let keys: &[&[u8]] = &[&b"serial"[..], &b"MAC"[..]];
        let p = MdnsPolicy::new().with_txt_key_watchlist(keys);
        assert_eq!(p.watch_index(b"SERIAL"), Some(0));
        assert_eq!(p.watch_index(b"mac"), Some(1));
        assert_eq!(p.watch_index(b"model"), None);
    }

    #[test]
    fn only_first_32_watch_keys_are_used() {
        let k: &[u8] = b"k";
        let mut keys = [k; 33];
        keys[32] = &b"late"[..];
        let p = MdnsPolicy::new().with_txt_key_watchlist(&keys);
        assert_eq!(p.watch_index(b"late"), None);
        assert_eq!(p.watch_index(b"k"), Some(0));
    }

    #[test]
    fn builders_set_fields() {
        let p = MdnsPolicy::new()
            .with_max_rdata_len(10)
            .with_goodbye_grace_ms(0)
            .with_require_local_names(false);
        assert_eq!(p.max_rdata_len, 10);
        assert_eq!(p.goodbye_grace_ms, 0);
        assert!(!p.require_local_names);
    }
}
