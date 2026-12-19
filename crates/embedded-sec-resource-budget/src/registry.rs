//! Fixed-capacity registry of named diagnostic counters.

use core::fmt;

use crate::{Counter, Error};

/// Maximum counter name length in bytes.
pub const MAX_NAME_LEN: usize = 32;

/// Handle to a counter in a [`CounterRegistry`].
///
/// Ids are indices; an id from a *different* registry is only detected when
/// it is out of range for this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CounterId(u16);

impl CounterId {
    /// Index of the counter in registration order.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// `true` if `name` is 1..=32 bytes of `[a-z0-9_.-]`.
#[must_use]
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

/// Up to `N` named saturating counters with snapshot export.
///
/// Names are `&'static str` (no copies, no allocation) and validated so a
/// snapshot line can never contain spaces, `=` or control characters.
/// `N` must not exceed `u16::MAX + 1`; larger registries reject registrations
/// beyond that index with [`Error::RegistryFull`].
///
/// ```rust
/// use embedded_sec_resource_budget::CounterRegistry;
///
/// let mut reg = CounterRegistry::<4>::new();
/// let rx = reg.register("wifi.frames_rx")?;
/// let drop = reg.register("wifi.frames_dropped")?;
/// reg.add(rx, 10)?;
/// reg.increment(drop)?;
/// let mut out = String::new();
/// reg.write_snapshot(&mut out).unwrap();
/// assert_eq!(out, "wifi.frames_rx=10\nwifi.frames_dropped=1\n");
/// # Ok::<(), embedded_sec_resource_budget::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CounterRegistry<const N: usize> {
    names: [&'static str; N],
    values: [Counter; N],
    len: usize,
}

impl<const N: usize> Default for CounterRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CounterRegistry<N> {
    /// An empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            names: [""; N],
            values: [Counter::new(); N],
            len: 0,
        }
    }

    /// Registers a counter starting at zero.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`], [`Error::DuplicateName`] or [`Error::RegistryFull`].
    pub fn register(&mut self, name: &'static str) -> Result<CounterId, Error> {
        if !is_valid_name(name) {
            return Err(Error::InvalidName);
        }
        if self.find(name).is_some() {
            return Err(Error::DuplicateName);
        }
        let index = self.len;
        let id = u16::try_from(index).map_err(|_| Error::RegistryFull)?;
        let slot = self.names.get_mut(index).ok_or(Error::RegistryFull)?;
        *slot = name;
        if let Some(v) = self.values.get_mut(index) {
            *v = Counter::new();
        }
        self.len = index + 1;
        Ok(CounterId(id))
    }

    /// Looks up a counter by name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<CounterId> {
        self.active_names()
            .iter()
            .position(|n| *n == name)
            .and_then(|i| u16::try_from(i).ok())
            .map(CounterId)
    }

    /// Adds one.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownCounter`].
    pub fn increment(&mut self, id: CounterId) -> Result<(), Error> {
        self.add(id, 1)
    }

    /// Adds `n` (saturating).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownCounter`].
    pub fn add(&mut self, id: CounterId, n: u64) -> Result<(), Error> {
        self.counter_mut(id)?.add(n);
        Ok(())
    }

    /// Current value, or `None` for an unknown id.
    #[must_use]
    pub fn get(&self, id: CounterId) -> Option<u64> {
        if id.index() >= self.len {
            return None;
        }
        self.values.get(id.index()).map(Counter::get)
    }

    /// Name of a counter, or `None` for an unknown id.
    #[must_use]
    pub fn name(&self, id: CounterId) -> Option<&'static str> {
        self.active_names().get(id.index()).copied()
    }

    /// `(name, value)` pairs in registration order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        self.active_names()
            .iter()
            .copied()
            .zip(self.values.iter().map(Counter::get))
    }

    /// Resets every counter to zero (registrations are kept).
    pub fn reset_all(&mut self) {
        for v in &mut self.values {
            v.reset();
        }
    }

    /// Writes one `name=value\n` line per counter, in registration order.
    ///
    /// # Errors
    ///
    /// Propagates the sink's `fmt::Error`.
    pub fn write_snapshot<W: fmt::Write + ?Sized>(&self, out: &mut W) -> fmt::Result {
        for (name, value) in self.iter() {
            out.write_str(name)?;
            out.write_char('=')?;
            write!(out, "{value}")?;
            out.write_char('\n')?;
        }
        Ok(())
    }

    /// Number of registered counters.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no counter is registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of counters (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    fn active_names(&self) -> &[&'static str] {
        self.names.get(..self.len).unwrap_or(&[])
    }

    fn counter_mut(&mut self, id: CounterId) -> Result<&mut Counter, Error> {
        if id.index() >= self.len {
            return Err(Error::UnknownCounter);
        }
        self.values.get_mut(id.index()).ok_or(Error::UnknownCounter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn name_validation() {
        assert!(is_valid_name("a"));
        assert!(is_valid_name("ble.adv_rx-total.0"));
        assert!(is_valid_name("abcdefghijklmnopqrstuvwxyz012345")); // 32 bytes
        assert!(!is_valid_name("abcdefghijklmnopqrstuvwxyz0123456")); // 33 bytes
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("Upper"));
        assert!(!is_valid_name("has space"));
        assert!(!is_valid_name("line\nbreak"));
        assert!(!is_valid_name("k=v"));
        assert!(!is_valid_name("é"));
    }

    #[test]
    fn capacity_duplicates_and_unknown_ids() {
        let mut r = CounterRegistry::<2>::new();
        assert_eq!(r.capacity(), 2);
        let a = r.register("a").unwrap();
        assert_eq!(r.register("a"), Err(Error::DuplicateName));
        assert_eq!(r.register("Bad"), Err(Error::InvalidName));
        let b = r.register("b").unwrap();
        assert_eq!(r.register("c"), Err(Error::RegistryFull));
        assert_eq!(r.len(), 2);
        assert_eq!(r.find("b"), Some(b));
        assert_eq!(r.find("c"), None);
        assert_eq!(r.name(a), Some("a"));
        // An id from a bigger registry is out of range here.
        let mut big = CounterRegistry::<4>::new();
        for n in ["w", "x", "y"] {
            big.register(n).unwrap();
        }
        let foreign = big.find("y").unwrap();
        assert_eq!(r.increment(foreign), Err(Error::UnknownCounter));
        assert_eq!(r.get(foreign), None);
        assert_eq!(r.name(foreign), None);
    }

    #[test]
    fn zero_capacity_registry() {
        let mut r = CounterRegistry::<0>::new();
        assert!(r.is_empty());
        assert_eq!(r.register("a"), Err(Error::RegistryFull));
        let mut s = String::new();
        r.write_snapshot(&mut s).unwrap();
        assert!(s.is_empty());
    }

    #[test]
    fn snapshot_and_reset() {
        let mut r = CounterRegistry::<3>::new();
        let a = r.register("frames").unwrap();
        let b = r.register("drops").unwrap();
        r.add(a, u64::MAX).unwrap();
        r.increment(a).unwrap();
        r.increment(b).unwrap();
        let mut s = String::new();
        r.write_snapshot(&mut s).unwrap();
        assert_eq!(s, "frames=18446744073709551615\ndrops=1\n");
        r.reset_all();
        assert_eq!(r.get(a), Some(0));
        let pairs: std::vec::Vec<_> = r.iter().collect();
        assert_eq!(pairs, [("frames", 0), ("drops", 0)]);
    }
}
