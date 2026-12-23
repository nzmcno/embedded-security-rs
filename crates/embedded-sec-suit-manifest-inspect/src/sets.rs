//! Small sets of components and commands.

use core::fmt;

use crate::names::Command;

/// Most components of a manifest.
pub const MAX_COMPONENTS: usize = 32;

/// A set of component indices.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ComponentSet(u32);

impl ComponentSet {
    /// No component.
    pub const EMPTY: Self = Self(0);

    /// The first `count` components.
    pub(crate) fn first(count: u8) -> Self {
        Self(1_u32.checked_shl(u32::from(count)).map_or(u32::MAX, |bit| bit.wrapping_sub(1)))
    }

    pub(crate) fn single(index: u8) -> Self {
        Self(1_u32.checked_shl(u32::from(index)).unwrap_or(0))
    }

    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub(crate) const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether `index` is in the set.
    #[must_use]
    pub fn contains(self, index: u8) -> bool {
        !self.intersection(Self::single(index)).is_empty()
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Number of components in the set.
    #[must_use]
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }

    /// Indices in ascending order.
    pub fn iter(self) -> impl Iterator<Item = u8> {
        (0..32_u8).filter(move |index| self.contains(*index))
    }
}

impl fmt::Debug for ComponentSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// A set of known commands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CommandSet(u64);

impl CommandSet {
    /// No command.
    pub const EMPTY: Self = Self(0);

    /// Adds a command. [`Command::Unknown`] has no effect: unknown and custom
    /// commands are always reported.
    #[must_use]
    pub fn with(self, command: Command) -> Self {
        Self(self.0 | Self::bit(command))
    }

    fn bit(command: Command) -> u64 {
        if matches!(command, Command::Unknown(_)) {
            return 0;
        }
        u32::try_from(command.code())
            .ok()
            .and_then(|code| 1_u64.checked_shl(code))
            .unwrap_or(0)
    }

    pub(crate) const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether `command` is in the set.
    #[must_use]
    pub fn contains(self, command: Command) -> bool {
        self.0 & Self::bit(command) != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Commands in ascending order of their code.
    pub fn iter(self) -> impl Iterator<Item = Command> {
        Command::KNOWN.iter().copied().filter(move |command| self.contains(*command))
    }
}

impl fmt::Debug for CommandSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    #[test]
    fn component_sets() {
        assert!(ComponentSet::first(0).is_empty());
        assert_eq!(ComponentSet::first(3).iter().collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(ComponentSet::first(32).len(), 32);
        assert!(ComponentSet::single(31).contains(31));
        assert!(ComponentSet::single(32).is_empty());
        let set = ComponentSet::first(3).without(ComponentSet::single(1));
        assert_eq!(format!("{set:?}"), "{0, 2}");
    }

    #[test]
    fn command_sets() {
        let set = CommandSet::EMPTY.with(Command::Swap).with(Command::Write);
        assert_eq!(set.iter().collect::<Vec<_>>(), [Command::Write, Command::Swap]);
        assert!(!set.contains(Command::Fetch));
        assert!(CommandSet::EMPTY.with(Command::Unknown(31)).is_empty());
    }
}
