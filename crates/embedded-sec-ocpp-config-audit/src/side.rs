//! Collects what a list of keys or variables says as a whole.

use crate::finding::Place;
use crate::input::{Attribute, Key, Mutability, Variable};
use crate::item::{Item, Kind};
use crate::name::{self, Name};
use crate::value::{boolean, members, natural, MAX_VALUE};

/// Most connection profiles that are read, and most entries of their order.
pub(crate) const MAX_PROFILES: usize = 16;

/// The two families of versions, which name things differently.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Version {
    /// OCPP 1.6.
    V1,
    /// OCPP 2.0.1 and 2.1.
    V2,
}

impl Version {
    pub(crate) const fn whole(self) -> Place {
        match self {
            Self::V1 => Place::Keys,
            Self::V2 => Place::Variables,
        }
    }
}

/// A security profile, from weak to strong.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Level {
    /// Not a profile that this crate knows.
    Unclear,
    /// 0.
    None,
    /// 1.
    Basic,
    /// 2.
    Tls,
    /// 3.
    Certificates,
}

impl Level {
    pub(crate) const fn new(number: i32) -> Self {
        match number {
            0 => Self::None,
            1 => Self::Basic,
            2 => Self::Tls,
            3 => Self::Certificates,
            _ => Self::Unclear,
        }
    }

    pub(crate) fn read(value: Option<&str>) -> Self {
        value.and_then(natural).map_or(Self::Unclear, Self::new)
    }
}

/// Keeps the weaker one of two values.
pub(crate) fn keep_weaker<T: Ord + Copy>(kept: &mut Option<(T, Place)>, value: T, place: Place) {
    let is_weaker = match kept {
        Some((old, _)) => value < *old,
        None => true,
    };
    if is_weaker {
        *kept = Some((value, place));
    }
}

/// A key or variable that this crate judges.
#[derive(Clone, Copy)]
pub(crate) struct Entry<'a> {
    pub(crate) item: Item,
    pub(crate) place: Place,
    pub(crate) raw: Option<&'a str>,
    /// The station says that the value can be read.
    pub(crate) readable: bool,
    /// The station says that the value cannot be changed.
    pub(crate) fixed: bool,
    /// The slot of `NetworkConfiguration`.
    pub(crate) slot: Option<i32>,
}

impl<'a> Entry<'a> {
    pub(crate) fn from_key(index: usize, key: &Key<'a>) -> Option<Self> {
        match name::of_key(key.name) {
            Name::Judged(item) if key.known => Some(Self {
                item,
                place: Place::Key(index),
                raw: key.value,
                readable: false,
                fixed: key.read_only,
                slot: None,
            }),
            _ => None,
        }
    }

    pub(crate) fn from_variable(index: usize, variable: &Variable<'a>) -> Option<Self> {
        let Name::Judged(item) = name::of_variable(variable.component, variable.name) else {
            return None;
        };
        // `MessageAttempts` has one instance for each kind of message.
        let is_other_instance = item == Item::MessageAttempts
            && variable
                .instance
                .is_some_and(|instance| !instance.eq_ignore_ascii_case("TransactionEvent"));
        if variable.attribute != Attribute::Actual || is_other_instance {
            return None;
        }
        Some(Self {
            item,
            place: Place::Variable(index),
            raw: variable.value,
            readable: matches!(
                variable.mutability,
                Some(Mutability::ReadOnly | Mutability::ReadWrite)
            ),
            fixed: variable.mutability == Some(Mutability::ReadOnly),
            slot: variable.component_instance.and_then(natural),
        })
    }

    pub(crate) fn is_too_long(&self) -> bool {
        self.raw.is_some_and(|value| value.len() > MAX_VALUE)
    }

    /// `None` if there is none or if it is too long.
    pub(crate) fn value(&self) -> Option<&'a str> {
        self.raw.filter(|value| value.len() <= MAX_VALUE)
    }

    pub(crate) fn boolean(&self) -> Option<bool> {
        self.value().and_then(boolean)
    }

    pub(crate) fn natural(&self) -> Option<i32> {
        self.value().and_then(natural)
    }
}

/// The slots that `NetworkConfigurationPriority` names.
#[derive(Clone, Copy)]
pub(crate) struct Priority {
    slots: [i32; MAX_PROFILES],
    len: usize,
    is_clear: bool,
}

impl Priority {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [0; MAX_PROFILES],
            len: 0,
            is_clear: true,
        }
    }

    pub(crate) fn add(&mut self, value: Option<&str>) {
        let mut is_empty = true;
        for member in members(value.unwrap_or_default()) {
            is_empty = false;
            match natural(member) {
                Some(number) if self.names().contains(&number) => {}
                Some(number) => match self.slots.get_mut(self.len) {
                    Some(slot) => {
                        *slot = number;
                        self.len += 1;
                    }
                    None => self.is_clear = false,
                },
                None => self.is_clear = false,
            }
        }
        if is_empty {
            self.is_clear = false;
        }
    }

    /// `false` if a part of it could not be read.
    pub(crate) const fn is_clear(&self) -> bool {
        self.is_clear
    }

    pub(crate) fn names(&self) -> &[i32] {
        self.slots.get(..self.len).unwrap_or_default()
    }

    /// Whether the station may use this slot. In doubt it may.
    pub(crate) fn uses(&self, slot: Option<i32>) -> bool {
        let is_known = self.is_clear && self.len > 0;
        match slot {
            Some(slot) if is_known => self.names().contains(&slot),
            _ => true,
        }
    }
}

/// What all entries say together. Of several values for one setting, the weakest counts.
pub(crate) struct Side {
    first: [Option<Place>; Item::COUNT],
    flags: [Option<bool>; Item::COUNT],
    pub(crate) profile: Option<(Level, Place)>,
    /// Energy for refused cards. The largest number if it cannot be read.
    pub(crate) energy: Option<i32>,
    pub(crate) has_organization: bool,
    pub(crate) priority: Priority,
    pub(crate) active: Option<i32>,
}

impl Side {
    pub(crate) fn new<'a>(entries: impl Iterator<Item = Entry<'a>>) -> Self {
        let mut side = Self {
            first: [None; Item::COUNT],
            flags: [None; Item::COUNT],
            profile: None,
            energy: None,
            has_organization: false,
            priority: Priority::new(),
            active: None,
        };
        for entry in entries {
            side.add(&entry);
        }
        side
    }

    fn add(&mut self, entry: &Entry<'_>) {
        let index = entry.item as usize;
        if let Some(first) = self.first.get_mut(index) {
            first.get_or_insert(entry.place);
        }
        if let (Kind::Flag(weak), Some(flag)) = (entry.item.kind(), self.flags.get_mut(index)) {
            if *flag != Some(weak) {
                *flag = Some(entry.boolean().unwrap_or(weak));
            }
        }
        match entry.item {
            Item::SecurityProfile => {
                keep_weaker(&mut self.profile, Level::read(entry.value()), entry.place);
            }
            Item::EnergyOnInvalid => {
                self.energy = self.energy.max(Some(entry.natural().unwrap_or(i32::MAX)));
            }
            Item::Organization => {
                self.has_organization |= entry.value().is_some_and(|name| !name.trim().is_empty());
            }
            Item::ProfilePriority => self.priority.add(entry.value()),
            Item::ActiveProfile => self.active = self.active.or(entry.natural()),
            _ => {}
        }
    }

    /// The first entry for this setting.
    pub(crate) fn first(&self, item: Item) -> Option<Place> {
        self.first.get(item as usize).copied().flatten()
    }

    /// The weakest value of a switch. `None` if it was not supplied.
    pub(crate) fn flag(&self, item: Item) -> Option<bool> {
        self.flags.get(item as usize).copied().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(Level::read(Some("2")), Level::Tls);
        assert_eq!(Level::read(Some("0")), Level::None);
        for value in [None, Some(""), Some("4"), Some("-1"), Some("TLS")] {
            assert_eq!(Level::read(value), Level::Unclear);
        }
        assert!(Level::Unclear < Level::None && Level::None < Level::Basic);
        assert!(Level::Basic < Level::Tls && Level::Tls < Level::Certificates);
    }

    #[test]
    fn order_of_slots() {
        let read = |value| {
            let mut priority = Priority::new();
            priority.add(value);
            priority
        };
        let two = read(Some("1, 0,1"));
        assert!(two.is_clear());
        assert_eq!(two.names(), [1, 0]);
        assert!(two.uses(Some(0)) && !two.uses(Some(2)) && two.uses(None));
        for value in [None, Some(""), Some("1,x"), Some("1,,2")] {
            let unclear = read(value);
            assert!(!unclear.is_clear() && unclear.uses(Some(9)));
        }
        let many = read(Some("0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16"));
        assert!(!many.is_clear());
        // Not supplied at all.
        assert!(Priority::new().uses(Some(3)));
    }

    #[test]
    fn the_weakest_value_counts() {
        let keys = [
            Key::new("SecurityProfile", Some("2"), false),
            Key::new("SecurityProfile", Some("1"), false),
            Key::new("SecurityProfile", Some("3"), false),
            Key::new("AllowOfflineTxForUnknownId", Some("true"), false),
            Key::new("AllowOfflineTxForUnknownId", Some("false"), false),
            Key::new("StopTransactionOnInvalidId", Some("true"), false),
            Key::new("StopTransactionOnInvalidId", Some("on"), false),
            Key::new("MaxEnergyOnInvalidId", Some("5"), false),
            Key::unknown("LocalPreAuthorize"),
        ];
        let entries = keys
            .iter()
            .enumerate()
            .filter_map(|(index, key)| Entry::from_key(index, key));
        let side = Side::new(entries);
        assert_eq!(side.profile, Some((Level::Basic, Place::Key(1))));
        assert_eq!(side.first(Item::SecurityProfile), Some(Place::Key(0)));
        assert_eq!(side.flag(Item::UnknownOffline), Some(true));
        assert_eq!(side.flag(Item::StopOnInvalid), Some(false));
        assert_eq!(side.flag(Item::PreAuthorize), None);
        assert_eq!(side.energy, Some(5));
    }
}
