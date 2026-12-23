//! Network connection profiles, supplied as such or as variables of `NetworkConfiguration`.

use crate::finding::Place;
use crate::input::ConnectionProfile;
use crate::item::Item;
use crate::side::{keep_weaker, Entry, Level, Priority, MAX_PROFILES};
use crate::value::{has_login, scheme, tunnel, Scheme, Tunnel};

/// What is known about one slot. Of several values, the weakest counts.
#[derive(Clone, Copy)]
pub(crate) struct Slot {
    /// `None` if the station did not say which one it is.
    pub(crate) number: Option<i32>,
    pub(crate) place: Place,
    pub(crate) level: Option<(Level, Place)>,
    pub(crate) scheme: Option<(Scheme, Place)>,
    /// The address with a login in it.
    pub(crate) login: Option<Place>,
    pub(crate) tunnel: Option<(Tunnel, Place)>,
    /// `None` if nothing was said about a VPN.
    pub(crate) vpn_on: Option<bool>,
    /// The station may use it.
    pub(crate) is_used: bool,
    from_variables: bool,
}

impl Slot {
    const fn new(number: Option<i32>, place: Place, from_variables: bool) -> Self {
        Self {
            number,
            place,
            level: None,
            scheme: None,
            login: None,
            tunnel: None,
            vpn_on: None,
            is_used: true,
            from_variables,
        }
    }

    fn set_address(&mut self, address: Option<&str>, place: Place) {
        let address = address.unwrap_or_default();
        keep_weaker(&mut self.scheme, scheme(address), place);
        if has_login(address) {
            self.login.get_or_insert(place);
        }
    }

    /// Whether an encrypted VPN is on.
    pub(crate) fn has_encrypted_vpn(&self) -> bool {
        self.vpn_on == Some(true) && matches!(self.tunnel, Some((Tunnel::Encrypted, _)))
    }

    /// The profile, or `Unclear` if there is none.
    pub(crate) fn known_level(&self) -> Level {
        self.level.map_or(Level::Unclear, |(level, _)| level)
    }
}

/// All slots, those of the caller first.
pub(crate) struct Slots {
    items: [Option<Slot>; MAX_PROFILES],
    len: usize,
    /// The first one that did not fit.
    pub(crate) overflow: Option<Place>,
}

impl Slots {
    pub(crate) fn new<'a>(
        profiles: &[ConnectionProfile<'_>],
        entries: impl Iterator<Item = Entry<'a>>,
        priority: &Priority,
    ) -> Self {
        let mut slots = Self {
            items: [None; MAX_PROFILES],
            len: 0,
            overflow: None,
        };
        for (index, profile) in profiles.iter().enumerate().take(MAX_PROFILES + 1) {
            let place = Place::Profile(index);
            let mut slot = Slot::new(Some(profile.slot), place, false);
            slot.level = Some((Level::new(profile.security_profile), place));
            slot.set_address(Some(profile.address), place);
            slot.vpn_on = Some(profile.vpn.is_some());
            slot.tunnel = profile.vpn.map(|kind| (tunnel(kind), place));
            slots.push(slot);
        }
        for entry in entries {
            slots.add(&entry);
        }
        for slot in slots.items.iter_mut().flatten() {
            slot.is_used = priority.uses(slot.number);
        }
        slots
    }

    fn add(&mut self, entry: &Entry<'_>) {
        // Passwords and names do not say anything about the connection.
        if !matches!(
            entry.item,
            Item::SlotAddress | Item::SlotSecurityProfile | Item::VpnEnabled | Item::VpnType
        ) {
            return;
        }
        let found = self
            .items
            .iter()
            .flatten()
            .position(|slot| slot.from_variables && slot.number == entry.slot);
        let index = match found {
            Some(index) => Some(index),
            None => self.push(Slot::new(entry.slot, entry.place, true)),
        };
        let Some(index) = index else {
            return;
        };
        let Some(Some(slot)) = self.items.get_mut(index) else {
            return;
        };
        let (value, place) = (entry.value(), entry.place);
        match entry.item {
            Item::SlotAddress => slot.set_address(value, place),
            Item::SlotSecurityProfile => {
                keep_weaker(&mut slot.level, Level::read(value), place);
            }
            Item::VpnEnabled => {
                let is_on = entry.boolean().unwrap_or(false);
                slot.vpn_on = Some(is_on && slot.vpn_on != Some(false));
            }
            Item::VpnType => {
                keep_weaker(&mut slot.tunnel, tunnel(value.unwrap_or_default()), place);
            }
            _ => {}
        }
    }

    /// Index of the new slot, `None` if there is no room.
    fn push(&mut self, slot: Slot) -> Option<usize> {
        let index = self.len;
        if let Some(free) = self.items.get_mut(index) {
            *free = Some(slot);
            self.len += 1;
            Some(index)
        } else {
            self.overflow.get_or_insert(slot.place);
            None
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Slot> {
        self.items.iter().flatten()
    }

    pub(crate) fn used(&self) -> impl Iterator<Item = &Slot> {
        self.iter().filter(|slot| slot.is_used)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn has_number(&self, number: i32) -> bool {
        self.iter().any(|slot| slot.number == Some(number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Variable;
    use std::vec::Vec;

    fn collect(profiles: &[ConnectionProfile<'_>], variables: &[Variable<'_>]) -> Slots {
        let entries = variables
            .iter()
            .enumerate()
            .filter_map(|(index, variable)| Entry::from_variable(index, variable));
        Slots::new(profiles, entries, &Priority::new())
    }

    fn variable<'a>(slot: &'a str, name: &'a str, value: &'a str) -> Variable<'a> {
        Variable::new("NetworkConfiguration", name, Some(value)).with_component_instance(slot)
    }

    #[test]
    fn variables_of_one_slot_belong_together() {
        let slots = collect(
            &[ConnectionProfile::new(1, "wss://csms.example.test", 2)],
            &[
                variable("1", "SecurityProfile", "1"),
                variable("2", "SecurityProfile", "3"),
                variable("1", "OcppCsmsUrl", "ws://a:b@csms.example.test"),
                variable("1", "VpnEnabled", "true"),
                variable("1", "VpnType", "IPSec"),
                variable("1", "ApnPassword", "x"),
            ],
        );
        let found: Vec<_> = slots
            .iter()
            .map(|slot| (slot.number, slot.known_level(), slot.has_encrypted_vpn()))
            .collect();
        assert_eq!(
            found,
            [
                (Some(1), Level::Tls, false),
                (Some(1), Level::Basic, true),
                (Some(2), Level::Certificates, false),
            ]
        );
        let logins: Vec<_> = slots.iter().map(|slot| slot.login).collect();
        assert_eq!(logins, [None, Some(Place::Variable(2)), None]);
        assert!(slots.has_number(2) && !slots.has_number(3));
    }

    #[test]
    fn no_more_than_sixteen() {
        let many = [ConnectionProfile::new(0, "", 2); MAX_PROFILES + 2];
        let slots = collect(&many, &[variable("1", "SecurityProfile", "2")]);
        assert_eq!(slots.iter().count(), MAX_PROFILES);
        assert_eq!(slots.overflow, Some(Place::Profile(MAX_PROFILES)));
        let slots = collect(&many[..MAX_PROFILES], &[variable("1", "SecurityProfile", "2")]);
        assert_eq!(slots.overflow, Some(Place::Variable(0)));
    }
}
