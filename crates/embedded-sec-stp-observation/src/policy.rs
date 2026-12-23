//! What the caller expects on the segment.

use crate::bpdu::ProtocolVariant;
use crate::error::Error;
use crate::frame::TreeId;
use crate::id::BridgeId;
use crate::mac::MacAddr;

/// A bridge of the owner's baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpectedBridge {
    mac: MacAddr,
    priority: Option<u16>,
    tree: Option<TreeId>,
}

impl ExpectedBridge {
    /// Expects the bridge address with any priority in every tree.
    #[must_use]
    pub const fn new(mac: MacAddr) -> Self {
        Self {
            mac,
            priority: None,
            tree: None,
        }
    }

    /// Expects a configured priority as well: 0, 4096, ... 61440, as in the
    /// switch configuration. The system ID extension is not compared.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPriority`] if `priority` is not a multiple of 4096.
    pub const fn with_priority(self, priority: u16) -> Result<Self, Error> {
        if priority & 0x0FFF != 0 {
            return Err(Error::InvalidPriority(priority));
        }
        Ok(Self {
            priority: Some(priority),
            ..self
        })
    }

    /// Limits the entry to one tree.
    #[must_use]
    pub const fn in_tree(self, tree: TreeId) -> Self {
        Self {
            tree: Some(tree),
            ..self
        }
    }

    /// `true` if `bridge` in `tree` is this bridge.
    #[must_use]
    pub fn matches(&self, tree: TreeId, bridge: BridgeId) -> bool {
        self.mac == bridge.mac
            && self.priority.map_or(true, |p| p == bridge.priority())
            && self.tree.map_or(true, |t| t == tree)
    }
}

/// Kind of segment that the monitor listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentKind {
    /// Several bridges are normal here (trunk, uplink, mirror port).
    Bridged,
    /// Edge or access port: only end devices belong behind it.
    Edge {
        /// Bridge address of the switch that owns the port. Switches send
        /// BPDUs out of their edge ports too, so these are normal. With `None`
        /// every BPDU is reported, which fits a port that filters its own.
        switch: Option<MacAddr>,
    },
}

/// Caller policy, passed to every observation. A `None` list disables its
/// check; `Some(&[])` means that nothing is expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StpPolicy<'a> {
    /// Kind of segment.
    pub segment: SegmentKind,
    /// Bridges that may be the root. List the backup root too.
    pub expected_roots: Option<&'a [ExpectedBridge]>,
    /// Bridges whose BPDUs may appear on this segment.
    pub expected_bridges: Option<&'a [ExpectedBridge]>,
    /// Oldest acceptable protocol variant.
    pub expected_variant: Option<ProtocolVariant>,
}

impl StpPolicy<'_> {
    /// No baseline: changes are reported, but nothing is compared.
    pub const DEFAULT: Self = Self {
        segment: SegmentKind::Bridged,
        expected_roots: None,
        expected_bridges: None,
        expected_variant: None,
    };
}

impl Default for StpPolicy<'_> {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// `true` if `list` contains `bridge`.
pub(crate) fn is_listed(list: &[ExpectedBridge], tree: TreeId, bridge: BridgeId) -> bool {
    list.iter().any(|e| e.matches(tree, bridge))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);

    #[test]
    fn matching() {
        let id = BridgeId::new(0x8001, MAC); // priority 32768, extension 1
        let any = ExpectedBridge::new(MAC);
        assert!(any.matches(TreeId::Common, id));
        assert!(!any.matches(TreeId::Common, BridgeId::new(0x8001, MacAddr([2; 6]))));
        let exact = any.with_priority(32768).unwrap();
        assert!(exact.matches(TreeId::Vlan(1), id));
        assert!(!exact.matches(TreeId::Vlan(1), BridgeId::new(0, MAC)));
        let vlan = any.in_tree(TreeId::Vlan(1));
        assert!(vlan.matches(TreeId::Vlan(1), id));
        assert!(!vlan.matches(TreeId::Common, id));
        assert!(!is_listed(&[], TreeId::Common, id));
        assert!(is_listed(&[vlan, any], TreeId::Common, id));
    }

    #[test]
    fn priority_must_be_a_multiple_of_4096() {
        let any = ExpectedBridge::new(MAC);
        assert!(any.with_priority(0).is_ok());
        assert!(any.with_priority(61440).is_ok());
        assert_eq!(any.with_priority(32769), Err(Error::InvalidPriority(32769)));
    }
}
