//! Error types.

use core::fmt;

/// Errors returned by [`crate::Inventory::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InventoryError {
    /// The device is new, every slot is occupied and the eviction policy is
    /// [`crate::EvictionPolicy::RejectNew`].
    Full,
    /// The table was instantiated with `N == 0`.
    ZeroCapacity,
}

impl fmt::Display for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("inventory full"),
            Self::ZeroCapacity => f.write_str("inventory has zero capacity"),
        }
    }
}

impl core::error::Error for InventoryError {}
