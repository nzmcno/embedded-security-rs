//! What the caller knows and the tree cannot show.

/// What the blob is used for. The same finding can be a hole in one tree and normal in the other, and the
/// blob does not say which one it is. There is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// The control device tree of U-Boot or of its SPL: keys, `/config`.
    ControlTree,
    /// The device tree that Linux gets: kernel arguments, consoles, devices, reserved memory.
    LinuxTree,
    /// One blob for both, for example if U-Boot hands its own tree to Linux.
    Both,
}

impl Purpose {
    pub(crate) const fn is_control(self) -> bool {
        matches!(self, Self::ControlTree | Self::Both)
    }

    pub(crate) const fn is_linux(self) -> bool {
        matches!(self, Self::LinuxTree | Self::Both)
    }
}

/// What the device is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DeviceStage {
    /// Not stated.
    #[default]
    Unknown,
    /// Development. Consoles and debug hardware are expected.
    Development,
    /// Production.
    Production,
}

/// Facts supplied by the caller, and the limit for the work. "Not stated" never counts as safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Context {
    stage: DeviceStage,
    keyed_autoboot: Option<bool>,
    max_work: u64,
}

impl Context {
    /// Default work budget. One unit is about one token of the tree.
    pub const DEFAULT_WORK: u64 = 4_000_000;

    /// Nothing known, default work budget.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stage: DeviceStage::Unknown,
            keyed_autoboot: None,
            max_work: Self::DEFAULT_WORK,
        }
    }

    /// Purpose of the device.
    #[must_use]
    pub const fn with_stage(mut self, stage: DeviceStage) -> Self {
        self.stage = stage;
        self
    }

    /// Whether a specific string is needed to stop the boot (`CONFIG_AUTOBOOT_KEYED`). If it is not set,
    /// any key stops the boot.
    #[must_use]
    pub const fn with_keyed_autoboot(mut self, keyed: bool) -> Self {
        self.keyed_autoboot = Some(keyed);
        self
    }

    /// Another work budget. If it runs out, there is a finding.
    #[must_use]
    pub const fn with_max_work(mut self, units: u64) -> Self {
        self.max_work = units;
        self
    }

    /// Purpose of the device.
    #[must_use]
    pub const fn stage(&self) -> DeviceStage {
        self.stage
    }

    /// Keyed autoboot, if stated.
    #[must_use]
    pub const fn keyed_autoboot(&self) -> Option<bool> {
        self.keyed_autoboot
    }

    /// The work budget.
    #[must_use]
    pub const fn max_work(&self) -> u64 {
        self.max_work
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_sets_each_field() {
        assert_eq!(Context::new(), Context::default());
        let context = Context::new()
            .with_stage(DeviceStage::Production)
            .with_keyed_autoboot(true)
            .with_max_work(7);
        assert_eq!(context.stage(), DeviceStage::Production);
        assert_eq!(context.keyed_autoboot(), Some(true));
        assert_eq!(context.max_work(), 7);
    }

    #[test]
    fn both_means_both() {
        assert!(Purpose::Both.is_control() && Purpose::Both.is_linux());
        assert!(!Purpose::LinuxTree.is_control());
        assert!(!Purpose::ControlTree.is_linux());
    }
}
