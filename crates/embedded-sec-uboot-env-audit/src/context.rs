//! Facts about the device that the environment cannot show.

/// What the device is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DeviceStage {
    /// Not stated.
    #[default]
    Unknown,
    /// Development. Consoles and network settings are expected.
    Development,
    /// Production.
    Production,
}

/// What a program with root rights on the running Linux system can do with the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum LinuxAccess {
    /// Not stated.
    #[default]
    Unknown,
    /// It can write the block, for example with `fw_setenv` or through the MTD or block device.
    ReadWrite,
    /// It can read but not write. Only state this if the hardware or the kernel enforces it; a
    /// missing `fw_setenv` or file permissions do not.
    ReadOnly,
    /// It cannot reach the block.
    Blocked,
}

/// Facts supplied by the caller. Everything is optional, and "not stated" never counts as safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Context {
    stage: DeviceStage,
    linux_access: LinuxAccess,
    keyed_autoboot: Option<bool>,
    device_tree_bootdelay: Option<i32>,
    legacy_images: Option<bool>,
    signature_required: Option<bool>,
    writeable_list: Option<bool>,
    stored_environment_used: Option<bool>,
}

impl Context {
    /// Nothing known.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stage: DeviceStage::Unknown,
            linux_access: LinuxAccess::Unknown,
            keyed_autoboot: None,
            device_tree_bootdelay: None,
            legacy_images: None,
            signature_required: None,
            writeable_list: None,
            stored_environment_used: None,
        }
    }

    /// Purpose of the device.
    #[must_use]
    pub const fn with_stage(mut self, stage: DeviceStage) -> Self {
        self.stage = stage;
        self
    }

    /// Access from the running Linux system.
    #[must_use]
    pub const fn with_linux_access(mut self, access: LinuxAccess) -> Self {
        self.linux_access = access;
        self
    }

    /// Whether a specific string is needed to stop the boot (`CONFIG_AUTOBOOT_KEYED`). If it is
    /// not set, any key stops the boot.
    #[must_use]
    pub const fn with_keyed_autoboot(mut self, keyed: bool) -> Self {
        self.keyed_autoboot = Some(keyed);
        self
    }

    /// Value of `/config/bootdelay` in the control device tree, which overrides the variable.
    #[must_use]
    pub const fn with_device_tree_bootdelay(mut self, delay: i32) -> Self {
        self.device_tree_bootdelay = Some(delay);
        self
    }

    /// Whether U-Boot accepts legacy images (`CONFIG_LEGACY_IMAGE_FORMAT`), which cannot be
    /// signed.
    #[must_use]
    pub const fn with_legacy_images(mut self, accepted: bool) -> Self {
        self.legacy_images = Some(accepted);
        self
    }

    /// Whether U-Boot refuses every image without a valid signature: a key marked as required,
    /// and no boot command that takes other formats. State `true` only if you checked both.
    /// `verify=n` in the environment skips the check even then.
    #[must_use]
    pub const fn with_signature_required(mut self, required: bool) -> Self {
        self.signature_required = Some(required);
        self
    }

    /// Whether U-Boot loads only variables with the `w` flag (`CONFIG_ENV_WRITEABLE_LIST`).
    #[must_use]
    pub const fn with_writeable_list(mut self, enforced: bool) -> Self {
        self.writeable_list = Some(enforced);
        self
    }

    /// Whether U-Boot reads the stored block at all. `false` for a build that always uses its
    /// compiled-in environment (`CONFIG_ENV_IS_NOWHERE` alone).
    #[must_use]
    pub const fn with_stored_environment_used(mut self, used: bool) -> Self {
        self.stored_environment_used = Some(used);
        self
    }

    /// Purpose of the device.
    #[must_use]
    pub const fn stage(&self) -> DeviceStage {
        self.stage
    }

    /// Access from Linux.
    #[must_use]
    pub const fn linux_access(&self) -> LinuxAccess {
        self.linux_access
    }

    /// Keyed autoboot, if stated.
    #[must_use]
    pub const fn keyed_autoboot(&self) -> Option<bool> {
        self.keyed_autoboot
    }

    /// Boot delay from the device tree, if stated.
    #[must_use]
    pub const fn device_tree_bootdelay(&self) -> Option<i32> {
        self.device_tree_bootdelay
    }

    /// Legacy image support, if stated.
    #[must_use]
    pub const fn legacy_images(&self) -> Option<bool> {
        self.legacy_images
    }

    /// Required signatures, if stated.
    #[must_use]
    pub const fn signature_required(&self) -> Option<bool> {
        self.signature_required
    }

    /// Writeable list, if stated.
    #[must_use]
    pub const fn writeable_list(&self) -> Option<bool> {
        self.writeable_list
    }

    /// Use of the stored block, if stated.
    #[must_use]
    pub const fn stored_environment_used(&self) -> Option<bool> {
        self.stored_environment_used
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
            .with_linux_access(LinuxAccess::Blocked)
            .with_keyed_autoboot(true)
            .with_device_tree_bootdelay(-2)
            .with_legacy_images(false)
            .with_signature_required(true)
            .with_writeable_list(true)
            .with_stored_environment_used(true);
        assert_eq!(context.stage(), DeviceStage::Production);
        assert_eq!(context.linux_access(), LinuxAccess::Blocked);
        assert_eq!(context.keyed_autoboot(), Some(true));
        assert_eq!(context.device_tree_bootdelay(), Some(-2));
        assert_eq!(context.legacy_images(), Some(false));
        assert_eq!(context.signature_required(), Some(true));
        assert_eq!(context.writeable_list(), Some(true));
        assert_eq!(context.stored_environment_used(), Some(true));
    }
}
