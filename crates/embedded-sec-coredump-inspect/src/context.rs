//! Facts about the device that the image itself cannot show.

/// How well the core dump partition is protected against someone who reads the flash chip.
///
/// The image does not say this. Take it from the device: the flash encryption eFuses and the
/// `encrypted` flag of the partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum FlashProtection {
    /// Not stated.
    #[default]
    Unknown,
    /// Flash encryption is off.
    EncryptionDisabled,
    /// Flash encryption is on, but the partition lacks the `encrypted` flag. ESP-IDF then
    /// writes the core dump in plain text.
    PartitionNotEncrypted,
    /// Flash encryption is on and the partition has the `encrypted` flag.
    PartitionEncrypted,
}

impl FlashProtection {
    /// `true` if the caller stated that the dump is stored in plain text.
    #[must_use]
    pub const fn is_plain_text(self) -> bool {
        matches!(self, Self::EncryptionDisabled | Self::PartitionNotEncrypted)
    }
}

/// What the device is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DeviceStage {
    /// Not stated.
    #[default]
    Unknown,
    /// Development or debugging. A core dump is expected there.
    Development,
    /// Production.
    Production,
}

/// Facts supplied by the caller. Everything is optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Context {
    partition_size: Option<u32>,
    flash_protection: FlashProtection,
    device_stage: DeviceStage,
}

impl Context {
    /// Nothing known.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            partition_size: None,
            flash_protection: FlashProtection::Unknown,
            device_stage: DeviceStage::Unknown,
        }
    }

    /// Size of the core dump partition from the partition table.
    ///
    /// Without it the input is taken to be the whole partition. Do not set it for a dump
    /// received over UART or for a bare ELF file.
    ///
    /// A size that is too small can hide data: if the input ends there too, nothing shows that
    /// the partition goes on.
    #[must_use]
    pub const fn with_partition_size(mut self, bytes: u32) -> Self {
        self.partition_size = Some(bytes);
        self
    }

    /// Protection of the partition.
    #[must_use]
    pub const fn with_flash_protection(mut self, protection: FlashProtection) -> Self {
        self.flash_protection = protection;
        self
    }

    /// Purpose of the device.
    #[must_use]
    pub const fn with_device_stage(mut self, stage: DeviceStage) -> Self {
        self.device_stage = stage;
        self
    }

    /// Partition size, if stated.
    #[must_use]
    pub const fn partition_size(&self) -> Option<u32> {
        self.partition_size
    }

    /// Protection of the partition.
    #[must_use]
    pub const fn flash_protection(&self) -> FlashProtection {
        self.flash_protection
    }

    /// Purpose of the device.
    #[must_use]
    pub const fn device_stage(&self) -> DeviceStage {
        self.device_stage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_equals_default() {
        assert_eq!(Context::new(), Context::default());
    }

    #[test]
    fn builder_sets_each_field() {
        let context = Context::new()
            .with_partition_size(0x1_0000)
            .with_flash_protection(FlashProtection::PartitionNotEncrypted)
            .with_device_stage(DeviceStage::Production);
        assert_eq!(context.partition_size(), Some(0x1_0000));
        assert!(context.flash_protection().is_plain_text());
        assert_eq!(context.device_stage(), DeviceStage::Production);
        assert!(!FlashProtection::Unknown.is_plain_text());
        assert!(!FlashProtection::PartitionEncrypted.is_plain_text());
    }
}
