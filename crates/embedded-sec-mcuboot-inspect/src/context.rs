//! Facts about the device and the input that the bytes cannot show.

/// What the input is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum InputKind {
    /// Not stated. The input is taken for a whole slot if its length equals the stated slot size,
    /// or, without a stated size, if it ends with a trailer magic.
    #[default]
    Unknown,
    /// An image file without trailer: output of `imgtool sign` without `--pad` or `--confirm`.
    Image,
    /// A whole slot: the last byte of the input is the last byte of the slot. Also the output of
    /// `imgtool sign` with `--pad` or `--confirm`.
    Slot,
}

/// Slot the input comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SlotRole {
    /// Not stated.
    #[default]
    Unknown,
    /// Primary slot: the image that runs.
    Primary,
    /// Secondary slot: the place for an update.
    Secondary,
}

/// How the bootloader was built to replace images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum UpdateMode {
    /// Not stated. Read like swap using scratch or move; differences to swap using offset stay
    /// unknown.
    #[default]
    Unknown,
    /// Swap using scratch.
    SwapScratch,
    /// Swap using move.
    SwapMove,
    /// Swap using offset. An update image starts at the second sector of the secondary slot, see
    /// [`Context::with_image_offset`].
    SwapOffset,
    /// Overwrite only.
    OverwriteOnly,
    /// Direct execution from either slot.
    DirectXip,
    /// Images are copied to RAM.
    RamLoad,
}

/// `BOOT_MAX_ALIGN` of the bootloader, called `--max-align` by `imgtool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MaxAlign {
    /// 8 bytes, the default of MCUboot.
    A8,
    /// 16 bytes.
    A16,
    /// 32 bytes, for example for ESP32 chips with flash encryption.
    A32,
}

impl MaxAlign {
    /// Number of bytes.
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::A8 => 8,
            Self::A16 => 16,
            Self::A32 => 32,
        }
    }
}

/// Facts supplied by the caller. Everything is optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Context {
    input: InputKind,
    slot_size: Option<u32>,
    slot_role: SlotRole,
    update_mode: UpdateMode,
    max_align: Option<MaxAlign>,
    status_size: Option<u32>,
    erased_value: u8,
    image_offset: u32,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    /// Nothing known. Erased flash reads as 0xFF and the image starts at offset 0.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            input: InputKind::Unknown,
            slot_size: None,
            slot_role: SlotRole::Unknown,
            update_mode: UpdateMode::Unknown,
            max_align: None,
            status_size: None,
            erased_value: 0xFF,
            image_offset: 0,
        }
    }

    /// What the input is.
    #[must_use]
    pub const fn with_input(mut self, input: InputKind) -> Self {
        self.input = input;
        self
    }

    /// Size of the slot in bytes. Input beyond it is ignored and reported.
    #[must_use]
    pub const fn with_slot_size(mut self, bytes: u32) -> Self {
        self.slot_size = Some(bytes);
        self
    }

    /// Slot the input comes from.
    #[must_use]
    pub const fn with_slot_role(mut self, role: SlotRole) -> Self {
        self.slot_role = role;
        self
    }

    /// Update mode of the bootloader.
    #[must_use]
    pub const fn with_update_mode(mut self, mode: UpdateMode) -> Self {
        self.update_mode = mode;
        self
    }

    /// `BOOT_MAX_ALIGN` of the bootloader. A valid trailer magic for another alignment is then
    /// reported, but its own alignment locates the fields. Without a valid magic, this value does.
    #[must_use]
    pub const fn with_max_align(mut self, align: MaxAlign) -> Self {
        self.max_align = Some(align);
        self
    }

    /// Size of the swap status area: maximum number of sectors x 3 x write size. With 128 sectors
    /// and a write size of 4 that is 1536 bytes.
    ///
    /// Without it, swap status bytes are reported as [`crate::Finding::TrailingData`].
    #[must_use]
    pub const fn with_status_size(mut self, bytes: u32) -> Self {
        self.status_size = Some(bytes);
        self
    }

    /// Value of an erased flash byte.
    #[must_use]
    pub const fn with_erased_value(mut self, value: u8) -> Self {
        self.erased_value = value;
        self
    }

    /// Offset of the image header in the input. Only needed for the secondary slot with swap using
    /// offset, where it is the size of the first sector.
    #[must_use]
    pub const fn with_image_offset(mut self, offset: u32) -> Self {
        self.image_offset = offset;
        self
    }

    /// What the input is.
    #[must_use]
    pub const fn input(&self) -> InputKind {
        self.input
    }

    /// Slot size, if stated.
    #[must_use]
    pub const fn slot_size(&self) -> Option<u32> {
        self.slot_size
    }

    /// Slot the input comes from.
    #[must_use]
    pub const fn slot_role(&self) -> SlotRole {
        self.slot_role
    }

    /// Update mode of the bootloader.
    #[must_use]
    pub const fn update_mode(&self) -> UpdateMode {
        self.update_mode
    }

    /// `BOOT_MAX_ALIGN`, if stated.
    #[must_use]
    pub const fn max_align(&self) -> Option<MaxAlign> {
        self.max_align
    }

    /// Size of the swap status area, if stated.
    #[must_use]
    pub const fn status_size(&self) -> Option<u32> {
        self.status_size
    }

    /// Value of an erased flash byte.
    #[must_use]
    pub const fn erased_value(&self) -> u8 {
        self.erased_value
    }

    /// Offset of the image header.
    #[must_use]
    pub const fn image_offset(&self) -> u32 {
        self.image_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_states_nothing() {
        let context = Context::default();
        assert_eq!(context, Context::new());
        assert_eq!(context.slot_size(), None);
        assert_eq!(context.max_align(), None);
        assert_eq!(context.status_size(), None);
        assert_eq!(context.erased_value(), 0xFF);
        assert_eq!(context.image_offset(), 0);
    }

    #[test]
    fn builder_sets_each_field() {
        let context = Context::new()
            .with_input(InputKind::Slot)
            .with_slot_size(0x1000)
            .with_slot_role(SlotRole::Secondary)
            .with_update_mode(UpdateMode::SwapOffset)
            .with_max_align(MaxAlign::A32)
            .with_status_size(1536)
            .with_erased_value(0)
            .with_image_offset(0x100);
        assert_eq!(context.input(), InputKind::Slot);
        assert_eq!(context.slot_size(), Some(0x1000));
        assert_eq!(context.slot_role(), SlotRole::Secondary);
        assert_eq!(context.update_mode(), UpdateMode::SwapOffset);
        assert_eq!(context.max_align().map(MaxAlign::bytes), Some(32));
        assert_eq!(context.status_size(), Some(1536));
        assert_eq!(context.erased_value(), 0);
        assert_eq!(context.image_offset(), 0x100);
    }
}
