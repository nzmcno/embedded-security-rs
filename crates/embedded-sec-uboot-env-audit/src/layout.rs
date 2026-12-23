//! What the caller knows about the stored block.

/// Byte order of the stored CRC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByteOrder {
    /// Least significant byte first. The usual case.
    Little,
    /// Most significant byte first, as a big-endian CPU stores it.
    Big,
}

/// How the flag byte of a redundant environment is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum FlagScheme {
    /// Not stated. The flags decide only if both schemes agree or the values fit one of them.
    #[default]
    Unknown,
    /// A counter: the higher value is newer, and 0 is newer than 255.
    Counter,
    /// 1 marks the active copy and 0 the obsolete one (NOR flash).
    ActiveObsolete,
}

/// Parameters of the stored environment. Everything is optional.
///
/// Take the values from the U-Boot configuration (`CONFIG_ENV_SIZE`, `CONFIG_ENV_REDUNDANT`) or
/// from `/etc/fw_env.config` of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Layout {
    size: Option<usize>,
    redundant: Option<bool>,
    byte_order: Option<ByteOrder>,
    flag_scheme: FlagScheme,
}

impl Layout {
    /// Nothing known.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            size: None,
            redundant: None,
            byte_order: None,
            flag_scheme: FlagScheme::Unknown,
        }
    }

    /// Size of one copy in bytes, header included (`CONFIG_ENV_SIZE`).
    #[must_use]
    pub const fn with_size(mut self, bytes: usize) -> Self {
        self.size = Some(bytes);
        self
    }

    /// Whether U-Boot was built for a redundant environment, which adds the flag byte.
    #[must_use]
    pub const fn with_redundant(mut self, redundant: bool) -> Self {
        self.redundant = Some(redundant);
        self
    }

    /// Byte order of the CPU.
    #[must_use]
    pub const fn with_byte_order(mut self, order: ByteOrder) -> Self {
        self.byte_order = Some(order);
        self
    }

    /// Meaning of the flag byte.
    #[must_use]
    pub const fn with_flag_scheme(mut self, scheme: FlagScheme) -> Self {
        self.flag_scheme = scheme;
        self
    }

    /// Stated size.
    #[must_use]
    pub const fn size(&self) -> Option<usize> {
        self.size
    }

    /// Stated redundancy.
    #[must_use]
    pub const fn redundant(&self) -> Option<bool> {
        self.redundant
    }

    /// Stated byte order.
    #[must_use]
    pub const fn byte_order(&self) -> Option<ByteOrder> {
        self.byte_order
    }

    /// Stated flag scheme.
    #[must_use]
    pub const fn flag_scheme(&self) -> FlagScheme {
        self.flag_scheme
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_sets_each_field() {
        assert_eq!(Layout::new(), Layout::default());
        let layout = Layout::new()
            .with_size(0x4000)
            .with_redundant(true)
            .with_byte_order(ByteOrder::Big)
            .with_flag_scheme(FlagScheme::Counter);
        assert_eq!(layout.size(), Some(0x4000));
        assert_eq!(layout.redundant(), Some(true));
        assert_eq!(layout.byte_order(), Some(ByteOrder::Big));
        assert_eq!(layout.flag_scheme(), FlagScheme::Counter);
    }
}
