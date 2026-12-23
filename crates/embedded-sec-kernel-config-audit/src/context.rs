//! What the caller knows, and what the audit found out about the file.

use core::fmt;

/// Version of a kernel, without the patch level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelVersion {
    /// First number.
    pub major: u16,
    /// Second number.
    pub minor: u16,
}

impl KernelVersion {
    /// Creates a version such as 6.1.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Reads `6.1`, `6.1.0` or `5.10.110-vendor`.
    pub(crate) fn from_text(text: &[u8]) -> Option<Self> {
        let mut parts = text.splitn(3, |&byte| byte == b'.');
        let major = whole_number(parts.next()?)?;
        let second = parts.next()?;
        let end = second
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .unwrap_or(second.len());
        let minor = whole_number(second.get(..end)?)?;
        Some(Self { major, minor })
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

fn whole_number(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u16, |number, digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        number.checked_mul(10)?.checked_add(u16::from(digit - b'0'))
    })
}

/// Architecture of a kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Architecture {
    /// 32-bit and 64-bit x86.
    X86,
    /// 32-bit ARM.
    Arm,
    /// 64-bit ARM.
    Arm64,
    /// RISC-V.
    Riscv,
    /// MIPS.
    Mips,
    /// Any other one. Options that depend on the architecture are not judged.
    Other,
}

impl Architecture {
    /// Reads the name that the kernel build uses.
    pub(crate) fn from_name(name: &[u8]) -> Self {
        match name {
            b"x86" | b"x86_64" | b"i386" => Self::X86,
            b"arm" => Self::Arm,
            b"arm64" => Self::Arm64,
            b"riscv" => Self::Riscv,
            b"mips" => Self::Mips,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X86 => "x86",
            Self::Arm => "arm",
            Self::Arm64 => "arm64",
            Self::Riscv => "riscv",
            Self::Mips => "mips",
            Self::Other => "other",
        })
    }
}

/// Whether the text holds every option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A `.config` as the kernel build writes it.
    Complete,
    /// A part of it, such as a defconfig. Options that are missing can have any
    /// value.
    Fragment,
}

/// What the device is meant for.
///
/// Only findings about debug interfaces and consoles depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DeviceStage {
    /// Not stated.
    #[default]
    Unknown,
    /// Development. Debug interfaces are expected and reported as
    /// [`Severity::Info`](crate::Severity::Info).
    Development,
    /// Production.
    Production,
}

/// Facts that the caller supplies. All are optional.
///
/// If version or architecture contradict the text, the audit treats them as unknown
/// and says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Context {
    pub(crate) stage: DeviceStage,
    pub(crate) version: Option<KernelVersion>,
    pub(crate) architecture: Option<Architecture>,
    pub(crate) file_kind: Option<FileKind>,
}

impl Context {
    /// Nothing stated.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stage: DeviceStage::Unknown,
            version: None,
            architecture: None,
            file_kind: None,
        }
    }

    /// States what the device is meant for.
    #[must_use]
    pub const fn with_stage(mut self, stage: DeviceStage) -> Self {
        self.stage = stage;
        self
    }

    /// States the version, for a text without a heading.
    #[must_use]
    pub const fn with_version(mut self, version: KernelVersion) -> Self {
        self.version = Some(version);
        self
    }

    /// States the architecture, for a text without a heading.
    #[must_use]
    pub const fn with_architecture(mut self, architecture: Architecture) -> Self {
        self.architecture = Some(architecture);
        self
    }

    /// States whether the text is complete. Without this, the audit decides by the
    /// heading and the end of the text.
    #[must_use]
    pub const fn with_file_kind(mut self, file_kind: FileKind) -> Self {
        self.file_kind = Some(file_kind);
        self
    }
}

/// What the audit assumed about the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Facts {
    /// Version, or `None` if it is not known or contradictory.
    pub version: Option<KernelVersion>,
    /// Architecture, or `None` if it is not known or contradictory.
    pub architecture: Option<Architecture>,
    /// Kind of the text. `None` means that no option was judged.
    pub file_kind: Option<FileKind>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn versions_from_text() {
        for (text, major, minor) in [
            (&b"6.1"[..], 6, 1),
            (b"6.1.0", 6, 1),
            (b"5.10.110-vendor", 5, 10),
            (b"6.13-rc1", 6, 13),
            (b"2.6.32", 2, 6),
        ] {
            assert_eq!(
                KernelVersion::from_text(text),
                Some(KernelVersion::new(major, minor))
            );
        }
        for text in [&b""[..], b"6", b"6.", b".1", b"v6.1", b"6.x", b"65536.1", b"6 .1"] {
            assert_eq!(KernelVersion::from_text(text), None);
        }
    }

    #[test]
    fn versions_are_ordered_by_number() {
        assert!(KernelVersion::new(5, 9) < KernelVersion::new(5, 10));
        assert!(KernelVersion::new(4, 20) < KernelVersion::new(5, 0));
        assert_eq!(format!("{}", KernelVersion::new(5, 10)), "5.10");
    }

    #[test]
    fn names_of_architectures() {
        assert_eq!(Architecture::from_name(b"x86_64"), Architecture::X86);
        assert_eq!(Architecture::from_name(b"arm64"), Architecture::Arm64);
        assert_eq!(Architecture::from_name(b"powerpc"), Architecture::Other);
        assert_eq!(Architecture::from_name(b""), Architecture::Other);
    }
}
