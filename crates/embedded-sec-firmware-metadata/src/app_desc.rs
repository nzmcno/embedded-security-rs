//! The 256-byte application descriptor (`esp_app_desc_t`).
//!
//! ESP-IDF places it at the start of the first segment's data (image offset 32). Layout
//! (little-endian), paraphrased from the Apache-2.0 header `esp_app_desc.h`:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | magic word `0xABCD5432` |
//! | 4 | 4 | `secure_version` (anti-rollback counter) |
//! | 8 | 8 | reserved |
//! | 16 | 32 | `version` (NUL-terminated text) |
//! | 48 | 32 | `project_name` |
//! | 80 | 16 | `time` |
//! | 96 | 16 | `date` |
//! | 112 | 32 | `idf_ver` |
//! | 144 | 32 | `app_elf_sha256` |
//! | 176 | 2 | minimum eFuse block revision, `major * 100 + minor` |
//! | 178 | 2 | maximum eFuse block revision |
//! | 180 | 1 | MMU page size, log2 |
//! | 181 | 1 | SPI flash mode |
//! | 182 | 74 | reserved |
//!
//! Images built with older ESP-IDF releases leave the fields from offset 176 zero.

use core::fmt;

/// Magic word at the start of the descriptor (`ESP_APP_DESC_MAGIC_WORD`).
pub const APP_DESC_MAGIC: u32 = 0xABCD_5432;
/// Size of the descriptor in bytes.
pub const APP_DESC_LEN: usize = 256;

/// Why a descriptor could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AppDescError {
    /// No segment, or the first segment does not start with the magic word.
    NotPresent,
    /// The magic word is present but the first segment holds fewer than 256 bytes.
    Truncated,
}

impl fmt::Display for AppDescError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPresent => f.write_str("application descriptor not present"),
            Self::Truncated => f.write_str("application descriptor truncated"),
        }
    }
}

impl core::error::Error for AppDescError {}

/// Why a fixed-size text field is not usable as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TextError {
    /// No NUL byte inside the field.
    NotTerminated,
    /// A byte before the NUL is outside printable ASCII (`0x20..=0x7E`).
    NonPrintable,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTerminated => f.write_str("text field not nul-terminated"),
            Self::NonPrintable => f.write_str("text field contains non-printable bytes"),
        }
    }
}

impl core::error::Error for TextError {}

/// Identifies one of the descriptor's text fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TextFieldId {
    /// `version`.
    Version,
    /// `project_name`.
    ProjectName,
    /// `time`.
    Time,
    /// `date`.
    Date,
    /// `idf_ver`.
    IdfVer,
}

impl fmt::Display for TextFieldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Version => "version",
            Self::ProjectName => "project_name",
            Self::Time => "time",
            Self::Date => "date",
            Self::IdfVer => "idf_ver",
        })
    }
}

/// A fixed-size, NUL-terminated ASCII field borrowed from the image.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextField<'a> {
    raw: &'a [u8],
}

impl<'a> TextField<'a> {
    /// Wraps the raw bytes of a field.
    #[must_use]
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

    /// The whole field including the terminator and padding.
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The text before the first NUL, if it is printable ASCII.
    ///
    /// # Errors
    ///
    /// [`TextError::NotTerminated`] or [`TextError::NonPrintable`].
    pub fn value(&self) -> Result<&'a str, TextError> {
        let Some(nul) = self.raw.iter().position(|&b| b == 0) else {
            return Err(TextError::NotTerminated);
        };
        let text = self.raw.get(..nul).ok_or(TextError::NotTerminated)?;
        if !text.iter().all(|b| (0x20..=0x7E).contains(b)) {
            return Err(TextError::NonPrintable);
        }
        core::str::from_utf8(text).map_err(|_| TextError::NonPrintable)
    }
}

impl fmt::Debug for TextField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.value() {
            Ok(s) => fmt::Debug::fmt(s, f),
            Err(e) => write!(f, "<{e}>"),
        }
    }
}

/// Decoded application descriptor; text fields borrow from the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AppDescriptor<'a> {
    /// Anti-rollback security version.
    pub secure_version: u32,
    /// Application version text.
    pub version: TextField<'a>,
    /// Project name text.
    pub project_name: TextField<'a>,
    /// Build time text.
    pub time: TextField<'a>,
    /// Build date text.
    pub date: TextField<'a>,
    /// ESP-IDF version text.
    pub idf_ver: TextField<'a>,
    /// SHA-256 of the ELF file the image was built from (as recorded, not verified).
    pub app_elf_sha256: [u8; 32],
    /// Minimum eFuse block revision, `major * 100 + minor` (0 on older images).
    pub min_efuse_blk_rev_full: u16,
    /// Maximum eFuse block revision, `major * 100 + minor` (0 on older images).
    pub max_efuse_blk_rev_full: u16,
    /// MMU page size as log2 (0 on older images).
    pub mmu_page_size_log2: u8,
    /// SPI flash mode recorded for OTA compatibility checks (byte 181, raw).
    ///
    /// Current ESP-IDF `esp_app_desc.h` documents this byte as the build's
    /// `CONFIG_ESPTOOLPY_FLASHMODE_VAL`. The value is returned raw and is not decoded into
    /// [`crate::SpiMode`], because the header does not tie it to that enum.
    ///
    /// **Ambiguous on older images.** Images built with ESP-IDF releases before this field
    /// existed keep the byte reserved and write 0 there. A 0 can also be a valid mode value,
    /// so a 0 here cannot tell "not recorded" apart from "mode 0". Do not treat it as
    /// authoritative without other evidence, such as the `idf_ver` text or the image header's
    /// [`ImageHeader::spi_mode`](crate::ImageHeader::spi_mode). Non-zero values from older
    /// images are not expected, but the crate does not reject them.
    pub spi_flash_mode: u8,
}

impl<'a> AppDescriptor<'a> {
    /// Decodes a descriptor from the start of `data` (normally the first segment's data).
    ///
    /// # Errors
    ///
    /// [`AppDescError::NotPresent`] when the magic word is absent,
    /// [`AppDescError::Truncated`] when it is present but fewer than 256 bytes follow.
    pub fn parse(data: &'a [u8]) -> Result<Self, AppDescError> {
        let Some(magic) = data.first_chunk::<4>() else {
            return Err(AppDescError::NotPresent);
        };
        if u32::from_le_bytes(*magic) != APP_DESC_MAGIC {
            return Err(AppDescError::NotPresent);
        }
        let Some(d) = data.first_chunk::<APP_DESC_LEN>() else {
            return Err(AppDescError::Truncated);
        };
        // `d` is a fixed 256-byte array: the constant ranges below cannot go out of bounds.
        let mut app_elf_sha256 = [0u8; 32];
        app_elf_sha256.copy_from_slice(&d[144..176]);
        Ok(Self {
            secure_version: u32::from_le_bytes([d[4], d[5], d[6], d[7]]),
            version: TextField::new(&d[16..48]),
            project_name: TextField::new(&d[48..80]),
            time: TextField::new(&d[80..96]),
            date: TextField::new(&d[96..112]),
            idf_ver: TextField::new(&d[112..144]),
            app_elf_sha256,
            min_efuse_blk_rev_full: u16::from_le_bytes([d[176], d[177]]),
            max_efuse_blk_rev_full: u16::from_le_bytes([d[178], d[179]]),
            mmu_page_size_log2: d[180],
            spi_flash_mode: d[181],
        })
    }

    /// All text fields with their identifiers, in descriptor order.
    #[must_use]
    pub const fn text_fields(&self) -> [(TextFieldId, TextField<'a>); 5] {
        [
            (TextFieldId::Version, self.version),
            (TextFieldId::ProjectName, self.project_name),
            (TextFieldId::Time, self.time),
            (TextFieldId::Date, self.date),
            (TextFieldId::IdfVer, self.idf_ver),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_text(buf: &mut [u8], at: usize, text: &[u8]) {
        buf[at..at + text.len()].copy_from_slice(text);
    }

    fn desc() -> [u8; APP_DESC_LEN] {
        let mut d = [0u8; APP_DESC_LEN];
        d[0..4].copy_from_slice(&APP_DESC_MAGIC.to_le_bytes());
        d[4..8].copy_from_slice(&7u32.to_le_bytes());
        put_text(&mut d, 16, b"1.2.3");
        put_text(&mut d, 48, b"synthetic-app");
        put_text(&mut d, 80, b"12:00:00");
        put_text(&mut d, 96, b"Jan  1 2026");
        put_text(&mut d, 112, b"v5.3");
        d[144..176].copy_from_slice(&[0xAB; 32]);
        d[180] = 16;
        d
    }

    #[test]
    fn decodes_fields() {
        let bytes = desc();
        let a = AppDescriptor::parse(&bytes).unwrap();
        assert_eq!(a.secure_version, 7);
        assert_eq!(a.version.value(), Ok("1.2.3"));
        assert_eq!(a.project_name.value(), Ok("synthetic-app"));
        assert_eq!(a.time.value(), Ok("12:00:00"));
        assert_eq!(a.date.value(), Ok("Jan  1 2026"));
        assert_eq!(a.idf_ver.value(), Ok("v5.3"));
        assert_eq!(a.app_elf_sha256, [0xAB; 32]);
        assert_eq!(a.mmu_page_size_log2, 16);
        // Byte 181 left zero, as in an image from an older ESP-IDF release (ambiguous).
        assert_eq!(a.spi_flash_mode, 0);
    }

    #[test]
    fn spi_flash_mode_is_raw_byte_181() {
        let mut bytes = desc();
        bytes[181] = 2;
        assert_eq!(AppDescriptor::parse(&bytes).map(|a| a.spi_flash_mode), Ok(2));
        // Not decoded or range-checked: any byte value is passed through.
        bytes[181] = 0xFF;
        assert_eq!(AppDescriptor::parse(&bytes).map(|a| a.spi_flash_mode), Ok(0xFF));
        // Neighbouring bytes are unaffected.
        assert_eq!(AppDescriptor::parse(&bytes).map(|a| a.mmu_page_size_log2), Ok(16));
    }

    #[test]
    fn missing_and_truncated() {
        assert_eq!(AppDescriptor::parse(&[]), Err(AppDescError::NotPresent));
        assert_eq!(AppDescriptor::parse(&[0x32, 0x54, 0xCD]), Err(AppDescError::NotPresent));
        assert_eq!(AppDescriptor::parse(&[0u8; 256]), Err(AppDescError::NotPresent));
        let bytes = desc();
        assert_eq!(
            AppDescriptor::parse(&bytes[..APP_DESC_LEN - 1]),
            Err(AppDescError::Truncated)
        );
        assert_eq!(AppDescriptor::parse(&bytes[..4]), Err(AppDescError::Truncated));
    }

    #[test]
    fn text_validation() {
        assert_eq!(TextField::new(b"abc\0").value(), Ok("abc"));
        assert_eq!(TextField::new(b"\0\0").value(), Ok(""));
        assert_eq!(TextField::new(b"abcd").value(), Err(TextError::NotTerminated));
        assert_eq!(TextField::new(b"").value(), Err(TextError::NotTerminated));
        assert_eq!(TextField::new(b"a\x07\0").value(), Err(TextError::NonPrintable));
        assert_eq!(TextField::new(b"\xC3\xA9\0").value(), Err(TextError::NonPrintable));
        // Bytes after the terminator are ignored.
        assert_eq!(TextField::new(b"ok\0\xFF").value(), Ok("ok"));
    }
}
