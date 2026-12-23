//! Opt-in access to the panic text.
//!
//! The text comes from `abort()`, a failed assertion or the task watchdog. It helps to find the
//! cause of a crash, but an application can put anything into it. [`crate::inspect()`] therefore
//! reports only that it exists and how long it is.

use core::fmt::{self, Write};

use crate::context::Context;
use crate::image::Image;
use crate::note::{notes, NoteKind, MAX_NOTES};

/// Most characters [`PanicReason`] prints.
pub const MAX_PANIC_REASON_DISPLAY: usize = 128;

/// Panic text of a dump. May contain sensitive data.
///
/// `Display` prints at most [`MAX_PANIC_REASON_DISPLAY`] characters, replaces everything except
/// printable ASCII with `.`, and appends `...` if the text is longer. `Debug` prints only the
/// length. There is no access to the raw bytes.
#[derive(Clone, Copy)]
pub struct PanicReason<'a> {
    text: &'a [u8],
}

impl PanicReason<'_> {
    /// Length of the stored text in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.text.len()
    }

    /// `true` for an empty text.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

impl fmt::Display for PanicReason<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &byte in self.text.iter().take(MAX_PANIC_REASON_DISPLAY) {
            f.write_char(if matches!(byte, 0x20..=0x7E) {
                char::from(byte)
            } else {
                '.'
            })?;
        }
        if self.text.len() > MAX_PANIC_REASON_DISPLAY {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PanicReason<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanicReason")
            .field("len", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// The panic text, if the dump has one.
///
/// If there are several, this is the last one, as in ESP-IDF's
/// `esp_core_dump_get_panic_reason`. Decide first where the text will go: a log or a ticket may
/// have more readers than the device.
#[must_use]
pub fn panic_reason<'a>(image: &'a [u8], context: &Context) -> Option<PanicReason<'a>> {
    let core = Image::open(image, context).ok()?.core_file()?;
    notes(core)
        .take(MAX_NOTES)
        .filter_map(Result::ok)
        .filter(|note| note.kind == Some(NoteKind::PanicDetails))
        .last()
        .map(|note| PanicReason { text: note.desc })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    #[test]
    fn display_is_sanitised() {
        let reason = PanicReason {
            text: b"a\x1B[31m\n\xFFz",
        };
        assert_eq!(reason.to_string(), "a.[31m..z");
    }

    #[test]
    fn display_is_bounded() {
        let text = [b'x'; MAX_PANIC_REASON_DISPLAY + 1];
        let all = PanicReason { text: &text[1..] };
        assert_eq!(all.to_string().len(), MAX_PANIC_REASON_DISPLAY);
        let longer = PanicReason { text: &text };
        assert_eq!(longer.to_string().len(), MAX_PANIC_REASON_DISPLAY + 3);
        assert!(longer.to_string().ends_with("x..."));
    }

    #[test]
    fn debug_shows_only_the_length() {
        let reason = PanicReason { text: b"hunter2" };
        assert_eq!(format!("{reason:?}"), "PanicReason { len: 7, .. }");
        assert!(!reason.is_empty());
    }
}
