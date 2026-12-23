//! Binary form: header, CRC and the choice between two copies.

use core::fmt;

use crate::crc::{crc32, Crc32};
use crate::error::Error;
use crate::layout::{ByteOrder, FlagScheme, Layout};
use crate::variables::Variables;

/// Smallest accepted size of one copy.
pub const MIN_ENVIRONMENT_SIZE: usize = 8;

/// Step of the search for the environment size when the size is not stated or does not fit.
pub const SIZE_SEARCH_STEP: usize = 256;

const CRC_LEN: usize = 4;

const fn header_len(redundant: bool) -> usize {
    if redundant {
        CRC_LEN + 1
    } else {
        CRC_LEN
    }
}

/// State of one copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CopyState {
    /// The CRC fits. This shows that the block is undamaged, not that it is authentic.
    Valid,
    /// The size was stated and the CRC does not fit.
    CrcMismatch,
    /// Only 0xFF or only 0x00.
    Blank,
    /// The size was not stated and no tried size fits. Damage and a wrong assumption look the
    /// same.
    NotVerified,
}

/// A set of parameters under which the CRC fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Fit {
    /// Size in bytes, header included.
    pub size: usize,
    /// Whether the header has a flag byte.
    pub redundant: bool,
    /// Byte order of the stored CRC.
    pub byte_order: ByteOrder,
}

/// One copy of the environment. `Debug` does not show its content.
#[derive(Clone, Copy)]
pub struct EnvCopy<'a> {
    state: CopyState,
    fit: Option<Fit>,
    flag: Option<u8>,
    unread: usize,
    entries: &'a [u8],
}

impl fmt::Debug for EnvCopy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvCopy")
            .field("state", &self.state)
            .field("fit", &self.fit)
            .field("flag", &self.flag)
            .field("unread", &self.unread)
            .finish_non_exhaustive()
    }
}

impl<'a> EnvCopy<'a> {
    /// State of the copy.
    #[must_use]
    pub const fn state(&self) -> CopyState {
        self.state
    }

    /// Parameters under which the CRC fits. For a valid copy those in use. For another copy a
    /// hint that the stated layout is wrong.
    #[must_use]
    pub const fn fit(&self) -> Option<Fit> {
        self.fit
    }

    /// Flag byte of a valid redundant copy.
    #[must_use]
    pub const fn flag(&self) -> Option<u8> {
        self.flag
    }

    /// Bytes supplied behind the environment, or 0 if they are all 0xFF or all 0x00.
    #[must_use]
    pub const fn unread_bytes(&self) -> usize {
        self.unread
    }

    /// The variables, if the copy is valid. The loader ignores the content of any other copy, and
    /// so does this crate.
    #[must_use]
    pub const fn variables(&self) -> Option<Variables<'a>> {
        match self.state {
            CopyState::Valid => Some(Variables::from_block(self.entries)),
            _ => None,
        }
    }

    const fn is_broken(&self) -> bool {
        matches!(self.state, CopyState::CrcMismatch | CopyState::Blank)
    }
}

/// Which copy the loader takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Selection {
    /// The first (or only) copy.
    First,
    /// The second copy.
    Second,
    /// Both copies are valid and the flags do not decide.
    Undecided,
    /// No copy is usable. The loader takes its compiled-in environment, which cannot be seen here.
    BuiltInDefault,
    /// Not known: a copy is missing or could not be verified.
    Unknown,
}

/// The supplied copies and the choice between them.
#[derive(Debug, Clone, Copy)]
pub struct Image<'a> {
    first: EnvCopy<'a>,
    second: Option<EnvCopy<'a>>,
    selection: Selection,
    layout: Layout,
}

impl<'a> Image<'a> {
    /// First copy.
    #[must_use]
    pub const fn first(&self) -> &EnvCopy<'a> {
        &self.first
    }

    /// Second copy, if supplied.
    #[must_use]
    pub const fn second(&self) -> Option<&EnvCopy<'a>> {
        self.second.as_ref()
    }

    /// Which copy the loader takes.
    #[must_use]
    pub const fn selection(&self) -> Selection {
        self.selection
    }

    /// The layout as stated by the caller.
    #[must_use]
    pub const fn layout(&self) -> &Layout {
        &self.layout
    }
}

/// Check one or two copies of a stored environment.
///
/// Each slice begins at the start of a copy. If `second` is given, the environment is taken to be
/// redundant. Whatever the layout does not state is tried out; [`EnvCopy::fit`] says what fits.
///
/// # Errors
///
/// [`Error::SizeTooSmall`] and [`Error::Truncated`] if the stated size does not fit the input,
/// [`Error::LayoutConflict`] for a second copy of an environment stated as not redundant.
pub fn inspect_image<'a>(
    first: &'a [u8],
    second: Option<&'a [u8]>,
    layout: &Layout,
) -> Result<Image<'a>, Error> {
    let redundant = match (second, layout.redundant()) {
        (Some(_), Some(false)) => return Err(Error::LayoutConflict),
        (Some(_), _) => Some(true),
        (None, stated) => stated,
    };
    let first = inspect_copy(first, layout, redundant)?;
    let second = match second {
        Some(data) => Some(inspect_copy(data, layout, redundant)?),
        None => None,
    };
    let selection = match &second {
        Some(second) => select(&first, second, layout.flag_scheme()),
        None => select_single(&first, redundant),
    };
    Ok(Image {
        first,
        second,
        selection,
        layout: *layout,
    })
}

fn inspect_copy<'a>(
    data: &'a [u8],
    layout: &Layout,
    redundant: Option<bool>,
) -> Result<EnvCopy<'a>, Error> {
    let needed = match layout.size() {
        Some(size) if size < MIN_ENVIRONMENT_SIZE => {
            return Err(Error::SizeTooSmall {
                size,
                minimum: MIN_ENVIRONMENT_SIZE,
            })
        }
        Some(size) => size,
        None => MIN_ENVIRONMENT_SIZE,
    };
    if data.len() < needed {
        return Err(Error::Truncated {
            needed,
            actual: data.len(),
        });
    }
    let order = layout.byte_order();
    let block = match layout.size() {
        Some(size) => data.get(..size).unwrap_or(data),
        None => data,
    };
    if is_blank(block) {
        return Ok(EnvCopy {
            state: CopyState::Blank,
            fit: None,
            flag: None,
            unread: unread(data, block.len()),
            entries: &[],
        });
    }
    let fit = match layout.size() {
        Some(size) => [false, true]
            .into_iter()
            .filter(|candidate| redundant.map_or(true, |stated| stated == *candidate))
            .find_map(|candidate| fit_at(data, size, candidate, order)),
        None => search(data, redundant, order),
    };
    let Some(fit) = fit else {
        let state = if layout.size().is_some() {
            CopyState::CrcMismatch
        } else {
            CopyState::NotVerified
        };
        let hint = layout
            .size()
            .and_then(|size| {
                [false, true]
                    .into_iter()
                    .find_map(|candidate| fit_at(data, size, candidate, None))
            })
            .or_else(|| search(data, None, None));
        return Ok(EnvCopy {
            state,
            fit: hint,
            flag: None,
            unread: unread(data, block.len()),
            entries: &[],
        });
    };
    Ok(EnvCopy {
        state: CopyState::Valid,
        fit: Some(fit),
        flag: if fit.redundant {
            data.get(CRC_LEN).copied()
        } else {
            None
        },
        unread: unread(data, fit.size),
        entries: data
            .get(header_len(fit.redundant)..fit.size)
            .unwrap_or(&[]),
    })
}

/// `true` if all bytes are 0xFF or all are 0x00.
pub(crate) fn is_blank(data: &[u8]) -> bool {
    data.iter().all(|&byte| byte == 0xFF) || data.iter().all(|&byte| byte == 0)
}

fn unread(data: &[u8], used: usize) -> usize {
    match data.get(used..) {
        Some(rest) if !is_blank(rest) => rest.len(),
        _ => 0,
    }
}

fn stored_order(data: &[u8], computed: u32, wanted: Option<ByteOrder>) -> Option<ByteOrder> {
    let stored = *data.first_chunk::<CRC_LEN>()?;
    if wanted != Some(ByteOrder::Big) && u32::from_le_bytes(stored) == computed {
        Some(ByteOrder::Little)
    } else if wanted != Some(ByteOrder::Little) && u32::from_be_bytes(stored) == computed {
        Some(ByteOrder::Big)
    } else {
        None
    }
}

fn fit_at(data: &[u8], size: usize, redundant: bool, order: Option<ByteOrder>) -> Option<Fit> {
    let covered = data.get(header_len(redundant)..size)?;
    let byte_order = stored_order(data, crc32(covered), order)?;
    Some(Fit {
        size,
        redundant,
        byte_order,
    })
}

/// Try every multiple of [`SIZE_SEARCH_STEP`] and the whole input. One pass per header form.
fn search(data: &[u8], redundant: Option<bool>, order: Option<ByteOrder>) -> Option<Fit> {
    [false, true]
        .into_iter()
        .filter(|candidate| redundant.map_or(true, |stated| stated == *candidate))
        .find_map(|candidate| search_size(data, candidate, order))
}

fn search_size(data: &[u8], redundant: bool, order: Option<ByteOrder>) -> Option<Fit> {
    let mut crc = Crc32::new();
    let mut from = header_len(redundant);
    let mut step_end = SIZE_SEARCH_STEP;
    loop {
        let size = step_end.min(data.len());
        crc.update(data.get(from..size)?);
        if let Some(byte_order) = stored_order(data, crc.value(), order) {
            return Some(Fit {
                size,
                redundant,
                byte_order,
            });
        }
        if size == data.len() {
            return None;
        }
        from = size;
        step_end = step_end.checked_add(SIZE_SEARCH_STEP)?;
    }
}

fn select_single(copy: &EnvCopy<'_>, redundant: Option<bool>) -> Selection {
    match copy.fit {
        Some(fit) if copy.state == CopyState::Valid => {
            if fit.redundant {
                Selection::Unknown
            } else {
                Selection::First
            }
        }
        _ if copy.is_broken() && redundant == Some(false) => Selection::BuiltInDefault,
        _ => Selection::Unknown,
    }
}

fn select(first: &EnvCopy<'_>, second: &EnvCopy<'_>, scheme: FlagScheme) -> Selection {
    match (first.state, second.state) {
        (CopyState::Valid, CopyState::Valid) => match (first.flag, second.flag) {
            (Some(a), Some(b)) => select_by_flag(a, b, scheme),
            _ => Selection::Undecided,
        },
        (CopyState::Valid, _) if second.is_broken() => Selection::First,
        (_, CopyState::Valid) if first.is_broken() => Selection::Second,
        _ if first.is_broken() && second.is_broken() => Selection::BuiltInDefault,
        _ => Selection::Unknown,
    }
}

const fn select_by_flag(first: u8, second: u8, scheme: FlagScheme) -> Selection {
    match (scheme, first, second) {
        (FlagScheme::ActiveObsolete, 1, 0) => Selection::First,
        (FlagScheme::ActiveObsolete, 0, 1) => Selection::Second,
        (FlagScheme::ActiveObsolete, _, _) => Selection::Undecided,
        // 255 is either the counter before it wraps or an erased flag byte.
        (FlagScheme::Unknown, 255, 0 | 1) | (FlagScheme::Unknown, 0 | 1, 255) => {
            Selection::Undecided
        }
        (_, 255, 0) => Selection::Second,
        (_, 0, 255) => Selection::First,
        (_, a, b) if a > b => Selection::First,
        (_, a, b) if a < b => Selection::Second,
        _ => Selection::Undecided,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_wraps_from_255_to_0() {
        let by = |a, b| select_by_flag(a, b, FlagScheme::Counter);
        assert_eq!(by(5, 4), Selection::First);
        assert_eq!(by(4, 5), Selection::Second);
        assert_eq!(by(255, 0), Selection::Second);
        assert_eq!(by(0, 255), Selection::First);
        assert_eq!(by(255, 1), Selection::First);
        assert_eq!(by(255, 254), Selection::First);
        assert_eq!(by(7, 7), Selection::Undecided);
    }

    #[test]
    fn active_flag_wins() {
        let by = |a, b| select_by_flag(a, b, FlagScheme::ActiveObsolete);
        assert_eq!(by(1, 0), Selection::First);
        assert_eq!(by(0, 1), Selection::Second);
        assert_eq!(by(1, 1), Selection::Undecided);
        assert_eq!(by(255, 1), Selection::Undecided);
        assert_eq!(by(5, 4), Selection::Undecided);
    }

    #[test]
    fn unknown_scheme_decides_only_without_conflict() {
        let by = |a, b| select_by_flag(a, b, FlagScheme::Unknown);
        assert_eq!(by(1, 0), Selection::First);
        assert_eq!(by(0, 1), Selection::Second);
        assert_eq!(by(9, 8), Selection::First);
        assert_eq!(by(255, 254), Selection::First);
        assert_eq!(by(255, 0), Selection::Undecided);
        assert_eq!(by(0, 255), Selection::Undecided);
        assert_eq!(by(1, 255), Selection::Undecided);
        assert_eq!(by(3, 3), Selection::Undecided);
    }

    #[test]
    fn blank_means_one_erased_value() {
        assert!(is_blank(&[]));
        assert!(is_blank(&[0xFF; 9]));
        assert!(is_blank(&[0; 9]));
        assert!(!is_blank(&[0, 0xFF]));
    }

    #[test]
    fn step_search_finds_the_size_before_other_data() {
        let mut data = [0xA5u8; 1024];
        for byte in &mut data[4..512] {
            *byte = 0;
        }
        let crc = crc32(&data[4..512]);
        data[..4].copy_from_slice(&crc.to_le_bytes());
        let fit = search(&data, None, None);
        assert_eq!(
            fit,
            Some(Fit {
                size: 512,
                redundant: false,
                byte_order: ByteOrder::Little
            })
        );
        assert_eq!(search(&data, Some(true), None), None);
        assert_eq!(search(&data, None, Some(ByteOrder::Big)), None);
        assert_eq!(fit_at(&data, 512, false, None), fit);
        assert_eq!(fit_at(&data, 1024, false, None), None);
    }
}
