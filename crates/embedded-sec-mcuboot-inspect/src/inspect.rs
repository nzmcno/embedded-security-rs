//! The report.

use crate::bytes::{existing, saturating_u32};
use crate::context::{Context, SlotRole, UpdateMode};
use crate::error::Error;
use crate::finding::{Finding, FindingList, TrailerFlag};
use crate::header::{magic_of, Content, Flags, Header, HEADER_LEN};
use crate::summary::{Facts, Signing, TlvSummary};
use crate::trailer::{
    self, Flag, NextBoot, Offsets, SwapType, Trailer, TrailerMagic, TrailerNotChecked,
    TrailerStatus,
};
use crate::view::View;
use crate::walk::{locate, Layout, LayoutError, Tlvs};

/// Result of [`inspect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// What was found where the image header belongs.
    pub content: Content,
    /// Header, only for [`Content::Image`].
    pub header: Option<Header>,
    /// Whether there is a signature. Not whether it is valid.
    pub signing: Signing,
    /// Summary of the TLV records. `None` without a usable TLV area.
    pub tlvs: Option<TlvSummary>,
    /// Slot trailer.
    pub trailer: TrailerStatus,
    /// What this slot asks for at the next boot.
    pub next_boot: NextBoot,
    /// Findings.
    pub findings: FindingList,
}

/// Inspects a supplied MCUboot image or slot.
///
/// Verifies neither signature nor hash.
///
/// # Errors
///
/// [`Error::Truncated`] if the input does not contain the 32 header bytes. Every other defect is a
/// [`Finding`].
pub fn inspect(data: &[u8], context: &Context) -> Result<Report, Error> {
    let view = View::new(data, context);
    let Some(raw) = view.header_bytes(context.image_offset()) else {
        let offset = usize::try_from(context.image_offset()).unwrap_or(usize::MAX);
        return Err(Error::Truncated {
            needed: offset.saturating_add(HEADER_LEN),
            actual: view.data.len(),
        });
    };

    let mut findings = FindingList::new();
    report_input(&view, &mut findings);

    let content = Content::of(raw, context.erased_value());
    let header = match content {
        Content::Image => Header::parse(raw),
        _ => None,
    };
    let trailer = match view.no_trailer {
        Some(reason) => TrailerStatus::NotChecked(reason),
        None => trailer::read(view.data, context),
    };
    let offsets = trailer_offsets(&view, context, &trailer);

    let mut signing = Signing::Undetermined;
    let mut tlvs = None;
    let mut image_end = None;
    match (content, &header) {
        (Content::Image, Some(header)) => {
            report_header(header, &mut findings);
            match locate(view.data, header, context.image_offset(), view.slot_size) {
                Ok(layout) => {
                    let facts = Facts::collect(Tlvs::new(view.data, &layout), header.flags);
                    report_area(&layout, &mut findings);
                    facts.report(&mut findings);
                    signing = facts.signing();
                    tlvs = Some(facts.summary());
                    image_end = Some(layout.end);
                }
                Err(error) => {
                    findings.push(layout_finding(error, saturating_u32(view.data.len())));
                    findings.push(Finding::SignatureUndetermined);
                }
            }
        }
        (Content::LegacyV1, _) => findings.push(Finding::LegacyMagic),
        (Content::BigEndian, _) => findings.push(Finding::BigEndianImage),
        (Content::Erased, _) => findings.push(Finding::NoImage),
        (Content::Image | Content::Unknown, _) => findings.push(Finding::UnknownContent {
            magic: magic_of(raw),
        }),
    }

    if let (Some(end), Some(offsets)) = (image_end, &offsets) {
        let limit = offsets
            .lower
            .saturating_sub(context.status_size().unwrap_or(0));
        findings.push_if(end > limit, Finding::ImageOverlapsTrailer { end, limit });
    }

    let next_boot = next_boot(content, &trailer, context);
    report_trailer(&trailer, content, next_boot, context, &mut findings);
    let keys = report_keys(&view, offsets.as_ref(), image_end, context, &mut findings);
    let input_end = saturating_u32(view.data.len());
    let tail_end = match (keys, &offsets, &trailer) {
        (Some((keys_start, _)), _, _) => keys_start,
        // The offsets can come from a stated alignment while the trailer itself was not supplied.
        (None, Some(offsets), TrailerStatus::Present(_)) => offsets.lower,
        // Only the position of the magic is known.
        (None, None, TrailerStatus::Present(_)) => input_end.saturating_sub(16),
        (None, _, TrailerStatus::NotChecked(_)) => input_end,
    };
    report_remains(&view, content, image_end, tail_end, context, &mut findings);

    Ok(Report {
        content,
        header,
        signing,
        tlvs,
        trailer,
        next_boot,
        findings,
    })
}

/// What the slot asks for, given what lies in it.
fn next_boot(content: Content, trailer: &TrailerStatus, context: &Context) -> NextBoot {
    match (content, trailer.next_boot(context)) {
        (Content::Image, asked) => asked,
        // The bootloader drops a request if there is no image it can use.
        (_, NextBoot::Test | NextBoot::Permanent) => NextBoot::Undetermined,
        // In a raw dump of encrypted flash, the trailer is cipher text as well.
        (Content::Unknown, NextBoot::NoChange) => NextBoot::Undetermined,
        (_, asked) => asked,
    }
}

/// Position of the trailer fields, if slot size and alignment are known.
fn trailer_offsets(view: &View<'_>, context: &Context, trailer: &TrailerStatus) -> Option<Offsets> {
    let align = match trailer {
        TrailerStatus::Present(trailer) => trailer.max_align,
        TrailerStatus::NotChecked(_) => context.max_align(),
    };
    Offsets::new(view.slot_size?, align?, context.update_mode())
}

fn report_input(view: &View<'_>, findings: &mut FindingList) {
    findings.push_if(
        view.ignored != 0,
        Finding::InputBeyondSlot {
            ignored: view.ignored,
        },
    );
    if let (Some(TrailerNotChecked::InputIncomplete), Some(slot_size)) =
        (view.no_trailer, view.slot_size)
    {
        findings.push(Finding::InputIncomplete {
            supplied: saturating_u32(view.data.len()),
            slot_size,
        });
    }
}

fn report_header(header: &Header, findings: &mut FindingList) {
    let flags = header.flags;
    findings.push_if(flags.encryption_conflict(), Finding::EncryptionFlagsConflict);
    findings.push_if(
        flags.compression_conflict(),
        Finding::CompressionFlagsConflict,
    );
    findings.push_if(flags.contains(Flags::NON_BOOTABLE), Finding::NonBootable);
    findings.push_if(flags.contains(Flags::PIC), Finding::PicFlag);
    findings.push_if(
        flags.unknown() != 0,
        Finding::UnknownFlags {
            flags: flags.unknown(),
        },
    );
    findings.push_if(flags.says_encrypted(), Finding::EncryptedNotChecked);
    findings.push_if(header.version.is_zero(), Finding::VersionZero);
    findings.push_if(
        header.padding != 0,
        Finding::HeaderPadding {
            value: header.padding,
        },
    );
}

fn report_area(layout: &Layout, findings: &mut FindingList) {
    findings.push_if(
        layout.unprotected_total < 4,
        Finding::TlvTotalInvalid {
            total: layout.unprotected_total,
        },
    );
}

fn layout_finding(error: LayoutError, actual: u32) -> Finding {
    match error {
        LayoutError::HeaderSize(size) => Finding::HeaderSizeInvalid { size },
        LayoutError::Overflow => Finding::SizeOverflow,
        LayoutError::ExceedsSlot { end, slot_size } => Finding::ImageExceedsSlot { end, slot_size },
        LayoutError::Truncated { needed } => Finding::Truncated { needed, actual },
        LayoutError::Missing { offset } => Finding::TlvAreaMissing { offset },
        LayoutError::ProtectedSize { header, area } => {
            Finding::ProtectedSizeMismatch { header, area }
        }
    }
}

fn report_trailer(
    status: &TrailerStatus,
    content: Content,
    next_boot: NextBoot,
    context: &Context,
    findings: &mut FindingList,
) {
    let trailer = match status {
        // Stated by the caller, so not worth a finding.
        TrailerStatus::NotChecked(TrailerNotChecked::ImageOnly) => return,
        TrailerStatus::NotChecked(reason) => {
            findings.push(Finding::TrailerNotChecked(*reason));
            return;
        }
        TrailerStatus::Present(trailer) => trailer,
    };
    match (trailer.magic, context.max_align()) {
        (TrailerMagic::Bad, _) => findings.push(Finding::TrailerMagicBad),
        (TrailerMagic::OtherAlign(found), Some(stated)) => {
            findings.push(Finding::TrailerAlignMismatch { stated, found });
        }
        _ => {}
    }
    report_trailer_fields(trailer, content, next_boot, context, findings);
    match next_boot {
        NextBoot::Revert => findings.push(Finding::RevertPending),
        NextBoot::Permanent => findings.push(Finding::PermanentUpdate),
        NextBoot::Undetermined | NextBoot::NoChange | NextBoot::Test => {}
    }
}

fn report_trailer_fields(
    trailer: &Trailer,
    content: Content,
    next_boot: NextBoot,
    context: &Context,
    findings: &mut FindingList,
) {
    let Some(fields) = trailer.fields else {
        findings.push(Finding::TrailerLayoutUnknown);
        return;
    };
    for (flag, name) in [
        (fields.image_ok, TrailerFlag::ImageOk),
        (fields.copy_done, TrailerFlag::CopyDone),
    ] {
        findings.push_if(flag == Flag::Bad, Finding::TrailerFlagBad(name));
    }
    findings.push_if(
        fields.swap_type == SwapType::Unknown,
        Finding::SwapTypeInvalid,
    );
    if trailer.magic != TrailerMagic::Good {
        return;
    }

    let mode = context.update_mode();
    let either_slot = matches!(mode, UpdateMode::DirectXip | UpdateMode::RamLoad);
    let swaps = !either_slot && mode != UpdateMode::OverwriteOnly;
    let started = matches!(
        fields.swap_type,
        SwapType::Test | SwapType::Permanent | SwapType::Revert
    );
    // In the secondary slot, the same bytes are the normal request for an update.
    findings.push_if(
        swaps
            && started
            && fields.copy_done == Flag::Unset
            && context.slot_role() == SlotRole::Primary,
        Finding::SwapInterrupted(fields.swap_type),
    );
    findings.push_if(
        content != Content::Erased
            && fields.image_ok == Flag::Unset
            && next_boot != NextBoot::Revert
            && mode != UpdateMode::OverwriteOnly,
        Finding::UnconfirmedImage,
    );
    findings.push_if(
        !either_slot && context.slot_role() == SlotRole::Unknown,
        Finding::SlotRoleUnknown,
    );
}

/// The range of the possible keys, if there are any.
fn report_keys(
    view: &View<'_>,
    offsets: Option<&Offsets>,
    image_end: Option<u32>,
    context: &Context,
    findings: &mut FindingList,
) -> Option<(u32, u32)> {
    if view.no_trailer.is_some() {
        return None;
    }
    let (from, to) = offsets?.possible_keys(view.data, context.erased_value())?;
    // The image itself reaches that place. Data behind it still counts as trailing data.
    if image_end.is_some_and(|end| end > from) {
        return None;
    }
    findings.push(Finding::TrailerKeysPossible);
    Some((from, to))
}

/// Data around an image, or in a slot without one.
fn report_remains(
    view: &View<'_>,
    content: Content,
    image_end: Option<u32>,
    tail_end: u32,
    context: &Context,
    findings: &mut FindingList,
) {
    let erased = context.erased_value();
    if content == Content::Erased {
        if let Some((offset, bytes)) = not_erased(view.data, 0, tail_end, erased, None) {
            findings.push(Finding::ResidualData { offset, bytes });
        }
        return;
    }
    if let Some((_, bytes)) = not_erased(view.data, 0, context.image_offset(), erased, None) {
        findings.push(Finding::LeadingData { bytes });
    }
    let Some(end) = image_end else {
        return;
    };
    // Where the swap status lies, its values 1 to 3 are expected.
    let status_start = context
        .status_size()
        .filter(|_| view.no_trailer.is_none())
        .map(|size| tail_end.saturating_sub(size).saturating_sub(64));
    if let Some((offset, bytes)) = not_erased(view.data, end, tail_end, erased, status_start) {
        findings.push(Finding::TrailingData { offset, bytes });
    }
}

/// Offset of the first byte in `from..to` that is not erased, and the number of such bytes.
/// From `status_start` on, 1 to 3 count as erased.
fn not_erased(
    data: &[u8],
    from: u32,
    to: u32,
    erased: u8,
    status_start: Option<u32>,
) -> Option<(u32, u32)> {
    let mut first = None;
    let mut count = 0u32;
    for (offset, &byte) in (from..to).zip(existing(data, from, to)) {
        let is_status = matches!(byte, 1..=3) && status_start.is_some_and(|start| offset >= start);
        if byte != erased && !is_status {
            first = first.or(Some(offset));
            count = count.saturating_add(1);
        }
    }
    first.map(|offset| (offset, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_erased_counts_and_clips() {
        let data = [0xFF, 7, 0xFF, 2, 9, 0xFF];
        assert_eq!(not_erased(&data, 0, 6, 0xFF, None), Some((1, 3)));
        assert_eq!(not_erased(&data, 2, 99, 0xFF, None), Some((3, 2)));
        assert_eq!(not_erased(&data, 2, 6, 0xFF, Some(3)), Some((4, 1)));
        assert_eq!(not_erased(&data, 2, 6, 0xFF, Some(4)), Some((3, 2)));
        assert_eq!(not_erased(&data, 5, 6, 0xFF, None), None);
        assert_eq!(not_erased(&data, 4, 2, 0xFF, None), None);
    }
}
