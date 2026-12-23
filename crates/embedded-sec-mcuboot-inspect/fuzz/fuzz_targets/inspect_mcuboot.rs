#![no_main]

use std::fmt::Write;

use embedded_sec_mcuboot_inspect::{
    inspect, tlvs, Context, InputKind, MaxAlign, Signing, SlotRole, TlvArea, TlvKind,
    UpdateMode,
};
use libfuzzer_sys::fuzz_target;

/// The first bytes of the input choose the context.
fn context_from([kinds, mode, offset, status]: [u8; 4]) -> Context {
    let context = Context::new()
        .with_input(match kinds & 3 {
            0 => InputKind::Image,
            1 => InputKind::Slot,
            _ => InputKind::Unknown,
        })
        .with_slot_role(match kinds >> 2 & 3 {
            0 => SlotRole::Primary,
            1 => SlotRole::Secondary,
            _ => SlotRole::Unknown,
        })
        .with_update_mode(match mode % 7 {
            0 => UpdateMode::Unknown,
            1 => UpdateMode::SwapScratch,
            2 => UpdateMode::SwapMove,
            3 => UpdateMode::SwapOffset,
            4 => UpdateMode::OverwriteOnly,
            5 => UpdateMode::DirectXip,
            _ => UpdateMode::RamLoad,
        })
        .with_erased_value(if kinds & 0x80 == 0 { 0xFF } else { 0 })
        .with_image_offset(u32::from(offset & 0x0F))
        .with_status_size(u32::from(status));
    match kinds >> 4 & 3 {
        0 => context,
        1 => context.with_max_align(MaxAlign::A8),
        2 => context.with_max_align(MaxAlign::A16),
        _ => context.with_max_align(MaxAlign::A32),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((choice, image)) = data.split_first_chunk::<4>() else {
        return;
    };
    let context = context_from(*choice);

    let mut signed = false;
    if let Some(mut records) = tlvs(image, &context) {
        for tlv in records.by_ref() {
            assert!(tlv.offset as usize + usize::from(tlv.len) <= image.len());
            signed |= matches!(tlv.kind, TlvKind::Signature(_))
                && tlv.area == TlvArea::Unprotected
                && !tlv.crosses_areas;
        }
        signed &= records.error_offset().is_none();
    }
    let Ok(report) = inspect(image, &context) else {
        return;
    };
    // A signature in a possible place can still have a wrong length.
    if report.signing == Signing::SignaturePresent {
        assert!(signed);
    } else {
        assert!(!report.findings.is_empty());
    }
    assert_eq!(report.findings.dropped(), 0);
    let mut output = String::new();
    for finding in &report.findings {
        write!(output, "{finding}").unwrap();
    }
});
