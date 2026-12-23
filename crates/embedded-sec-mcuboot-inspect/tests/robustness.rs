//! No panic, no false "signature present", no record contents in any output.

mod common;

use common::*;
use embedded_sec_mcuboot_inspect::{
    inspect, tlvs, Content, Context, InputKind, MaxAlign, Report, Signing, SlotRole, TlvArea,
    TlvKind, UpdateMode,
};
use proptest::prelude::*;

/// Call everything and check what must hold for any input.
fn exercise(data: &[u8], context: &Context) -> Option<Report> {
    let mut signatures = 0;
    let mut complete = false;
    if let Some(mut records) = tlvs(data, context) {
        let mut count = 0;
        for tlv in records.by_ref() {
            assert!(tlv.offset as usize + usize::from(tlv.len) <= data.len());
            let possible = tlv.area == TlvArea::Unprotected && !tlv.crosses_areas;
            if possible && matches!(tlv.kind, TlvKind::Signature(_)) {
                signatures += 1;
            }
            count += 1;
        }
        assert!(count <= 32765);
        complete = records.error_offset().is_none();
        assert!(records.next().is_none());
    }
    let report = inspect(data, context).ok()?;
    assert_eq!(report.findings.dropped(), 0);
    for finding in &report.findings {
        assert!(finding.to_string().starts_with(finding.code()));
    }
    if report.signing == Signing::SignaturePresent {
        assert!(complete && signatures > 0);
    } else {
        assert!(!report.findings.is_empty());
    }
    Some(report)
}

#[test]
fn cut_at_every_byte() {
    let data = Image::signed().build();
    for context in [Context::new(), image_context(), slot_context()] {
        for len in 0..data.len() {
            let Some(report) = exercise(&data[..len], &context) else {
                assert!(len < 32);
                continue;
            };
            assert_eq!(report.content, Content::Image);
            assert_eq!(report.signing, Signing::Undetermined, "{len}");
            assert!(codes(&report).contains(&"SIGNATURE_UNDETERMINED"), "{len}");
        }
    }
}

#[test]
fn output_contains_no_record_contents() {
    let mut image = Image::signed();
    image.flags = AES128;
    image.protected.push(record(0x60, &marker(40)));
    image.protected.push(record(0x00A5, &marker(40)));
    image.unprotected.push(record(ENC_KW, &marker(24)));
    let data = image.build();
    let context = image_context();

    let report = inspect(&data, &context).unwrap();
    let records = tlvs(&data, &context).unwrap();
    let mut output = format!("{report:?} {report:#?} {records:?}");
    for tlv in records {
        output += &format!("{tlv:?}");
    }
    for finding in &report.findings {
        output += &format!("{finding}{finding:?}");
    }
    assert!(!output.contains("SECRET"));
    // "SECR" as a byte list, as a derived Debug would print it.
    assert!(!output.contains("83, 69, 67, 82"));
    // "SECR" as a little-endian number.
    assert!(!output.contains(&0x5243_4553u32.to_string()));
}

fn any_context() -> impl Strategy<Value = Context> {
    let input = prop::sample::select(vec![InputKind::Unknown, InputKind::Image, InputKind::Slot]);
    let role = prop::sample::select(vec![
        SlotRole::Unknown,
        SlotRole::Primary,
        SlotRole::Secondary,
    ]);
    let mode = prop::sample::select(vec![
        UpdateMode::Unknown,
        UpdateMode::SwapScratch,
        UpdateMode::SwapMove,
        UpdateMode::SwapOffset,
        UpdateMode::OverwriteOnly,
        UpdateMode::DirectXip,
        UpdateMode::RamLoad,
    ]);
    let align = prop::sample::select(vec![
        None,
        Some(MaxAlign::A8),
        Some(MaxAlign::A16),
        Some(MaxAlign::A32),
    ]);
    let numbers = (
        prop::option::of(0u32..5000),
        prop::option::of(any::<u32>()),
        prop::sample::select(vec![0u32, 0, 0, 1, 64, u32::MAX]),
        prop::sample::select(vec![0xFFu8, 0]),
    );
    (input, role, mode, align, numbers).prop_map(
        |(input, role, mode, align, (slot_size, status_size, offset, erased))| {
            let mut context = Context::new()
                .with_input(input)
                .with_slot_role(role)
                .with_update_mode(mode)
                .with_image_offset(offset)
                .with_erased_value(erased);
            if let Some(align) = align {
                context = context.with_max_align(align);
            }
            if let Some(size) = slot_size {
                context = context.with_slot_size(size);
            }
            if let Some(size) = status_size {
                context = context.with_status_size(size);
            }
            context
        },
    )
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        data in proptest::collection::vec(any::<u8>(), 0..512),
        context in any_context(),
    ) {
        exercise(&data, &context);
    }

    #[test]
    fn arbitrary_records(
        protected in proptest::collection::vec(any::<u8>(), 0..64),
        unprotected in proptest::collection::vec(any::<u8>(), 0..256),
        flags in any::<u32>(),
        context in any_context(),
    ) {
        let mut image = Image::signed();
        image.flags = flags;
        image.protected = if protected.is_empty() { vec![] } else { vec![protected] };
        image.unprotected = vec![unprotected];
        exercise(&image.build(), &context);
    }

    #[test]
    fn changed_slot(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..16),
        context in any_context(),
    ) {
        let mut slot = slot_with_magic();
        for (number, (position, value)) in changes.iter().enumerate() {
            // Two thirds of the changes go to the image and to the trailer.
            let (start, len) = match number % 3 {
                0 => (0, SIGNED_END),
                1 => (0xF80, SLOT_SIZE - 0xF80),
                _ => (0, SLOT_SIZE),
            };
            slot[start + position.index(len)] = *value;
        }
        exercise(&slot, &context);
    }

    #[test]
    fn any_byte_behind_the_image_is_noticed(
        position in SIGNED_END..SWAP_SIZE,
        value in any::<u8>(),
    ) {
        let mut slot = slot_with_magic();
        slot[position] = value;
        let report = exercise(&slot, &slot_context()).unwrap();
        prop_assert_eq!(codes(&report).contains(&"TRAILING_DATA"), value != 0xFF);
    }
}
