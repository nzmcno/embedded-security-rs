//! Slot trailer and data behind the image.

mod common;

use common::*;
use embedded_sec_mcuboot_inspect::{
    inspect, Context, Finding, Flag, InputKind, MaxAlign, NextBoot, SlotRole, SwapType, Trailer,
    TrailerFields, TrailerMagic, TrailerNotChecked, TrailerStatus, UpdateMode,
};

fn trailer_of(slot: &[u8], context: &Context) -> Trailer {
    match inspect(slot, context).unwrap().trailer {
        TrailerStatus::Present(trailer) => trailer,
        other => panic!("{other:?}"),
    }
}

fn fields_of(slot: &[u8], context: &Context) -> TrailerFields {
    trailer_of(slot, context).fields.unwrap()
}

/// Slot context for one role and mode.
fn role(role: SlotRole, mode: UpdateMode) -> Context {
    slot_context().with_slot_role(role).with_update_mode(mode)
}

#[test]
fn a_magic_at_the_end_marks_a_whole_slot() {
    let slot = slot_with_magic();
    let report = inspect(&slot, &Context::new()).unwrap();
    assert!(matches!(report.trailer, TrailerStatus::Present(_)));
    assert_eq!(codes(&report), ["UNCONFIRMED_IMAGE", "SLOT_ROLE_UNKNOWN"]);
    assert_eq!(report.next_boot, NextBoot::Undetermined);

    // Without magic and statement, nothing shows that this is a whole slot.
    let report = inspect(&slot[..SLOT_SIZE - 16], &Context::new()).unwrap();
    assert_eq!(
        report.trailer,
        TrailerStatus::NotChecked(TrailerNotChecked::InputUnknown)
    );
}

#[test]
fn no_magic() {
    let slot = slot(&Image::signed().build());
    let report = inspect(&slot, &slot_context()).unwrap();
    assert_eq!(codes(&report), ["TRAILER_LAYOUT_UNKNOWN"]);
    let context = role(SlotRole::Primary, UpdateMode::SwapMove).with_max_align(MaxAlign::A8);
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), [""; 0]);
    assert_eq!(report.next_boot, NextBoot::NoChange);
    let trailer = trailer_of(&slot, &context);
    assert_eq!(trailer.magic, TrailerMagic::Erased);
    assert_eq!(trailer.fields.unwrap().image_ok, Flag::Unset);
}

#[test]
fn next_boot_table() {
    use NextBoot::{NoChange, Permanent, Revert, Test, Undetermined};
    use SlotRole::{Primary, Secondary, Unknown};
    use UpdateMode::{DirectXip, OverwriteOnly, RamLoad, SwapMove, SwapOffset, SwapScratch};
    const UNSET: u8 = 0xFF;
    const SET: u8 = 1;
    const BAD: u8 = 0;

    for (slot_role, mode, image_ok, copy_done, expected) in [
        // Secondary slot: rows I to III of the MCUboot tables.
        (Secondary, SwapScratch, UNSET, UNSET, Test),
        (Secondary, SwapScratch, UNSET, SET, Test),
        (Secondary, SwapScratch, SET, UNSET, Permanent),
        (Secondary, SwapScratch, SET, SET, Permanent),
        (Secondary, SwapScratch, BAD, UNSET, NoChange),
        (Secondary, SwapOffset, UNSET, SET, Revert),
        (Secondary, SwapOffset, UNSET, UNSET, Test),
        (Secondary, SwapOffset, SET, SET, Permanent),
        (Secondary, OverwriteOnly, UNSET, UNSET, Permanent),
        (Secondary, OverwriteOnly, SET, UNSET, Permanent),
        (Secondary, UpdateMode::Unknown, UNSET, UNSET, Test),
        (Secondary, UpdateMode::Unknown, UNSET, SET, Undetermined),
        // Primary slot: row IV.
        (Primary, SwapMove, UNSET, SET, Revert),
        (Primary, SwapMove, SET, SET, NoChange),
        (Primary, SwapMove, UNSET, UNSET, NoChange),
        (Primary, SwapMove, BAD, SET, NoChange),
        (Primary, SwapMove, UNSET, BAD, NoChange),
        (Primary, OverwriteOnly, UNSET, SET, Undetermined),
        // Either slot.
        (Unknown, DirectXip, UNSET, SET, Revert),
        (Unknown, DirectXip, BAD, SET, Revert),
        (Unknown, DirectXip, SET, SET, NoChange),
        (Primary, RamLoad, UNSET, UNSET, NoChange),
        (Unknown, SwapMove, UNSET, SET, Undetermined),
    ] {
        let mut slot = slot_with_magic();
        slot[IMAGE_OK] = image_ok;
        slot[COPY_DONE] = copy_done;
        let report = inspect(&slot, &role(slot_role, mode)).unwrap();
        let case = format!("{slot_role:?} {mode:?} {image_ok} {copy_done}");
        assert_eq!(report.next_boot, expected, "{case}");
        let codes = codes(&report);
        assert_eq!(
            codes.contains(&"REVERT_PENDING"),
            expected == Revert,
            "{case}"
        );
        assert_eq!(
            codes.contains(&"PERMANENT_UPDATE"),
            expected == Permanent,
            "{case}"
        );
        let bad = image_ok == BAD || copy_done == BAD;
        assert_eq!(codes.contains(&"TRAILER_FLAG_BAD"), bad, "{case}");
        assert_eq!(
            codes.contains(&"UNCONFIRMED_IMAGE"),
            image_ok == UNSET && expected != Revert && mode != OverwriteOnly,
            "{case}"
        );
    }
}

#[test]
fn direct_xip_without_a_good_magic_is_undetermined() {
    let slot = slot(&Image::signed().build());
    let context = role(SlotRole::Primary, UpdateMode::DirectXip);
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(report.next_boot, NextBoot::Undetermined);
}

#[test]
fn interrupted_swap() {
    let mut slot = slot_with_magic();
    slot[SWAP_INFO] = 0x12; // image 1, test
    slot[SWAP_SIZE..SWAP_SIZE + 4].copy_from_slice(&0x0800u32.to_le_bytes());
    let context = role(SlotRole::Primary, UpdateMode::SwapScratch);
    let fields = fields_of(&slot, &context);
    assert_eq!(fields.swap_type, SwapType::Test);
    assert_eq!(fields.swap_image, 1);
    assert_eq!(fields.swap_size, Some(0x0800));
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["SWAP_INTERRUPTED", "UNCONFIRMED_IMAGE"]);

    // Without the mode, the word could also be the TLV sizes of swap using offset.
    let unknown = role(SlotRole::Primary, UpdateMode::Unknown);
    assert_eq!(fields_of(&slot, &unknown).swap_size, None);

    slot[COPY_DONE] = 1;
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["REVERT_PENDING"]);
}

#[test]
fn swap_using_offset_has_one_more_word() {
    let mut slot = slot_with_magic();
    slot[SWAP_SIZE..SWAP_SIZE + 4].copy_from_slice(&0x0096_0096u32.to_le_bytes());
    slot[SWAP_SIZE - 8..SWAP_SIZE - 4].copy_from_slice(&0x0800u32.to_le_bytes());
    slot[IMAGE_OK] = 1;
    slot[COPY_DONE] = 1;
    let context = role(SlotRole::Primary, UpdateMode::SwapOffset);
    assert_eq!(fields_of(&slot, &context).swap_size, Some(0x0800));
    assert_eq!(codes(&inspect(&slot, &context).unwrap()), [""; 0]);
}

#[test]
fn unknown_swap_type() {
    let mut slot = slot_with_magic();
    slot[SWAP_INFO] = 0x25;
    slot[IMAGE_OK] = 1;
    let context = role(SlotRole::Primary, UpdateMode::SwapMove);
    assert_eq!(fields_of(&slot, &context).swap_type, SwapType::Unknown);
    assert_eq!(fields_of(&slot, &context).swap_image, 0);
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["SWAP_TYPE_INVALID"]);
}

#[test]
fn alignment_of_32() {
    let mut slot = slot(&Image::signed().build());
    slot[SLOT_SIZE - 16..].copy_from_slice(&MAGIC_A32);
    slot[0xFC0] = 1; // image_ok
    slot[0xFA0] = 1; // copy_done
    let context = role(SlotRole::Primary, UpdateMode::SwapScratch);
    let trailer = trailer_of(&slot, &context);
    assert_eq!(trailer.magic, TrailerMagic::Good);
    assert_eq!(trailer.max_align, Some(MaxAlign::A32));
    let fields = trailer.fields.unwrap();
    assert_eq!((fields.image_ok, fields.copy_done), (Flag::Set, Flag::Set));
    assert_eq!(codes(&inspect(&slot, &context).unwrap()), [""; 0]);

    // A bootloader built for 8 sees a bad magic.
    let context = context.with_max_align(MaxAlign::A8);
    assert_eq!(
        trailer_of(&slot, &context).magic,
        TrailerMagic::OtherAlign(MaxAlign::A32)
    );
    let report = inspect(&slot, &context).unwrap();
    assert!(codes(&report).contains(&"TRAILER_ALIGN_MISMATCH"));
    assert_eq!(report.next_boot, NextBoot::NoChange);
}

#[test]
fn bad_magic() {
    let mut slot = slot_with_magic();
    slot[SLOT_SIZE - 1] ^= 1;
    let report = inspect(&slot, &slot_context()).unwrap();
    assert_eq!(codes(&report), ["TRAILER_MAGIC_BAD", "TRAILER_LAYOUT_UNKNOWN"]);
}

#[test]
fn erased_value_of_zero() {
    let mut slot = vec![0; SLOT_SIZE];
    slot[..SIGNED_END].copy_from_slice(&Image::signed().build());
    slot[SLOT_SIZE - 16..].copy_from_slice(&MAGIC_A8);
    let context = role(SlotRole::Secondary, UpdateMode::SwapMove).with_erased_value(0);
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["UNCONFIRMED_IMAGE"]);
    assert_eq!(report.next_boot, NextBoot::Test);
}

/// Confirmed image in the primary slot: nothing to report without further changes.
fn confirmed() -> (Vec<u8>, Context) {
    let mut slot = slot_with_magic();
    slot[IMAGE_OK] = 1;
    slot[COPY_DONE] = 1;
    (slot, role(SlotRole::Primary, UpdateMode::SwapScratch))
}

#[test]
fn possible_keys() {
    let (clean, context) = confirmed();
    assert_eq!(codes(&inspect(&clean, &context).unwrap()), [""; 0]);

    // Two AES-128 keys below the swap size, as MCUboot stores them for an alignment of 8.
    let mut slot = clean.clone();
    slot[SWAP_SIZE - 32..SWAP_SIZE].copy_from_slice(&marker(32));
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["TRAILER_KEYS_POSSIBLE"]);
    assert!(!format!("{report:?}").contains("SECRET"));

    // The same without a stated mode, and one step lower for swap using offset.
    let unknown = role(SlotRole::Primary, UpdateMode::Unknown);
    assert_eq!(
        codes(&inspect(&slot, &unknown).unwrap()),
        ["TRAILER_KEYS_POSSIBLE"]
    );
    let mut slot = clean.clone();
    slot[SWAP_SIZE - 40..SWAP_SIZE - 8].copy_from_slice(&marker(32));
    for mode in [UpdateMode::SwapOffset, UpdateMode::Unknown] {
        let report = inspect(&slot, &role(SlotRole::Primary, mode)).unwrap();
        assert_eq!(codes(&report), ["TRAILER_KEYS_POSSIBLE"], "{mode:?}");
    }

    // Swap status bytes are no keys.
    let mut slot = clean;
    slot[SWAP_SIZE - 32..SWAP_SIZE].fill(2);
    assert_eq!(codes(&inspect(&slot, &context).unwrap()), ["TRAILING_DATA"]);
}

#[test]
fn swap_status_and_hidden_data() {
    let (mut slot, context) = confirmed();
    // 128 sectors x 3 states x 4 bytes = 1536, so the status starts at 0xFD0 - 0x600 = 0x9D0.
    slot[0x9D0] = 1;
    slot[0x9D4] = 2;
    slot[0x9D8] = 3;
    let report = inspect(&slot, &context).unwrap();
    assert!(report.findings.iter().any(|finding| *finding
        == Finding::TrailingData {
            offset: 0x9D0,
            bytes: 3
        }));
    let context = context.with_status_size(1536);
    assert_eq!(codes(&inspect(&slot, &context).unwrap()), [""; 0]);
    // Other values in the status area are still reported, and so is everything in front of it.
    slot[0x9DC] = 0x55;
    slot[0x500] = 1;
    let report = inspect(&slot, &context).unwrap();
    assert!(report.findings.iter().any(|finding| *finding
        == Finding::TrailingData {
            offset: 0x500,
            bytes: 2
        }));
}

#[test]
fn image_reaches_into_the_trailer() {
    let mut image = Image::signed();
    // End = 32 + body + 12 + 150. The trailer starts at 0xFD0 = 4048 at the latest.
    image.body = marker(4048 - 194);
    let context = role(SlotRole::Primary, UpdateMode::SwapScratch).with_max_align(MaxAlign::A8);
    let fits = slot(&image.build());
    assert_eq!(codes(&inspect(&fits, &context).unwrap()), [""; 0]);

    image.body.push(0);
    let data = image.build();
    let expected = Finding::ImageOverlapsTrailer {
        end: 4049,
        limit: 4048,
    };
    let report = inspect(&slot(&data), &context).unwrap();
    assert!(report.findings.iter().any(|finding| *finding == expected));

    // Also for the image file alone, if slot size and alignment are stated.
    let context = context
        .with_input(InputKind::Image)
        .with_slot_size(0x1000);
    let report = inspect(&data, &context).unwrap();
    assert!(report.findings.iter().any(|finding| *finding == expected));
    // Overwrite-only bootloaders leave more room.
    let context = context.with_update_mode(UpdateMode::OverwriteOnly);
    assert_eq!(codes(&inspect(&data, &context).unwrap()), [""; 0]);
}

#[test]
fn slot_without_image() {
    let context = role(SlotRole::Secondary, UpdateMode::SwapMove).with_max_align(MaxAlign::A8);
    let mut slot = vec![0xFF; SLOT_SIZE];
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["NO_IMAGE"]);
    slot[0x700] = 0x12;
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["NO_IMAGE", "RESIDUAL_DATA"]);
}

#[test]
fn stated_and_supplied_size_differ() {
    let (slot, context) = confirmed();
    let short = inspect(&slot, &context.with_slot_size(0x2000)).unwrap();
    // The trailer bytes are taken for data behind the image, because its place is not known.
    assert_eq!(
        codes(&short),
        ["INPUT_INCOMPLETE", "TRAILER_NOT_CHECKED", "TRAILING_DATA"]
    );
    assert_eq!(
        short.trailer,
        TrailerStatus::NotChecked(TrailerNotChecked::InputIncomplete)
    );

    let mut long = slot;
    long.extend([0; 10]);
    let report = inspect(&long, &context.with_slot_size(0x1000)).unwrap();
    assert_eq!(codes(&report), ["INPUT_BEYOND_SLOT"]);
}

#[test]
fn slot_too_small_for_a_trailer() {
    let report = inspect(&[0; 40], &slot_context().with_max_align(MaxAlign::A8)).unwrap();
    assert_eq!(
        report.trailer,
        TrailerStatus::NotChecked(TrailerNotChecked::SlotTooSmall)
    );
}

#[test]
fn an_update_request_is_not_an_interrupted_swap() {
    // `boot_set_pending` writes the swap information into the secondary slot.
    let mut slot = slot_with_magic();
    slot[SWAP_INFO] = 2;
    let context = role(SlotRole::Secondary, UpdateMode::SwapMove);
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["UNCONFIRMED_IMAGE"]);
    assert_eq!(report.next_boot, NextBoot::Test);
    // Without the role, both readings are possible.
    let unknown = role(SlotRole::Unknown, UpdateMode::SwapMove);
    assert_eq!(
        codes(&inspect(&slot, &unknown).unwrap()),
        ["UNCONFIRMED_IMAGE", "SLOT_ROLE_UNKNOWN"]
    );

    slot[SWAP_INFO] = 3;
    slot[IMAGE_OK] = 1;
    let report = inspect(&slot, &context).unwrap();
    assert_eq!(codes(&report), ["PERMANENT_UPDATE"]);
    assert_eq!(report.next_boot, NextBoot::Permanent);
}

/// Slot of a device with the given alignment (8, 16 or 32), with `keys` where it stores them.
fn slot_with_keys(align: usize, one_more_word: bool, magic: &[u8; 16], keys: &[u8; 64]) -> Vec<u8> {
    let mut slot = slot(&Image::signed().build());
    let below_magic = SLOT_SIZE - 16 - align;
    let image_ok = below_magic - below_magic % align;
    let swap_info = image_ok - 2 * align;
    let swap_size = swap_info - if one_more_word { 2 * align } else { align };
    slot[swap_info] = 2;
    slot[swap_size..swap_size + 4].copy_from_slice(&0x0800u32.to_le_bytes());
    slot[swap_size - 64..swap_size].copy_from_slice(keys);
    slot[SLOT_SIZE - 16..].copy_from_slice(magic);
    slot
}

#[test]
fn the_report_does_not_depend_on_key_bytes() {
    let mut magic_a16 = MAGIC_A32;
    magic_a16[0] = 16;
    let one = [0xA5; 64];
    // 0x10 to 0x4F: every low half byte occurs, and no value with a meaning of its own.
    let mut other = [0; 64];
    for (byte, value) in other.iter_mut().zip(0x10u8..) {
        *byte = value;
    }

    let modes = [
        UpdateMode::Unknown,
        UpdateMode::SwapScratch,
        UpdateMode::SwapMove,
        UpdateMode::SwapOffset,
        UpdateMode::OverwriteOnly,
        UpdateMode::DirectXip,
        UpdateMode::RamLoad,
    ];
    let aligns = [
        None,
        Some(MaxAlign::A8),
        Some(MaxAlign::A16),
        Some(MaxAlign::A32),
    ];
    for (align, good) in [(8, MAGIC_A8), (16, magic_a16), (32, MAGIC_A32)] {
        // The keys are written before the magic, so an erased one next to keys is possible.
        for magic in [good, [0xFF; 16], [0x77; 16]] {
            for one_more_word in [false, true] {
                let first = slot_with_keys(align, one_more_word, &magic, &one);
                let second = slot_with_keys(align, one_more_word, &magic, &other);
                // Also with statements that do not fit the device.
                for mode in modes {
                    for stated in aligns {
                        for erased in [0xFF, 0x00] {
                            let mut context =
                                role(SlotRole::Primary, mode).with_erased_value(erased);
                            if let Some(stated) = stated {
                                context = context.with_max_align(stated);
                            }
                            assert_eq!(
                                inspect(&first, &context),
                                inspect(&second, &context),
                                "{align} {magic:?} {one_more_word} {context:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn swap_size_must_look_like_one() {
    let context = role(SlotRole::Primary, UpdateMode::SwapScratch);
    let size_of = |size: u32, behind: u8| {
        let mut slot = slot_with_magic();
        slot[SWAP_SIZE..SWAP_SIZE + 4].copy_from_slice(&size.to_le_bytes());
        slot[SWAP_SIZE + 7] = behind;
        fields_of(&slot, &context).swap_size
    };
    assert_eq!(size_of(0x1000, 0xFF), Some(0x1000));
    assert_eq!(size_of(0x1001, 0xFF), None);
    assert_eq!(size_of(0x1000, 0x5A), None);

    // Not without a good magic, because nothing else vouches for the place.
    let mut slot = slot(&Image::signed().build());
    slot[SWAP_SIZE..SWAP_SIZE + 4].copy_from_slice(&0x0800u32.to_le_bytes());
    let context = context.with_max_align(MaxAlign::A8);
    assert_eq!(fields_of(&slot, &context).swap_size, None);
}

#[test]
fn a_valid_magic_locates_the_fields() {
    let mut slot = slot_with_magic();
    slot[IMAGE_OK] = 1;
    slot[COPY_DONE] = 1;
    let context = role(SlotRole::Primary, UpdateMode::SwapMove).with_max_align(MaxAlign::A32);
    let trailer = trailer_of(&slot, &context);
    assert_eq!(trailer.magic, TrailerMagic::OtherAlign(MaxAlign::A8));
    assert_eq!(trailer.max_align, Some(MaxAlign::A8));
    let fields = trailer.fields.unwrap();
    assert_eq!((fields.image_ok, fields.copy_done), (Flag::Set, Flag::Set));
    assert_eq!(
        codes(&inspect(&slot, &context).unwrap()),
        ["TRAILER_ALIGN_MISMATCH"]
    );
}

#[test]
fn a_request_without_an_image_is_undetermined() {
    let context = role(SlotRole::Secondary, UpdateMode::SwapMove);
    let mut slot = vec![0xFF; SLOT_SIZE];
    slot[SLOT_SIZE - 16..].copy_from_slice(&MAGIC_A8);
    for image_ok in [0xFF, 1] {
        slot[IMAGE_OK] = image_ok;
        let report = inspect(&slot, &context).unwrap();
        assert_eq!(codes(&report), ["NO_IMAGE"]);
        assert_eq!(report.next_boot, NextBoot::Undetermined);
    }
}

#[test]
fn no_change_needs_a_magic_that_every_build_ignores() {
    let mut slot = slot_with_magic();
    slot[SLOT_SIZE - 1] ^= 1;
    for (mode, expected) in [
        (UpdateMode::SwapScratch, NextBoot::NoChange),
        (UpdateMode::SwapMove, NextBoot::NoChange),
        (UpdateMode::SwapOffset, NextBoot::NoChange),
        (UpdateMode::OverwriteOnly, NextBoot::Undetermined),
        (UpdateMode::Unknown, NextBoot::Undetermined),
        (UpdateMode::DirectXip, NextBoot::Undetermined),
    ] {
        let report = inspect(&slot, &role(SlotRole::Secondary, mode)).unwrap();
        assert_eq!(report.next_boot, expected, "{mode:?}");
    }

    // Cipher text in place of the header: the trailer is cipher text too.
    slot[0] ^= 2;
    let report = inspect(&slot, &role(SlotRole::Primary, UpdateMode::SwapMove)).unwrap();
    assert!(codes(&report).contains(&"UNKNOWN_CONTENT"));
    assert_eq!(report.next_boot, NextBoot::Undetermined);
}
