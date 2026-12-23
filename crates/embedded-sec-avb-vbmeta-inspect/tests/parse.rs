//! Reading of header, blocks, footer and descriptors.

mod common;

use common::*;
use embedded_sec_avb_vbmeta_inspect::{
    parse_footer, parse_partition, parse_vbmeta, Algorithm, Descriptor, DescriptorErrorKind,
    DescriptorKind, Error, Field, HashName,
};

/// Written by hand: not signed, libavb 1.2, rollback index 7, one property `k` with the value `vw`.
fn hand_written() -> Vec<u8> {
    let mut bytes = vec![0; 256 + 64];
    bytes[..4].copy_from_slice(b"AVB0");
    bytes[7] = 1; // major version
    bytes[11] = 2; // minor version
    bytes[27] = 64; // size of the auxiliary block
    bytes[111] = 40; // size of the descriptors
    bytes[119] = 7; // rollback index
    bytes[127] = 3; // rollback index location
    bytes[128..131].copy_from_slice(b"rel");
    bytes[271] = 24; // tag 0, then the number of following bytes: 40 - 16
    bytes[279] = 1; // length of the key
    bytes[287] = 2; // length of the value
    bytes[288..292].copy_from_slice(b"k\0vw");
    bytes
}

#[test]
fn reads_a_hand_written_structure() {
    let input = hand_written();
    let image = parse_vbmeta(&input).unwrap();
    assert_eq!(image.required_minor(), 2);
    assert_eq!(image.algorithm(), Algorithm::None);
    assert_eq!(image.rollback_index(), 7);
    assert_eq!(image.rollback_index_location(), 3);
    assert_eq!(image.flags(), 0);
    assert_eq!(image.release_string(), b"rel");
    assert_eq!(image.struct_len(), 320);
    assert!(image.hash().is_empty() && image.signature().is_empty());
    assert!(image.public_key().is_empty() && image.public_key_metadata().is_empty());
    assert_eq!(image.signed_parts(), (&input[..256], &input[256..]));
    assert_eq!(image.footer(), None);

    let items: Vec<_> = image.descriptors().map(Result::unwrap).collect();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].offset, 256);
    let Descriptor::Property(property) = items[0].descriptor else {
        panic!("not a property: {items:?}");
    };
    assert_eq!((property.key(), property.value()), (&b"k"[..], &b"vw"[..]));
}

#[test]
fn reads_what_the_builder_writes() {
    let mut spec = Spec::clean();
    spec.metadata = vec![9; 10];
    spec.descriptors.push(cmdline(2, b"quiet"));
    spec.descriptors.push(chain("vbmeta_system", 4, 1, &rsa_key()));
    spec.descriptors.push(descriptor(77, &[b"12345678"]));
    let input = spec.build();
    let image = parse_vbmeta(&input).unwrap();
    assert_eq!(image.algorithm(), Algorithm::Sha256Rsa2048);
    assert_eq!(image.hash().len(), 32);
    assert_eq!(image.signature(), [0x5A; 256]);
    assert_eq!(image.public_key(), rsa_key());
    assert_eq!(image.public_key_metadata(), [9; 10]);
    assert_eq!(image.struct_len(), input.len());

    let items: Vec<_> = image.descriptors().map(Result::unwrap).collect();
    let [boot, system, text, vbmeta_system, unknown] = &items[..] else {
        panic!("{items:?}");
    };
    // Header 256, authentication block 32 + 256 filled up to 320.
    assert_eq!(boot.offset, 576);
    assert_eq!(system.offset, 576 + 200);
    assert_eq!(text.offset, 576 + 200 + 256);

    let Descriptor::Hash(hash) = boot.descriptor else { panic!("{boot:?}") };
    assert_eq!(hash.partition_name().to_string(), "boot");
    assert_eq!(hash.image_size(), 4096);
    assert_eq!(hash.hash_name(), HashName::Sha256);
    assert_eq!((hash.salt(), hash.digest()), (&[0x51; 32][..], &[0x52; 32][..]));
    assert_eq!(hash.flags(), 0);

    let Descriptor::Hashtree(tree) = system.descriptor else { panic!("{system:?}") };
    assert_eq!(tree.partition_name().to_string(), "system");
    assert_eq!(tree.dm_verity_version(), 1);
    assert_eq!((tree.image_size(), tree.tree_offset()), (0x10_0000, 0x10_0000));
    assert_eq!(tree.tree_size(), 0x3000);
    assert_eq!((tree.data_block_size(), tree.hash_block_size()), (4096, 4096));
    assert_eq!((tree.salt(), tree.root_digest()), (&[0x61; 32][..], &[0x62; 32][..]));

    let Descriptor::KernelCmdline(text) = text.descriptor else { panic!("{text:?}") };
    assert_eq!((text.flags(), text.text()), (2, &b"quiet"[..]));

    let Descriptor::ChainPartition(chained) = vbmeta_system.descriptor else {
        panic!("{vbmeta_system:?}")
    };
    assert_eq!(chained.partition_name().as_bytes(), b"vbmeta_system");
    assert_eq!((chained.rollback_index_location(), chained.flags()), (4, 1));
    assert_eq!(chained.public_key(), rsa_key());

    let Descriptor::Unknown(unknown) = unknown.descriptor else { panic!("{unknown:?}") };
    assert_eq!(unknown.as_bytes().len(), 24);
}

#[test]
fn every_truncation_is_too_short() {
    let input = Spec::clean().build();
    for len in 0..input.len() {
        let needed = if len < 256 { 256 } else { input.len() as u64 };
        assert_eq!(
            parse_vbmeta(&input[..len]).unwrap_err(),
            Error::InputTooShort { needed, actual: len as u64 }
        );
    }
}

#[test]
fn a_missing_structure_is_an_error() {
    assert_eq!(parse_vbmeta(&[0; 4096]).unwrap_err(), Error::Erased);
    assert_eq!(parse_vbmeta(&[0xFF; 4096]).unwrap_err(), Error::Erased);
    assert_eq!(parse_vbmeta(&[0x11; 4096]).unwrap_err(), Error::NoVbmeta);
    assert_eq!(parse_partition(&[0; 4096]).unwrap_err(), Error::Erased);
    let mut input = Spec::clean().build();
    input[3] = b'1';
    assert_eq!(parse_vbmeta(&input).unwrap_err(), Error::NoVbmeta);
}

#[test]
fn only_major_version_1_is_read() {
    for major in [0, 2, u32::MAX] {
        let mut input = Spec::clean().build();
        put32(&mut input, 4, major);
        assert_eq!(parse_vbmeta(&input).unwrap_err(), Error::UnsupportedVersion { major });
    }
}

#[test]
fn block_sizes_do_not_overflow() {
    for (at, value) in [(12, u64::MAX), (12, u64::MAX - 256), (20, u64::MAX)] {
        let mut input = Spec::clean().build();
        input[at..at + 8].copy_from_slice(&value.to_be_bytes());
        assert_eq!(parse_vbmeta(&input).unwrap_err(), Error::SizeOverflow);
    }
}

#[test]
fn fields_must_be_inside_their_block() {
    let mut spec = Spec::clean();
    spec.metadata = vec![9; 10];
    for (at, field) in [
        (32, Field::Hash),
        (48, Field::Signature),
        (64, Field::PublicKey),
        (80, Field::PublicKeyMetadata),
        (96, Field::Descriptors),
    ] {
        // Offset or size of the field, too large or so large that the sum overflows.
        for at in [at, at + 8] {
            for value in [100_000, u64::MAX] {
                let mut input = spec.build();
                input[at..at + 8].copy_from_slice(&value.to_be_bytes());
                assert_eq!(parse_vbmeta(&input).unwrap_err(), Error::FieldOutsideBlock(field));
            }
        }
    }
    // The signature ends at 288 of 320 bytes: 32 more fit, 33 do not.
    let mut input = spec.build();
    put64(&mut input, 48, 64);
    assert!(parse_vbmeta(&input).is_ok());
    put64(&mut input, 48, 65);
    assert!(parse_vbmeta(&input).is_err());
}

#[test]
fn an_empty_metadata_field_may_state_any_offset() {
    let mut input = Spec::clean().build();
    input[80..88].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(parse_vbmeta(&input).unwrap().public_key_metadata().is_empty());
}

#[test]
fn a_partition_is_read_through_its_footer() {
    let vbmeta = Spec::clean().build();
    let input = partition(&vbmeta);
    let image = parse_partition(&input).unwrap();
    assert_eq!(image.struct_len(), vbmeta.len());
    let footer = *image.footer().unwrap();
    assert_eq!(footer.original_image_size(), 4096);
    assert_eq!(footer.vbmeta_offset(), 4096);
    assert_eq!(footer.vbmeta_size(), vbmeta.len() as u64);

    // The same in two steps, for a partition that does not fit into memory.
    let len = input.len();
    assert_eq!(parse_footer(&input[len - 64..], len as u64), Ok(footer));
    assert_eq!(parse_footer(&input[len - 100..], len as u64), Ok(footer));
}

#[test]
fn without_a_footer_offset_0_is_read() {
    let mut input = Spec::clean().build();
    input.resize(8192, 0);
    assert_eq!(parse_partition(&input).unwrap().footer(), None);
    assert_eq!(parse_footer(&input, 8192), Err(Error::NoFooter));
    assert_eq!(parse_partition(&[0x77; 8192]).unwrap_err(), Error::NoVbmeta);
}

#[test]
fn unusable_footers_are_errors() {
    let input = partition(&Spec::clean().build());
    let len = input.len();
    let footer = len - 64;
    let changed = |at: usize, value: u64| {
        let mut input = input.clone();
        input[footer + at..footer + at + 8].copy_from_slice(&value.to_be_bytes());
        parse_partition(&input).unwrap_err()
    };
    // Major and minor version together.
    assert_eq!(changed(4, 2 << 32), Error::FooterVersion { major: 2 });
    assert_eq!(changed(28, 65_537), Error::FooterVbmetaTooLarge { size: 65_537 });
    assert_eq!(changed(20, footer as u64), Error::FooterRange);
    assert_eq!(changed(20, u64::MAX), Error::FooterRange);
    // Nothing at the stated place, and a size that cuts the structure.
    assert_eq!(changed(20, 0), Error::NoVbmeta);
    assert!(matches!(changed(28, 300), Error::InputTooShort { actual: 300, .. }));

    assert_eq!(
        parse_footer(&input[len - 63..], len as u64),
        Err(Error::InputTooShort { needed: 64, actual: 63 })
    );
    assert_eq!(parse_footer(&input, 63), Err(Error::FooterRange));
}

#[test]
fn malformed_contents_do_not_end_the_list() {
    let mut spec = Spec::clean();
    // The name is one byte longer than the descriptor allows.
    let mut hash = Hash::boot().build();
    put32(&mut hash, 56, 4 + 1);
    spec.descriptors.insert(0, hash);
    let input = spec.build();
    let items: Vec<_> = parse_vbmeta(&input).unwrap().descriptors().collect();
    assert_eq!(items.len(), 3);
    let error = items[0].unwrap_err();
    assert_eq!(error.offset(), 576);
    assert_eq!(error.kind(), DescriptorErrorKind::Contents(DescriptorKind::Hash));
    assert_eq!(error.to_string(), "Hash descriptor at offset 576 malformed");
    assert!(items[1].is_ok() && items[2].is_ok());
}

#[test]
fn a_wrong_length_ends_the_list() {
    // Not a multiple of 8, longer than the list, and an overflow.
    for following in [185, 100_000, u64::MAX - 7] {
        let mut spec = Spec::clean();
        spec.descriptors[1][8..16].copy_from_slice(&following.to_be_bytes());
        let input = spec.build();
        let mut descriptors = parse_vbmeta(&input).unwrap().descriptors();
        assert!(descriptors.next().unwrap().is_ok());
        let error = descriptors.next().unwrap().unwrap_err();
        assert_eq!((error.offset(), error.kind()), (776, DescriptorErrorKind::List));
        assert!(descriptors.next().is_none());
    }
    // Fewer bytes than tag and length need.
    let mut spec = Spec::clean();
    spec.descriptors.push(vec![0; 8]);
    let input = spec.build();
    let last = parse_vbmeta(&input).unwrap().descriptors().last().unwrap();
    assert_eq!(last.unwrap_err().kind(), DescriptorErrorKind::List);
}
