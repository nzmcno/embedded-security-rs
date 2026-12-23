//! No text, salt, digest or key of the image in `Debug`, `Display`, errors and findings.

mod common;

use common::*;
use embedded_sec_avb_vbmeta_inspect::{
    assess, compare_digest, coverage, parse_vbmeta, CheckedBy, Descriptor, ExpectedPartition,
    ImageRole, Policy,
};

const MARKER: &[u8] = b"SECRET";
/// `SECRET` as a list of numbers, as a derived `Debug` would print it.
const NUMBERS: &str = "83, 69, 67, 82, 69, 84";

/// The marker in every field that holds text or bytes.
fn marked() -> Spec {
    let mut release = [0; 48];
    release[..6].copy_from_slice(MARKER);
    let mut key = rsa_key();
    key[100..106].copy_from_slice(MARKER);
    let hash = Hash {
        name: MARKER.to_vec(),
        algorithm: "SECRET",
        salt: MARKER.repeat(5),
        digest: MARKER.repeat(5),
        ..Hash::boot()
    };
    let tree = Hashtree {
        name: MARKER.to_vec(),
        algorithm: "SECRET",
        salt: MARKER.repeat(5),
        digest: MARKER.repeat(5),
        ..Hashtree::system()
    };
    let text = b"SECRET SECRET=SECRET androidboot.selinux=SECRET init=/SECRET selinux=SECRET";
    Spec {
        release,
        metadata: MARKER.to_vec(),
        signature: [MARKER, &[0x5A; 250]].concat(),
        hash: Some([MARKER, &[1; 26]].concat()),
        descriptors: vec![
            hash.build(),
            tree.build(),
            cmdline(0, text),
            property(MARKER, MARKER),
            property(b"key", &MARKER.repeat(3)),
            chain("SECRET", 1, 0, &key),
            descriptor(99, &[MARKER, MARKER]),
        ],
        key,
        ..Spec::clean()
    }
}

/// Everything that is printed without calling an accessor for the contents.
fn printed(input: &[u8]) -> String {
    let image = match parse_vbmeta(input) {
        Ok(image) => image,
        Err(error) => return format!("{error} {error:?}"),
    };
    let expected = [ExpectedPartition::new("boot", CheckedBy::Bootloader)];
    let policy = Policy::new(ImageRole::TopLevel)
        .with_expected_key(image.public_key())
        .with_expected_partitions(&expected);
    let report = assess(&image, &policy);
    let mut text = format!("{image:?} {policy:?} {report:?} {:?}", image.descriptors());
    for entry in report.iter() {
        text += &format!("{entry} {entry:?}");
    }
    for item in image.descriptors() {
        text += &format!("{item:?}");
        if let Err(error) = item {
            text += &error.to_string();
        }
    }
    text += &format!("{:?}", coverage(&image, "boot"));
    text += &format!("{:?}", compare_digest(&image, "boot", &[0; 32]));
    text
}

#[track_caller]
fn assert_clean(text: &str) {
    assert!(!text.contains("SECRET"), "{text}");
    assert!(!text.contains(NUMBERS), "{text}");
}

#[test]
fn nothing_from_an_intact_image() {
    let input = marked().build();
    let text = printed(&input);
    assert!(text.contains("PropertyDescriptor") && text.contains("AVB-CMDLINE-OTHER"));
    assert_clean(&text);
}

#[test]
fn nothing_from_a_damaged_image() {
    let intact = marked().build();
    // Header and descriptors; a change in the signature or key has no effect on the rest.
    for position in (0..256).chain(576..1900) {
        for value in [0, 1, 0xFF] {
            let mut input = intact.clone();
            input[position] = value;
            assert_clean(&printed(&input));
        }
    }
}

#[test]
fn a_partition_name_is_printed_only_on_request() {
    let input = marked().build();
    let image = parse_vbmeta(&input).unwrap();
    let Descriptor::Hash(hash) = image.descriptors().next().unwrap().unwrap().descriptor else {
        panic!("not a hash descriptor");
    };
    assert_eq!(hash.partition_name().to_string(), "SECRET");
    assert_eq!(format!("{:?}", hash.partition_name()), "PartitionName(6 bytes)");
}
