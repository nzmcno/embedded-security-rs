//! One change to a good FIT or control tree, and the exact list of findings that follows from it.

mod common;

use common::{good_control, good_fit, image, set_header_word, signature, strings, N, SIGNED_NODES};
use embedded_sec_fit_image_inspect::FindingKind::{self, *};
use embedded_sec_fit_image_inspect::{
    inspect, Enforcement, Error, Policy, Severity, SigningScheme,
};

const CONFIGURATION: &str = "configurations/conf-1";
const SIGNATURE: &str = "configurations/conf-1/signature-1";
const KERNEL: &str = "images/kernel";
const HASH: &str = "images/kernel/hash-1";
const KEY: &str = "signature/key-dev";

fn kinds(fit: &[u8], control: Option<&[u8]>) -> Vec<FindingKind> {
    let report = inspect(fit, control, &Policy::DEFAULT).unwrap();
    common::exercise(&report);
    report.findings().map(|finding| finding.kind).collect()
}

/// Applies the change to the good FIT and the good control tree.
#[track_caller]
fn check(change: impl FnOnce(&mut N, &mut N), expected: &[FindingKind]) {
    let (mut fit, mut control) = (good_fit(), good_control());
    change(&mut fit, &mut control);
    assert_eq!(kinds(&fit.dtb(), Some(&control.dtb())), expected);
}

fn without(entry: &str) -> Vec<u8> {
    let rest: Vec<&str> = SIGNED_NODES.into_iter().filter(|node| *node != entry).collect();
    assert_eq!(rest.len(), SIGNED_NODES.len() - 1);
    strings(&rest)
}

#[test]
fn a_completely_signed_fit_has_one_note() {
    check(|_, _| {}, &[SignaturesNotVerified]);
    let (fit, control) = (good_fit().dtb(), good_control().dtb());
    let report = inspect(&fit, Some(&control), &Policy::DEFAULT).unwrap();
    let summary = report.summary();
    assert_eq!((summary.images, summary.images_with_signature), (2, 0));
    assert_eq!((summary.configurations, summary.configurations_with_signature), (1, 1));
    assert_eq!(summary.default_configuration.unwrap(), "conf-1");
    assert_eq!(summary.signing, SigningScheme::AllConfigurations);
    assert_eq!(summary.enforcement, Enforcement::Configurations);
    assert!(report.is_complete());
}

// Structure

#[test]
fn a_total_size_beyond_the_input() {
    let mut fit = good_fit().dtb();
    let total = u32::try_from(fit.len()).unwrap();
    set_header_word(&mut fit, 1, total + 4);
    let control = good_control().dtb();
    assert_eq!(kinds(&fit, Some(&control)), [InputShorterThanTree, SignaturesNotVerified]);
}

#[test]
fn a_structure_block_without_its_end() {
    // Four bytes less: the end token is gone, every node is still there.
    let mut fit = good_fit().dtb();
    let size = common::header_word(&fit, 9);
    set_header_word(&mut fit, 9, size - 4);
    let control = good_control().dtb();
    assert_eq!(kinds(&fit, Some(&control)), [StructureDamaged, SignaturesNotVerified]);
    let report = inspect(&fit, Some(&control), &Policy::DEFAULT).unwrap();
    assert!(!report.is_complete());
}

#[test]
fn words_after_the_end_token() {
    let fit = good_fit().dtb_with_tail(&[1, 0, 2, 9]);
    let control = good_control().dtb();
    assert_eq!(kinds(&fit, Some(&control)), [TrailingStructureData, SignaturesNotVerified]);
}

#[test]
fn a_property_after_a_subnode() {
    check(
        |fit, _| fit.at(KERNEL).late.push(("load".into(), vec![0; 4])),
        &[PropertyAfterSubnode, SignaturesNotVerified],
    );
}

#[test]
fn duplicate_nodes() {
    check(
        |fit, _| {
            let copy = fit.at(KERNEL).clone();
            fit.at("images").children.push(copy);
        },
        &[DuplicateNode, SignaturesNotVerified],
    );
}

#[test]
fn a_node_with_a_unit_address_that_comes_first_replaces_the_signed_one() {
    // `kernel` now leads to `kernel@1`, which the signature does not list.
    check(
        |fit, _| fit.at("images").children.insert(0, image("kernel@1", "kernel")),
        &[AliasedNode, UnitAddress, ImageNotCovered, HashNotCovered, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at("images").children.push(image("kernel@1", "kernel")),
        &[AliasedNode, UnitAddress, SignaturesNotVerified],
    );
}

#[test]
fn a_property_that_occurs_twice() {
    check(
        |fit, _| fit.at(KERNEL).props.push(("type".into(), strings(&["firmware"]))),
        &[DuplicateProperty, SignaturesNotVerified],
    );
}

#[test]
fn an_empty_budget_is_reported() {
    let (fit, control) = (good_fit().dtb(), good_control().dtb());
    let policy = Policy::DEFAULT.with_max_work(0);
    let report = inspect(&fit, Some(&control), &policy).unwrap();
    assert!(report.finding(AnalysisIncomplete).is_some());
    assert!(!report.is_complete());
}

#[test]
fn thousands_of_siblings_exhaust_the_default_budget() {
    // Each empty image is two tokens. 2000 siblings cost 2000 * 4000 units, more than 4,000,000.
    let mut fit = good_fit();
    for index in 0..2000 {
        fit.at("images").children.push(N::new(&format!("i{index}")));
    }
    let fit = fit.dtb();
    let report = inspect(&fit, None, &Policy::DEFAULT).unwrap();
    assert!(report.finding(AnalysisIncomplete).is_some());
}

#[test]
fn every_look_at_a_long_signature_node_is_paid_for() {
    // Each of 2000 references looks at `hashed-nodes` twice (image and hash) and pays for five looks.
    let mut fit = good_fit();
    fit.at(CONFIGURATION).set("kernel", &strings(&["kernel"; 2000]));
    let short = fit.dtb();
    let report = inspect(&short, None, &Policy::DEFAULT).unwrap();
    assert!(report.finding(AnalysisIncomplete).is_none());
    // 1000 properties in front of it: 2000 * 5 * 1000 units, more than 4,000,000. The search for duplicates
    // in the node takes only about 1,000,000.
    for index in 0..1000 {
        fit.at(SIGNATURE).props.insert(0, (format!("p{index}"), Vec::new()));
    }
    let long = fit.dtb();
    let report = inspect(&long, None, &Policy::DEFAULT).unwrap();
    assert!(report.finding(AnalysisIncomplete).is_some());
}

// Images

#[test]
fn no_images() {
    check(
        |fit, _| fit.remove_child("images"),
        &[NoImages, ConfigurationWithoutImages, ReferenceUnresolved, SignaturesNotVerified],
    );
}

#[test]
fn an_image_without_data() {
    check(|fit, _| fit.at(KERNEL).remove("data"), &[ImageDataMissing, SignaturesNotVerified]);
    check(|fit, _| fit.at(KERNEL).set("data", &[]), &[ImageDataMissing, SignaturesNotVerified]);
}

fn external(fit: &mut N, property: &str, value: u32) {
    let kernel = fit.at(KERNEL);
    kernel.remove("data");
    kernel.set_cell(property, value);
    kernel.set_cell("data-size", 16);
}

#[test]
fn external_data() {
    // Nothing follows the tree.
    check(
        |fit, _| external(fit, "data-offset", 0),
        &[ImageDataOutsideInput, ExternalImageData, SignaturesNotVerified],
    );
    // Position 0 is the header of the tree itself.
    check(
        |fit, _| external(fit, "data-position", 0),
        &[ImageDataInsideTree, ExternalImageData, SignaturesNotVerified],
    );
    let mut fit = good_fit();
    external(&mut fit, "data-offset", 0);
    let mut fit = fit.dtb();
    common::pad(&mut fit); // the data starts at a multiple of four
    fit.extend_from_slice(&[0; 16]);
    let control = good_control().dtb();
    assert_eq!(kinds(&fit, Some(&control)), [ExternalImageData, SignaturesNotVerified]);
    fit.pop();
    assert_eq!(
        kinds(&fit, Some(&control)),
        [ImageDataOutsideInput, ExternalImageData, SignaturesNotVerified]
    );
}

#[test]
fn contradictory_data_properties() {
    check(
        |fit, _| fit.at(KERNEL).set("data-offset", &[0, 0]),
        &[ImageDataContradictory, SignaturesNotVerified],
    );
    check(
        |fit, _| {
            external(fit, "data-offset", 0);
            fit.at(KERNEL).remove("data-size");
        },
        &[ImageDataContradictory, ExternalImageData, SignaturesNotVerified],
    );
}

#[test]
fn an_image_that_nobody_uses() {
    check(
        |fit, _| fit.at("images").children.push(image("spare", "ramdisk")),
        &[ImageNotReferenced, SignaturesNotVerified],
    );
}

#[test]
fn an_image_without_a_hash() {
    check(
        |fit, _| fit.at(KERNEL).remove_child("hash-1"),
        &[ImageWithoutHash, SignaturesNotVerified],
    );
}

#[test]
fn unusable_hashes() {
    let expected = [HashUnusable, SignaturesNotVerified];
    check(|fit, _| fit.at(HASH).set("value", &[0; 31]), &expected);
    check(|fit, _| fit.at(HASH).remove("value"), &expected);
    check(|fit, _| fit.at(HASH).remove("algo"), &expected);
    check(|fit, _| fit.at(HASH).set("algo", b"sha256"), &expected); // no NUL
}

#[test]
fn a_hash_that_u_boot_ignores() {
    check(
        |fit, _| fit.at(HASH).set_cell("uboot-ignore", 1),
        &[HashIgnored, SignaturesNotVerified],
    );
    check(|fit, _| fit.at(HASH).set_cell("uboot-ignore", 0), &[SignaturesNotVerified]);
}

#[test]
fn hash_strength() {
    let cases = [
        ("crc32", 4, ChecksumOnly),
        ("md5", 16, WeakImageHash),
        ("sha1", 20, WeakImageHash),
        ("sm3_256", 32, ImageHashNotJudged),
        ("blake3", 7, ImageHashNotJudged),
    ];
    for (algorithm, len, kind) in cases {
        check(
            |fit, _| {
                fit.at(HASH).set_text("algo", algorithm);
                fit.at(HASH).set("value", &vec![0; len]);
            },
            &[kind, SignaturesNotVerified],
        );
    }
}

#[test]
fn a_crc_next_to_a_strong_hash_is_not_weak_but_has_to_be_signed() {
    check(
        |fit, _| {
            let hash = N::new("hash-2").text("algo", "crc32").prop("value", &[0; 4]);
            fit.at(KERNEL).children.push(hash);
        },
        &[HashNotCovered, SignaturesNotVerified],
    );
}

// Configurations

#[test]
fn no_configurations() {
    check(|fit, _| fit.remove_child("configurations"), &[NoConfigurations, NothingSigned]);
    check(
        |fit, _| fit.at("configurations").children.clear(),
        &[ImageNotReferenced, NoConfigurations, NothingSigned],
    );
}

#[test]
fn default_configuration() {
    check(
        |fit, _| fit.at("configurations").remove("default"),
        &[DefaultMissing, SignaturesNotVerified],
    );
    let unresolved = [DefaultUnresolved, SignaturesNotVerified];
    check(|fit, _| fit.at("configurations").set_text("default", "conf-9"), &unresolved);
    check(|fit, _| fit.at("configurations").set("default", b"conf-1"), &unresolved); // no NUL
    check(
        |fit, _| fit.at("configurations").set_text("default", "conf-1#overlay"),
        &[SignaturesNotVerified],
    );
}

#[test]
fn references() {
    check(
        |fit, _| {
            fit.at(CONFIGURATION).remove("kernel");
            fit.at(CONFIGURATION).remove("fdt");
        },
        &[ImageNotReferenced, ConfigurationWithoutImages, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(CONFIGURATION).set_text("fdt", "fdt-9"),
        &[ImageNotReferenced, ReferenceUnresolved, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(CONFIGURATION).set("fdt", &[]),
        &[ImageNotReferenced, ReferenceMalformed, SignaturesNotVerified],
    );
}

#[test]
fn a_reference_list_with_a_damaged_end_is_serious() {
    // U-Boot finds `kernel` in it by index, but neither the signer nor U-Boot 2026.04 can count the list.
    let mut fit = good_fit();
    fit.at(CONFIGURATION).set("kernel", b"kernel\0x");
    let (fit, control) = (fit.dtb(), good_control().dtb());
    assert_eq!(
        kinds(&fit, Some(&control)),
        [ImageNotReferenced, ReferenceMalformed, SignaturesNotVerified]
    );
    let report = inspect(&fit, Some(&control), &Policy::DEFAULT).unwrap();
    assert_eq!(report.highest_severity(), Some(Severity::High));
}

#[test]
fn unknown_configuration_properties() {
    check(
        |fit, _| fit.at(CONFIGURATION).set_text("note", "hello"),
        &[UnknownProperty, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(CONFIGURATION).set("note", &[]),
        &[UnknownProperty, SignaturesNotVerified],
    );
    // It leads to an image, so it is a reference.
    check(
        |fit, _| fit.at(CONFIGURATION).set_text("optee", "kernel"),
        &[SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(CONFIGURATION).set("optee", &strings(&["kernel", "gone"])),
        &[ReferenceUnresolved, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(CONFIGURATION).set_text("cmdline", "quiet"),
        &[SignaturesNotVerified],
    );
}

// Signatures

#[test]
fn nothing_is_signed() {
    check(|fit, _| fit.at(CONFIGURATION).remove_child("signature-1"), &[NothingSigned]);
    check(
        |fit, _| fit.at(SIGNATURE).remove("value"),
        &[NothingSigned, SignatureWithoutValue],
    );
}

#[test]
fn only_images_are_signed() {
    check(
        |fit, _| {
            fit.at(CONFIGURATION).remove_child("signature-1");
            fit.at(KERNEL).children.push(signature());
            fit.at("images/fdt-1").children.push(signature());
        },
        &[OnlyImagesSigned, SignaturesNotVerified],
    );
    check(
        |fit, _| {
            fit.at(CONFIGURATION).remove_child("signature-1");
            fit.at(KERNEL).children.push(signature());
        },
        &[OnlyImagesSigned, ImageUnsigned, SignaturesNotVerified],
    );
}

#[test]
fn one_configuration_is_not_signed() {
    let mut fit = good_fit();
    let mut second = fit.at(CONFIGURATION).clone();
    second.name = "conf-2".into();
    second.remove_child("signature-1");
    fit.at("configurations").children.push(second);
    let (fit, control) = (fit.dtb(), good_control().dtb());
    assert_eq!(kinds(&fit, Some(&control)), [ConfigurationUnsigned, SignaturesNotVerified]);
    let report = inspect(&fit, Some(&control), &Policy::DEFAULT).unwrap();
    assert_eq!(report.summary().signing, SigningScheme::SomeConfigurations);
    let finding = report.finding(ConfigurationUnsigned).unwrap();
    assert_eq!(finding.first.to_string(), "/configurations/conf-2");
}

#[test]
fn signature_algorithms() {
    // Without an algorithm the signature cannot match the key either.
    check(
        |fit, _| fit.at(SIGNATURE).remove("algo"),
        &[SignatureAlgorithmUnknown, NoSignatureForKey, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(SIGNATURE).set_text("padding", "none"),
        &[SignatureAlgorithmUnknown, SignaturesNotVerified],
    );
    check(|fit, _| fit.at(SIGNATURE).set_text("padding", "pss"), &[SignaturesNotVerified]);
    check(
        |fit, control| {
            fit.at(SIGNATURE).set_text("algo", "sha1,rsa2048");
            control.at(KEY).set_text("algo", "sha1,rsa2048");
        },
        &[WeakSignatureHash, WeakKey, SignaturesNotVerified],
    );
    check(
        |fit, control| {
            fit.at(SIGNATURE).set_text("algo", "sha256,rsa1024");
            fit.at(SIGNATURE).set("value", &[0; 128]);
            control.at(KEY).set_text("algo", "sha256,rsa1024");
            control.at(KEY).set_cell("rsa,num-bits", 1024);
        },
        &[ShortRsaKey, WeakKey, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(SIGNATURE).set("value", &[0; 255]),
        &[SignatureLengthWrong, SignaturesNotVerified],
    );
}

#[test]
fn the_caller_sets_the_rsa_limit() {
    let (fit, control) = (good_fit().dtb(), good_control().dtb());
    let policy = Policy::DEFAULT.with_min_rsa_bits(3072);
    let report = inspect(&fit, Some(&control), &policy).unwrap();
    assert!(report.finding(ShortRsaKey).is_some());
    assert!(report.finding(WeakKey).is_some());
}

#[test]
fn coverage() {
    let set = |value: Vec<u8>| {
        move |fit: &mut N, _: &mut N| fit.at(SIGNATURE).set("hashed-nodes", &value)
    };
    check(set(without("/")), &[ConfigurationNotCovered, SignaturesNotVerified]);
    check(
        set(without("/configurations/conf-1")),
        &[ConfigurationNotCovered, SignaturesNotVerified],
    );
    check(set(without("/images/fdt-1")), &[ImageNotCovered, SignaturesNotVerified]);
    check(set(without("/images/fdt-1/hash-1")), &[HashNotCovered, SignaturesNotVerified]);
    check(set(Vec::new()), &[CoverageNotRecorded, SignaturesNotVerified]);
    check(
        |fit, _| fit.at(SIGNATURE).remove("hashed-nodes"),
        &[CoverageNotRecorded, SignaturesNotVerified],
    );
}

#[test]
fn an_image_added_after_signing_is_not_covered() {
    check(
        |fit, _| {
            fit.at("images").children.push(image("initrd", "ramdisk"));
            fit.at(CONFIGURATION).set_text("ramdisk", "initrd");
        },
        &[ImageNotCovered, HashNotCovered, SignaturesNotVerified],
    );
}

#[test]
fn coverage_of_other_subnodes() {
    check(
        |fit, _| fit.at(KERNEL).children.push(N::new("dm-verity")),
        &[VerityNotCovered, SignaturesNotVerified],
    );
    check(
        |fit, _| fit.at(KERNEL).children.push(N::new("cipher").text("algo", "aes256")),
        &[SubnodeNotCovered, SignaturesNotVerified],
    );
    check(
        |fit, _| {
            let request = N::new("random").text("compatible", "vbe,random-rand");
            fit.at(KERNEL).children.push(request);
        },
        &[SubnodeNotCovered, SignaturesNotVerified],
    );
}

#[test]
fn sign_images() {
    check(
        |fit, _| fit.at(SIGNATURE).set("sign-images", &strings(&["kernel", "fdt"])),
        &[SignaturesNotVerified],
    );
    let incomplete = [SignImagesIncomplete, SignaturesNotVerified];
    check(|fit, _| fit.at(SIGNATURE).set_text("sign-images", "kernel"), &incomplete);
    check(|fit, _| fit.at(SIGNATURE).set("sign-images", &[]), &incomplete);
}

#[test]
fn hashed_strings() {
    let bad = [HashedStringsUnusable, SignaturesNotVerified];
    check(|fit, _| fit.at(SIGNATURE).remove("hashed-strings"), &bad);
    check(|fit, _| fit.at(SIGNATURE).set("hashed-strings", &[0; 7]), &bad);
    check(|fit, _| fit.at(SIGNATURE).set("hashed-strings", &[0, 0, 0, 0, 0, 0, 0, 1]), &bad);
    check(|fit, _| fit.at(SIGNATURE).set("hashed-strings", &[0, 0, 0, 4, 0, 0, 0, 200]), &bad);
    check(|fit, _| fit.at(SIGNATURE).set("hashed-strings", &[0, 0, 0, 0, 0, 1, 0, 0]), &bad);

    // The last covered name is `fdt` of the configuration. `key-name-hint` follows it in the strings
    // block and belongs to the signature node, which is not covered.
    let dtb = good_fit().dtb();
    let block = &dtb[common::header_word(&dtb, 3) as usize..];
    let end = block.windows(14).position(|window| window == b"key-name-hint\0").unwrap();
    for (size, expected) in [(end, &[SignaturesNotVerified][..]), (end - 1, &bad[..])] {
        let mut value = vec![0; 4];
        value.extend_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
        check(|fit, _| fit.at(SIGNATURE).set("hashed-strings", &value), expected);
    }
}

// Control tree

fn enforcement(change: impl FnOnce(&mut N)) -> Enforcement {
    let mut control = good_control();
    change(&mut control);
    let (fit, control) = (good_fit().dtb(), control.dtb());
    let report = inspect(&fit, Some(&control), &Policy::DEFAULT).unwrap();
    report.summary().enforcement
}

#[test]
fn control_tree_missing_or_unreadable() {
    let fit = good_fit().dtb();
    assert_eq!(kinds(&fit, None), [ControlNotSupplied, SignaturesNotVerified]);
    assert_eq!(kinds(&fit, Some(&[0; 64])), [ControlUnreadable, SignaturesNotVerified]);
    let report = inspect(&fit, Some(&[0; 64]), &Policy::DEFAULT).unwrap();
    assert_eq!(report.control_error(), Some(Error::BadMagic));
    assert_eq!(report.summary().enforcement, Enforcement::Unknown);
    assert!(!report.is_complete());
}

#[test]
fn a_damaged_control_tree_proves_nothing() {
    let fit = good_fit().dtb();
    let mut control = good_control().dtb();
    let size = common::header_word(&control, 9);
    set_header_word(&mut control, 9, size - 4);
    assert_eq!(kinds(&fit, Some(&control)), [ControlDamaged, SignaturesNotVerified]);
    let report = inspect(&fit, Some(&control), &Policy::DEFAULT).unwrap();
    assert_eq!(report.summary().enforcement, Enforcement::Unknown);
}

#[test]
fn ambiguous_control_tree() {
    let expected = [ControlAmbiguous, SignaturesNotVerified];
    check(
        |_, control| {
            let copy = control.at(KEY).clone();
            control.at("signature").children.push(copy);
        },
        &expected,
    );
    check(
        |_, control| {
            let copy = control.at("signature").clone();
            control.children.push(copy);
        },
        &expected,
    );
    check(
        |_, control| control.at(KEY).props.push(("required".into(), strings(&["image"]))),
        &expected,
    );
}

#[test]
fn no_key_or_no_required_key() {
    check(|_, control| control.remove_child("signature"), &[NoKeys, SignaturesNotVerified]);
    check(
        |_, control| control.at("signature").children.clear(),
        &[NoKeys, SignaturesNotVerified],
    );
    check(
        |_, control| control.at(KEY).remove("required"),
        &[NoRequiredKey, SignaturesNotVerified],
    );
    check(
        |_, control| control.at(KEY).set_text("required", "image"),
        &[OnlyImageKeysRequired, SignaturesNotVerified],
    );
    for value in [&b"config\0"[..], b"conf"] {
        check(
            |_, control| control.at(KEY).set("required", value),
            &[NoRequiredKey, RequiredUnrecognised, SignaturesNotVerified],
        );
    }
    assert_eq!(enforcement(|control| control.remove_child("signature")), Enforcement::Nothing);
    assert_eq!(enforcement(|control| control.at(KEY).remove("required")), Enforcement::Nothing);
    assert_eq!(
        enforcement(|control| control.at(KEY).set_text("required", "image")),
        Enforcement::ImagesOnly
    );
}

fn ecdsa_key(required: bool) -> N {
    let key = N::new("key-other")
        .text("algo", "sha256,ecdsa256")
        .text("ecdsa,curve", "prime256v1")
        .prop("ecdsa,x-point", &[1; 32])
        .prop("ecdsa,y-point", &[2; 32]);
    if required {
        key.text("required", "conf")
    } else {
        key
    }
}

#[test]
fn several_keys() {
    check(
        |_, control| control.at("signature").children.push(ecdsa_key(false)),
        &[KeyNotRequired, SignaturesNotVerified],
    );
    // Both are required, but the configuration has only an RSA signature.
    check(
        |_, control| control.at("signature").children.push(ecdsa_key(true)),
        &[NoSignatureForKey, SignaturesNotVerified],
    );
    check(
        |_, control| {
            control.at("signature").set_text("required-mode", "any");
            control.at("signature").children.push(ecdsa_key(true));
        },
        &[AnyKeyAccepted, SignaturesNotVerified],
    );
}

#[test]
fn required_mode() {
    check(
        |_, control| control.at("signature").set_text("required-mode", "one"),
        &[RequiredModeUnrecognised, SignaturesNotVerified],
    );
    // With one required key `any` means the same as `all`.
    for mode in ["any", "all"] {
        check(
            |_, control| control.at("signature").set_text("required-mode", mode),
            &[SignaturesNotVerified],
        );
    }
}

#[test]
fn unusable_keys() {
    check(
        |_, control| control.at(KEY).set_cell("rsa,num-bits", 4096),
        &[KeyUnusable, SignaturesNotVerified],
    );
    check(
        |_, control| control.at(KEY).remove("rsa,modulus"),
        &[KeyUnusable, SignaturesNotVerified],
    );
    check(
        |_, control| control.at(KEY).set_text("algo", "sha256,other"),
        &[KeyUnusable, NoSignatureForKey, SignaturesNotVerified],
    );
}

#[test]
fn a_key_with_another_algorithm() {
    check(
        |_, control| {
            control.at(KEY).set_text("algo", "sha256,rsa4096");
            control.at(KEY).set_cell("rsa,num-bits", 4096);
        },
        &[NoSignatureForKey, SignaturesNotVerified],
    );
}
