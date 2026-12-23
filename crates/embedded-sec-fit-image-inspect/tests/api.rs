//! Reading a FIT through the public types.

mod common;

use common::{good_control, good_fit, strings, N};
use embedded_sec_fit_image_inspect::{
    ControlTree, DataSource, Fit, HashAlgorithm, HashedStrings, List, Number, Padding,
    PublicKeyAlgorithm, ReferenceKind, Required, RequiredMode, Text,
};

#[test]
fn images_are_described() {
    let bytes = good_fit().dtb();
    let fit = Fit::parse(&bytes).unwrap();
    let kernel = fit.image(b"kernel").unwrap();
    assert_eq!(kernel.image_type().value().unwrap(), "kernel");
    assert_eq!(kernel.arch().value().unwrap(), "arm64");
    assert_eq!(kernel.os().value().unwrap(), "linux");
    assert_eq!(kernel.compression().value().unwrap(), "none");
    assert_eq!(fit.image(b"fdt-1").unwrap().os(), Text::Missing);
    let hash = kernel.hashes().next().unwrap();
    assert_eq!(hash.algorithm(), Some(HashAlgorithm::Sha256));
    assert_eq!(hash.value(), Some(&[0x11; 32][..]));
    assert!(fit.image(b"kern").is_none());
}

#[test]
fn configurations_are_described() {
    let bytes = good_fit().dtb();
    let fit = Fit::parse(&bytes).unwrap();
    let configuration = fit.default_configuration().unwrap();
    let kinds: Vec<_> = configuration.references().map(|property| property.kind).collect();
    assert_eq!(kinds, [ReferenceKind::Kernel, ReferenceKind::Fdt]);
    assert_eq!(configuration.compatible(), List::Missing);

    let signature = configuration.signatures().next().unwrap();
    let algorithm = signature.algorithm().unwrap();
    assert_eq!(algorithm.public_key, PublicKeyAlgorithm::Rsa(2048));
    assert_eq!(signature.key_name_hint().value().unwrap(), "dev");
    assert_eq!(signature.padding(), Padding::Default);
    assert_eq!(signature.value().map(<[u8]>::len), Some(256));
    assert_eq!(signature.lists_node(&[]), Some(true));
    let images = fit.images_node().unwrap().name();
    let kernel = fit.image(b"kernel").unwrap().name();
    assert_eq!(signature.lists_node(&[images, kernel]), Some(true));
    assert_eq!(signature.lists_node(&[kernel]), Some(false));
    assert!(matches!(signature.hashed_strings(), HashedStrings::Region { start: 0, .. }));
}

#[test]
fn the_first_of_two_equal_nodes_is_found() {
    let mut fit = good_fit();
    let mut copy = fit.at("images/kernel").clone();
    copy.set_text("os", "other");
    fit.at("images").children.push(copy);
    let bytes = fit.dtb();
    let fit = Fit::parse(&bytes).unwrap();
    assert_eq!(fit.images().count(), 3);
    assert_eq!(fit.image(b"kernel").unwrap().os().value().unwrap(), "linux");
}

#[test]
fn the_source_of_the_data_follows_u_boot() {
    let mut fit = good_fit();
    let kernel = fit.at("images/kernel");
    kernel.set_cell("data-offset", 5);
    kernel.set_cell("data-size", 7);
    let bytes = fit.dtb();
    let total = bytes.len() as u64;
    let parsed = Fit::parse(&bytes).unwrap();
    let data = parsed.image_data(&parsed.image(b"kernel").unwrap());
    assert_eq!(data.source, DataSource::Offset);
    // The tree is rounded up to a multiple of four first.
    assert_eq!(data.start, Some(total.next_multiple_of(4) + 5));
    assert_eq!((data.len, data.inside_input), (Some(7), Some(false)));
    assert!(data.contradictory); // `data` is still there

    fit.at("images/kernel").set_cell("data-position", 3);
    let bytes = fit.dtb();
    let parsed = Fit::parse(&bytes).unwrap();
    let data = parsed.image_data(&parsed.image(b"kernel").unwrap());
    assert_eq!((data.source, data.start), (DataSource::Position, Some(3)));
    assert!(data.inside_tree);

    let data = parsed.image_data(&parsed.image(b"fdt-1").unwrap());
    assert_eq!((data.source, data.start, data.len), (DataSource::Embedded, None, Some(16)));
    assert!(!data.contradictory);
}

#[test]
fn keys_are_described() {
    let bytes = good_control().dtb();
    let control = ControlTree::parse(&bytes).unwrap();
    assert_eq!(control.required_mode(), RequiredMode::All);
    let key = control.keys().next().unwrap();
    assert_eq!(key.name(), "key-dev");
    assert_eq!(key.required(), Required::Configuration);
    assert_eq!(key.rsa_bits(), Number::Value(2048));
    assert_eq!(key.is_complete(), Some(true));
}

#[test]
fn an_unknown_key_algorithm_has_no_completeness() {
    let mut control = good_control();
    control.at("signature/key-dev").set_text("algo", "sha256,other");
    let bytes = control.dtb();
    let control = ControlTree::parse(&bytes).unwrap();
    assert_eq!(control.keys().next().unwrap().is_complete(), None);
}

#[test]
fn a_tree_that_is_no_fit_is_still_read() {
    let bytes = N::new("").prop("compatible", &strings(&["a", "b"])).dtb();
    let fit = Fit::parse(&bytes).unwrap();
    assert!(fit.images_node().is_none());
    assert_eq!(fit.images().count(), 0);
    assert_eq!(fit.default_name(), Text::Missing);
    assert_eq!(fit.tree().root().list("compatible").contains(b"b"), Some(true));
}
