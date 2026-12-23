//! Text and identifiers from the input do not reach `Debug` or `Display`.
//! Limit: algorithm, tag, command and parameter numbers, lengths and offsets
//! are printed.

mod common;

use common::*;
use embedded_sec_suit_manifest_inspect::{assess, parse, AssessPolicy, Section};

const MARK: &str = "zq-mark-zq";

/// The marker in every place that can hold a string.
fn marked() -> Vec<u8> {
    let mark = MARK.as_bytes();
    let mut spec = Spec::clean();
    spec.common.insert(2, array(&[array(&[bytes(mark)])]));
    spec.manifest.insert(4, text(MARK));
    spec.manifest.insert(5, array(&[bytes(mark)]));
    let uri = parameters(&[
        (18, bytes(mark)),
        (21, text(MARK)),
        (23, bytes(mark)),
        (99, array(&[text(MARK)])),
    ]);
    spec.commands(20, &[(20, uri), (21, int(2)), (3, int(15)), (-300, text(MARK))]);
    spec.manifest.insert(23, bytes(&map(&[(text(MARK), text(MARK))])));
    spec.blocks = vec![sign1(&[alg(-9)], &[(int(4), bytes(mark))], nil())];
    spec.members = vec![(text(MARK), bytes(mark))];
    spec.build()
}

/// Everything the crate can print about an input.
fn printed(input: &[u8]) -> String {
    let envelope = match parse(input) {
        Ok(envelope) => envelope,
        Err(error) => return format!("{error} {error:?}"),
    };
    let mut out = format!(
        "{envelope:?} {:?} {:?} {:?}",
        envelope.manifest(),
        envelope.authentication(),
        envelope.integrated(),
    );
    if let Some(manifest) = envelope.manifest() {
        out += &format!(
            "{:?} {:?}",
            manifest.component_ids().collect::<Vec<_>>(),
            manifest.manifest_component_id()
        );
    }
    for section in Section::ALL {
        out += &format!("{:?}", envelope.section(section));
        for step in envelope.commands(section).into_iter().flatten() {
            out += &format!("{step:?} {:?}", step.parameters());
        }
    }
    for finding in assess(&envelope, &AssessPolicy::new()).iter() {
        out += &format!("{finding} {finding:?}");
    }
    out
}

fn assert_clean(input: &[u8]) {
    let out = printed(input);
    // As text, and as the start of a printed byte list: "zq-m".
    assert!(!out.contains(MARK) && !out.contains("122, 113, 45, 109"), "{out}");
}

#[test]
fn intact_input() {
    let input = marked();
    assert!(parse(&input).is_ok());
    assert_clean(&input);
}

/// With a damaged structure a digest can hold other data.
#[test]
fn digest_bytes() {
    let mark = array(&[int(-16), bytes(MARK.as_bytes())]);
    let mut spec = Spec::clean();
    spec.digest = Some(mark.clone());
    spec.manifest.insert(20, mark);
    let input = spec.build();
    assert!(parse(&input).is_ok());
    assert_clean(&input);
}

#[test]
fn damaged_input() {
    let input = marked();
    for position in 0..input.len() {
        assert_clean(&input[..position]);
        for value in [0x00, 0x40, 0x60, 0xFF] {
            let mut damaged = input.clone();
            damaged[position] = value;
            assert_clean(&damaged);
        }
    }
}
