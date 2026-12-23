//! Property tests: no input makes the public API panic, and what is reported
//! about an input is consistent.

mod common;

use common::*;
use embedded_sec_suit_manifest_inspect::{
    assess, parse, AssessPolicy, Command, CommandSet, DigestCheck, Finding, Section, SectionState,
    MAX_FINDINGS,
};
use proptest::prelude::*;

/// Uses most forms the crate decodes: two components, a severed section, text,
/// a dependency, nested sequences and two authentication blocks.
fn rich() -> Vec<u8> {
    let mut spec = Spec::clean();
    spec.components(2);
    spec.common.insert(1, map(&[(int(1), map(&[]))]));
    let check = bytes(&sequence(&[(12, int(1)), (3, int(15))]));
    let mut commands = vec![(12, array(&[int(0), int(1)]))];
    commands.extend(Spec::fetch());
    commands.extend([
        (15, array(&[check.clone(), check.clone(), nil()])),
        (32, check),
        (34, map(&[(int(0), parameters(&[(13, boolean(true)), (14, int(9))]))])),
        (35, map(&[(int(0), array(&[int(3)]))])),
        (-300, nil()),
    ]);
    spec.commands(20, &commands);
    let install = spec.sever(20);
    spec.members.insert(0, (int(20), install));
    spec.manifest.insert(23, bytes(&map(&[(text("en"), map(&[]))])));
    spec.blocks.push(tag(98, &array(&[bytes(&[]), map(&[]), nil(), array(&[array(&[
        bytes(&map(&[alg(-48)])),
        map(&[kid()]),
        bytes(&[0x44; 8]),
    ])])])));
    spec.build()
}

fn exercise(input: &[u8]) {
    let envelope = match parse(input) {
        Ok(envelope) => envelope,
        Err(error) => {
            assert!(error.offset() <= input.len());
            let _ = format!("{error}");
            return;
        }
    };
    let _ = format!("{envelope:?} {:?}", envelope.integrated());

    let forbidden =
        Command::KNOWN.iter().fold(CommandSet::EMPTY, |set, command| set.with(*command));
    let policy = AssessPolicy::new().with_forbidden(forbidden);
    let findings = assess(&envelope, &policy);
    assert!(findings.len() < MAX_FINDINGS, "the list must never be full");

    let mut seen = CommandSet::EMPTY;
    for section in Section::ALL {
        if envelope.section(section) == SectionState::Absent {
            assert!(envelope.commands(section).is_none());
        }
        for step in envelope.commands(section).into_iter().flatten() {
            assert!(step.offset() < input.len());
            let _ = step.parameters().map(Iterator::count);
            seen = seen.with(step.command());
        }
        let _ = envelope.check_section_digest(section);
    }
    // The listing and the findings see the same commands.
    let reported = findings.iter().find_map(|finding| match finding {
        Finding::ForbiddenCommand(set) => Some(*set),
        _ => None,
    });
    assert_eq!(reported.unwrap_or_default(), seen);

    let has_block = envelope.authentication().is_some_and(|a| a.block_count() > 0);
    let no_block = findings
        .iter()
        .any(|f| matches!(f, Finding::AuthMissing | Finding::AuthNoBlock));
    assert_eq!(has_block, !no_block);
    if envelope.check_manifest_digest() == DigestCheck::Mismatch {
        assert!(findings.iter().any(|f| f.code() == "SUIT-DIGEST-MISMATCH"));
    }
    for index in 0..=u8::MAX {
        let count = envelope.manifest().map_or(0, |m| m.component_count());
        assert_eq!(envelope.component(index).is_some(), index < count);
    }
}

#[test]
fn the_rich_envelope_is_described() {
    let input = rich();
    assert!(parse(&input).is_ok());
    exercise(&input);
}

proptest! {
    #[test]
    fn arbitrary_bytes(input in proptest::collection::vec(any::<u8>(), 0..512)) {
        exercise(&input);
    }

    #[test]
    fn arbitrary_manifest(content in proptest::collection::vec(any::<u8>(), 0..256)) {
        exercise(&envelope(&[(int(3), bytes(&content))]));
    }

    #[test]
    fn arbitrary_install_sequence(items in proptest::collection::vec(0_i64..40, 0..40)) {
        // Small integers as codes and arguments: mostly well-formed commands.
        let encoded: Vec<_> = items.iter().map(|item| int(*item)).collect();
        let mut spec = Spec::clean();
        spec.manifest.insert(20, bytes(&array(&encoded)));
        exercise(&spec.build());
    }

    #[test]
    fn mutated(position in any::<prop::sample::Index>(), value in any::<u8>()) {
        let mut input = rich();
        let position = position.index(input.len());
        input[position] = value;
        exercise(&input);
    }

    #[test]
    fn truncated_and_spliced(
        first in any::<prop::sample::Index>(),
        second in any::<prop::sample::Index>(),
    ) {
        let input = rich();
        let (first, second) = (first.index(input.len()), second.index(input.len()));
        exercise(&input[..first]);
        exercise(&[&input[..first], &input[second..]].concat());
    }
}
