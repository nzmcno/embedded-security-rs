//! Description of envelopes, structural errors and limits.

mod common;

use common::*;
use embedded_sec_suit_manifest_inspect::{
    parse, Algorithm, AlgorithmHeader, BlockKind, Command, DigestAlgorithm, DigestCheck, ErrorKind,
    Evidence, FetchCheck, NotCheckedReason, Parameter, ParameterValue, Part, Section, SectionState,
    MAX_AUTHENTICATORS, MAX_COMPONENTS, MAX_MAP_ENTRIES, MAX_SEQUENCE_DEPTH,
};

fn error(input: &[u8]) -> (ErrorKind, Part) {
    let error = parse(input).expect_err("must be refused");
    assert!(error.offset() <= input.len());
    (error.kind(), error.part())
}

#[test]
fn builder_gives_the_hand_written_bytes() {
    assert_eq!(Spec::clean().build(), HAND_WRITTEN);
}

#[test]
fn describes_the_hand_written_envelope() {
    let envelope = parse(&HAND_WRITTEN).unwrap();
    assert!(envelope.is_tagged());

    let authentication = envelope.authentication().unwrap();
    assert_eq!(authentication.digest().algorithm(), DigestAlgorithm::Sha256);
    assert_eq!(authentication.digest().length_fits(), Some(true));
    // The signed bytes are the content of the first byte string: offset 9.
    assert_eq!(authentication.signed_bytes(), &HAND_WRITTEN[9..45]);
    assert_eq!(authentication.block_count(), 1);
    let blocks: Vec<_> = authentication.authenticators().collect();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].kind, BlockKind::Sign1);
    assert_eq!(blocks[0].algorithm, AlgorithmHeader::Protected(Algorithm::Esp256));
    assert!(blocks[0].has_key_id && !blocks[0].has_critical);
    assert_eq!(blocks[0].signature_len, Some(64));
    assert_eq!(blocks[0].length_fits(), Some(true));

    let manifest = envelope.manifest().unwrap();
    assert_eq!(manifest.version(), Some(1));
    assert_eq!(manifest.sequence_number(), Some(7));
    assert_eq!(manifest.reference_uri(), None);
    assert_eq!(manifest.component_count(), 1);
    let first = manifest.component_ids().next().unwrap();
    assert_eq!(first.segments().collect::<Vec<_>>(), [&[0x00_u8][..]]);
    assert_eq!(manifest.digest_input(), Spec::clean().manifest_bytes());

    assert_eq!(envelope.section(Section::Install), SectionState::Inline);
    assert_eq!(envelope.section(Section::Text), SectionState::Absent);
    assert!(envelope.commands(Section::Text).is_none());
    let install: Vec<_> = envelope.commands(Section::Install).unwrap().collect();
    let commands: Vec<_> = install.iter().map(|step| step.command()).collect();
    assert_eq!(commands, [Command::OverrideParameters, Command::Fetch, Command::ImageMatch]);
    assert_eq!(install[1].argument_uint(), Some(2));
    // The install array starts at 258 - 9 (integrated payload) - 12 = 237.
    assert_eq!(install[0].offset(), 238);
    let entry = install[0].parameters().unwrap().next().unwrap();
    assert_eq!(entry.parameter, Some(Parameter::Uri));
    assert_eq!(entry.value, ParameterValue::Text("#fw"));

    let member = envelope.integrated().next().unwrap();
    assert_eq!(member.name(), "#fw");
    assert_eq!(member.content(), [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(member.offset(), 254);
    assert!(!member.looks_like_envelope());

    let component = envelope.component(0).unwrap();
    assert_eq!(component.digest, Evidence::Seen);
    assert_eq!(component.size, Evidence::Seen);
    assert_eq!(component.fetched, Evidence::Seen);
    assert_eq!(component.fetch_check, FetchCheck::NothingOpen);
    assert!(envelope.component(1).is_none());
}

#[test]
fn manifest_digest_is_checked_only_with_the_feature() {
    let envelope = parse(&HAND_WRITTEN).unwrap();
    let expected = if cfg!(feature = "sha2") {
        DigestCheck::Matches
    } else {
        DigestCheck::NotChecked(NotCheckedReason::FeatureDisabled)
    };
    assert_eq!(envelope.check_manifest_digest(), expected);
    assert_eq!(
        envelope.check_section_digest(Section::Install),
        DigestCheck::NotChecked(NotCheckedReason::NothingToCompare)
    );
}

#[test]
fn every_truncation_is_refused() {
    for len in 0..HAND_WRITTEN.len() {
        let (kind, part) = error(&HAND_WRITTEN[..len]);
        assert_eq!((kind, part), (ErrorKind::Truncated, Part::Envelope), "length {len}");
    }
}

#[test]
fn debug_output_has_no_input_strings() {
    let mut spec = Spec::clean();
    spec.manifest.insert(4, text("https://user:secret@example.com/m"));
    spec.members.push((text("#secret-name"), bytes(b"secret")));
    let input = spec.build();
    let envelope = parse(&input).unwrap();
    let steps: Vec<_> = envelope.commands(Section::Install).unwrap().collect();
    let printed = format!(
        "{envelope:?} {:?} {steps:?} {:?} {:?}",
        envelope.manifest(),
        envelope.integrated(),
        steps[0].parameters(),
    );
    assert!(!printed.contains("secret") && !printed.contains("#fw"), "{printed}");
    assert_eq!(
        envelope.manifest().unwrap().reference_uri(),
        Some("https://user:secret@example.com/m")
    );
}

#[test]
fn outer_structure() {
    let manifest = Spec::clean().manifest_bytes();
    assert_eq!(error(&tag(1070, &map(&[]))).0, ErrorKind::BareManifest);
    assert_eq!(error(&tag(18, &map(&[]))).0, ErrorKind::UnexpectedTag(18));
    assert_eq!(
        error(&tag(107, &array(&[]))).0,
        ErrorKind::UnexpectedType { expected: "envelope map" }
    );
    // A member that is not a byte string: the manifest without its wrapping.
    assert_eq!(
        error(&envelope(&[(int(3), map(&[]))])).0,
        ErrorKind::UnexpectedType { expected: "byte string" }
    );
    assert!(parse(&envelope(&[(int(3), manifest)])).is_ok());
}

#[test]
fn other_manifest_versions_are_refused_first() {
    // Version 2 with a sequence number that is text: the version is named.
    let manifest = bytes(&map(&[(int(1), int(2)), (int(2), text("x"))]));
    assert_eq!(
        error(&envelope(&[(int(3), manifest)])),
        (ErrorKind::UnsupportedVersion(2), Part::Manifest)
    );
}

#[test]
fn errors_name_the_part() {
    let mut spec = Spec::clean();
    spec.manifest.insert(20, bytes(&array(&[int(3)])));
    assert_eq!(
        error(&spec.build()),
        (ErrorKind::MissingArgument, Part::Section(Section::Install))
    );

    let mut spec = Spec::clean();
    spec.manifest.insert(7, int(1)); // validate cannot be severed
    assert_eq!(
        error(&spec.build()),
        (ErrorKind::UnexpectedType { expected: "byte string" }, Part::Manifest)
    );

    let mut spec = Spec::clean();
    spec.manifest.insert(6, int(1)); // set-version is a byte string
    assert_eq!(
        error(&spec.build()),
        (ErrorKind::UnexpectedType { expected: "byte string" }, Part::Manifest)
    );
    spec.manifest.insert(6, bytes(&[]));
    assert!(parse(&spec.build()).is_ok());

    let mut spec = Spec::clean();
    spec.common.insert(2, array(&[bytes(&[0])])); // identifier without its array
    assert_eq!(
        error(&spec.build()),
        (ErrorKind::UnexpectedType { expected: "component identifier" }, Part::Common)
    );

    let mut spec = Spec::clean();
    spec.blocks = vec![tag(18, &array(&[bytes(&[]), map(&[]), nil()]))];
    assert_eq!(
        error(&spec.build()),
        (
            ErrorKind::UnexpectedType { expected: "signature or tag" },
            Part::AuthenticationBlock
        )
    );
}

#[test]
fn limits_at_and_above() {
    let max = u8::try_from(MAX_COMPONENTS).unwrap();
    let mut spec = Spec::clean();
    spec.components(max);
    assert!(parse(&spec.build()).is_ok());
    spec.components(max + 1);
    assert_eq!(error(&spec.build()).0, ErrorKind::ComponentLimit);

    let mut spec = Spec::clean();
    spec.blocks = vec![signed_with(-9); MAX_AUTHENTICATORS];
    assert!(parse(&spec.build()).is_ok());
    spec.blocks.push(signed_with(-9));
    assert_eq!(error(&spec.build()).0, ErrorKind::AuthenticatorLimit);

    let mut spec = Spec::clean();
    // Wrapper and manifest are two of the entries.
    spec.members =
        (0..MAX_MAP_ENTRIES - 2).map(|i| (text(&format!("{i:02}")), bytes(&[]))).collect();
    assert!(parse(&spec.build()).is_ok());
    spec.members.push((text("zz"), bytes(&[])));
    assert_eq!(error(&spec.build()), (ErrorKind::MapEntryLimit, Part::Envelope));

    let nested = |levels: usize| {
        let mut content = sequence(&[(14, int(0))]);
        for _ in 1..levels {
            content = sequence(&[(32, bytes(&content))]);
        }
        let mut spec = Spec::clean();
        spec.manifest.insert(20, bytes(&content));
        spec.build()
    };
    assert!(parse(&nested(MAX_SEQUENCE_DEPTH)).is_ok());
    let refused = parse(&nested(MAX_SEQUENCE_DEPTH + 1)).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::SequenceDepthLimit);
    assert!(refused.is_limit());
}

#[test]
fn severed_sections() {
    let mut spec = Spec::clean();
    let install = spec.sever(20);
    let input = spec.build();
    let envelope = parse(&input).unwrap();
    assert!(matches!(
        envelope.section(Section::Install),
        SectionState::Severed { present: false, .. }
    ));
    assert!(envelope.commands(Section::Install).is_none());
    assert!(!envelope.has_unauthenticated_member(Section::Install));
    // The absent sequence may fetch.
    assert_eq!(envelope.component(0).unwrap().fetched, Evidence::Unknown);

    spec.members.insert(0, (int(20), install));
    let input = spec.build();
    let envelope = parse(&input).unwrap();
    assert!(matches!(
        envelope.section(Section::Install),
        SectionState::Severed { present: true, .. }
    ));
    assert_eq!(envelope.commands(Section::Install).unwrap().count(), 3);
    assert_eq!(envelope.component(0).unwrap().fetched, Evidence::Seen);
    let expected = if cfg!(feature = "sha2") {
        DigestCheck::Matches
    } else {
        DigestCheck::NotChecked(NotCheckedReason::FeatureDisabled)
    };
    assert_eq!(envelope.check_section_digest(Section::Install), expected);
}

#[test]
fn cose_sign_gives_one_authenticator_per_signature() {
    let signature = |code: i64| {
        array(&[bytes(&map(&[alg(code)])), map(&[kid()]), bytes(&[0x44; 64])])
    };
    let mut spec = Spec::clean();
    let list = array(&[signature(-9), signature(-48)]);
    spec.blocks = vec![tag(98, &array(&[bytes(&[]), map(&[]), nil(), list]))];
    let input = spec.build();
    let envelope = parse(&input).unwrap();
    let authentication = envelope.authentication().unwrap();
    assert_eq!(authentication.block_count(), 1);
    let algorithms: Vec<_> =
        authentication.authenticators().filter_map(|a| a.algorithm.algorithm()).collect();
    assert_eq!(algorithms, [Algorithm::Esp256, Algorithm::MlDsa44]);

    // No signature in the list.
    spec.blocks = vec![tag(98, &array(&[bytes(&[]), map(&[]), nil(), array(&[])]))];
    assert_eq!(
        error(&spec.build()).0,
        ErrorKind::UnexpectedType { expected: "at least one signature" }
    );
}

#[test]
fn text_section_is_checked_for_form_only() {
    let mut spec = Spec::clean();
    let content = map(&[(text("en"), map(&[(int(1), text("synthetic"))]))]);
    spec.manifest.insert(23, bytes(&content));
    let input = spec.build();
    assert_eq!(parse(&input).unwrap().section(Section::Text), SectionState::Inline);
    spec.manifest.insert(23, bytes(&int(1)));
    assert_eq!(error(&spec.build()).1, Part::Section(Section::Text));
}
