//! Every finding, present and absent. `check` compares the complete list, so
//! an unexpected extra finding fails as well.

mod common;

use common::*;
use embedded_sec_suit_manifest_inspect::{
    assess, parse, AssessPolicy, Command, CommandSet, ComponentSet, Evidence, FetchCheck, Finding,
    NotCheckedReason, Section, Severity,
};

/// Without the `sha2` feature every digest gives an extra finding; it is left
/// out so that both builds expect the same list.
fn findings(input: &[u8], policy: &AssessPolicy) -> Vec<Finding> {
    let envelope = parse(input).expect("must be described");
    assess(&envelope, policy)
        .iter()
        .copied()
        .filter(|f| !matches!(f, Finding::DigestNotChecked(_, NotCheckedReason::FeatureDisabled)))
        .collect()
}

fn check(input: &[u8], expected: &[&str]) {
    let mut codes: Vec<_> =
        findings(input, &AssessPolicy::new()).iter().map(Finding::code).collect();
    let mut expected = expected.to_vec();
    codes.sort_unstable();
    expected.sort_unstable();
    assert_eq!(codes, expected);
}

fn check_spec(change: impl FnOnce(&mut Spec), expected: &[&str]) {
    let mut spec = Spec::clean();
    change(&mut spec);
    check(&spec.build(), expected);
}

/// `Spec::clean` with another install sequence and no validate sequence.
fn check_install(commands: &[(i64, Vec<u8>)], expected: &[&str]) {
    let expected: Vec<_> = expected.iter().copied().chain(["SUIT-NO-VALIDATE"]).collect();
    check_spec(
        |spec| {
            spec.manifest.remove(&7);
            spec.commands(20, commands);
        },
        &expected,
    );
}

fn concat(parts: &[&[(i64, Vec<u8>)]]) -> Vec<(i64, Vec<u8>)> {
    parts.concat()
}

#[test]
fn clean_manifest_has_no_finding() {
    check(&HAND_WRITTEN, &[]);
}

// --- Encoding -------------------------------------------------------------

#[test]
fn tag_and_trailing_bytes() {
    check(&HAND_WRITTEN[2..], &["SUIT-UNTAGGED"]);
    let mut input = HAND_WRITTEN.to_vec();
    input.push(0x00);
    check(&input, &["SUIT-TRAILING-BYTES"]);
    // Also behind the array of a command sequence.
    check_spec(
        |spec| {
            let mut content = sequence(&[(3, int(15))]);
            content.push(0x00);
            spec.manifest.insert(7, bytes(&content));
        },
        &["SUIT-TRAILING-BYTES"],
    );
}

#[test]
fn duplicate_keys_in_any_spelling() {
    check_spec(
        |spec| spec.members.push(spec.members[0].clone()),
        &["SUIT-DUPLICATE-KEY", "SUIT-KEY-ORDER"],
    );
    // The second manifest has its key 3 spelled 18 03. The first one counts.
    let mut other = Spec::clean();
    other.sequence_number = Some(1);
    let mut entries = Spec::clean().entries();
    entries.insert(2, (vec![0x18, 0x03], other.manifest_bytes()));
    let input = envelope(&entries);
    check(&input, &["SUIT-DUPLICATE-KEY", "SUIT-KEY-ORDER", "SUIT-NON-SHORTEST"]);
    assert_eq!(parse(&input).unwrap().manifest().unwrap().sequence_number(), Some(7));
    // In a parameter map.
    let uri = (21, text("#fw"));
    check_install(
        &[(20, parameters(&[uri.clone(), uri])), (21, int(2)), (3, int(15))],
        &["SUIT-DUPLICATE-KEY", "SUIT-KEY-ORDER"],
    );
}

#[test]
fn key_order_and_wrapper_position() {
    let mut entries = Spec::clean().entries();
    entries.swap(0, 1);
    check(&envelope(&entries), &["SUIT-AUTH-AFTER-MANIFEST", "SUIT-KEY-ORDER"]);
}

#[test]
fn indefinite_length() {
    let mut input = HAND_WRITTEN.to_vec();
    input[2] = 0xBF;
    input.push(0xFF);
    check(&input, &["SUIT-INDEFINITE-LENGTH"]);
}

#[test]
fn unknown_keys() {
    let mut entries = Spec::clean().entries();
    entries.insert(0, (int(1), bytes(&[]))); // delegation in older drafts
    check(&envelope(&entries), &["SUIT-UNKNOWN-ENVELOPE-KEY"]);
    // Validate cannot be a member of the envelope.
    check_spec(
        |spec| spec.members.insert(0, (int(7), bytes(&[]))),
        &["SUIT-UNKNOWN-ENVELOPE-KEY"],
    );
    // Up to draft 28, install was 17: its commands are not seen.
    check_spec(
        |spec| {
            let install = spec.manifest.remove(&20).unwrap();
            spec.manifest.insert(17, install);
        },
        &["SUIT-UNKNOWN-MANIFEST-KEY"],
    );
    check_spec(
        |spec| {
            spec.common.insert(9, int(0));
        },
        &["SUIT-UNKNOWN-MANIFEST-KEY"],
    );
}

// --- Authentication -------------------------------------------------------

fn check_blocks(blocks: &[Vec<u8>], expected: &[&str]) {
    check_spec(|spec| spec.blocks = blocks.to_vec(), expected);
}

fn mac0(code: i64) -> Vec<u8> {
    let items = [bytes(&map(&[alg(code)])), map(&[kid()]), nil(), bytes(&[0x55; 32])];
    tag(17, &array(&items))
}

#[test]
fn missing_parts() {
    let entries = Spec::clean().entries();
    check(&envelope(&entries[..1]), &["SUIT-MANIFEST-MISSING"]);
    check(&envelope(&entries[1..]), &["SUIT-AUTH-MISSING"]);
    check_blocks(&[], &["SUIT-AUTH-NO-BLOCK"]);
}

#[test]
fn block_kinds() {
    check_blocks(&[mac0(5)], &["SUIT-AUTH-MAC-ONLY"]);
    check_blocks(&[mac0(5), signed_with(-9)], &[]);
    // COSE_Mac: a fifth element for the recipients.
    let items = [bytes(&map(&[alg(5)])), map(&[kid()]), nil(), bytes(&[0x55; 32]), array(&[])];
    check_blocks(&[tag(97, &array(&items))], &["SUIT-AUTH-MAC-ONLY"]);
    // An unread block is neither a MAC nor a signature.
    check_blocks(
        &[tag(61, &nil())],
        &["SUIT-AUTH-BLOCK-UNKNOWN", "SUIT-AUTH-NO-KNOWN-BLOCK"],
    );
    check_blocks(&[array(&[]), signed_with(-9)], &["SUIT-AUTH-BLOCK-UNKNOWN"]);
    check_blocks(
        &[mac0(5), tag(61, &nil())],
        &["SUIT-AUTH-BLOCK-UNKNOWN", "SUIT-AUTH-MAC-ONLY"],
    );
}

#[test]
fn cose_headers() {
    let crit = (int(2), array(&[int(1)]));
    check_blocks(
        &[sign1(&[alg(-9)], &[kid()], bytes(&[1]))],
        &["SUIT-AUTH-PAYLOAD-ATTACHED"],
    );
    check_blocks(
        &[sign1(&[alg(-9), crit], &[kid()], nil())],
        &["SUIT-AUTH-CRITICAL-HEADER"],
    );
    check_blocks(&[sign1(&[alg(-9)], &[], nil())], &["SUIT-AUTH-NO-KEY-ID"]);
    check_blocks(&[sign1(&[alg(-9), kid()], &[], nil())], &[]);
    check_blocks(&[sign1(&[], &[kid()], nil())], &["SUIT-ALGORITHM-MISSING"]);
    check_blocks(&[sign1(&[], &[alg(-9), kid()], nil())], &["SUIT-ALGORITHM-UNPROTECTED"]);
    check_blocks(
        &[sign1(&[alg(-9)], &[alg(-9), kid()], nil())],
        &["SUIT-ALGORITHM-UNPROTECTED"],
    );
    check_blocks(
        &[sign1(&[(int(1), text("ESP256"))], &[kid()], nil())],
        &["SUIT-ALGORITHM-NOT-INTEGER"],
    );
}

#[test]
fn algorithms() {
    check_blocks(&[signed_with(-999)], &["SUIT-ALGORITHM-UNKNOWN"]);
    check_blocks(&[signed_with(-7)], &["SUIT-ALGORITHM-DEPRECATED"]);
    check_blocks(&[signed_of(-257, 256)], &["SUIT-ALGORITHM-NOT-RECOMMENDED"]);
    check_blocks(&[signed_of(-65535, 256)], &["SUIT-ALGORITHM-WEAK"]);
    check_blocks(&[signed_of(5, 32)], &["SUIT-ALGORITHM-MISMATCH"]);
    check_blocks(
        &[mac0(-9)],
        &["SUIT-ALGORITHM-MISMATCH", "SUIT-AUTH-LENGTH", "SUIT-AUTH-MAC-ONLY"],
    );
    // Every signature is judged, not only the first.
    check_blocks(
        &[signed_with(-19), signed_with(-7), signed_with(-35)],
        &["SUIT-ALGORITHM-DEPRECATED", "SUIT-ALGORITHM-DEPRECATED"],
    );
}

#[test]
fn authentication_length() {
    let bad = "SUIT-AUTH-LENGTH";
    check_blocks(&[signed_of(-9, 0)], &[bad]);
    check_blocks(&[signed_of(-9, 63)], &[bad]);
    check_blocks(&[signed_of(-257, 64)], &["SUIT-ALGORITHM-NOT-RECOMMENDED", bad]);
    check_blocks(&[mac0(6)], &["SUIT-AUTH-MAC-ONLY", bad]);
    // An empty signature is wrong for every algorithm, also for none.
    check_blocks(&[signed_of(-999, 0)], &["SUIT-ALGORITHM-UNKNOWN", bad]);
    check_blocks(&[signed_of(-999, 1)], &["SUIT-ALGORITHM-UNKNOWN"]);
    check_blocks(
        &[sign1_of(&[], &[kid()], nil(), 0)],
        &["SUIT-ALGORITHM-MISSING", bad],
    );
    // COSE_Sign: each signature counts.
    let signature = |len: usize| {
        array(&[bytes(&map(&[alg(-9)])), map(&[kid()]), bytes(&vec![0x44; len])])
    };
    let list = array(&[signature(64), signature(0), signature(65)]);
    let mut spec = Spec::clean();
    spec.blocks = vec![tag(98, &array(&[bytes(&[]), map(&[]), nil(), list]))];
    assert_eq!(findings(&spec.build(), &AssessPolicy::new()), [Finding::AuthLength(2)]);
}

// --- Digests and severed members ------------------------------------------

/// Adds the code only if digests are computed.
fn with_sha2<'a>(base: &[&'a str], code: &'a str) -> Vec<&'a str> {
    let extra = cfg!(feature = "sha2").then_some(code);
    base.iter().copied().chain(extra).collect()
}

#[test]
fn manifest_digest() {
    check_spec(
        |spec| spec.digest = Some(array(&[int(-16), bytes(&[0; 32])])),
        &with_sha2(&[], "SUIT-DIGEST-MISMATCH"),
    );
    check_spec(
        |spec| spec.digest = Some(array(&[int(-16), bytes(&[0; 31])])),
        &with_sha2(&["SUIT-DIGEST-LENGTH"], "SUIT-DIGEST-MISMATCH"),
    );
    // SHA-1 is not in the draft's list; SHAKE128 is, but is not computed here.
    check_spec(
        |spec| spec.digest = Some(array(&[int(-14), bytes(&[0; 20])])),
        &["SUIT-DIGEST-ALGORITHM-UNKNOWN", "SUIT-DIGEST-NOT-CHECKED"],
    );
    check_spec(
        |spec| spec.digest = Some(array(&[int(-18), bytes(&[0; 32])])),
        &["SUIT-DIGEST-NOT-CHECKED"],
    );
    // An extension element prevents the comparison in every build.
    check_spec(
        |spec| spec.digest = Some(array(&[int(-16), bytes(&[0; 32]), int(0)])),
        &["SUIT-DIGEST-NOT-CHECKED"],
    );
    // A digest over the content without the header, a known mistake.
    let manifest = Spec::clean().manifest_bytes();
    check_spec(
        |spec| spec.digest = Some(digest_of(&manifest[2..])),
        &with_sha2(&[], "SUIT-DIGEST-MISMATCH"),
    );
}

#[test]
fn severed_members() {
    check_spec(
        |spec| {
            let install = spec.sever(20);
            spec.members.insert(0, (int(20), install));
        },
        &[],
    );
    check_spec(
        |spec| {
            spec.sever(20);
        },
        &["SUIT-MEMBER-ABSENT"],
    );
    check_spec(
        |spec| {
            let mut install = spec.sever(20);
            // The last byte is the reporting policy of the image match.
            *install.last_mut().unwrap() = 0x00;
            spec.members.insert(0, (int(20), install));
        },
        &with_sha2(&[], "SUIT-DIGEST-MISMATCH"),
    );
    // In both places, and in the envelope only.
    check_spec(
        |spec| {
            let install = spec.manifest[&20].clone();
            spec.members.insert(0, (int(20), install));
        },
        &["SUIT-MEMBER-UNAUTHENTICATED"],
    );
    check_spec(
        |spec| spec.members.insert(0, (int(16), bytes(&sequence(&[(33, int(0))])))),
        &["SUIT-MEMBER-UNAUTHENTICATED"],
    );
    // Digest findings of a section.
    check_spec(
        |spec| {
            spec.manifest.insert(23, array(&[int(-14), bytes(&[0; 20])]));
        },
        &["SUIT-DIGEST-ALGORITHM-UNKNOWN", "SUIT-MEMBER-ABSENT"],
    );
}

#[test]
fn absent_text_is_only_information() {
    let mut spec = Spec::clean();
    spec.manifest.insert(23, digest_of(b""));
    let list = findings(&spec.build(), &AssessPolicy::new());
    assert_eq!(list, [Finding::MemberAbsent(Section::Text)]);
    assert_eq!(list[0].severity(), Severity::Info);
}

// --- Manifest fields ------------------------------------------------------

#[test]
fn manifest_fields() {
    check_spec(|spec| spec.sequence_number = None, &["SUIT-SEQUENCE-NUMBER-MISSING"]);
    check_spec(|spec| spec.sequence_number = Some(0), &["SUIT-SEQUENCE-NUMBER-ZERO"]);
    check_spec(
        |spec| {
            spec.manifest.remove(&7);
        },
        &["SUIT-NO-VALIDATE"],
    );
    // An empty sequence, or one that checks something else.
    check_spec(|spec| spec.commands(7, &[]), &["SUIT-NO-VALIDATE"]);
    check_spec(|spec| spec.commands(7, &[policy_step(1)]), &["SUIT-NO-VALIDATE"]);
    // An empty manifest map: no version, number, common part or validate.
    let mut spec = Spec::clean();
    spec.digest = Some(digest_of(&bytes(&map(&[]))));
    let input = envelope(&[(int(2), spec.wrapper_bytes()), (int(3), bytes(&map(&[])))]);
    check(
        &input,
        &[
            "SUIT-CLASS-CHECK-MISSING",
            "SUIT-COMMON-MISSING",
            "SUIT-NO-VALIDATE",
            "SUIT-SEQUENCE-NUMBER-MISSING",
            "SUIT-VENDOR-CHECK-MISSING",
            "SUIT-VERSION-MISSING",
        ],
    );
}

#[test]
fn no_components() {
    // Without a component the target of every command is unknown.
    let expected = ["SUIT-FETCH-CHECK-UNKNOWN", "SUIT-NO-COMPONENTS"];
    check_spec(|spec| spec.components(0), &expected);
    check_spec(
        |spec| {
            spec.common.remove(&2);
        },
        &expected,
    );
}

#[test]
fn minimum_sequence_number() {
    let codes = |minimum| {
        let policy = AssessPolicy::new().with_minimum_sequence_number(minimum);
        findings(&HAND_WRITTEN, &policy)
    };
    assert!(codes(6).is_empty());
    assert!(codes(7).is_empty());
    assert_eq!(codes(8), [Finding::SequenceNumberLow(8)]);
}

#[test]
fn dependencies() {
    check_spec(
        |spec| {
            spec.common.insert(1, map(&[(int(0), map(&[]))]));
        },
        &["SUIT-DEPENDENCIES"],
    );
    check_spec(
        |spec| {
            spec.common.insert(1, map(&[(int(1), map(&[(int(1), array(&[bytes(&[0])]))]))]));
        },
        &["SUIT-COMPONENT-INDEX-RANGE", "SUIT-DEPENDENCIES"],
    );
}

// --- Command sequences ----------------------------------------------------

/// The shared sequence of `Spec::clean`, by parts.
fn identity() -> (i64, Vec<u8>) {
    (20, parameters(&[(1, bytes(&[0x11; 16])), (2, bytes(&[0x22; 16]))]))
}

fn image() -> (i64, Vec<u8>) {
    (20, parameters(&[(3, image_digest()), (14, int(256))]))
}

fn policy_step(code: i64) -> (i64, Vec<u8>) {
    (code, int(15))
}

#[test]
fn identity_checks() {
    check_spec(
        |spec| spec.shared(&[identity(), image()]),
        &["SUIT-CLASS-CHECK-MISSING", "SUIT-VENDOR-CHECK-MISSING"],
    );
    // Only in validate.
    check_spec(
        |spec| {
            spec.shared(&[identity(), image()]);
            spec.commands(7, &[policy_step(1), policy_step(2), policy_step(3)]);
        },
        &["SUIT-CLASS-CHECK-PARTIAL", "SUIT-VENDOR-CHECK-PARTIAL"],
    );
    // The class check only on one path of a try-each.
    let branches = array(&[
        bytes(&sequence(&[policy_step(2)])),
        bytes(&sequence(&[policy_step(24)])),
    ]);
    let device = (20, parameters(&[(24, bytes(&[0x66; 16]))]));
    check_spec(
        |spec| spec.shared(&[identity(), device, image(), policy_step(1), (15, branches)]),
        &["SUIT-CLASS-CHECK-PARTIAL"],
    );
}

#[test]
fn missing_digest_and_size() {
    let checks = [policy_step(1), policy_step(2)];
    check_spec(
        |spec| spec.shared(&concat(&[&[identity()], &checks])),
        // Both image matches need the digest.
        &["SUIT-IMAGE-DIGEST-MISSING", "SUIT-IMAGE-SIZE-MISSING", "SUIT-PARAMETER-NOT-SET"],
    );
    let digest_only = (20, parameters(&[(3, image_digest())]));
    check_spec(
        |spec| spec.shared(&concat(&[&[identity(), digest_only], &checks])),
        &["SUIT-IMAGE-SIZE-MISSING"],
    );
    // With a severed and absent sequence nobody can tell.
    check_spec(
        |spec| {
            spec.shared(&concat(&[&[identity()], &checks]));
            spec.sever(20);
        },
        &["SUIT-COMPONENT-FACTS-UNKNOWN", "SUIT-MEMBER-ABSENT"],
    );
}

#[test]
fn fetch_without_check() {
    let [uri, fetch] = Spec::fetch();
    check_install(&[uri.clone(), fetch.clone()], &["SUIT-FETCH-UNCHECKED"]);
    // The check comes too early.
    check_install(
        &[uri.clone(), policy_step(3), fetch.clone()],
        &["SUIT-FETCH-UNCHECKED"],
    );
    // Fetched again after the check.
    check_install(
        &[uri.clone(), fetch.clone(), policy_step(3), fetch.clone()],
        &["SUIT-FETCH-UNCHECKED"],
    );
    // The check in validate counts.
    check_spec(|spec| spec.commands(20, &[uri, fetch]), &[]);
}

/// Two components that share identity, digest and size.
fn two_components(spec: &mut Spec) {
    spec.components(2);
    spec.shared(&[
        (12, boolean(true)),
        identity(),
        image(),
        policy_step(1),
        policy_step(2),
    ]);
}

#[test]
fn check_of_another_component_or_in_an_earlier_section() {
    let [uri, fetch] = Spec::fetch();
    check_spec(
        |spec| {
            two_components(spec);
            spec.manifest.remove(&7);
            let select = |index| (12, int(index));
            spec.commands(
                20,
                &[select(0), uri.clone(), fetch.clone(), select(1), policy_step(3)],
            );
        },
        &["SUIT-FETCH-UNCHECKED", "SUIT-NO-VALIDATE"],
    );
    // Candidate verification runs before install.
    check_spec(
        |spec| {
            spec.manifest.remove(&7);
            spec.commands(18, &[policy_step(3)]);
            spec.commands(20, &[uri.clone(), fetch.clone()]);
        },
        &["SUIT-FETCH-UNCHECKED", "SUIT-NO-VALIDATE"],
    );
}

#[test]
fn shared_sequence_runs_before_each_sequence() {
    let [uri, fetch] = Spec::fetch();
    let shared = |extra: &[(i64, Vec<u8>)]| {
        concat(&[&[identity(), image(), policy_step(1), policy_step(2)], extra])
    };
    // The fetch is repeated before validate, after the check in install.
    let fetching = shared(&[uri.clone(), fetch.clone()]);
    check_spec(
        |spec| {
            spec.shared(&fetching);
            spec.commands(20, &[policy_step(3)]);
            spec.commands(7, &[policy_step(1)]);
        },
        &["SUIT-FETCH-UNCHECKED", "SUIT-NO-VALIDATE", "SUIT-SHARED-COMMAND"],
    );
    check_spec(
        |spec| {
            spec.shared(&fetching);
            spec.commands(20, &[policy_step(3)]);
        },
        &["SUIT-SHARED-COMMAND"],
    );
    // An image match in the shared sequence runs again before validate, but
    // not after the last sequence.
    let checking = shared(&[policy_step(3)]);
    check_spec(
        |spec| {
            spec.shared(&checking);
            spec.commands(20, &[uri.clone(), fetch.clone()]);
            spec.commands(7, &[policy_step(1)]);
        },
        &["SUIT-FETCH-CHECK-UNKNOWN", "SUIT-NO-VALIDATE"],
    );
    check_spec(
        |spec| {
            spec.shared(&checking);
            spec.commands(20, &[uri.clone(), fetch.clone()]);
            spec.manifest.remove(&7);
        },
        &["SUIT-FETCH-UNCHECKED", "SUIT-NO-VALIDATE"],
    );
}

#[test]
fn invoke_needs_a_check_at_boot() {
    let invoke = policy_step(23);
    check_spec(|spec| spec.commands(9, &[invoke.clone()]), &[]);
    // The check in install does not help after a restart.
    check_spec(
        |spec| {
            spec.manifest.remove(&7);
            spec.commands(9, &[invoke.clone()]);
        },
        &["SUIT-INVOKE-UNVERIFIED", "SUIT-NO-VALIDATE"],
    );
    // A check in load counts.
    check_spec(
        |spec| {
            spec.manifest.remove(&7);
            spec.commands(8, &[policy_step(3)]);
            spec.commands(9, &[invoke.clone()]);
        },
        &["SUIT-NO-VALIDATE"],
    );
    // The check after the invoke is too late for both rules.
    check_spec(
        |spec| {
            spec.manifest.remove(&7);
            spec.commands(20, &Spec::fetch());
            spec.commands(9, &[invoke.clone(), policy_step(3)]);
        },
        &["SUIT-FETCH-UNCHECKED", "SUIT-INVOKE-UNVERIFIED", "SUIT-NO-VALIDATE"],
    );
}

#[test]
fn uninstall_is_judged_by_itself() {
    check_spec(|spec| spec.commands(24, &Spec::fetch_and_check()), &[]);
    // The check in validate belongs to another procedure.
    check_spec(|spec| spec.commands(24, &Spec::fetch()), &["SUIT-FETCH-UNCHECKED"]);
}

#[test]
fn uncertain_checks_are_unknown_not_fine() {
    let [uri, fetch] = Spec::fetch();
    let start = [uri, fetch];
    let check = bytes(&sequence(&[policy_step(3)]));

    // One branch checks; the other, or nil, lets the procedure continue.
    let branches = array(&[check.clone(), bytes(&sequence(&[(14, int(0))])), nil()]);
    check_install(&concat(&[&start, &[(15, branches)]]), &["SUIT-FETCH-CHECK-UNKNOWN"]);
    // run-sequence without soft failure is as good as no nesting.
    check_install(&concat(&[&start, &[(32, check)]]), &[]);
    // With soft failure the failed check is ignored.
    let soft = sequence(&[(20, parameters(&[(13, boolean(true))])), policy_step(3)]);
    check_install(
        &concat(&[&start, &[(32, bytes(&soft))]]),
        &["SUIT-FETCH-CHECK-UNKNOWN", "SUIT-SOFT-FAILURE"],
    );
    // Without strict order the check may run before the fetch.
    let unordered = [(20, parameters(&[(12, boolean(false))]))];
    check_install(
        &concat(&[&unordered, &start, &[policy_step(3)]]),
        &["SUIT-FETCH-CHECK-UNKNOWN"],
    );
    // Copied from another component, both settings may be the unsafe ones.
    for code in [12, 13] {
        let copied = [(35, map(&[(int(0), array(&[int(code)]))]))];
        check_install(
            &concat(&[&copied, &start, &[policy_step(3)]]),
            &["SUIT-FETCH-CHECK-UNKNOWN"],
        );
    }
    // A custom command may check, a processed dependency too.
    check_install(
        &concat(&[&start, &[(-300, nil())]]),
        &["SUIT-CUSTOM-COMMAND", "SUIT-FETCH-CHECK-UNKNOWN"],
    );
    check_install(&concat(&[&start, &[policy_step(11)]]), &["SUIT-FETCH-CHECK-UNKNOWN"]);
    // An encrypted payload may be authenticated by its decryption.
    let encrypted = [(20, parameters(&[(19, bytes(&[0xA0]))]))];
    check_install(&concat(&[&encrypted, &start]), &["SUIT-FETCH-CHECK-UNKNOWN"]);
}

#[test]
fn copy_passes_the_mark_on() {
    let select = |index: i64| (12, int(index));
    let both = |spec: &mut Spec, install: &[(i64, Vec<u8>)]| {
        spec.components(2);
        let checks = [policy_step(1), policy_step(2)];
        spec.shared(&concat(&[&[(12, boolean(true)), identity(), image()], &checks]));
        spec.manifest.remove(&7);
        spec.commands(20, install);
    };
    let [uri, fetch] = Spec::fetch();
    let source = (20, parameters(&[(22, int(1))]));
    let install = [select(1), uri, fetch, select(0), source, policy_step(22), policy_step(3)];

    let mut spec = Spec::clean();
    both(&mut spec, &install);
    let input = spec.build();
    // Component 0 is checked after the copy; component 1 never is by itself.
    check(&input, &["SUIT-FETCH-CHECK-UNKNOWN", "SUIT-NO-VALIDATE"]);
    let envelope = parse(&input).unwrap();
    assert_eq!(envelope.component(0).unwrap().fetch_check, FetchCheck::NothingOpen);
    assert_eq!(envelope.component(0).unwrap().fetched, Evidence::NotSeen);
    assert_eq!(envelope.component(1).unwrap().fetch_check, FetchCheck::Unknown);

    // Without the check both stay open.
    both(&mut spec, &install[..6]);
    let list = findings(&spec.build(), &AssessPolicy::new());
    let set = list.iter().find_map(|f| match f {
        Finding::FetchCheckUnknown(set) => Some(*set),
        _ => None,
    });
    assert_eq!(set.map(|set: ComponentSet| set.iter().collect::<Vec<_>>()), Some(vec![0, 1]));
}

#[test]
fn component_index() {
    let two = |spec: &mut Spec, validate: &[(i64, Vec<u8>)]| {
        two_components(spec);
        spec.commands(20, &concat(&[&[(12, int(0))], &Spec::fetch_and_check()]));
        spec.commands(7, validate);
    };
    check_spec(|spec| two(spec, &[(12, array(&[int(0), int(1)])), policy_step(3)]), &[]);
    check_spec(
        |spec| two(spec, &[(12, int(2)), policy_step(3)]),
        &["SUIT-COMPONENT-INDEX-RANGE"],
    );
    check_spec(|spec| two(spec, &[policy_step(3)]), &["SUIT-COMPONENT-INDEX-MISSING"]);
    // A parameter that is set for no component is missing for any target.
    check_spec(
        |spec| two(spec, &[policy_step(3), policy_step(5)]),
        &["SUIT-COMPONENT-INDEX-MISSING", "SUIT-PARAMETER-NOT-SET"],
    );
    // One component needs no index, but an index must exist.
    check_spec(
        |spec| spec.commands(7, &[(12, int(1)), policy_step(3)]),
        &["SUIT-COMPONENT-INDEX-RANGE"],
    );
    // The same for the source of a copy.
    for source in [
        (20, parameters(&[(22, int(1))])),
        (35, map(&[(int(1), array(&[int(14)]))])),
    ] {
        check_install(
            &concat(&[&Spec::fetch_and_check(), &[source]]),
            &["SUIT-COMPONENT-INDEX-RANGE"],
        );
    }
}

#[test]
fn index_changed_inside_a_nested_sequence_is_unknown_afterwards() {
    let nested = bytes(&sequence(&[(12, int(1)), policy_step(3)]));
    check_spec(
        |spec| {
            two_components(spec);
            spec.manifest.remove(&7);
            let [uri, fetch] = Spec::fetch();
            // The last fetch may go to component 0 or 1.
            spec.commands(
                20,
                &[(12, int(0)), uri, (32, nested), fetch, (12, int(0)), policy_step(3)],
            );
        },
        &["SUIT-FETCH-CHECK-UNKNOWN", "SUIT-NO-VALIDATE"],
    );
}

#[test]
fn unknown_and_custom_codes() {
    let and_then = |extra: (i64, Vec<u8>)| concat(&[&Spec::fetch_and_check(), &[extra]]);
    check_install(&and_then((99, int(0))), &["SUIT-UNKNOWN-COMMAND"]);
    check_install(&and_then((-256, int(0))), &["SUIT-UNKNOWN-COMMAND"]);
    check_install(&and_then((-257, int(0))), &["SUIT-CUSTOM-COMMAND"]);
    check_install(&and_then((20, parameters(&[(99, nil())]))), &["SUIT-UNKNOWN-PARAMETER"]);
    check_install(&and_then((20, parameters(&[(-257, nil())]))), &["SUIT-CUSTOM-PARAMETER"]);
    let text_key = map(&[(text("uri"), text("x"))]);
    check_install(&and_then((20, text_key)), &["SUIT-UNKNOWN-PARAMETER"]);
    let copied = map(&[(int(0), array(&[int(99)]))]);
    check_install(&and_then((35, copied)), &["SUIT-UNKNOWN-PARAMETER"]);
}

#[test]
fn shared_sequence_rules() {
    let shared = |extra: (i64, Vec<u8>)| {
        concat(&[&[identity(), image(), policy_step(1), policy_step(2)], &[extra]])
    };
    check_spec(|spec| spec.shared(&shared(policy_step(23))), &["SUIT-SHARED-COMMAND"]);
    check_spec(
        |spec| spec.shared(&shared((-300, nil()))),
        &["SUIT-CUSTOM-COMMAND", "SUIT-SHARED-COMMAND"],
    );
    check_spec(
        |spec| spec.shared(&shared((20, parameters(&[(-300, int(1))])))),
        &["SUIT-CUSTOM-PARAMETER", "SUIT-SHARED-COMMAND"],
    );
}

#[test]
fn forbidden_commands() {
    let forbidden = CommandSet::EMPTY.with(Command::Fetch).with(Command::Unlink);
    let policy = AssessPolicy::new().with_forbidden(forbidden);
    assert_eq!(
        findings(&HAND_WRITTEN, &policy),
        [Finding::ForbiddenCommand(CommandSet::EMPTY.with(Command::Fetch))]
    );
    // Nested in a branch, and in uninstall.
    let mut spec = Spec::clean();
    let branch = bytes(&sequence(&[policy_step(33)]));
    spec.commands(24, &[(15, array(&[branch.clone(), branch]))]);
    let policy = AssessPolicy::new().with_forbidden(CommandSet::EMPTY.with(Command::Unlink));
    assert_eq!(
        findings(&spec.build(), &policy),
        [Finding::ForbiddenCommand(CommandSet::EMPTY.with(Command::Unlink))]
    );
}

#[test]
fn arguments() {
    let bad = |command: (i64, Vec<u8>), more: &[&str]| {
        let expected: Vec<_> = more.iter().copied().chain(["SUIT-BAD-ARGUMENT"]).collect();
        check_install(&concat(&[&Spec::fetch_and_check(), &[command]]), &expected);
    };
    bad((23, int(16)), &[]); // reporting policy has four bits
    bad((23, nil()), &[]);
    bad((12, boolean(false)), &[]);
    bad((12, array(&[])), &[]);
    bad((20, map(&[])), &[]);
    bad((20, int(0)), &[]);
    bad((32, int(0)), &[]);
    let branch = bytes(&sequence(&[policy_step(3)]));
    bad((15, array(&[branch.clone()])), &[]); // one sequence only
    bad((15, array(&[branch.clone(), nil(), branch.clone()])), &[]); // nil in the middle
    bad((15, array(&[branch.clone(), branch, int(0)])), &[]);
    bad((34, map(&[(int(0), map(&[]))])), &[]);
    bad((35, map(&[(int(0), array(&[]))])), &[]);
    // Well-formed ones.
    let fine = |command| {
        check_install(&concat(&[&Spec::fetch_and_check(), &[command]]), &[]);
    };
    fine((23, int(0)));
    fine((34, map(&[(int(0), parameters(&[(14, int(1))]))])));
    fine((35, map(&[(int(0), array(&[int(14)]))])));
}

#[test]
fn parameter_values() {
    let with = |entry: (i64, Vec<u8>), expected: &[&str]| {
        let step = (20, parameters(&[entry]));
        check_install(&concat(&[&Spec::fetch_and_check(), &[step]]), expected);
    };
    let bad = ["SUIT-BAD-PARAMETER"];
    with((1, bytes(&[0; 15])), &bad);
    with((1, tag(112, &bytes(&[0x19, 0x7E, 0xD9]))), &[]);
    with((2, tag(112, &bytes(&[0x00]))), &bad); // only the vendor may use it
    with((3, bytes(&array(&[int(-16), bytes(&[0; 31])]))), &bad);
    with((3, array(&[int(-16), bytes(&[0; 32])])), &bad); // not wrapped
    with((3, bytes(&[0x82])), &bad); // truncated digest
    with(
        (3, bytes(&array(&[int(-14), bytes(&[0; 20])]))),
        &["SUIT-IMAGE-DIGEST-ALGORITHM-UNKNOWN"],
    );
    with((14, int(-1)), &bad);
    with((21, bytes(b"#fw")), &bad);
    with((12, int(1)), &bad);
    with((18, bytes(&[])), &[]);
}

#[test]
fn parameter_not_set() {
    check_install(&[(21, int(2)), policy_step(3)], &["SUIT-PARAMETER-NOT-SET"]);
    check_install(
        &concat(&[&Spec::fetch_and_check(), &[policy_step(5)]]),
        &["SUIT-PARAMETER-NOT-SET"],
    );
}

#[test]
fn soft_failure_outside_a_nested_sequence() {
    let soft = [(20, parameters(&[(13, boolean(true))]))];
    check_install(
        &concat(&[&Spec::fetch_and_check(), &soft]),
        &["SUIT-SOFT-FAILURE", "SUIT-SOFT-FAILURE-OUTSIDE"],
    );
}

#[test]
fn a_b_images_with_an_unconditional_check() {
    // The pattern of the draft's A/B template (§7.7), with synthetic values.
    let slot = |number: i64| (20, parameters(&[(5, int(number))]));
    let branch = |number: i64, set: (i64, Vec<u8>)| {
        bytes(&sequence(&[slot(number), policy_step(5), set]))
    };
    let images = array(&[branch(0, image()), branch(1, image())]);
    let uri = |name: &str| (20, parameters(&[(21, text(name))]));
    let uris = array(&[branch(0, uri("#a")), branch(1, uri("#b"))]);
    check_spec(
        |spec| {
            spec.shared(&[identity(), (15, images), policy_step(1), policy_step(2)]);
            spec.commands(20, &[(15, uris), (21, int(2)), policy_step(3)]);
        },
        &[],
    );
}
