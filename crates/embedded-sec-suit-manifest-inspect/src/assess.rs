//! Turns a described envelope into findings.

use crate::auth::{AlgorithmHeader, Authentication, Authenticator, BlockKind};
use crate::cbor::Tally;
use crate::digest::{DigestCheck, SuitDigest};
use crate::envelope::{Envelope, Manifest, SectionState};
use crate::finding::{DigestSubject, Finding, Findings};
use crate::flow::{Evidence, Place};
use crate::names::{AlgorithmPurpose, AlgorithmStatus, DigestAlgorithm, Parameter, Section};
use crate::sets::{CommandSet, ComponentSet};

/// What the caller knows about the devices. The default forbids no command and
/// expects no minimum sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssessPolicy {
    forbidden: CommandSet,
    minimum_sequence_number: Option<u64>,
}

impl AssessPolicy {
    /// The default policy.
    #[must_use]
    pub const fn new() -> Self {
        Self { forbidden: CommandSet::EMPTY, minimum_sequence_number: None }
    }

    /// Commands that must not occur in any sequence, uninstall included.
    /// Severed members that are not in the envelope cannot be searched;
    /// `SUIT-MEMBER-ABSENT` reports them.
    #[must_use]
    pub const fn with_forbidden(mut self, commands: CommandSet) -> Self {
        self.forbidden = commands;
        self
    }

    /// The sequence number a device has now. It must refuse a lower one
    /// (§8.4.2); an equal one is legal.
    #[must_use]
    pub const fn with_minimum_sequence_number(mut self, number: u64) -> Self {
        self.minimum_sequence_number = Some(number);
        self
    }
}

/// Reports deviations from the draft and properties worth a second look.
/// **An empty result does not mean that the manifest is authentic or safe to
/// install**: no signature is verified and nothing is executed.
#[must_use]
pub fn assess(envelope: &Envelope<'_>, policy: &AssessPolicy) -> Findings {
    let mut out = Findings::new();
    encoding(envelope, &mut out);
    match envelope.authentication() {
        Some(authentication) => blocks(authentication, &mut out),
        None => out.push(Finding::AuthMissing),
    }
    digests(envelope, &mut out);
    match envelope.manifest() {
        Some(manifest) => {
            fields(envelope, manifest, policy, &mut out);
            commands(envelope, manifest, policy, &mut out);
        }
        None => out.push(Finding::ManifestMissing),
    }
    out
}

fn report(out: &mut Findings, tally: Tally, finding: fn(Tally) -> Finding) {
    out.push_if(tally.count() > 0, finding(tally));
}

fn encoding(envelope: &Envelope<'_>, out: &mut Findings) {
    let notes = envelope.encoding();
    out.push_if(!envelope.is_tagged(), Finding::Untagged);
    report(out, notes.trailing, Finding::TrailingBytes);
    report(out, notes.duplicate_keys, Finding::DuplicateKey);
    report(out, notes.key_order, Finding::KeyOrder);
    report(out, notes.non_shortest, Finding::NonShortest);
    report(out, notes.indefinite, Finding::IndefiniteLength);
    out.push_if(envelope.wrapper_is_late(), Finding::AuthAfterManifest);
    report(out, envelope.unknown_keys(), Finding::UnknownEnvelopeKey);
}

fn blocks(authentication: &Authentication<'_>, out: &mut Findings) {
    if authentication.block_count() == 0 {
        out.push(Finding::AuthNoBlock);
        return;
    }
    let count = |test: fn(&Authenticator) -> bool| {
        let matching = authentication.authenticators().filter(|a| test(a)).count();
        u8::try_from(matching).unwrap_or(u8::MAX)
    };
    let unknown = |a: &Authenticator| a.kind.purpose() == AlgorithmPurpose::Unknown;
    let known = |a: &Authenticator| a.kind.purpose() != AlgorithmPurpose::Unknown;

    out.push_if(count(known) == 0, Finding::AuthNoKnownBlock);
    let macs = count(|a| a.kind.purpose() == AlgorithmPurpose::Mac);
    out.push_if(macs > 0 && macs == count(known), Finding::AuthMacOnly);
    let unknown = count(unknown);
    out.push_if(unknown > 0, Finding::AuthBlockUnknown(unknown));
    report(out, authentication.attached_payloads(), Finding::AuthPayloadAttached);

    let critical = count(|a| a.has_critical);
    out.push_if(critical > 0, Finding::AuthCriticalHeader(critical));
    let anonymous = count(|a| {
        !a.has_key_id && !matches!(a.kind, BlockKind::Unknown(_) | BlockKind::Untagged)
    });
    out.push_if(anonymous > 0, Finding::AuthNoKeyId(anonymous));
    let missing = count(|a| {
        a.algorithm == AlgorithmHeader::Absent
            && !matches!(a.kind, BlockKind::Unknown(_) | BlockKind::Untagged)
    });
    out.push_if(missing > 0, Finding::AlgorithmMissing(missing));
    let unprotected = count(|a| {
        matches!(a.algorithm, AlgorithmHeader::Unprotected(_) | AlgorithmHeader::Both { .. })
    });
    out.push_if(unprotected > 0, Finding::AlgorithmUnprotected(unprotected));
    let not_integer = count(|a| a.algorithm == AlgorithmHeader::NotAnInteger);
    out.push_if(not_integer > 0, Finding::AlgorithmNotInteger(not_integer));

    // Also with an algorithm that is missing or not judged: empty never fits.
    let wrong_length = count(|a| a.length_fits() == Some(false));
    out.push_if(wrong_length > 0, Finding::AuthLength(wrong_length));

    for authenticator in authentication.authenticators() {
        let Some(algorithm) = authenticator.algorithm.algorithm() else {
            continue;
        };
        match algorithm.status() {
            AlgorithmStatus::Recommended => {}
            AlgorithmStatus::NotRecommended => {
                out.push(Finding::AlgorithmNotRecommended(algorithm));
            }
            AlgorithmStatus::Deprecated => out.push(Finding::AlgorithmDeprecated(algorithm)),
            AlgorithmStatus::Weak => out.push(Finding::AlgorithmWeak(algorithm)),
            AlgorithmStatus::Unknown => out.push(Finding::AlgorithmUnknown(algorithm)),
        }
        out.push_if(
            algorithm.purpose() != AlgorithmPurpose::Unknown
                && algorithm.purpose() != authenticator.kind.purpose(),
            Finding::AlgorithmMismatch(algorithm),
        );
    }
}

fn digests(envelope: &Envelope<'_>, out: &mut Findings) {
    if let Some(authentication) = envelope.authentication() {
        let subject = DigestSubject::Manifest;
        digest_form(authentication.digest(), subject, out);
        if envelope.manifest().is_some() {
            digest_check(envelope.check_manifest_digest(), subject, out);
        }
    }
    for section in Section::ALL {
        out.push_if(
            envelope.has_unauthenticated_member(section),
            Finding::MemberUnauthenticated(section),
        );
        if let SectionState::Severed { digest, present } = envelope.section(section) {
            let subject = DigestSubject::Section(section);
            digest_form(&digest, subject, out);
            if present {
                digest_check(envelope.check_section_digest(section), subject, out);
            } else {
                out.push(Finding::MemberAbsent(section));
            }
        }
    }
}

fn digest_form(digest: &SuitDigest<'_>, subject: DigestSubject, out: &mut Findings) {
    let algorithm = digest.algorithm();
    out.push_if(
        matches!(algorithm, DigestAlgorithm::Unknown(_)),
        Finding::DigestAlgorithmUnknown(subject, algorithm),
    );
    out.push_if(digest.length_fits() == Some(false), Finding::DigestLength(subject));
}

fn digest_check(check: DigestCheck, subject: DigestSubject, out: &mut Findings) {
    match check {
        DigestCheck::Matches => {}
        DigestCheck::Mismatch => out.push(Finding::DigestMismatch(subject)),
        DigestCheck::NotChecked(reason) => {
            out.push(Finding::DigestNotChecked(subject, reason));
        }
    }
}

fn fields(
    envelope: &Envelope<'_>,
    manifest: &Manifest<'_>,
    policy: &AssessPolicy,
    out: &mut Findings,
) {
    out.push_if(manifest.version().is_none(), Finding::VersionMissing);
    match manifest.sequence_number() {
        None => out.push(Finding::SequenceNumberMissing),
        Some(number) => {
            out.push_if(number == 0, Finding::SequenceNumberZero);
            if let Some(minimum) = policy.minimum_sequence_number {
                out.push_if(number < minimum, Finding::SequenceNumberLow(minimum));
            }
        }
    }
    out.push_if(!manifest.has_common(), Finding::CommonMissing);
    out.push_if(
        manifest.has_common() && manifest.component_count() == 0,
        Finding::NoComponents,
    );
    report(out, manifest.unknown_keys(), Finding::UnknownManifestKey);
    out.push_if(!envelope.flow().validate_checks, Finding::NoValidate);
    let dependencies = manifest.dependency_count();
    out.push_if(dependencies > 0, Finding::Dependencies(dependencies));
}

fn commands(
    envelope: &Envelope<'_>,
    manifest: &Manifest<'_>,
    policy: &AssessPolicy,
    out: &mut Findings,
) {
    let flow = envelope.flow();
    out.push_if(flow.vendor_check == Place::Absent, Finding::VendorCheckMissing);
    out.push_if(flow.vendor_check == Place::Partial, Finding::VendorCheckPartial);
    out.push_if(flow.class_check == Place::Absent, Finding::ClassCheckMissing);
    out.push_if(flow.class_check == Place::Partial, Finding::ClassCheckPartial);

    let mut no_digest = ComponentSet::EMPTY;
    let mut no_size = ComponentSet::EMPTY;
    let mut unknown = ComponentSet::EMPTY;
    for index in 0..manifest.component_count() {
        let one = ComponentSet::single(index);
        let facts = [
            (Parameter::ImageDigest, &mut no_digest),
            (Parameter::ImageSize, &mut no_size),
        ];
        for (parameter, missing) in facts {
            match flow.parameter(parameter, index) {
                Evidence::Seen => {}
                Evidence::NotSeen => *missing = missing.union(one),
                Evidence::Unknown => unknown = unknown.union(one),
            }
        }
    }
    out.push_if(!no_digest.is_empty(), Finding::ImageDigestMissing(no_digest));
    out.push_if(!no_size.is_empty(), Finding::ImageSizeMissing(no_size));
    out.push_if(!unknown.is_empty(), Finding::ComponentFactsUnknown(unknown));

    let (unchecked, unclear, unknown_target) = flow.unchecked_fetches();
    out.push_if(!unchecked.is_empty(), Finding::FetchUnchecked(unchecked));
    out.push_if(
        !unclear.is_empty() || unknown_target,
        Finding::FetchCheckUnknown(unclear),
    );

    report(out, flow.invoke_unverified, Finding::InvokeUnverified);
    report(out, flow.index_out_of_range, Finding::ComponentIndexRange);
    report(out, flow.index_not_set, Finding::ComponentIndexMissing);
    report(out, flow.unknown_commands, Finding::UnknownCommand);
    report(out, flow.custom_commands, Finding::CustomCommand);
    report(out, flow.not_allowed_in_shared, Finding::SharedCommand);
    let forbidden = policy.forbidden.intersection(flow.commands);
    out.push_if(!forbidden.is_empty(), Finding::ForbiddenCommand(forbidden));
    report(out, flow.bad_arguments, Finding::BadArgument);
    report(out, flow.bad_parameters, Finding::BadParameter);
    report(out, flow.image_digest_algorithm, Finding::ImageDigestAlgorithmUnknown);
    report(out, flow.unknown_parameters, Finding::UnknownParameter);
    report(out, flow.custom_parameters, Finding::CustomParameter);
    report(out, flow.parameter_not_set, Finding::ParameterNotSet);
    report(out, flow.soft_failure, Finding::SoftFailure);
    report(out, flow.soft_failure_outside, Finding::SoftFailureOutside);
}
