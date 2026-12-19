//! Protocol rule validation of a parsed message (RFC 7252, RFC 7959, RFC 7641,
//! RFC 8613; section numbers cited per check, wording paraphrased).

use crate::option::{is_reserved_option_number, BlockValue, ValueFormat};
use crate::{
    CodeKind, CoapPolicy, FindingKind, Findings, Message, MessageType, OptionKind, Violation,
};

/// Checks one parsed message with the default [`CoapPolicy`] (RFC behaviour
/// for elective options) and records each broken rule as
/// [`FindingKind::ProtocolViolation`]. Returns the number of violations
/// detected (including any that did not fit into `findings`).
///
/// Equivalent to [`validate_message_with_policy`] with [`CoapPolicy::new`].
/// See there for how malformed elective options are handled.
///
/// Work is bounded by the number of options (each consumed at least one byte).
pub fn validate_message<const N: usize>(msg: &Message<'_>, findings: &mut Findings<N>) -> u32 {
    validate_message_with_policy(msg, &CoapPolicy::new(), findings)
}

/// Checks one parsed message and records each broken rule as
/// [`FindingKind::ProtocolViolation`]. Returns the number of violations
/// detected (including any that did not fit into `findings`).
///
/// Only [`CoapPolicy::strict_elective_options`] is read from `policy`.
///
/// **Elective options.** RFC 7252 §5.4.5 says a supernumerary occurrence of a
/// non-repeatable option, and §5.4.3 says an option value whose length is
/// outside the defined range, "MUST be treated like an unrecognized option"
/// (§5.4.1), and unrecognized elective (even-numbered, §5.4.6) options are
/// silently ignored. With `strict_elective_options == false` (the default) an
/// elective occurrence that breaks one of these two rules is therefore
/// recorded as an Info-level [`FindingKind::IgnoredElectiveOption`] carrying
/// the rule, is not counted in the return value, and its value is not checked
/// further. With `strict_elective_options == true` it is reported as a
/// [`FindingKind::ProtocolViolation`] exactly like a critical option.
/// Critical (odd-numbered) options are always reported as violations.
/// §5.4.3 words the length rule for requests; this crate applies the same
/// treatment to responses (documented choice).
///
/// Work is bounded by the number of options (each consumed at least one byte).
pub fn validate_message_with_policy<const N: usize>(
    msg: &Message<'_>,
    policy: &CoapPolicy<'_>,
    findings: &mut Findings<N>,
) -> u32 {
    validate_counting(msg, policy, findings).violations
}

/// Counts produced by one validation run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ValidationCounts {
    /// [`FindingKind::ProtocolViolation`] findings produced.
    pub(crate) violations: u32,
    /// [`FindingKind::IgnoredElectiveOption`] findings produced.
    pub(crate) ignored_elective: u32,
}

/// Shared implementation; also used by [`CoapMonitor`](crate::CoapMonitor) to
/// count ignored elective options separately.
pub(crate) fn validate_counting<const N: usize>(
    msg: &Message<'_>,
    policy: &CoapPolicy<'_>,
    findings: &mut Findings<N>,
) -> ValidationCounts {
    let mut counts = ValidationCounts::default();
    // `ignored == true`: an elective occurrence treated like an unrecognized
    // option (Info note); otherwise a protocol violation.
    let mut report = |violation: Violation, ignored: bool| {
        if ignored {
            findings.record(FindingKind::IgnoredElectiveOption(violation));
            counts.ignored_elective = counts.ignored_elective.saturating_add(1);
        } else {
            findings.record(FindingKind::ProtocolViolation(violation));
            counts.violations = counts.violations.saturating_add(1);
        }
    };

    let code = msg.code();
    // §12.1: only classes 0, 2, 4 and 5 are defined for this message format.
    if code.kind() == CodeKind::Reserved {
        report(Violation::ReservedCodeClass(code), false);
    }
    // §4.1: an Empty message has TKL 0 and nothing after the Message ID.
    if code.is_empty() && (!msg.token.is_empty() || msg.options_len() != 0 || msg.payload.is_some()) {
        report(Violation::EmptyMessageNotEmpty, false);
    }
    match msg.message_type() {
        // §4.2: a Reset message is Empty.
        MessageType::Reset if !code.is_empty() => report(Violation::ResetNotEmpty, false),
        // §4.2: an Acknowledgement is Empty or carries a response.
        MessageType::Acknowledgement if code.is_request() => {
            report(Violation::AckCarriesRequest, false);
        }
        // §4.3: a Non-confirmable message is never Empty.
        MessageType::NonConfirmable if code.is_empty() => {
            report(Violation::NonConfirmableEmpty, false);
        }
        _ => {}
    }

    // Bit i set once the known option with index i has been seen.
    let mut seen: u32 = 0;
    for item in msg.options() {
        let Ok(option) = item else {
            break;
        };
        let number = option.number;
        // §12.2: reserved option numbers.
        if is_reserved_option_number(number) {
            report(Violation::ReservedOptionNumber(number), false);
            continue;
        }
        let option_kind = option.kind();
        let (Some(definition), Some(index)) = (option_kind.definition(), option_kind.index()) else {
            // §5.4.1: unrecognized critical options cause rejection;
            // unrecognized elective options are silently ignored.
            if option.is_critical() {
                report(Violation::UnknownCriticalOption(number), false);
            }
            continue;
        };
        // §5.4.3/§5.4.5 + §5.4.1: a malformed elective occurrence is treated
        // like an unrecognized elective option unless the policy is strict.
        let ignore_malformed = !option.is_critical() && !policy.strict_elective_options;
        // index < 20, so the shift is in range.
        let bit = 1u32 << index;
        // §5.4.5: supernumerary occurrences of a non-repeatable option.
        let repeated = seen & bit != 0 && !definition.repeatable;
        seen |= bit;
        if repeated {
            report(Violation::RepeatedNonRepeatableOption(number), ignore_malformed);
            if ignore_malformed {
                continue;
            }
        }
        // §5.4.3: value length outside the defined range.
        let len = option.value.len();
        if len < usize::from(definition.min_len) || len > usize::from(definition.max_len) {
            report(
                Violation::OptionLengthOutOfRange {
                    number,
                    len: u32::try_from(len).unwrap_or(u32::MAX),
                },
                ignore_malformed,
            );
            if ignore_malformed {
                continue;
            }
        }
        // §3.2: string values are UTF-8.
        if definition.format == ValueFormat::String && option.str_value().is_none() {
            report(Violation::InvalidStringOption(number), false);
        }
        // RFC 7959 §2.2: SZX 7 is reserved.
        if matches!(option_kind, OptionKind::Block1 | OptionKind::Block2) {
            if let Some(block) = BlockValue::parse(option.value) {
                if block.szx == 7 {
                    report(Violation::ReservedBlockSize(number), false);
                }
            }
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_message;

    fn check(bytes: &[u8]) -> Findings<16> {
        let msg = parse_message(bytes).unwrap();
        let mut f = Findings::new();
        validate_message(&msg, &mut f);
        f
    }

    fn check_with(bytes: &[u8], strict: bool) -> (Findings<16>, ValidationCounts) {
        let msg = parse_message(bytes).unwrap();
        let mut f = Findings::new();
        let policy = CoapPolicy::new().with_strict_elective_options(strict);
        let counts = validate_counting(&msg, &policy, &mut f);
        (f, counts)
    }

    fn has(f: &Findings<16>, v: Violation) -> bool {
        f.contains(FindingKind::ProtocolViolation(v))
    }

    #[test]
    fn ping_is_clean() {
        // CON Empty (CoAP ping, §4.3): 0x40 0x00 + message id.
        assert!(check(&[0x40, 0x00, 0x00, 0x01]).is_empty());
        // RST Empty: 0x70 = ver 1, type 3, TKL 0.
        assert!(check(&[0x70, 0x00, 0x00, 0x01]).is_empty());
        // ACK Empty.
        assert!(check(&[0x60, 0x00, 0x00, 0x01]).is_empty());
    }

    #[test]
    fn empty_rules() {
        // Empty with a 1-byte token.
        let f = check(&[0x41, 0x00, 0x00, 0x01, 0xAA]);
        assert!(has(&f, Violation::EmptyMessageNotEmpty));
        // NON Empty: 0x50 = ver 1, type 1, TKL 0.
        let f = check(&[0x50, 0x00, 0x00, 0x01]);
        assert!(has(&f, Violation::NonConfirmableEmpty));
    }

    #[test]
    fn reset_and_ack_semantics() {
        // RST carrying GET.
        let f = check(&[0x70, 0x01, 0x00, 0x01]);
        assert!(has(&f, Violation::ResetNotEmpty));
        // ACK carrying POST (0.02).
        let f = check(&[0x60, 0x02, 0x00, 0x01]);
        assert!(has(&f, Violation::AckCarriesRequest));
        // ACK carrying 2.05 is a piggybacked response: fine.
        assert!(check(&[0x60, 0x45, 0x00, 0x01]).is_empty());
    }

    #[test]
    fn reserved_code_class() {
        // 0x20 = 1.00.
        let f = check(&[0x40, 0x20, 0x00, 0x01]);
        assert!(f.iter().any(|x| matches!(
            x.kind,
            FindingKind::ProtocolViolation(Violation::ReservedCodeClass(_))
        )));
    }

    // CON POST (0.02), message id 1, TKL 0, Content-Format (12, elective,
    // non-repeatable) twice: 0xC1 = delta 12 / length 1, value 0x00; 0x01 =
    // delta 0 / length 1, value 0x32 (50).
    const REPEATED_CONTENT_FORMAT: [u8; 8] = [0x40, 0x02, 0x00, 0x01, 0xC1, 0x00, 0x01, 0x32];
    // CON GET, ETag (4, elective, length 1..=8) with an empty value: 0x40 =
    // delta 4 / length 0.
    const EMPTY_ETAG: [u8; 5] = [0x40, 0x01, 0x00, 0x01, 0x40];
    // CON GET, Uri-Host (3, critical, non-repeatable) "a" then "b": 0x31 =
    // delta 3 / length 1; 0x01 = delta 0 / length 1.
    const REPEATED_URI_HOST: [u8; 8] = [0x40, 0x01, 0x00, 0x01, 0x31, b'a', 0x01, b'b'];
    // CON GET, Uri-Host empty (min length 1): 0x30 = delta 3 / length 0.
    const EMPTY_URI_HOST: [u8; 5] = [0x40, 0x01, 0x00, 0x01, 0x30];

    #[test]
    fn repeated_elective_ignored_by_default() {
        let v = Violation::RepeatedNonRepeatableOption(12);
        let (f, counts) = check_with(&REPEATED_CONTENT_FORMAT, false);
        assert!(!has(&f, v));
        assert!(f.contains(FindingKind::IgnoredElectiveOption(v)));
        assert_eq!(f.len(), 1);
        assert_eq!(f.max_severity(), Some(crate::Severity::Info));
        assert_eq!(
            counts,
            ValidationCounts {
                violations: 0,
                ignored_elective: 1
            }
        );
        // The public entry point uses the default policy and counts violations only.
        let msg = parse_message(&REPEATED_CONTENT_FORMAT).unwrap();
        let mut g: Findings<4> = Findings::new();
        assert_eq!(validate_message(&msg, &mut g), 0);
        assert!(g.contains(FindingKind::IgnoredElectiveOption(v)));
    }

    #[test]
    fn repeated_elective_is_violation_when_strict() {
        let v = Violation::RepeatedNonRepeatableOption(12);
        let (f, counts) = check_with(&REPEATED_CONTENT_FORMAT, true);
        assert!(has(&f, v));
        assert!(!f.contains(FindingKind::IgnoredElectiveOption(v)));
        assert_eq!(
            counts,
            ValidationCounts {
                violations: 1,
                ignored_elective: 0
            }
        );
    }

    #[test]
    fn elective_length_out_of_range_depends_on_policy() {
        let v = Violation::OptionLengthOutOfRange { number: 4, len: 0 };
        let (f, counts) = check_with(&EMPTY_ETAG, false);
        assert!(f.contains(FindingKind::IgnoredElectiveOption(v)));
        assert!(!has(&f, v));
        assert_eq!(counts.violations, 0);
        assert_eq!(counts.ignored_elective, 1);
        let (f, counts) = check_with(&EMPTY_ETAG, true);
        assert!(has(&f, v));
        assert_eq!(counts.violations, 1);
        assert_eq!(counts.ignored_elective, 0);
    }

    #[test]
    fn critical_rules_are_violations_in_both_modes() {
        for strict in [false, true] {
            let (f, counts) = check_with(&REPEATED_URI_HOST, strict);
            assert!(has(&f, Violation::RepeatedNonRepeatableOption(3)));
            assert_eq!(counts.ignored_elective, 0);
            let (f, _) = check_with(&EMPTY_URI_HOST, strict);
            assert!(has(&f, Violation::OptionLengthOutOfRange { number: 3, len: 0 }));
            assert!(!f.iter().any(|x| matches!(x.kind, FindingKind::IgnoredElectiveOption(_))));
        }
    }
}
