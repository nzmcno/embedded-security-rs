//! Protocol rule validation of a parsed message (RFC 7252, RFC 7959, RFC 7641,
//! RFC 8613; section numbers cited per check, wording paraphrased).

use crate::option::{is_reserved_option_number, BlockValue, ValueFormat};
use crate::{CodeKind, FindingKind, Findings, Message, MessageType, OptionKind, Violation};

/// Checks one parsed message and records each broken rule as
/// [`FindingKind::ProtocolViolation`]. Returns the number of violations
/// detected (including any that did not fit into `findings`).
///
/// Work is bounded by the number of options (each consumed at least one byte).
pub fn validate_message<const N: usize>(msg: &Message<'_>, findings: &mut Findings<N>) -> u32 {
    let mut count: u32 = 0;
    let mut report = |violation: Violation| {
        findings.record(FindingKind::ProtocolViolation(violation));
        count = count.saturating_add(1);
    };

    let code = msg.code();
    // §12.1: only classes 0, 2, 4 and 5 are defined for this message format.
    if code.kind() == CodeKind::Reserved {
        report(Violation::ReservedCodeClass(code));
    }
    // §4.1: an Empty message has TKL 0 and nothing after the Message ID.
    if code.is_empty() && (!msg.token.is_empty() || msg.options_len() != 0 || msg.payload.is_some()) {
        report(Violation::EmptyMessageNotEmpty);
    }
    match msg.message_type() {
        // §4.2: a Reset message is Empty.
        MessageType::Reset if !code.is_empty() => report(Violation::ResetNotEmpty),
        // §4.2: an Acknowledgement is Empty or carries a response.
        MessageType::Acknowledgement if code.is_request() => report(Violation::AckCarriesRequest),
        // §4.3: a Non-confirmable message is never Empty.
        MessageType::NonConfirmable if code.is_empty() => report(Violation::NonConfirmableEmpty),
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
            report(Violation::ReservedOptionNumber(number));
            continue;
        }
        let option_kind = option.kind();
        let (Some(definition), Some(index)) = (option_kind.definition(), option_kind.index()) else {
            // §5.4.1: unrecognized critical options cause rejection;
            // unrecognized elective options are silently ignored.
            if option.is_critical() {
                report(Violation::UnknownCriticalOption(number));
            }
            continue;
        };
        // index < 20, so the shift is in range.
        let bit = 1u32 << index;
        // §5.4.5: supernumerary occurrences of a non-repeatable option.
        if seen & bit != 0 && !definition.repeatable {
            report(Violation::RepeatedNonRepeatableOption(number));
        }
        seen |= bit;
        // §5.4.3: value length outside the defined range.
        let len = option.value.len();
        if len < usize::from(definition.min_len) || len > usize::from(definition.max_len) {
            report(Violation::OptionLengthOutOfRange {
                number,
                len: u32::try_from(len).unwrap_or(u32::MAX),
            });
        }
        // §3.2: string values are UTF-8.
        if definition.format == ValueFormat::String && option.str_value().is_none() {
            report(Violation::InvalidStringOption(number));
        }
        // RFC 7959 §2.2: SZX 7 is reserved.
        if matches!(option_kind, OptionKind::Block1 | OptionKind::Block2) {
            if let Some(block) = BlockValue::parse(option.value) {
                if block.szx == 7 {
                    report(Violation::ReservedBlockSize(number));
                }
            }
        }
    }
    count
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
}
