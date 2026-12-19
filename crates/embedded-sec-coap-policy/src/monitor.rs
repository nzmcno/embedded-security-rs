//! Stateful monitor: counters and Observe registration accounting.

use crate::validate::validate_counting;
use crate::{
    assess_message, parse_message, CoapPolicy, CodeKind, Error, FindingKind, Findings, Message,
    MessageContext, MessageType, OptionKind,
};

/// Saturating counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Counters {
    /// Datagrams passed to [`CoapMonitor::inspect`].
    pub messages: u32,
    /// Datagrams that failed to parse.
    pub malformed: u32,
    /// Protocol violations detected.
    pub violations: u32,
    /// Malformed elective option occurrences ignored per RFC 7252 §5.4.3 /
    /// §5.4.5 ([`FindingKind::IgnoredElectiveOption`]); stays 0 when
    /// [`CoapPolicy::strict_elective_options`] is set.
    pub ignored_elective_options: u32,
    /// Policy findings produced.
    pub policy_findings: u32,
    /// Confirmable messages.
    pub confirmable: u32,
    /// Non-confirmable messages.
    pub non_confirmable: u32,
    /// Acknowledgements.
    pub acknowledgements: u32,
    /// Resets.
    pub resets: u32,
    /// Requests.
    pub requests: u32,
    /// Responses.
    pub responses: u32,
    /// Empty messages.
    pub empty: u32,
    /// Requests with Observe = 0 (register, RFC 7641 §2).
    pub observe_registrations: u32,
    /// Requests with Observe = 1 (deregister).
    pub observe_deregistrations: u32,
    /// Messages carrying Block1 or Block2.
    pub block_messages: u32,
}

/// Inspects a sequence of CoAP datagrams (for example all traffic of one
/// endpoint), keeping counters and an approximate number of active Observe
/// registrations: +1 per request with Observe 0, −1 per request with
/// Observe 1, saturating. Tokens are not tracked, so re-registrations are
/// counted again (documented approximation). RAM: about 64 bytes (estimate).
#[derive(Debug, Clone, Default)]
pub struct CoapMonitor {
    counters: Counters,
    active_observations: u16,
    limit_reported: bool,
}

impl CoapMonitor {
    /// New monitor with zeroed counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counters: Counters {
                messages: 0,
                malformed: 0,
                violations: 0,
                ignored_elective_options: 0,
                policy_findings: 0,
                confirmable: 0,
                non_confirmable: 0,
                acknowledgements: 0,
                resets: 0,
                requests: 0,
                responses: 0,
                empty: 0,
                observe_registrations: 0,
                observe_deregistrations: 0,
                block_messages: 0,
            },
            active_observations: 0,
            limit_reported: false,
        }
    }

    /// Counters so far.
    #[must_use]
    pub const fn counters(&self) -> Counters {
        self.counters
    }

    /// Approximate number of active Observe registrations.
    #[must_use]
    pub const fn active_observations(&self) -> u16 {
        self.active_observations
    }

    /// Parses, validates and assesses one datagram.
    ///
    /// Parse failures are recorded as [`FindingKind::MalformedMessage`] and
    /// returned as `Err`.
    ///
    /// # Errors
    ///
    /// The message format [`Error`], if the datagram cannot be parsed.
    pub fn inspect<'a, const N: usize>(
        &mut self,
        input: &'a [u8],
        ctx: &MessageContext,
        policy: &CoapPolicy<'_>,
        findings: &mut Findings<N>,
    ) -> Result<Message<'a>, Error> {
        self.counters.messages = self.counters.messages.saturating_add(1);
        let msg = match parse_message(input) {
            Ok(msg) => msg,
            Err(e) => {
                self.counters.malformed = self.counters.malformed.saturating_add(1);
                findings.record(FindingKind::MalformedMessage(e));
                return Err(e);
            }
        };
        let validation = validate_counting(&msg, policy, findings);
        let policy_findings = assess_message(&msg, ctx, policy, findings);

        let c = &mut self.counters;
        c.violations = c.violations.saturating_add(validation.violations);
        c.ignored_elective_options =
            c.ignored_elective_options.saturating_add(validation.ignored_elective);
        c.policy_findings = c.policy_findings.saturating_add(policy_findings);
        match msg.message_type() {
            MessageType::Confirmable => c.confirmable = c.confirmable.saturating_add(1),
            MessageType::NonConfirmable => c.non_confirmable = c.non_confirmable.saturating_add(1),
            MessageType::Acknowledgement => {
                c.acknowledgements = c.acknowledgements.saturating_add(1);
            }
            MessageType::Reset => c.resets = c.resets.saturating_add(1),
        }
        match msg.code().kind() {
            CodeKind::Empty => c.empty = c.empty.saturating_add(1),
            CodeKind::Request(_) => c.requests = c.requests.saturating_add(1),
            CodeKind::Response => c.responses = c.responses.saturating_add(1),
            CodeKind::Reserved => {}
        }
        if msg.has_option(OptionKind::Block1) || msg.has_option(OptionKind::Block2) {
            c.block_messages = c.block_messages.saturating_add(1);
        }

        if msg.code().is_request() {
            let observe = msg
                .first_option(OptionKind::Observe)
                .and_then(|o| o.uint_value());
            match observe {
                Some(0) => self.register(policy, findings),
                Some(1) => self.deregister(policy),
                _ => {}
            }
        }
        Ok(msg)
    }

    fn register<const N: usize>(&mut self, policy: &CoapPolicy<'_>, findings: &mut Findings<N>) {
        self.counters.observe_registrations = self.counters.observe_registrations.saturating_add(1);
        self.active_observations = self.active_observations.saturating_add(1);
        if let Some(max) = policy.max_observe_registrations {
            if self.active_observations > max && !self.limit_reported {
                self.limit_reported = true;
                findings.record(FindingKind::ObserveRegistrationLimitExceeded {
                    active: self.active_observations,
                });
                self.counters.policy_findings = self.counters.policy_findings.saturating_add(1);
            }
        }
    }

    fn deregister(&mut self, policy: &CoapPolicy<'_>) {
        self.counters.observe_deregistrations =
            self.counters.observe_deregistrations.saturating_add(1);
        self.active_observations = self.active_observations.saturating_sub(1);
        // Re-arm the finding once the count is back within the limit.
        if let Some(max) = policy.max_observe_registrations {
            if self.active_observations <= max {
                self.limit_reported = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // GET, CON, TKL 1 (token 0x01), Observe (delta 6) with zero-length value = 0.
    const REGISTER: [u8; 6] = [0x41, 0x01, 0x00, 0x01, 0x01, 0x60];
    // Same with Observe value 1 (deregister): 0x61 = delta 6, length 1, value 0x01.
    const DEREGISTER: [u8; 7] = [0x41, 0x01, 0x00, 0x02, 0x01, 0x61, 0x01];

    #[test]
    fn observe_limit_reported_once_and_rearmed() {
        let mut policy = CoapPolicy::new();
        policy.max_observe_registrations = Some(2);
        let ctx = MessageContext::default();
        let mut m = CoapMonitor::new();
        let mut f: Findings<8> = Findings::new();
        for _ in 0..4 {
            m.inspect(&REGISTER, &ctx, &policy, &mut f).unwrap();
        }
        assert_eq!(m.active_observations(), 4);
        assert!(f.contains(FindingKind::ObserveRegistrationLimitExceeded { active: 3 }));
        assert_eq!(f.len(), 1);
        for _ in 0..2 {
            m.inspect(&DEREGISTER, &ctx, &policy, &mut f).unwrap();
        }
        assert_eq!(m.active_observations(), 2);
        m.inspect(&REGISTER, &ctx, &policy, &mut f).unwrap();
        assert_eq!(f.len(), 2);
        let c = m.counters();
        assert_eq!(c.observe_registrations, 5);
        assert_eq!(c.observe_deregistrations, 2);
        assert_eq!(c.requests, 7);
        assert_eq!(c.confirmable, 7);
    }

    #[test]
    fn deregister_saturates_at_zero() {
        let mut m = CoapMonitor::new();
        let mut f: Findings<2> = Findings::new();
        m.inspect(&DEREGISTER, &MessageContext::default(), &CoapPolicy::new(), &mut f)
            .unwrap();
        assert_eq!(m.active_observations(), 0);
    }

    #[test]
    fn ignored_elective_options_are_counted() {
        // CON POST, Content-Format (12, elective, non-repeatable) twice:
        // 0xC1 = delta 12 / length 1; 0x01 = delta 0 / length 1.
        let datagram = [0x40, 0x02, 0x00, 0x01, 0xC1, 0x00, 0x01, 0x32];
        let ctx = MessageContext::default();
        let mut m = CoapMonitor::new();
        let mut f: Findings<4> = Findings::new();
        m.inspect(&datagram, &ctx, &CoapPolicy::new(), &mut f).unwrap();
        assert_eq!(m.counters().violations, 0);
        assert_eq!(m.counters().ignored_elective_options, 1);
        let strict = CoapPolicy::new().with_strict_elective_options(true);
        m.inspect(&datagram, &ctx, &strict, &mut f).unwrap();
        assert_eq!(m.counters().violations, 1);
        assert_eq!(m.counters().ignored_elective_options, 1);
        assert_eq!(f.len(), 2);
    }

    #[test]
    fn malformed_is_counted() {
        let mut m = CoapMonitor::new();
        let mut f: Findings<2> = Findings::new();
        let r = m.inspect(&[0x40, 0x01], &MessageContext::default(), &CoapPolicy::new(), &mut f);
        assert_eq!(r, Err(Error::Truncated));
        assert_eq!(m.counters().malformed, 1);
        assert!(f.contains(FindingKind::MalformedMessage(Error::Truncated)));
    }
}
