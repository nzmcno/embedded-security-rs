//! Follows a packet through the chains.

use crate::finding::Place;
use crate::model::{Model, Policy};
use crate::packet::Packet;
use crate::rule::{ChainIndex, RuleIndex, Target, NO_RULE};

/// Chains that may call each other.
const MAX_DEPTH: usize = 16;

/// Work that is left, and what went wrong.
pub(crate) struct Work {
    left: u32,
    pub(crate) exhausted: bool,
    pub(crate) too_deep: bool,
}

impl Work {
    pub(crate) const fn new(limit: u32) -> Self {
        Self {
            left: limit,
            exhausted: false,
            too_deep: false,
        }
    }

    /// Takes one unit. `false` if none is left.
    pub(crate) fn spend(&mut self) -> bool {
        match self.left.checked_sub(1) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                self.exhausted = true;
                false
            }
        }
    }
}

/// A place and for how many remote addresses it counts, for certain and at most.
#[derive(Clone, Copy)]
struct Weighted {
    place: Option<Place>,
    weight: (u32, u32),
}

impl Weighted {
    const NONE: Self = Self {
        place: None,
        weight: (0, 0),
    };

    /// Keeps the place that counts for the most addresses, the first of equals.
    /// Returns whether it is this one.
    fn offer(&mut self, place: Place, certain: u32, possible: u32) -> bool {
        let weight = (certain.count_ones(), possible.count_ones());
        let better = weight > self.weight;
        if better {
            *self = Self {
                place: Some(place),
                weight,
            };
        }
        better
    }
}

/// What may happen to a packet, one bit for each remote address.
pub(crate) struct Verdict {
    accepted: u32,
    dropped: u32,
    unclear: u32,
    accepted_at: Weighted,
    dropped_at: Weighted,
    unclear_at: Option<Place>,
    /// `accepted_at` is the policy of the chain.
    pub(crate) by_policy: bool,
}

impl Verdict {
    /// Certainly accepted, however the unknown conditions turn out.
    pub(crate) const fn open(&self) -> u32 {
        self.accepted & !self.dropped & !self.unclear
    }

    /// Neither certainly accepted nor certainly dropped.
    pub(crate) const fn doubt(&self) -> u32 {
        (self.accepted & self.dropped) | self.unclear
    }

    pub(crate) const fn accepted_at(&self) -> Option<Place> {
        self.accepted_at.place
    }

    pub(crate) const fn dropped_at(&self) -> Option<Place> {
        self.dropped_at.place
    }

    /// The first rule that this crate could not judge.
    pub(crate) const fn unclear_at(&self) -> Option<Place> {
        self.unclear_at
    }
}

/// A chain that waits for the end of another one.
#[derive(Clone, Copy)]
struct Waiting {
    chain: ChainIndex,
    next: RuleIndex,
    /// Packets that did not enter the other chain.
    here: u32,
    /// Packets that already left the waiting chain.
    returned: u32,
    goto: bool,
}

/// Follows the packet from the first rule of the chain `start`.
///
/// Each set holds the addresses for which a packet *may* be at that place. A rule
/// that may or may not match sends the packet both ways. If all ways end the same,
/// the result is certain. This can call a result unknown that a person can decide,
/// but does not call an unknown result certain.
pub(crate) fn walk<const C: usize, const R: usize>(
    model: &Model<'_, C, R>,
    start: ChainIndex,
    packet: &Packet<'_>,
    work: &mut Work,
) -> Verdict {
    let mut verdict = Verdict {
        accepted: 0,
        dropped: 0,
        unclear: 0,
        accepted_at: Weighted::NONE,
        dropped_at: Weighted::NONE,
        unclear_at: None,
        by_policy: false,
    };
    let mut stack = [Waiting {
        chain: 0,
        next: NO_RULE,
        here: 0,
        returned: 0,
        goto: false,
    }; MAX_DEPTH];
    let mut depth = 0usize;
    let first_rule = |chain| model.chain(chain).map_or(NO_RULE, |entry| entry.first);

    let mut chain = start;
    let mut next = first_rule(start);
    let mut here = packet.everyone();
    let mut returned = 0u32;
    loop {
        let rule = if here == 0 { None } else { model.rule(next) };
        let Some(rule) = rule else {
            // End of the chain, or no packet left.
            if model.chain(chain).is_some_and(|entry| entry.cut) {
                verdict.unclear |= here;
            } else {
                returned |= here;
            }
            let frame = depth
                .checked_sub(1)
                .and_then(|top| Some((top, *stack.get(top)?)));
            let Some((top, frame)) = frame else { break };
            depth = top;
            chain = frame.chain;
            next = frame.next;
            if frame.goto {
                // RETURN continues in the chain that called the waiting one.
                here = frame.here;
                returned |= frame.returned;
            } else {
                here = frame.here | returned;
                returned = frame.returned;
            }
            continue;
        };
        if !work.spend() {
            verdict.unclear |= packet.everyone();
            return verdict;
        }
        next = rule.next;
        let found = packet.matches(rule);
        let possible = found.possible & here;
        let certain = found.certain & here;
        if possible == 0 {
            continue;
        }
        let place = model.place_of(rule);
        if certain != possible && rule.target != Target::Continue {
            verdict.unclear_at.get_or_insert(place);
        }
        match rule.target {
            Target::Continue => {}
            Target::Accept => {
                verdict.accepted |= possible;
                verdict.accepted_at.offer(place, certain, possible);
                here &= !certain;
            }
            Target::Drop => {
                verdict.dropped |= possible;
                verdict.dropped_at.offer(place, possible, possible);
                here &= !certain;
            }
            Target::Return => {
                returned |= possible;
                here &= !certain;
            }
            Target::Unclear | Target::Translate(..) => {
                verdict.unclear |= possible;
                verdict.unclear_at.get_or_insert(place);
            }
            Target::Jump(to) | Target::Goto(to) => {
                let Some(slot) = stack.get_mut(depth) else {
                    work.too_deep = true;
                    verdict.unclear |= possible;
                    verdict.unclear_at.get_or_insert(place);
                    continue;
                };
                *slot = Waiting {
                    chain,
                    next,
                    here: here & !certain,
                    returned,
                    goto: matches!(rule.target, Target::Goto(_)),
                };
                depth += 1;
                chain = to;
                next = first_rule(to);
                here = possible;
                returned = 0;
            }
        }
    }

    // Everything that left the built-in chain gets its policy.
    if let Some(entry) = model.chain(start).filter(|_| returned != 0) {
        let place = Place {
            chain: start,
            line: entry.line,
        };
        match entry.policy {
            Policy::Accept => {
                verdict.accepted |= returned;
                verdict.by_policy = verdict.accepted_at.offer(place, returned, returned);
            }
            Policy::Drop => {
                verdict.dropped |= returned;
                verdict.dropped_at.offer(place, returned, returned);
            }
            Policy::None => {
                verdict.unclear |= returned;
                verdict.unclear_at.get_or_insert(place);
            }
        }
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Chain, Findings};
    use crate::model::{read, Wanted};
    use crate::net::Family;
    use crate::packet::Service;
    use crate::settings::ManagedPort;
    use std::format;
    use std::string::String;

    /// What happens to a new connection to TCP port 22, and the line that decides.
    fn ssh(policy: &str, rules: &str) -> String {
        let text = format!(
            "*filter\n:INPUT {policy} [0:0]\n:a - [0:0]\n:b - [0:0]\n:c - [0:0]\n{rules}\nCOMMIT\n"
        );
        let mut findings = Findings::<8>::new();
        let model = read::<4, 64, 8>(text.as_bytes(), Family::V4, Wanted::Filter, &mut findings)
            .unwrap();
        assert!(findings.is_empty(), "{findings:?}");
        let start = model.built_in(Chain::Input).unwrap();
        let service = Service::Port(ManagedPort::tcp(22));
        let packet = Packet::new(Chain::Input, Family::V4, service);
        let verdict = walk(&model, start, &packet, &mut Work::new(1000));
        let line = |place: Option<Place>| place.map_or(0, |place| place.line);
        if verdict.open() == packet.everyone() {
            format!("open {}", line(verdict.accepted_at()))
        } else if verdict.open() != 0 {
            format!("partly open {}", line(verdict.accepted_at()))
        } else if verdict.doubt() != 0 {
            format!("unclear {}", line(verdict.unclear_at()))
        } else {
            format!("closed {}", line(verdict.dropped_at()))
        }
    }

    // Rules begin at line 6, the policy is in line 2.

    #[test]
    fn policy_and_order() {
        assert_eq!(ssh("DROP", ""), "closed 2");
        assert_eq!(ssh("ACCEPT", ""), "open 2");
        assert_eq!(ssh("DROP", "-A INPUT -j ACCEPT\n-A INPUT -j DROP"), "open 6");
        assert_eq!(ssh("ACCEPT", "-A INPUT -j DROP\n-A INPUT -j ACCEPT"), "closed 6");
        assert_eq!(ssh("ACCEPT", "-A INPUT -j LOG\n-A INPUT -j REJECT"), "closed 7");
        assert_eq!(ssh("-", ""), "unclear 2");
    }

    #[test]
    fn user_chains_and_return() {
        // The end of a chain and RETURN both continue behind the call.
        assert_eq!(ssh("DROP", "-A INPUT -j a\n-A INPUT -j ACCEPT"), "open 7");
        assert_eq!(
            ssh("DROP", "-A INPUT -j a\n-A INPUT -j ACCEPT\n-A a -j RETURN\n-A a -j DROP"),
            "open 7"
        );
        assert_eq!(
            ssh("DROP", "-A INPUT -j a\n-A INPUT -j ACCEPT\n-A a -p tcp -j DROP"),
            "closed 8"
        );
        // RETURN in a built-in chain means the policy.
        assert_eq!(ssh("DROP", "-A INPUT -j RETURN\n-A INPUT -j ACCEPT"), "closed 2");
    }

    #[test]
    fn goto_returns_to_the_caller_of_the_chain() {
        // INPUT -j a, a -g b: after b comes INPUT, not the rest of a.
        let rules = "-A INPUT -j a\n-A INPUT -j ACCEPT\n-A a -g b\n-A a -j DROP\n-A b -j RETURN";
        assert_eq!(ssh("DROP", rules), "open 7");
        assert_eq!(ssh("DROP", &rules.replace("-g b", "-j b")), "closed 9");
        // From a built-in chain: the policy.
        assert_eq!(ssh("DROP", "-A INPUT -g a\n-A INPUT -j ACCEPT"), "closed 2");
        // Packets that do not match stay in the chain.
        let rules = "-A INPUT -j a\n-A a -p udp -g b\n-A a -j ACCEPT\n-A b -j DROP";
        assert_eq!(ssh("DROP", rules), "open 8");
    }

    #[test]
    fn unknown_conditions() {
        assert_eq!(ssh("DROP", "-A INPUT -m limit --limit 1/s -j ACCEPT"), "unclear 6");
        assert_eq!(ssh("ACCEPT", "-A INPUT -m mark --mark 1 -j DROP"), "unclear 6");
        // Both ways end the same.
        assert_eq!(ssh("ACCEPT", "-A INPUT -m mark --mark 1 -j ACCEPT"), "open 2");
        assert_eq!(ssh("DROP", "-A INPUT -m mark --mark 1 -j DROP"), "closed 6");
        // A chain that only logs does no harm.
        let rules = "-A INPUT -m limit --limit 1/s -j a\n-A INPUT -j ACCEPT\n-A a -j LOG";
        assert_eq!(ssh("DROP", rules), "open 7");
        // Unknown targets may stop the packet or not.
        assert_eq!(ssh("ACCEPT", "-A INPUT -j NFQUEUE"), "unclear 6");
        assert_eq!(ssh("DROP", "-A INPUT -p udp -j NFQUEUE"), "closed 2");
    }

    #[test]
    fn parts_of_the_address_space() {
        assert_eq!(ssh("DROP", "-A INPUT -s 0.0.0.0/1 -j ACCEPT"), "partly open 6");
        assert_eq!(
            ssh("DROP", "-A INPUT -s 0.0.0.0/1 -j ACCEPT\n-A INPUT -s 128.0.0.0/1 -j ACCEPT"),
            "open 6"
        );
        assert_eq!(ssh("DROP", "-A INPUT -s 192.168.0.0/16 -j ACCEPT"), "closed 2");
        // The place is that of the certain rule, not of the wider unknown one.
        let rules = "-A INPUT -s 128.0.0.0/2 -j ACCEPT\n-A INPUT -m mark --mark 1 -j ACCEPT";
        assert_eq!(ssh("DROP", rules), "partly open 6");
    }

    #[test]
    fn loops_and_limits_end() {
        let text = b"*filter\n:INPUT ACCEPT [0:0]\n:a - [0:0]\n-A INPUT -j a\n-A a -j a\n\
            -A a -j a\nCOMMIT\n";
        let mut findings = Findings::<1>::new();
        let model =
            read::<2, 4, 1>(text, Family::V4, Wanted::Filter, &mut findings).unwrap();
        let service = Service::Port(ManagedPort::tcp(22));
        let packet = Packet::new(Chain::Input, Family::V4, service);
        let mut work = Work::new(10_000_000);
        assert_eq!(walk(&model, 0, &packet, &mut work).doubt(), packet.everyone());
        assert!(work.too_deep && !work.exhausted);
        let mut work = Work::new(100);
        assert_eq!(walk(&model, 0, &packet, &mut work).doubt(), packet.everyone());
        assert!(work.exhausted);
    }

    #[test]
    fn a_chain_that_was_cut_is_unclear() {
        let text = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -j LOG\n-A INPUT -j ACCEPT\nCOMMIT\n";
        let mut findings = Findings::<1>::new();
        let model =
            read::<1, 1, 1>(text, Family::V4, Wanted::Filter, &mut findings).unwrap();
        let service = Service::Port(ManagedPort::tcp(22));
        let packet = Packet::new(Chain::Input, Family::V4, service);
        let verdict = walk(&model, 0, &packet, &mut Work::new(100));
        assert_eq!((verdict.open(), verdict.doubt()), (0, packet.everyone()));
    }
}
