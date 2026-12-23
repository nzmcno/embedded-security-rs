//! One rule: its conditions and what it does.

use core::mem;

use crate::condition::{covers, Condition, Limit};
use crate::net::{kind, Family, Net, Pattern};
use crate::ports::{range, Ports};
use crate::text::Words;

/// Index of a chain in the model.
pub(crate) type ChainIndex = u16;
/// Index of a rule in the model. [`NO_RULE`] ends a chain.
pub(crate) type RuleIndex = u16;
pub(crate) const NO_RULE: RuleIndex = RuleIndex::MAX;

/// What happens to a packet that the rule matches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// Evaluation goes on with the next rule.
    Continue,
    Accept,
    /// `DROP` or `REJECT`.
    Drop,
    Return,
    Jump(ChainIndex),
    Goto(ChainIndex),
    /// `DNAT` or `REDIRECT` to these ports. `(0, 0)` keeps the port.
    Translate(u16, u16),
    /// Not known to this crate, or not readable.
    Unclear,
}

/// Connection states, one bit each.
pub(crate) mod state {
    pub(crate) const NEW: u8 = 1;
    pub(crate) const ESTABLISHED: u8 = 2;
    pub(crate) const RELATED: u8 = 4;
    pub(crate) const INVALID: u8 = 8;
    pub(crate) const UNTRACKED: u8 = 16;
    /// Every packet is in one of these.
    pub(crate) const REAL: u8 = 31;
    /// Virtual states that a packet may have in addition.
    pub(crate) const SNAT: u8 = 32;
    pub(crate) const DNAT: u8 = 64;
}

/// TCP flags, one bit each.
pub(crate) mod flag {
    pub(crate) const FIN: u8 = 1;
    pub(crate) const SYN: u8 = 2;
    pub(crate) const RST: u8 = 4;
    pub(crate) const PSH: u8 = 8;
    pub(crate) const ACK: u8 = 16;
    pub(crate) const URG: u8 = 32;
    pub(crate) const ALL: u8 = 63;
}

pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
pub(crate) const ICMPV6: u8 = 58;

/// `--tcp-flags mask set`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flags {
    pub(crate) mask: u8,
    pub(crate) set: u8,
}

/// ICMP type and optional code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Icmp {
    pub(crate) kind: u8,
    pub(crate) code: Option<u8>,
}

/// Packet counter in front of a rule, written by `iptables-save -c`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Counter {
    Absent,
    Zero,
    Used,
}

/// A rule. It must not get a `Debug` implementation: it borrows names from the
/// text and holds addresses.
#[derive(Clone, Copy)]
pub(crate) struct Rule<'a> {
    pub(crate) source: Limit<Net>,
    pub(crate) destination: Limit<Net>,
    pub(crate) input: Limit<Pattern<'a>>,
    pub(crate) output: Limit<Pattern<'a>>,
    pub(crate) source_ports: Limit<Ports<'a>>,
    pub(crate) destination_ports: Limit<Ports<'a>>,
    pub(crate) line: u32,
    pub(crate) chain: ChainIndex,
    pub(crate) next: RuleIndex,
    pub(crate) target: Target,
    pub(crate) protocol: Limit<u8>,
    pub(crate) states: Limit<u8>,
    pub(crate) flags: Limit<Flags>,
    pub(crate) icmp: Limit<Icmp>,
    pub(crate) destination_kinds: Limit<u8>,
    pub(crate) hop_limit: Limit<u8>,
    /// `Some(true)`: only later fragments. `Some(false)`: only other packets.
    pub(crate) fragment: Option<bool>,
    /// Only packets with an IPv6 routing header.
    pub(crate) routing_header: bool,
    /// There is a further condition that this crate cannot judge. The rule matches
    /// at most the packets that the other fields describe.
    pub(crate) unclear: bool,
    pub(crate) counter: Counter,
    /// An earlier rule of the chain decides every packet that this one matches.
    pub(crate) dead: bool,
}

/// To which part of the rule an unknown option belongs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A match whose options are all handled, a target without options, or none.
    Known,
    /// Options of the target, which do not restrict the rule.
    Target,
    /// `-m rt`.
    RoutingHeader,
}

impl<'a> Rule<'a> {
    pub(crate) const fn new(line: u32, chain: ChainIndex, counter: Counter) -> Self {
        Self {
            source: None,
            destination: None,
            input: None,
            output: None,
            source_ports: None,
            destination_ports: None,
            line,
            chain,
            next: NO_RULE,
            target: Target::Continue,
            protocol: None,
            states: None,
            flags: None,
            icmp: None,
            destination_kinds: None,
            hop_limit: None,
            fragment: None,
            routing_header: false,
            unclear: false,
            counter,
            dead: false,
        }
    }

    /// Reads what follows `-A chain`. Anything that is not understood makes the
    /// rule or its target unclear.
    pub(crate) fn read(
        &mut self,
        words: &mut Words<'a>,
        family: Family,
        chain: impl Fn(&[u8]) -> Option<ChainIndex>,
    ) {
        let mut part = Part::Known;
        let mut negated = false;
        let mut has_target = false;
        while let Some(word) = words.next() {
            if word.quoted {
                // An argument of an option that was reported or belongs to the target.
                self.unclear |= part != Part::Target;
                if part != Part::Target && word.text.starts_with(b"-") {
                    // Or an option in quotes, perhaps the target.
                    self.target = Target::Unclear;
                }
                continue;
            }
            if word.text == b"!" {
                self.unclear |= negated;
                negated = true;
                continue;
            }
            let not = mem::take(&mut negated);
            let understood = match word.text {
                b"-m" | b"--match" => {
                    let known = words.argument().and_then(module);
                    part = known.unwrap_or(Part::Known);
                    self.routing_header |= part == Part::RoutingHeader;
                    known.is_some() && !not
                }
                b"-p" | b"--protocol" | b"--proto" => {
                    let value = words.argument().and_then(protocol);
                    limit(&mut self.protocol, not, value, |number| *number == 0)
                }
                b"-s" | b"--source" | b"--src" => {
                    let value = words.argument().and_then(|text| Net::parse(text, family));
                    limit(&mut self.source, not, value, Net::is_any)
                }
                b"-d" | b"--destination" | b"--dst" => {
                    let value = words.argument().and_then(|text| Net::parse(text, family));
                    limit(&mut self.destination, not, value, Net::is_any)
                }
                b"-i" | b"--in-interface" => {
                    let value = words.argument().and_then(Pattern::parse);
                    limit(&mut self.input, not, value, Pattern::is_any)
                }
                b"-o" | b"--out-interface" => {
                    let value = words.argument().and_then(Pattern::parse);
                    limit(&mut self.output, not, value, Pattern::is_any)
                }
                b"--sport" | b"--source-port" | b"--sports" | b"--source-ports" => {
                    let value = words.argument().and_then(Ports::parse);
                    limit(&mut self.source_ports, not, value, Ports::is_any)
                }
                b"--dport" | b"--destination-port" | b"--dports" | b"--destination-ports" => {
                    let value = words.argument().and_then(Ports::parse);
                    limit(&mut self.destination_ports, not, value, Ports::is_any)
                }
                b"--state" | b"--ctstate" => {
                    let value = words.argument().and_then(|text| list(text, state_bit));
                    limit(&mut self.states, not, value, |_| false)
                }
                b"--syn" => {
                    let syn = Flags {
                        mask: flag::SYN | flag::RST | flag::ACK | flag::FIN,
                        set: flag::SYN,
                    };
                    limit(&mut self.flags, not, Some(syn), |_| false)
                }
                b"--tcp-flags" => {
                    let mask = words.argument().and_then(|text| list(text, flag_bits));
                    let set = words.argument().and_then(|text| list(text, flag_bits));
                    let value = mask.zip(set).map(|(mask, set)| Flags { mask, set });
                    limit(&mut self.flags, not, value, |_| false)
                }
                b"--icmp-type" | b"--icmpv6-type" => match words.argument() {
                    Some(b"any") => !not,
                    text => {
                        let value = text.and_then(|text| icmp(text, family));
                        limit(&mut self.icmp, not, value, |_| false)
                    }
                },
                b"--dst-type" => {
                    let value = words.argument().and_then(|text| list(text, kind_bit));
                    limit(&mut self.destination_kinds, not, value, |_| false)
                }
                b"--hl-eq" => {
                    let value = words.argument().and_then(byte);
                    limit(&mut self.hop_limit, not, value, |_| false)
                }
                b"-f" | b"--fragment" if family == Family::V4 => {
                    self.fragment.replace(!not).is_none()
                }
                b"--comment" => {
                    // Any text will do, also one with escapes.
                    words.next().is_some() && !not
                }
                b"-c" | b"--set-counters" => {
                    words.argument().and(words.argument()).is_some() && !not
                }
                b"-4" | b"--ipv4" => family == Family::V4 && !not,
                b"-6" | b"--ipv6" => family == Family::V6 && !not,
                b"-j" | b"--jump" | b"-g" | b"--goto" => {
                    let goto = matches!(word.text, b"-g" | b"--goto");
                    let name = words.argument().unwrap_or_default();
                    let (target, options) = target(name, goto, &chain);
                    part = options;
                    self.target = if has_target { Target::Unclear } else { target };
                    !mem::replace(&mut has_target, true) && !not
                }
                b"--to-destination" | b"--to-ports" if self.is_translation() => {
                    let ports = words.argument().and_then(|text| new_ports(text, family));
                    if let Some((low, high)) = ports {
                        self.target = Target::Translate(low, high);
                    }
                    ports.is_some() && !not
                }
                text if is_unusual_target(text) => {
                    has_target = true;
                    self.target = Target::Unclear;
                    false
                }
                _ => match part {
                    Part::Known => false,
                    Part::Target => !not,
                    Part::RoutingHeader => {
                        // `! --rt-type 0` also matches packets without the header.
                        self.routing_header &= !not;
                        !not
                    }
                },
            };
            self.unclear |= !understood;
        }
        self.unclear |= negated;
        if words.broken {
            self.unclear = true;
            self.target = Target::Unclear;
        }
    }

    const fn is_translation(&self) -> bool {
        matches!(self.target, Target::Translate(..))
    }

    /// Whether this crate has to leave open what the rule does. An additional
    /// condition is no problem if the rule has no effect.
    pub(crate) fn is_undecided(&self) -> bool {
        self.target == Target::Unclear || (self.unclear && self.target != Target::Continue)
    }

    /// Every packet that the rest of the chain sees matches.
    pub(crate) fn is_unconditional(&self) -> bool {
        !self.unclear && self.covers(&Rule::new(0, 0, Counter::Absent))
    }

    /// Every packet that `other` matches is certainly matched by this rule.
    pub(crate) fn covers(&self, other: &Rule<'_>) -> bool {
        !self.unclear
            && !self.routing_header
            && (self.fragment.is_none() || self.fragment == other.fragment)
            && covers(&self.protocol, &other.protocol, same, differ)
            && covers(&self.source, &other.source, Net::covers, Net::is_disjoint)
            && covers(
                &self.destination,
                &other.destination,
                Net::covers,
                Net::is_disjoint,
            )
            && covers(
                &self.input,
                &other.input,
                |a, b| a.covers(b),
                |a, b| a.is_disjoint(b),
            )
            && covers(
                &self.output,
                &other.output,
                |a, b| a.covers(b),
                |a, b| a.is_disjoint(b),
            )
            && covers(
                &self.source_ports,
                &other.source_ports,
                |a, b| a.covers(b),
                |a, b| a.is_disjoint(b),
            )
            && covers(
                &self.destination_ports,
                &other.destination_ports,
                |a, b| a.covers(b),
                |a, b| a.is_disjoint(b),
            )
            && covers_states(&self.states, &other.states)
            && covers(&self.flags, &other.flags, same, never)
            && covers(&self.icmp, &other.icmp, icmp_covers, never)
            && covers(
                &self.destination_kinds,
                &other.destination_kinds,
                same_kinds,
                never,
            )
            && covers(&self.hop_limit, &other.hop_limit, same, differ)
    }
}

fn same<T: PartialEq>(a: &T, b: &T) -> bool {
    a == b
}

fn differ<T: PartialEq>(a: &T, b: &T) -> bool {
    a != b
}

fn never<T>(_: &T, _: &T) -> bool {
    false
}

/// Different types share the bit `OTHER`, so nothing can be said about it.
fn same_kinds(a: &u8, b: &u8) -> bool {
    a == b && a & kind::OTHER == 0
}

fn icmp_covers(a: &Icmp, b: &Icmp) -> bool {
    a.kind == b.kind && (a.code.is_none() || a.code == b.code)
}

/// Compares lists of states as sets, because `! INVALID` and a list of the others
/// mean the same.
fn covers_states(wide: &Limit<u8>, narrow: &Limit<u8>) -> bool {
    if wide.is_none() || wide == narrow {
        return true;
    }
    match (real_states(wide), real_states(narrow)) {
        (Some(wide), Some(narrow)) => narrow & !wide == 0,
        _ => false,
    }
}

/// The states that pass, or `None` if virtual states are involved.
fn real_states(limit: &Limit<u8>) -> Option<u8> {
    match limit {
        None => Some(state::REAL),
        Some(limit) if limit.value & !state::REAL != 0 => None,
        Some(limit) if limit.negated => Some(state::REAL & !limit.value),
        Some(limit) => Some(limit.value),
    }
}

/// Stores a condition. `false` if it is unreadable, given twice, or excludes
/// everything.
fn limit<T>(
    slot: &mut Limit<T>,
    negated: bool,
    value: Option<T>,
    is_any: impl FnOnce(&T) -> bool,
) -> bool {
    let Some(value) = value else { return false };
    if is_any(&value) {
        return !negated;
    }
    if slot.is_some() {
        return false;
    }
    *slot = Some(Condition { negated, value });
    true
}

/// `None` for a match that this crate cannot judge.
fn module(name: &[u8]) -> Option<Part> {
    match name {
        b"tcp" | b"udp" | b"icmp" | b"icmp6" | b"state" | b"conntrack" | b"multiport"
        | b"comment" | b"addrtype" | b"hl" => Some(Part::Known),
        b"rt" => Some(Part::RoutingHeader),
        _ => None,
    }
}

/// Protocol number, 0 for all. The names are those of iptables(8) and frequent ones
/// of the IANA list.
fn protocol(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"all" => 0,
        b"icmp" => 1,
        b"igmp" => 2,
        b"tcp" => TCP,
        b"udp" => UDP,
        b"dccp" => 33,
        b"ipv6" => 41,
        b"gre" => 47,
        b"esp" => 50,
        b"ah" => 51,
        b"icmpv6" | b"ipv6-icmp" => ICMPV6,
        b"ospf" => 89,
        b"pim" => 103,
        b"vrrp" => 112,
        b"l2tp" => 115,
        b"sctp" => 132,
        b"mh" | b"ipv6-mh" | b"mobility-header" => 135,
        b"udplite" => 136,
        _ => return byte(name),
    })
}

fn byte(text: &[u8]) -> Option<u8> {
    let (low, high) = range(text, b':')?;
    (low == high).then_some(low).and_then(|n| u8::try_from(n).ok())
}

/// Reads a list separated by commas into a set of bits.
fn list(text: &[u8], bit: impl Fn(&[u8]) -> Option<u8>) -> Option<u8> {
    text.split(|byte| *byte == b',')
        .try_fold(0, |bits, name| Some(bits | bit(name)?))
}

fn state_bit(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"NEW" => state::NEW,
        b"ESTABLISHED" => state::ESTABLISHED,
        b"RELATED" => state::RELATED,
        b"INVALID" => state::INVALID,
        b"UNTRACKED" => state::UNTRACKED,
        b"SNAT" => state::SNAT,
        b"DNAT" => state::DNAT,
        _ => return None,
    })
}

fn flag_bits(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"FIN" => flag::FIN,
        b"SYN" => flag::SYN,
        b"RST" => flag::RST,
        b"PSH" => flag::PSH,
        b"ACK" => flag::ACK,
        b"URG" => flag::URG,
        b"ALL" => flag::ALL,
        b"NONE" => 0,
        _ => return None,
    })
}

fn kind_bit(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"LOCAL" => kind::LOCAL,
        b"BROADCAST" => kind::BROADCAST,
        b"MULTICAST" => kind::MULTICAST,
        b"UNSPEC" | b"UNICAST" | b"ANYCAST" | b"BLACKHOLE" | b"UNREACHABLE" | b"PROHIBIT"
        | b"THROW" | b"NAT" | b"XRESOLVE" => kind::OTHER,
        _ => return None,
    })
}

/// Reads `type` or `type/code`, and the ICMPv6 type names that matter here.
fn icmp(text: &[u8], family: Family) -> Option<Icmp> {
    let mut parts = text.splitn(2, |byte| *byte == b'/');
    let name = parts.next()?;
    let code = match parts.next() {
        Some(code) => Some(byte(code)?),
        None => None,
    };
    let kind = match (family, name) {
        (Family::V6, b"destination-unreachable") => 1,
        (Family::V6, b"packet-too-big") => 2,
        (Family::V6, b"time-exceeded") => 3,
        (Family::V6, b"parameter-problem") => 4,
        (Family::V6, b"echo-request" | b"ping") => 128,
        (Family::V6, b"echo-reply" | b"pong") => 129,
        (Family::V6, b"router-solicitation") => 133,
        (Family::V6, b"router-advertisement") => 134,
        (Family::V6, b"neighbour-solicitation" | b"neighbor-solicitation") => 135,
        (Family::V6, b"neighbour-advertisement" | b"neighbor-advertisement") => 136,
        (Family::V6, b"redirect") => 137,
        _ => byte(name)?,
    };
    Some(Icmp { kind, code })
}

/// `-jACCEPT`, `--jump=ACCEPT`, `--ju ACCEPT` and the same for `--goto`.
/// `iptables-save` does not write them, but a rule must not lose its target silently.
fn is_unusual_target(text: &[u8]) -> bool {
    [&b"-j"[..], b"-g", b"--j", b"--go"]
        .iter()
        .any(|start| text.starts_with(start))
}

/// The target with this name, and what options may follow it.
fn target(
    name: &[u8],
    goto: bool,
    chain: impl Fn(&[u8]) -> Option<ChainIndex>,
) -> (Target, Part) {
    if let Some(chain) = chain(name) {
        let target = if goto {
            Target::Goto(chain)
        } else {
            Target::Jump(chain)
        };
        return (target, Part::Known);
    }
    if goto {
        return (Target::Unclear, Part::Known);
    }
    match name {
        b"ACCEPT" => (Target::Accept, Part::Known),
        b"DROP" => (Target::Drop, Part::Known),
        b"RETURN" => (Target::Return, Part::Known),
        b"REJECT" => (Target::Drop, Part::Target),
        b"DNAT" | b"REDIRECT" => (Target::Translate(0, 0), Part::Target),
        // iptables-extensions(8) says for LOG, NFLOG and ULOG that evaluation goes
        // on. The others only change marks, header fields, sets or statistics.
        b"LOG" | b"NFLOG" | b"ULOG" | b"AUDIT" | b"MARK" | b"CONNMARK" | b"CONNSECMARK"
        | b"SECMARK" | b"SET" | b"TCPMSS" | b"CLASSIFY" | b"DSCP" | b"TOS" | b"TTL" | b"HL"
        | b"CHECKSUM" => (Target::Continue, Part::Target),
        _ => (Target::Unclear, Part::Target),
    }
}

/// The ports in the argument of `--to-destination` or `--to-ports`, `(0, 0)` if it
/// has none.
fn new_ports(text: &[u8], family: Family) -> Option<(u16, u16)> {
    let is_ports = text
        .iter()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'/'));
    let ports = if is_ports {
        // `--to-ports 8080`
        text
    } else if let Some(end) = text.iter().position(|byte| *byte == b']') {
        match text.get(end..)? {
            b"]" => return Some((0, 0)),
            rest => rest.strip_prefix(b"]:")?,
        }
    } else {
        let mut parts = text.rsplitn(2, |byte| *byte == b':');
        let last = parts.next()?;
        match parts.next() {
            None => return Some((0, 0)),
            // `:8080`, or an address and a port. Without brackets, an IPv6 address
            // has no port.
            Some(address) if address.is_empty() || family == Family::V4 => last,
            Some(_) => return Some((0, 0)),
        }
    };
    // `/baseport` shifts the range and is not needed here.
    let ports = ports.split(|byte| *byte == b'/').next()?;
    range(ports, b'-').filter(|(low, _)| *low != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Rule<'_> {
        read_for(text, Family::V4)
    }

    fn read_for(text: &str, family: Family) -> Rule<'_> {
        let mut rule = Rule::new(1, 0, Counter::Absent);
        let chain = |name: &[u8]| (name == b"sub").then_some(3);
        rule.read(&mut Words::new(text.as_bytes()), family, chain);
        rule
    }

    #[test]
    fn understood_rules() {
        for text in [
            "-s 10.0.0.0/8 ! -d 10.1.0.0/16 -i eth0 ! -o br0 -p tcp -m tcp --dport 22 -j ACCEPT",
            "-p tcp -m multiport ! --dports 22,80:90 -j DROP",
            "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-m state ! --state INVALID -j RETURN",
            "-p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT",
            "-p icmp -m icmp --icmp-type 8 -j ACCEPT",
            "-p icmp -m icmp --icmp-type any -j ACCEPT",
            "-m addrtype --dst-type LOCAL -j RETURN",
            "-m comment --comment \"it\\'s -j DROP\" -j ACCEPT",
            "-j REJECT --reject-with icmp-port-unreachable",
            "-f -j DROP",
            "-g sub",
            "-4 -c 1 2 -j sub",
            "-j ACCEPT -p tcp --dport 22",
        ] {
            let rule = read(text);
            assert!(!rule.unclear && rule.target != Target::Unclear, "{text}");
        }
    }

    #[test]
    fn rules_that_stay_unclear() {
        for text in [
            "-m limit --limit 3/min -j ACCEPT",
            "-m set --match-set trusted src -j ACCEPT",
            "-m owner --uid-owner 0 -j ACCEPT",
            "-m mark --mark 0x1 -j ACCEPT",
            "-m time --timestart 08:00 -j ACCEPT",
            "-m conntrack --ctdir ORIGINAL -j ACCEPT",
            "-s 10.0.0.1,10.0.0.2 -j ACCEPT",
            "-s ! 10.0.0.1 -j ACCEPT",
            "-s gateway -j ACCEPT",
            "-p tcp --dport ssh -j ACCEPT",
            "-p unknown -j ACCEPT",
            "! -p all -j ACCEPT",
            "! -i + -j ACCEPT",
            "-p tcp --dport 22 --dport 23 -j ACCEPT",
            "-j ACCEPT --dport",
            "-j ACCEPT !",
            "! ! -i lo -j ACCEPT",
            "-6 -j ACCEPT",
            "\"-i\" lo -j ACCEPT",
            "-p tcp -m multiport --ports 22 -j ACCEPT",
            "-x -j ACCEPT",
        ] {
            assert!(read(text).unclear, "{text}");
        }
        for text in [
            "-j NFQUEUE --queue-num 1", "-j", "-g ACCEPT", "-j ACCEPT -j DROP", "-j \"x",
            "-jACCEPT", "--jump=ACCEPT", "--ju ACCEPT", "-gsub", "\"-j\" ACCEPT",
        ] {
            assert!(read(text).target == Target::Unclear, "{text}");
        }
    }

    #[test]
    fn undecided_only_if_the_rule_has_an_effect() {
        assert!(!read("-m limit --limit 3/min -j LOG --log-prefix \"x -j ACCEPT\"").is_undecided());
        assert!(!read("-m recent --set").is_undecided());
        assert!(read("-m limit --limit 3/min -j ACCEPT").is_undecided());
        assert!(read("-j TARPIT").is_undecided());
    }

    #[test]
    fn unconditional() {
        assert!(read("-j DROP").is_unconditional());
        assert!(read("-s 0.0.0.0/0 -i + -p all -j DROP").is_unconditional());
        assert!(read("-m comment --comment x -j DROP").is_unconditional());
        assert!(!read("-i eth0 -j DROP").is_unconditional());
        assert!(!read("-m mark --mark 1 -j DROP").is_unconditional());
        assert!(!read("-f -j DROP").is_unconditional());
        assert!(!read_for("-m rt --rt-type 0 -j DROP", Family::V6).is_unconditional());
    }

    #[test]
    fn covering_rules() {
        let covers = |a: &'static str, b: &'static str| read(a).covers(&read(b));
        assert!(covers("-p tcp -j DROP", "-p tcp --dport 22 -s 10.0.0.1 -j ACCEPT"));
        assert!(!covers("-p tcp --dport 22 -j DROP", "-p tcp -j ACCEPT"));
        assert!(!covers("-p tcp --dport 22 -j DROP", "-p udp --dport 22 -j ACCEPT"));
        assert!(covers("! -p tcp -j DROP", "-p udp -j ACCEPT"));
        assert!(covers("-j DROP", "-m mark --mark 1 -j ACCEPT"));
        assert!(!covers("-m mark --mark 1 -j ACCEPT", "-m mark --mark 1 -j ACCEPT"));
        assert!(covers("-m state --state NEW,INVALID -j DROP", "-m state --state NEW -j ACCEPT"));
        assert!(covers(
            "-m state ! --state NEW -j DROP",
            "-m state --state RELATED,ESTABLISHED -j ACCEPT"
        ));
        assert!(!covers("-m state --state NEW -j DROP", "-j ACCEPT"));
        assert!(covers("-m conntrack --ctstate DNAT -j DROP", "-m conntrack --ctstate DNAT"));
        assert!(!covers("-m conntrack --ctstate DNAT -j DROP", "-m conntrack --ctstate SNAT"));
        assert!(covers("-m addrtype --dst-type LOCAL -j DROP", "-m addrtype --dst-type LOCAL"));
        // Different types that this crate does not tell apart.
        assert!(!covers(
            "-m addrtype --dst-type UNICAST -j DROP",
            "-m addrtype --dst-type ANYCAST -j ACCEPT"
        ));
    }

    #[test]
    fn routing_header() {
        let plain = read_for("-m rt --rt-type 0 --rt-segsleft 0 -j DROP", Family::V6);
        assert!(plain.routing_header && !plain.unclear);
        let negated = read_for("-m rt ! --rt-type 0 -j DROP", Family::V6);
        assert!(!negated.routing_header && negated.unclear);
    }

    #[test]
    fn translated_ports() {
        for (text, expected) in [
            ("-j DNAT --to-destination 10.0.0.2", (0, 0)),
            ("-j DNAT --to-destination 10.0.0.2:22", (22, 22)),
            ("-j DNAT --to-destination 10.0.0.2-10.0.0.9:80-90/8000", (80, 90)),
            ("-j DNAT --to-destination :8080 --random", (8080, 8080)),
            ("-j REDIRECT --to-ports 3128", (3128, 3128)),
            ("-j REDIRECT", (0, 0)),
        ] {
            let rule = read(text);
            assert!(rule.target == Target::Translate(expected.0, expected.1), "{text}");
            assert!(!rule.unclear, "{text}");
        }
        for (text, expected) in [
            ("-j DNAT --to-destination [2001:db8::2]:22", (22, 22)),
            ("-j DNAT --to-destination [2001:db8::2]", (0, 0)),
            ("-j DNAT --to-destination 2001:db8::2", (0, 0)),
        ] {
            let rule = read_for(text, Family::V6);
            assert!(rule.target == Target::Translate(expected.0, expected.1), "{text}");
        }
        assert!(read("-j DNAT --to-destination 10.0.0.2:x").unclear);
        assert!(read("-j DNAT --to-destination").unclear);
    }

    #[test]
    fn icmp_types() {
        let of = |text| read_for(text, Family::V6).icmp.map(|limit| limit.value);
        let solicitation = Some(Icmp { kind: 135, code: None });
        assert!(of("-p icmpv6 --icmpv6-type 135") == solicitation);
        assert!(of("-p ipv6-icmp --icmpv6-type neighbour-solicitation") == solicitation);
        assert!(of("-p icmpv6 --icmpv6-type 1/4") == Some(Icmp { kind: 1, code: Some(4) }));
        assert!(of("-p icmpv6 --icmpv6-type 256").is_none());
    }
}
