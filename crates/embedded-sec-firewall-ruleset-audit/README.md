# embedded-sec-firewall-ruleset-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Finds gaps in the packet filter of your own Linux gateway. Give it the output of `iptables-save` and `ip6tables-save`. It follows sample packets through the chains and reports open policies, management ports that everybody can reach, rules that no packet reaches, and IPv6 that is more open than IPv4. Every finding has a stable code, a severity and a line number. It loads and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## What the text does not show

**An empty output does not mean that there is no firewall, and a good result does not mean that your firewall is good.** `iptables-save` shows only rules of iptables:

- Rules made with `nft`, for example by firewalld or a hand-written `nftables.conf`, are not in it. Such a rule can drop what iptables accepts. Look at `nft list ruleset`.
- iptables has two variants, `legacy` and `nft`, with separate rules. A system can use both. Run `iptables-legacy-save` and `iptables-nft-save` if they exist.
- Newer versions print no hint about the other rules. If a hint is there, the crate reports it as `FWA-NFT-TABLES` or `FWA-LEGACY-TABLES`.
- Every network namespace has its own rules.

Supply both texts. `ip6tables-save` is a separate program, and forgetting it is one of the gaps this crate looks for.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_firewall_ruleset_audit::{audit, Chain, FindingKind, ManagedPort, Settings};

let ipv4 = b"*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
COMMIT
";
// Up to 16 chains and 64 rules in a table, and 32 findings.
let findings = audit::<16, 64, 32>(ipv4, None, &Settings::new());

let ssh = FindingKind::PortOpen(Chain::Input, ManagedPort::tcp(22));
assert_eq!(findings.contains(ssh), Some(true));
```

The three findings, worked out by hand:

```text
[high] FWA-PORT-OPEN: IPv4 line 7 (chain 1): INPUT accepts TCP port 22 from public addresses
[info] FWA-POLICY-OPEN: IPv4 line 4 (chain 3): OUTPUT policy accepts new connections that no rule stops
[medium] FWA-IPV6-MISSING: IPv6: no ip6tables-save text, nothing is known about IPv6
```

`examples/audit_ruleset.rs` prints the findings for a worse pair of texts.

## API

- `audit::<CHAINS, RULES, FINDINGS>(ipv4, ipv6, &settings)` returns `Findings`. The first two parameters limit one table, and what does not fit is reported as High.
- `Settings::with_outside_interfaces(&["eth0"])` names the interfaces that face untrusted networks. **Set this if you can.** Without it the crate cannot know whether an open `eth0` is the inside or the outside, and rates it as Low.
- `Settings::with_ports` replaces `DEFAULT_PORTS`, at most `MAX_PORTS` (64).
- `Settings::with_work_limit` limits the work for each IP version.
- `Findings::contains` returns `None` if nobody can tell, because findings were dropped. `highest_severity` includes dropped findings.

`DEFAULT_PORTS` has TCP 21, 22, 23, 80, 445, 502, 873, 1883, 2375, 3306, 5432, 5900, 6379, 8080, 11211, 27017 and UDP 69, 161. HTTPS (443) and MQTT over TLS (8883) are left out on purpose. Add them if they should be closed.

**No text from the input reaches a result.** Addresses and the names of interfaces, chains and sets, as well as comments, are not in `Finding`, `Debug` or `Display`. A chain appears as a number: 1 is the first line of its table that begins with `:`. Still, a finding such as "SSH is open" is worth protecting.

## Unknown stays unknown

A rule with a condition or target that the crate does not judge (`limit`, `mark`, `set`, `owner`, `time`, `recent`, `NFQUEUE`, a host name, anything it has never heard of) counts neither as "matches everything" nor as "does not matter". The packet is sent both ways. If both end the same, the result is certain. If not, a finding `…-UNCLEAR` says so.

## Findings

The severities are this crate's own. "By reach" means:

| Who gets through | Severity |
|---|---|
| more than half of the sample addresses, on every interface or on an outside interface of the settings | High |
| fewer sample addresses | Medium |
| only on interfaces that no rule names, as with `! -i br0` | Medium |
| only on interfaces that a rule names | Low in INPUT, Info in FORWARD |

The addresses are counted on an interface that no rule names. If nothing gets through there, the most open interface counts. Low and Info therefore say "the crate does not know which interface this is", not "harmless".

| Code | Severity | When |
|---|---|---|
| `FWA-POLICY-OPEN` | by reach; Info for OUTPUT | the policy `ACCEPT` applies to new connections |
| `FWA-ACCEPT-ALL`, `FWA-ACCEPT-INTERFACE` | by reach; Info for OUTPUT | rules accept all new connections; the second code if not on every interface |
| `FWA-ACCEPT-DESTINATION` | by reach, at most Medium | FORWARD passes everything to one destination or network |
| `FWA-PORT-RANGE` | by reach; at most Medium if not all sample ports are open, or if FORWARD passes the protocol to one destination only | a wide range of ports, or all of TCP or UDP, is more open than the chain as a whole |
| `FWA-PORT-OPEN` | by reach; at most Medium if FORWARD passes it to one destination only | a port of the settings is open, and more open than the rest: on another interface or for more addresses |
| `FWA-POLICY-FALLBACK` | Info | the rules block, but the policy is `ACCEPT` |
| `FWA-CHAIN-UNCLEAR` | Medium; Info for OUTPUT | open or not depends on a rule that the crate cannot judge |
| `FWA-PORT-UNCLEAR` | Medium | the same for one port |
| `FWA-RULE-UNCLEAR` | Low, once for each table | rules that were not judged; in `nat`, rules with an unknown target, which may be a forward |
| `FWA-SOURCE-PORT` | Medium; Low if limited to destination ports that are not in the settings | new connections accepted because of their source port, which the sender chooses. DHCP replies are exempt |
| `FWA-RULE-UNREACHED` | Low; Medium if an accepting rule hides a blocking one | an earlier rule of the chain decides everything that this one matches |
| `FWA-CHAIN-UNUSED` | Low, once | a chain with rules that no built-in chain leads to |
| `FWA-ZERO-PACKETS` | Info, once | the counter of a rule is 0 while others have counted. A hint, not a reason to delete the rule |
| `FWA-CHAIN-MISSING` | High; Info for OUTPUT | the built-in chain is not in the table |
| `FWA-OUTSIDE-NOT-NAMED` | Low | rules name interfaces, but not every outside interface of the settings. Check the spelling |
| `FWA-PORT-FORWARD` | Low | `DNAT` or `REDIRECT` in PREROUTING |
| `FWA-MANAGED-FORWARD` | Medium | the same for a port of the settings, before or after the translation |
| `FWA-FORWARD-ALL` | Medium | the same without a limit on destination ports |
| `FWA-IPV6-MISSING` | Medium | no `ip6tables-save` text |
| `FWA-IPV6-WEAKER` | High; Medium if only on some interfaces | IPv6 lets in what the IPv4 rules stop |
| `FWA-IPV6-CLOSED` | Info | the table lets no IPv6 in at all |
| `FWA-ICMPV6-NEIGHBOR` | Medium | neighbour discovery is blocked; IPv6 fails without it |
| `FWA-ICMPV6-TOO-BIG` | Medium | `Packet Too Big` is blocked; connections can stall |
| `FWA-ICMPV6-UNCLEAR` | Low | whether these messages pass depends on a rule that was not judged |
| `FWA-FILTER-MISSING` | High | no table `filter`; nothing was evaluated |
| `FWA-WRONG-FAMILY` | High | the header names the other program; nothing was evaluated |
| `FWA-LEGACY-TABLES`, `FWA-NFT-TABLES` | High | the text says that there are rules it does not show |
| `FWA-NFT-BACKEND` | Info | written by iptables-nft; compare with `nft list ruleset` |
| `FWA-TABLE-IGNORED` | Info | `raw`, `mangle`, `security` or another table has rules |
| `FWA-TABLE-REPEATED` | High | `filter` or `nat` comes twice; the first one counts |
| `FWA-LINE-UNREADABLE` | High, once for each table | lines that were not evaluated |
| `FWA-NOT-COMMITTED` | High | a table without `COMMIT`; the text may be cut off |
| `FWA-TOO-MANY-CHAINS`, `FWA-TOO-MANY-RULES`, `FWA-TOO-MANY-PORTS` | High | capacity exceeded |
| `FWA-TOO-MANY-NAMES` | Medium | more than 32 interfaces or destinations; the rest was not told apart |
| `FWA-TOO-DEEP`, `FWA-WORK-LIMIT` | High | chains nested more than 16 deep; work limit reached |

A port forward from restricted source addresses is Info.

## Before you change a rule on a remote device

A mistake in a firewall rule can lock you out. A device without a console then needs a visit.

1. Save the present state: `iptables-save > before.v4`, `ip6tables-save > before.v6`.
2. Make sure that your own access is accepted before a policy becomes `DROP` or a drop rule is added. Include `ESTABLISHED,RELATED` and the interface `lo`. If you limit access to a source address, be sure that yours does not change.
   **For IPv6, first accept the ICMPv6 types 133 to 136 and 2.** Without neighbour discovery (135, 136) the device becomes unreachable over IPv6. This can happen minutes later, when known neighbours expire, and then no timer brings the old rules back. Without router advertisements (134) a device that depends on them loses its address and route.
3. Check the syntax with `iptables-restore --test`. This does not tell you whether you can still get in.
4. Load the file with `iptables-apply -t 60 new.v4`, and `ip6tables-apply` for IPv6. It goes back to the old rules unless you confirm in time. If your system does not have it, schedule your own return to the saved state before the change.
5. Keep the present session open, and confirm only after a **new** login from a second one, over each IP version that you use. The open session proves nothing, because `ESTABLISHED` lets it through.
6. Then make the rules permanent in the way of your distribution. If ufw, firewalld or Docker manages them, change them there; it would overwrite yours.

For Docker, published ports pass through FORWARD and not INPUT. Docker's documentation names the chain `DOCKER-USER` for your own rules, and the option to publish a port on one address only.

## Resource use (estimates, not measurements)

About 256 bytes for each rule on a 64-bit machine and 192 on a 32-bit one, about 32 for each chain and each finding. `audit::<32, 256, 64>` therefore needs about 70 KB of stack on 64 bits. Plan for twice that, because the compiler may copy the model. That is much for a microcontroller; the normal place for this crate is the gateway itself or a machine that collects the texts.

No heap, no recursion. Work is limited to 10,000,000 comparisons of a rule for each IP version, unless the settings say otherwise. Reading takes chains times rules in addition.

## Limitations

The crate samples; it does not prove. It sends the first packet of a TCP or UDP connection, from source port 50000, from 28 IPv4 or 16 IPv6 addresses spread over the public address space.

- **Openings for some addresses can be missed.** An IPv4 source block of /5 or larger below 224.0.0.0 always contains a sample. A smaller one, such as one /8 of a provider, may contain none and then counts as restricted, without a finding.
- **Private source addresses count as inside,** also on an outside interface of the settings. If your gateway is itself behind another router, in a customer's network or behind carrier NAT, then strangers have addresses from 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10 (IPv6: fe80::/10, fc00::/7). A rule that accepts these is not reported. Check such rules by hand.
- **Port ranges:** a range is noticed as such if it contains port 4, 16411, 32818 or 49225. Every range of more than 16,406 ports does. Smaller ones are noticed only by the ports of the settings.
- **Destinations:** an address of the gateway is tried if a rule names it, otherwise one stands for all others. For a network, its first address stands for all. In FORWARD, a rule for one destination *and* some ports is only noticed for ports of the settings, as in INPUT.
- **Rate limits in front.** A chain that drops above a limit, such as `syn_flood` of OpenWrt's fw3, makes everything behind it unclear. An open port is then `FWA-PORT-UNCLEAR` or `FWA-CHAIN-UNCLEAR` (Medium) and not High. The `--ctstate DNAT` rules of fw3 are unclear too.
- **Source ports.** `FWA-SOURCE-PORT` looks at accepting rules and at calls of a chain that has one, not deeper. A rule that *blocks* only high source ports is taken as blocking.
- **Interfaces** are told apart by name only. A bridge, VLAN or VPN is a name like any other.
- **Only `filter` is evaluated.** `nat` is searched for port forwards, one rule at a time, without comparing them with FORWARD. A forward behind a target that the crate does not know, or made by `NETMAP` or in the chain OUTPUT, is not reported. `raw` and `mangle` can also drop packets. `raw` can switch off connection tracking: if `filter` accepts `UNTRACKED`, such packets get in, and only `FWA-TABLE-IGNORED` (Info) hints at it.
- **The comparison with IPv6** looks at interfaces, not at the number of source addresses, and in FORWARD not at rules for one destination.
- **Neighbour discovery** is sent from a link-local address only. That neighbours also use global addresses is not checked.
- **Swapped texts** are noticed only by the header line. Without it, or with the name of another program in it, they are not.
- **Not judged and therefore unclear:** service and host names, lists of addresses, `iprange`, `mac`, `multiport --ports`, quotes or backslashes outside a quoted argument, `--dst-type` in FORWARD and OUTPUT.
- **Not checked:** ICMP for IPv4, router advertisements, ICMPv6 other than types 2, 135 and 136, SCTP and other protocols, fragments, whether a service listens at all.
- **Unreached rules** are found only if one single earlier rule of the same chain hides them.
- The output of `iptables -S` or `iptables -L` is not accepted.

**The source of iptables and of the kernel was not read**, because it is GPL. The behaviour comes from the manual pages. These points are assumptions, because the pages leave them open or because only mailing lists mention them:

| Point | Assumption |
|---|---|
| `AUDIT`, `MARK`, `CONNMARK`, `CONNSECMARK`, `SECMARK`, `SET`, `TCPMSS`, `CLASSIFY`, `DSCP`, `TOS`, `TTL`, `HL`, `CHECKSUM` | evaluation goes on with the next rule, as documented for `LOG`, `NFLOG` and `ULOG` |
| end of a chain that a built-in chain entered with `-g` | the policy applies |
| neighbour discovery | has the state `UNTRACKED` |
| header `Generated by ip6tables-save` | seen in practice, not documented |
| wording of the hints about other rules | from bug reports for versions 1.8.2 and later |

## Reused crates vs. new code

No runtime dependencies. `iptables` and `rust-iptables` run the program to add rules, `nftables` and `nftables-json` model the JSON of `nft`, `dfw` creates rules for Docker. `firewall_audit` and `netsecops` compare single rules with criteria, without order and chains, and need `std`. None evaluates an `iptables-save` text. See `../../specifications/firewall-ruleset-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the netfilter project.
