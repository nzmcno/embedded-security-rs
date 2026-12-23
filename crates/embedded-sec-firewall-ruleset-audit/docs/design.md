# Design

## Structure

| Module | Task |
|---|---|
| `text` | words of a line, quotes |
| `net`, `ports` | addresses with masks, interface names, port lists |
| `condition` | a condition with `!`, and when one covers another |
| `rule` | one rule: conditions, target, what is unclear |
| `model` | tables, chains and rules of one text |
| `packet` | sample packets, and whether a rule matches them |
| `walk` | a packet's way through the chains |
| `survey` | open policies, ports, IPv4 against IPv6, ICMPv6 |
| `structure` | unreached rules, unused chains, counters, source ports |
| `forwarding` | `DNAT` and `REDIRECT` in `nat` |
| `finding`, `settings` | results, choices of the caller |

`filter` and `nat` are read one after the other, so that only one table is in memory.

## The walk

One walk answers for all sample addresses at once. A set of addresses is a `u32` with one bit for each. For every rule there are two sets: addresses for which it *certainly* matches, and those for which it *possibly* does.

- A final target adds the possible ones to `accepted` or `dropped`. Only the certain ones leave the walk.
- `-j` enters the other chain with the possible ones. The rest waits. `RETURN` and the end of the chain bring packets back.
- After `-g` they do not come back to the waiting chain but to the one that called it, or to the policy.
- An unknown target adds to `unclear`, and the packet goes on.

An address is open if it is accepted and neither dropped nor unclear. Otherwise, if anything but `dropped` applies, it is in doubt. The result is therefore certain only if every way ends the same. Two rules with the same unknown condition count as independent: this can turn a decidable case into a doubt, never the other way round.

## Decisions

- **Samples instead of exact address sets.** Exact sets need memory that grows with the rules. The price is in the README under "Limitations": small source blocks can be missed.
- **Reach.** Without knowledge about interfaces, "open on `eth0`" may be the inside. The crate tries every interface that a rule names, and one that no rule names. Outside interfaces from the settings replace this list.
- **A port is reported only if it is more open than the rest of its protocol.** An open policy gives one finding, not nineteen. "More open" means: on another interface, or for more addresses. The same comparison decides whether one protocol, or one destination in FORWARD, is reported next to the chain as a whole. Reach alone is not enough: everything from the inner network would hide all of TCP from everywhere.
- **A doubt next to an opening is reported** if less than most sample addresses get through for certain. It does not count in the comparison of IPv4 and IPv6, because it cannot open another interface.
- **Routing headers and later fragments.** `-m rt` and `-f` rules never match a sample. They do not make a chain unclear either. Exception: a rule that accepts a routing header may match, because the sender can add one.
- **Destination type.** In INPUT a packet is addressed to the gateway, so `--dst-type LOCAL` is true for it. ufw needs this. Elsewhere it is unknown.
- **Neighbour discovery** is sent with state `UNTRACKED` and hop limit 255 (RFC 4861). Its destination is a multicast or own address, so conditions on it are unknown.
- **No parsed rules in the API.** They would carry names and addresses.
- **Findings that repeat are reported once** with the first place and a count.
- **An unreadable line is High.** It may be the rule that matters.
