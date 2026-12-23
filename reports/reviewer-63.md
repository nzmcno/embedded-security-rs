# reviewer-63 — firewall-ruleset-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits were made with inline Python replacements that ran no repository code. The
compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | README errors fixed | Compiles (estimate) |
|---|---|---|---|---|---|
| embedded-sec-firewall-ruleset-audit | all | 0 found | 10 | 1, and 6 limits added | medium to high |

"Medium to high" and not "high", because about 250 lines of `src/survey.rs` are new and nobody else has read them.

## Fixed in the code

1. `src/survey.rs`, `connections`: port ranges were looked at only if the chain as a whole was closed. `-i br0 -j ACCEPT`
   and `-p tcp -j ACCEPT` gave one Low finding, with all of TCP open to everybody. Now also `FWA-PORT-RANGE`, High.
2. `src/survey.rs`, `ports`: comparison by reach only. `-s 128.0.0.0/2 -j ACCEPT` hid `--dport 22 -j ACCEPT` for all;
   `-i br0 -j ACCEPT` hid `-i eth0 … --dport 22`. New type `Opening` compares interfaces and addresses. The place is the
   rule that opens something new, not the one for the inner network.
3. `src/survey.rs`, `expose`: the question in the task. Dropping the doubt was wrong; it broke the second invariant of the
   specification. Now reported if at most half of the addresses get through for certain on that interface. The comparison
   with IPv6 does not use this doubt, since it cannot open another interface.
4. `src/survey.rs`, `open_destination`: skipped as soon as anything was forwarded, so on nearly every router. Also silent for
   a destination open for TCP only, and for a destination with a port of the settings, directly or behind a call.
5. `src/walk.rs`, `Weighted`: a wide rule with an unknown condition took the place of the rule that certainly accepts.
6. `src/rule.rs`, `read`: other spellings of `-j` left a rule "without target", which has no effect and no finding.
7. `src/rule.rs`, `covers`: address types that share the bit `OTHER` counted as equal: false `FWA-RULE-UNREACHED`.
8. `src/structure.rs`: `FWA-SOURCE-PORT` ignored rules with any `-s`, also negated or /1, and calls of a chain. SSH behind
   `--sport 53` was Low; ports of the settings are now Medium.
9. `src/packet.rs`: `-m rt … -j ACCEPT` never matched. Now it may match.
10. `src/forwarding.rs`: unknown or unreadable targets in PREROUTING were silent. Now `FWA-RULE-UNCLEAR`.

Also: `FWA-POLICY-FALLBACK` is now reported if the chain is open on some interfaces only.

## Fixed in the README

11. The steps for remote devices did not mention ICMPv6. With policy `DROP` and SSH accepted, neighbour discovery fails, and
    the loss can come after the confirmation of `ip6tables-apply`.

Added limits: private sources count as inside even if the gateway is behind another router; rate limits in front (fw3
`syn_flood`) turn High into Medium; `raw` can make packets `UNTRACKED`; swapped texts are noticed only by the header; calls and
blocks by source port; global addresses of neighbours.

Tests: 3 functions added, 10 extended, the comparison with the simple model made stricter (number of addresses, port ranges).
Three expectations changed, listed in `docs/validation.md`.

## Checked without a finding

- Compile points of the task: `Survey::new`, `&mut` to one field, returned iterators, tables of closures as `fn` pointers.
- The walk: `here`, `returned`, `certain`, `possible` for nested `-j`, `-g`, `RETURN`, cut chains, depth and work limit. No
  unknown result becomes certain.
- `covers` for all other conditions, with and without `!`; `decides` with `RETURN`, `-g` and unknown targets.
- Cut text, CR LF, `-I`, `-N`, `-P`, counters, comments with options, tables or chains given twice, a rule after `COMMIT`.
- Wording of `-g`, `RETURN`, `+`, `-f`, 15 ports in `multiport`, address types, states; ICMPv6 types of RFC 4890, 4.3.1 and
  4.4.1; `iptables-apply` with 10 seconds as default. Read as summaries of the pages, not word by word.
- Gaps between the sample ports: at most 16,406 ports. Size of a rule: 256 and 192 bytes, estimated again.
- No name, address or comment in any output. The README says clearly that nftables rules are not seen and that an empty
  result is no proof. Licence files equal the root files.

## Open

- Accepting rules for public blocks without a sample address, and for private sources on a named outside interface, give no
  finding. Documented. An Info finding would be better.
- Small port ranges outside the settings give no finding. Documented.
- Without named outside interfaces, "everything open on `eth0`" is Low although it may be the outside.
- A service that is wider open on one interface and less open on another one, compared with the chain, can stay hidden.
- `FWA-SOURCE-PORT` follows one call only. A block of high source ports only is taken as a block.
- `FWA-IPV6-WEAKER` compares interfaces, not addresses or single destinations.
- Neighbour discovery from global addresses is not tried; a rule for `fe80::/10` only passes.
- Headers with other program names (`xtables-save` in old versions, from memory, no source found) are not recognised.
- iptables-extensions(8): the part on most targets was not read again; the assumptions in the README stay assumptions.
- A destination that is a call to a chain that accepts everything can give up to 18 port findings next to
  `FWA-ACCEPT-DESTINATION`.
