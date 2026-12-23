# reviewer-66 — openwrt-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits were made with inline Python replacements that ran no repository code. The
compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-openwrt-config-audit | all | 0 found | 11 | medium |

"Medium", because about 300 lines of source are new and nobody else has read them.

## Fixed

1. `src/firewall.rs`, `read_defaults`: unknown value in the first `defaults` section. `parse_defaults` in `fw4.uc` reads a
   property of `false`; by the ucode source this is an exception, so no ruleset is made. Was Medium "skipped", now High
   `OWA-FW-DEFAULTS-INVALID`. A later valid section does not help. The specification was wrong here and is corrected.
2. `src/document.rs`, `elements` and `words`: all repeated `option` lines counted, although the README says the last one.
3. `src/firewall.rs`, `Rules::judge`: "no effect" is now only said if both rules are certain (`Entry::is_certain`).
   Before, `proto ''` with `DROP`, which gives no rule in firewall4, made a later rule look useless.
4. `src/ports.rs`: negated protocols. `!tcp` was High for TCP. Redirects ignore the `!`.
5. `src/ports.rs`: unknown protocol names and numbers were silent.
6. `src/firewall.rs`, `is_outside_zone`: `list network '!lan'` alone contains the outside networks. `masq` in a zone that is
   not known to be outside is now `OWA-FW-ZONE-UNCLEAR`.
7. `src/firewall.rs`, `FORMS`: limits, numbers, flags, reject codes, options without support, empty list elements.
8. `src/firewall.rs`: nearly all ports count as all ports; redirect without `src_dport` is at least Medium.
9. `src/firewall.rs`: `DROP` or `REJECT` without `src` and `dest` is now `OWA-FW-RULE-NO-SOURCE`.
10. `src/rpcd.rs`: known hash prefixes instead of any `$`; `write` only as a list; `**`.
11. `src/wireless.rs`, `Encryption::read`: stray `+`.

Tests: 8 functions added, 9 extended, one expectation changed (`defaults`). README, design, changelog, notices and
specification follow.

## Checked without a finding

- Compile points: returned iterators with two lifetimes, `&mut dyn FnMut`, reborrows in `Marked`, const tables, slice patterns.
- Shipped firewall settings: one Info finding, line 18, worked out again. The example output in the README (lines 12, 25, 28).
- `Plain::covers` for zones, IP version, protocols, ports and `dest`; `src '*'` before single zones; duplicate and disabled zones.
- Abbreviated words, yes and no, empty policy, missing `proto`, ports with `all`, option tables against `fw4.uc`.
- LuCI's encryption values are all known. uhttpd splits listeners as the crate does.
- Redaction, also for damaged text. The README says honestly what `OWA-WIFI-KEY-EXAMPLE` reveals.
- README advice: keys before password logins are switched off, LAN cable, VPN port stays open. The failsafe steps look right,
  but openwrt.org could not be read. Licence files equal the root files.
- Severities fit the sibling crates. Difference: WPS push button is Low here, `HCA-WPS` in hostapd-config-audit is Medium.

## Open

1. Item 1 was found by reading only. ucode was read at `master`; the commit is not recorded. Try it with `fw4 print`.
2. nftables was not read. That it may refuse a ruleset with an unknown protocol name is an assumption.
3. Invalid addresses, times, marks, helpers, devices, ICMP types and sets, and addresses that do not fit `family`, also make
   firewall4 skip a section. Not checked; the README says so. A blocking rule may therefore be missing on the router.
4. An empty yes or no value may make firewall4 skip the section. It is not known whether an empty value reaches it; the crate
   reports `OWA-VALUE-EMPTY`.
5. Networks and rules that netifd or services add at run time are not visible.
6. A redirect to the router's own address is judged as one to a host (documented).
7. The limits 65,000 ports and 1000 ports are the crate's own.
8. UCI syntax assumptions (libuci was not read) still need a comparison with `uci show`.
9. The start scripts of dropbear and uhttpd, and all statements marked "documentation", were not checked again.
