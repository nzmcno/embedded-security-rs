# Report agent-64 — openwrt-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only owned
paths were written; downloads went to the session scratchpad. Small text scripts outside the repository were used to apply
edits and to compare codes with the README. They did not run any code of the package.

## Decision

| Capability | Decision | Output |
|---|---|---|
| openwrt-config-audit (P2) | CREATE `embedded-sec-openwrt-config-audit` | crate, `specifications/openwrt-config-audit.md`, `tasks/openwrt-config-audit.md` |

`ucifer` is GPL-3.0-or-later and needs Rust 1.87. `uci_rs` (MIT, source read) needs `std`, copies all values and stops at the
first error. `ubus-zero` is a client for a running router. `uci2`, `rust-uci` and `libuci-sys` are bindings to libuci.

Scope: `wireless`, `firewall`, `dropbear`, `uhttpd`, and of the optional files `dhcp` and `rpcd`. `upnpd` and `snmpd` were left out.

## Sources

Read: firewall4 (ISC), uhttpd (ISC), rpcd (ISC), LuCI (Apache-2.0), `uci_rs`. Commits and files are in the specification.

Not opened: libuci (LGPL-2.1), netifd and the package files of openwrt/openwrt (GPL-2.0), `ucifer`, `uci2`. The archive of
`ucifer` was downloaded together with others before its licence was known, and deleted unread.

**openwrt.org was not read directly.** Its pages answered automated requests with a bot check, which was not circumvented.
Statements from the documentation rest on summaries in web search results. They are marked in the specification and the README.

firewall4 has no licence file. ISC comes from `PKG_LICENSE` in its package `Makefile`.

## Decisions the task left open

- No public parser, because it would hand out secrets.
- Section entries hold positions only; options are found by reading the section again.
- The caller says which networks are outside and which ports are used for management. Files are not compared.
- A section that firewall4 skips is reported with the option that causes it, and not judged further.
- A rule covered by an earlier simple rule gets one finding and no other, because it has no effect.
- An empty firewall policy or target is judged as `accept`: firewall4 takes the first word that starts with the value.
- An unclear yes or no gives a finding. It is then judged as the less secure alternative (`wireless`) or the documented default.

## Static self-review

The source was checked after writing for types, borrows, exhaustive matches and MSRV 1.81; `firewall.rs` was read again in
full. The expected findings of the tests were derived by hand from the numbered lines of the fixtures.

Changed on the way:

1. A closure in `Document::all` borrowed a local variable; now `move`.
2. Mixed plain and inverted ports were read as "everything but", which could hide a management port.
3. `80-` was accepted as a port range.
4. An empty policy was judged as missing, although firewall4 may read `accept`.
5. "No section of this kind" was reported although such a section had not fitted into the table.
6. The search for switched-off radios could take quadratic time for a hostile text.
7. An expected result in `tests/syntax.rs` was wrong for a text with three quotes.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: reborrows of `&mut dyn Report` in closures and struct literals, lifetimes of the
  iterators in `document.rs` and `firewall.rs`. Formatting was not checked with rustfmt.
- UCI cases without documentation (`;`, backslash, repeated option, repeated section name, empty value) are assumptions.
  They need a comparison with `uci show`.
- Which words count as yes in `wireless` is not known; only `1`, `true`, `0` and `false` are taken as certain.
- Default values can differ between releases. The README names the source of each.
- firewall4 also skips sections because of invalid limits, times, marks, addresses or helpers. This is not checked.
- Limits for keys (12 characters, 16 digits), ports (1000) and address ranges (/8, /16), and all severities, are own choices.
- Resource numbers are counted by hand, not measured.
