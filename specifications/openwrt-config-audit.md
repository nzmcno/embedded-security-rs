# Specification: embedded-sec-openwrt-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-64 |

## Problem

An OpenWrt router keeps its settings in text files below `/etc/config/`. Several
mistakes in them are silent: `option proto 'all'` makes a port in the same firewall
rule meaningless, a rule after a broader one does nothing, a section with one
unreadable value is skipped, a missing `encryption` means an open network. The
owner supplies the text of one file, says which file it is, and gets typed findings
with a stable code, a severity and a line number.

## Non-goals

- Access to a device or to files, changes to a configuration, network functions.
- Returning any text of the input. Keys, passwords, SSIDs, host names, addresses,
  zone and interface names never reach a result.
- Comparing files with each other. The caller passes the few facts that cross
  files (names of outside networks, management ports) in a `Policy`.
- `firewall3` (OpenWrt 21.02 and older), iptables options, nftables includes.
- Password guessing. A Wi-Fi key is compared with a short list of published
  values and measured by length only.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `openwrt`, `uci`, `uci config`, `openwrt
audit`, `ucifer`, `ubus`, `uci_rs`, `libuci`, `openwrt firewall`, `luci`; GitHub
repository search `openwrt config audit`. Nothing was built. Negative search
results are not proof of absence.

| Crate | Version, licence (crates.io) | no_std | What it does | Missing |
|---|---|---|---|---|
| [`ucifer`](https://crates.io/crates/ucifer) | 0.5.0-rc.2, **GPL-3.0-or-later**, Rust 1.87, edition 2024 | not checked, source not opened | UCI document library | licence not acceptable here (`standards/licensing.md`); MSRV above 1.81; no audit by its description |
| [`uci_rs`](https://docs.rs/uci_rs/0.1.2) | 0.1.2, MIT, last release 2023-04 | no: `std::collections`, `String`, files | parser and serializer; source read | allocates and copies every value; `accept_comment` unwraps, `lex_package_name` does not stop at the end of the input; stops at the first error; no lines in results; no audit |
| [`uci2`](https://crates.io/crates/uci2), [`rust-uci`](https://crates.io/crates/rust-uci), [`libuci-sys`](https://crates.io/crates/libuci-sys) | 0.2.0 MPL-2.0; 0.1.5; 1.0.5 | no | bindings to the C library | need libuci (LGPL-2.1) and a router |
| [`ubus-zero`](https://crates.io/crates/ubus-zero) | 0.5.0, Apache-2.0 | yes, by its description | client for the ubus message bus | no UCI text, needs a running router |
| [`lanfold`](https://crates.io/crates/lanfold) | 0.0.1, MIT OR Apache-2.0 | not checked | web panel, early | no audit by its description |

In this repository: `flow-acl` evaluates its own rule language, `config-audit` takes
typed key and value pairs, `wireguard-config-audit` and `account-file-audit` judge
other files. Their structure was used as an example; there is no dependency.

Decision: **CREATE**. The gap is the audit, and a bounded reader that keeps no copy
of a value. `ucifer` is not used because of its licence.

## Sources

Read, not copied:

- **[FW4]** firewall4, commit `59a9db83258a532563e12eb61baac54f839d6634`
  (2026-12-23), ISC according to the package `Makefile` in openwrt/openwrt; the
  repository has no licence file. `root/usr/share/ucode/fw4.uc`,
  `root/etc/config/firewall`, templates `ruleset`, `rule`, `redirect`,
  `zone-match`, `zone-jump`, `zone-verdict`.
- **[UHTTPD]** uhttpd, commit `93b05e0b65d91c23c5aa8fdde378df1f174ec71d`
  (2026-11-05), ISC, licence header in each file. `main.c`, `listen.c`, `client.c`,
  `utils.c`.
- **[RPCD]** rpcd, commit `469d7852316ef692805396d8af744ec43604b842` (2026-10-28),
  ISC, licence header. `session.c`, `unauthenticated.json`.
- **[LUCI]** LuCI, commit `b014e845e02764842b309435002adaea60263940` (2026-12-22),
  Apache-2.0. `wireless.js`, `dropbear.js`, `uhttpd.js`, `dns.js`, `dhcp.js`,
  `zones.js`, `firewall.js`.
- **[UCODE]** ucode, the language of fw4, branch `master` on 2026-12-23 (commit not
  recorded), ISC. `vm.c`, `types.c`, `uci.c`, `compiler.c`. Read in the review, for
  what happens when fw4 reads a property of `false`.
- **[UCIRS]** `uci_rs` 0.1.2, MIT, for the comparison above.

**[WIKI]** The pages of openwrt.org answer automated requests with a check for bots.
It was not circumvented, so the pages were **not read directly**. What is marked
[WIKI] comes from a web search on 2026-12-23 that summarised these pages:
`docs/guide-user/base-system/uci`, `base-system/dropbear`, `base-system/dhcp`,
`network/wifi/basic` (Chinese version), `network/wifi/encryption`,
`firewall/firewall_configuration` (Ukrainian version),
`troubleshooting/failsafe_and_factory_reset`, `docs/guide-developer/config-scripting`.

**Not opened because of the licence:** libuci (LGPL-2.1), netifd (GPL-2.0), and
everything in openwrt/openwrt that falls under its GPL-2.0-only default: the init
scripts of dropbear and uhttpd, their shipped configuration files, wifi-scripts.

## Syntax

| Case | Known from | This crate |
|---|---|---|
| Keywords `package`, `config`, `option`, `list` | [WIKI] | exact, lower case; anything else is `OWA-SYNTAX` |
| Quotes `'` and `"`, only needed for blanks | [WIKI] | both; may be mixed in one word; `\` escapes outside and in `"`, is ordinary in `'` |
| `#` outside quotes starts a comment | [WIKI] | the same, also inside a word |
| Unbalanced quotes are invalid | [WIKI] | end of text in a quote: `OWA-QUOTE-OPEN`; value over several lines: `OWA-QUOTE-LINES` |
| `\` at the end of a line | not documented | continues the line, not in `'` and not in comments |
| `;` outside quotes | not documented | ends the statement, with `OWA-SEMICOLON` |
| Repeated `list` | [WIKI]: one list | the same |
| Repeated `option` | not documented | last value, with `OWA-OPTION-REPEATED` |
| `option` and `list` for one name | not documented | `OWA-OPTION-LIST-MIXED` |
| Same section name twice | not documented | same type: one section; `OWA-SECTION-REPEATED` in both cases |
| `package` with another name | not documented for single files | `OWA-PACKAGE-OTHER`, the sections after it are not judged |
| Empty value | not documented | `OWA-VALUE-EMPTY`; judged as missing, but as `accept` for firewall policies and rule targets, since firewall4 takes the first word that starts with the value |
| Names: letters, digits, `_` | [WIKI] | otherwise `OWA-NAME-INVALID` |

## Booleans

| File | True | False | Anything else |
|---|---|---|---|
| `firewall` [FW4] | `1 on true yes` | `0 off false no` | the whole section is skipped, also for `enabled` and `disabled` |
| `dropbear`, `uhttpd`, `dhcp` [WIKI] | also `enabled` | also `disabled` | the default of the option |
| `wireless` | `1`, `true` | `0`, `false` | not known from a readable source: `OWA-BOOL-UNCLEAR`, less secure meaning assumed |

## firewall, as firewall4 reads it

- Only the first `defaults` section counts, valid or not. If it has an unreadable
  value, fw4 reads a property of `false`; by [UCODE] this raises an exception, so no
  ruleset is made. Found by reading, not tried. A missing policy is `drop`, not
  `REJECT` as in [WIKI].
- Policies and targets may be abbreviated and in any letter case: `a` is `accept`.
- Values are also checked for options that fw4 reads but no longer supports.
- `proto` with an empty value gives no rule. In a redirect the `!` of a protocol is
  ignored.
- A zone with exclusions only matches all other networks.
- `DROP` without `src` and `dest` goes to the output chain.
- A zone, rule, forwarding, redirect with an unreadable value, a list where one
  value is expected or an unknown zone is skipped as a whole.
- A second zone with the same name is ignored; the first one counts.
- A zone's `forward` covers traffic from the zone to the same zone only. Traffic
  from `wan` to `lan` is open if a forwarding, a rule or `defaults.forward` says so.
- Rules: with `src` and without `dest` for the router itself; `src '*'` comes
  before the rules of single zones, whatever the order in the file. The first rule
  with a verdict counts. No target means no effect.
- `proto` missing means TCP and UDP. With `all`, and with a negated protocol,
  ports are ignored or refused.
- Redirects: `target` is DNAT if missing or not a NAT target; `src` must name a
  zone; no `dest_ip` means the router itself; family IPv4 if nothing else says so.
- Options that fw4 no longer supports (`extra`, `monthdays`, `disable_ipv6`, ...) and
  unknown ones have no effect. In a rule this makes the rule broader.

## Public API (sketch)

```rust,ignore
pub fn audit<const SECTIONS: usize, const FINDINGS: usize>(
    file: ConfigFile, text: Option<&[u8]>, policy: &Policy<'_>) -> Findings<FINDINGS>;
pub enum ConfigFile { Wireless, Firewall, Dropbear, Uhttpd, Dhcp, Rpcd }
pub struct Policy<'a>;   // with_outside_networks, with_management_ports
pub struct Finding { severity, kind, option, line, related, count, inactive }
```

`text` is `None` for a file that does not exist. There is no public parser: it would
have to hand out values.

## Invariants

- No missing, empty, foreign or unreadable text gives an empty result.
- `Finding::option` is a name from the crate's own tables, never from the input.
- A later finding never replaces an earlier one. What does not fit is counted.
- `Findings::contains` answers `None` if it cannot know.

## Resource limits

Caller: number of sections and of findings. Fixed: 16 zones, 16 earlier rules for the
order check. No heap, no recursion. Work: a constant number of walks over each
section, multiplied by the number of zones, radios, outside networks and management
ports.

## Error model

No `Result`: everything that prevents a judgement is a finding.

## Dependencies / features

None; `alloc` and `std` are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independent implementation. Option names and behaviour are facts. The table of
published keys consists of common words.

## Threat model

The text may be damaged or hostile: bounded work, no panic, no output of its
content. A finding that a key is a published example does say something about the
key, so findings need the protection of the file until the key is changed.

## Synthetic examples

`examples/audit_firewall.rs`; fixtures in `tests/`.

## Acceptance cases

1. The firewall file that firewall4 ships gives one Info finding (output from `wan`).
2. `proto 'all'` with `dest_port` counts as open for everything.
3. A rejecting rule after an accepting one is reported as without effect.
4. A disabled section is judged and marked inactive.
5. Missing file, empty file, wrong file: at least one finding each.
6. No run of sensitive text from a fixture appears in any output.

## Validation status

NOT_RUN.
