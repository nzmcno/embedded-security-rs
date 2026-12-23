# Specification: embedded-sec-miniupnpd-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |

## Problem

miniupnpd lets programs in the home network open ports of the router, over UPnP, NAT-PMP or PCP. No person confirms this. What a program may open is decided by `miniupnpd.conf`, and this file is easy to misread:

- A request that fits no rule is accepted. A file without rules, or without a final `deny`, allows everything.
- The first rule that fits decides. A `deny` behind a wide `allow` does nothing.
- An address without `/n` is one single address. `deny 0-65535 0.0.0.0 0-65535` denies nothing.
- `secure_mode` was off by default up to 2.3.3 and is on by default since 2.3.4. Then only the exact value `no` counts, before only the exact value `yes`.
- A comment behind a value is a part of the value.

The owner of a router supplies the text and gets typed findings.

## Non-goals

- Opening files, asking the service, sending anything, reading the firewall or the leases.
- Command line options of the service.
- Any text on how to use an open service.
- Settings of a distribution (UCI) from which the file is made.
- Known vulnerabilities, apart from two findings about old versions.

## Evidence of gap

Date of all searches: 2026-12-23. A search without a result is no proof that nothing exists.

In this repository, `git grep` finds `embedded-sec-ssdp-observation` (judges SSDP messages) and `embedded-sec-openwrt-config-audit` (its README says that `upnpd` is not covered). None reads `miniupnpd.conf`.

crates.io API: `miniupnpd`, `miniupnp`, `miniupnpd config`, `miniupnpd.conf` gave no result. `upnp`, `nat-pmp`, `natpmp`, `igd`, `port control protocol`, `upnp audit` and `upnp permission rules` gave clients, services and simulators. By description:

| Crate | Version | What it does | Missing |
|---|---|---|---|
| [igd-next](https://crates.io/crates/igd-next) | 0.18.0 | client that asks a router for ports | does not judge a configuration |
| [crab_nat](https://crates.io/crates/crab_nat), [natpmp](https://crates.io/crates/natpmp), [port-control-client](https://crates.io/crates/port-control-client) | 0.8.2, 0.5.0, 0.2.2 | clients | the same |
| [upnp-daemon](https://crates.io/crates/upnp-daemon), [rmw-upnp](https://crates.io/crates/rmw-upnp) | 0.7.2, 0.2.4 | programs that keep ports open | the same |
| [mock-igd](https://crates.io/crates/mock-igd), [upnpsim](https://crates.io/crates/upnpsim) | 0.3.0, 0.1.0 | simulated routers for tests | the same |
| [pfnatd](https://crates.io/crates/pfnatd) | 1.0.0 | NAT helper for OpenBSD | the same |

Only descriptions were read. No license was checked, since none is used.

## Sources

Read on 2026-12-23. miniupnpd is under BSD-3-Clause. Only files whose header says so were opened; the directories for the firewalls (`netfilter/`, `netfilter_nft/`, `pf/` and others) were not. Nothing was copied.

| Short | What | Address |
|---|---|---|
| [SRC] | miniupnpd 2.3.14: `options.c`, `upnppermissions.c`, `miniupnpd.c`, `upnpredirect.c`, `upnpsoap.c`, `upnppinhole.c`, `natpmp.c`, `pcpserver.c`, `getifaddr.c`, `minissdp.c`, `configure` and others | https://github.com/miniupnp/miniupnp/tree/miniupnpd_2_3_14/miniupnpd |
| [OLD] | the first three, and `configure`, of 22 tags from 1.8 to 2.3.13 | https://github.com/miniupnp/miniupnp/tags |
| [MAN] | manual page, README, `miniupnpd.conf` and `Changelog.txt` of 2.3.14 | the same directory |
| [NVD] | entries for "miniupnpd" | https://nvd.nist.gov/ |
| [DEB] | state of CVE-2026-5720 in Debian | https://security-tracker.debian.org/tracker/CVE-2026-5720 |

Not read: the init script of OpenWrt (GPL-2.0) and its documentation (the page answered with a check for robots, which was not bypassed). Nothing here is a statement about the defaults of a distribution.

## Facts used

| Topic | Fact | Source |
|---|---|---|
| Lines | read in pieces of at most 1023 bytes; the rest of a longer line is a line of its own. A line ends at a zero byte. Blanks at both ends are removed, at the end only if a line break follows | [SRC] |
| Comments | only if `#` is the first character. Behind a value, it belongs to the value; behind a rule it is a comment | [SRC] |
| Names | letter case counts. A line that begins with `allow` or `deny` is a rule | [SRC] |
| Errors in the text | an unknown name, a line without `=` or a wrong rule: since 2.2.3 the service does not start; before, it leaves the line out | [OLD] |
| Rules | `allow` or `deny`, outer ports, address with optional mask, inner ports, optional text filter. First fit decides, no fit means accepted | [SRC] |
| Text filter | works only since 2.3.10; before, everything behind the inner ports is ignored | [OLD] |
| Mask | `/n` or `/a.b.c.d`, may have holes. None: one address. Address bits outside the mask do not count. Up to 2.3.9, a `/` without a number is `/0` | [SRC], [OLD] |
| Address | since 2.3.11 four numbers, or one number from 0 to 32 that is read like a mask, so `0` is 0.0.0.0. Before, one to four numbers as in `inet_aton`. A leading zero means octal | [SRC], [OLD], inet_aton |
| Reach of the rules | UPnP for IPv4, NAT-PMP, PCP for IPv4. Not IPv6 | [SRC] |
| `secure_mode` | UPnP: a program can open ports only for its own address. Default on since 2.3.4 | [OLD] |
| NAT-PMP, PCP | always for the own address, unless `pcp_allow_thirdparty=yes`. With it, the sender is not checked against the home network either | [SRC] |
| Yes and no | exact. `secure_mode`: `no` counts since 2.3.4, `yes` before, one such line is enough. `enable_upnp`: all but `yes` switches off. `enable_natpmp`: `yes` or a number that is not 0 | [OLD] |
| Other repeated settings | the last one counts; `listening_ip` adds up | [SRC] |
| `listening_ip` | name of an interface or address with mask, `/24` if missing. The web port is bound to one interface only if there is one `listening_ip` with a name. Senders are compared with address and mask. A public address is refused since 2.2.2. A `/` without a number is `/0`, so every sender counts as at home. Builds with IPv6 refuse an address instead of a name since 1.9, and since 2.3.11 only without `ipv6_disable=yes` | [OLD] |
| Lifetimes | `min_lifetime` 120, `max_lifetime` 86400, never more. The service stops if the lower is not below the upper. Up to 2.3.4, `min_lifetime` above 120 counts as 120; since 2.3.5, less than 120 counts as 120. A negative number counts as a huge one | [OLD] |
| Leases | one with an end is closed at its end. One without an end is closed only if `clean_ruleset_interval` is not 0 (the default), there was no traffic between two checks, and there are more than `clean_ruleset_threshold` (20) | [SRC] |
| `uuid` | zeros if missing, and in the example of the project | [SRC], [MAN] |
| `ext_ip` | public IPv4 address, else no start (since 2.2.0), unless `ext_allow_private_ipv4=yes`; not together with STUN | [OLD] |
| Names by version and by build option | 52 names, see `src/names.rs` | [OLD] |
| CVE-2026-5720 | UPnP, versions before 2.3.10; distributions correct older ones | [NVD], [DEB] |
| Later corrections without a CVE that was found | 2.3.11: heap overflow in the UPnP code for IPv6 pinholes. 2.3.12: deleting ranges of ports in secure mode | `Changelog.txt` in [MAN] |
| CVE-2019-12107 to -12110 (UPnP), CVE-2019-12111 (PCP) | through 2.1 | [NVD] |
| CVE-2017-1000494, CVE-2013-2600 and others | before 2.0 | [NVD] |

## Public API (sketch)

```rust
pub fn audit<const FINDINGS: usize>(text: &[u8], setup: &Setup<'_>) -> Findings<FINDINGS>;

impl Setup<'a> {
    pub const fn unknown() -> Self;
    pub const fn with_version(self, version: Version) -> Self;
    pub const fn with_firewall(self, firewall: Firewall) -> Self;
    pub const fn with_home_networks(self, networks: &'a [Network]) -> Self;
}
pub enum Firewall { Netfilter, Pf, Other }
```

`Finding`: `severity`, `kind`, `setting` (name from the table of the crate), `line`, `related`, `count`.

## Input/output formats

Input: the text as bytes, the whole of it in memory. Output: codes, names from the crate's table, line numbers, counts.

## Invariants

1. No text from the input in findings, `Debug` or `Display`.
2. No panic, no recursion, no allocation, no arithmetic that can overflow.
3. What is not stated in `Setup` is judged like the worst case and never counts as a protection.
4. A rule that cannot be read, a rule with a text filter (unless a version before 2.3.10 is stated, which ignores the text) and a rule beyond the limit never count as a protection.
5. If rules cannot be compared completely, this is a finding, and nothing is claimed from the missing part.
6. A full list of findings is visible in `dropped`, `contains` and `highest_severity`.

## Comparing rules

A rule is a box: outer ports, address and mask, inner ports. A request is a point. Starting with all requests, each rule takes the part that it covers, the rest goes on to the next rule. A rest is cut into boxes: up to two for each range of ports, one for each bit of the mask. So the part that a rule really decides is known, also for several rules together and for masks with holes. Port 0 does not count.

## Resource limits

| Limit | Value | When reached |
|---|---|---|
| Rules | 64 | `UPD-RULES-TOO-MANY`; the rest is not judged |
| Boxes that wait | 128 | `UPD-RULES-TOO-COMPLEX` |
| Comparisons of a box with a rule, for the whole audit | 1 000 000 | the same |
| Findings | chosen by the caller | `dropped` |

The text is walked a fixed number of times (about 100, most of them for one setting each).

## Error model

No errors. Unusable input is a finding.

## Dependencies / features

None. `proptest` for tests, `libfuzzer-sys` in the fuzz package.

## Licensing rationale

Own code from facts. miniupnpd is BSD-3-Clause, which would allow reuse with a notice; nothing was taken over, so no notice is needed. The tests use own texts.

## Threat model

The text can be damaged or hostile. It must not cause a panic, unbounded work or output of its content. A weak setting can hide behind another spelling, repeated settings, a comment behind a value, a long line, an invisible character or many rules.

## Synthetic examples

See `examples/miniupnpd.conf` and `tests/` in the package.

## Acceptance cases

1. The setup recommended in the README: nothing above Info.
2. No rules: Medium if programs can only open ports for themselves, else High. The same without a final `deny`.
3. `deny 0-65535 0.0.0.0 0-65535` as the last rule: still an open end.
4. `allow 1-65535 0.0.0.0/1 …` and `allow 1-65535 128.0.0.0/1 …`: everything is allowed.
5. A `deny` for one device behind an `allow` for the home network: reported with both lines.
6. No version: `secure_mode` counts only with a line `yes` and no line `no`.
7. `Secure_Mode=yes`: unknown setting.

## Validation status

NOT_RUN.
