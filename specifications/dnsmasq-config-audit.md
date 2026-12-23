# Specification: embedded-sec-dnsmasq-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-70 |

## Problem

dnsmasq gives a small network DNS, DHCP, router advertisements and TFTP, all from
one text file. Several of its defaults are open: without `interface` or
`listen-address` it answers on every interface, and protection against DNS
rebinding is off. Some lines look like protection and do nothing, such as
`local-service` next to `interface`. The owner supplies the text of `dnsmasq.conf`
and of further files in the order in which dnsmasq reads them, names the outside
and inside interfaces, and gets typed findings with stable codes, severities, a
file index and line numbers.

## Non-goals

- Network or file access. Files that the text names are not opened.
- The command line, `/etc/hosts`, `/etc/ethers`, `/etc/resolv.conf`, the lease
  file, and what a firewall lets through. The caller can state the last one.
- Evaluating tags. A condition with `tag:` never lowers a severity.
- Returning names, addresses, paths or other text of the input.
- Checking whether dnsmasq accepts every value.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `dnsmasq`, `dnsmasq conf`, `dnsmasq
config`, `dnsmasq audit`, `dnsmasq lint`, `dhcp config audit`, `dns rebind`, `dns
config audit`; GitHub repository search `dnsmasq audit`, `dnsmasq config lint`,
`dnsmasq config checker`, `dnsmasq language:rust`. Judged by descriptions and
crates.io data; no source was opened, nothing was built. Negative search results
are not proof of absence.

| Crate | Version, licence (crates.io) | What it does | Missing |
|---|---|---|---|
| [`dnsmasq-conf`](https://crates.io/crates/dnsmasq-conf) | 0.0.0 of 2025-05-06, MIT OR Apache-2.0 | data structures to parse the configuration, by its description | no audit; `no_std` not checked; no repository named |
| [`adnix`](https://crates.io/crates/adnix) | 0.4.10, MIT/Apache-2.0 | writes dnsmasq and unbound configurations from hosts files | does not read or judge |
| [`smartdns`](https://crates.io/crates/smartdns) | 0.9.1 (GPL-3.0 on GitHub) | DNS server similar to dnsmasq | another program |

In this repository, `openwrt-config-audit` judges four settings of
`/etc/config/dhcp`, from which OpenWrt generates a dnsmasq configuration.
`dhcp-observation` and `dns-observation` judge packets.

Decision: **CREATE**. The gap is the audit.

## Sources

dnsmasq is under the GPL (version 2 or 3). Only its manual page and its changelog
were read by the author. **Its source code was not opened.** The reviewer compared
facts with the example configuration file on 2026-12-23.
No text was copied.

- **[MAN]** dnsmasq(8) of version 2.93 (Debian package 2.93-3),
  <https://manpages.debian.org/unstable/dnsmasq-base/dnsmasq.8.en.html>. Compared
  with the pages of 2.91-1, 2.90-4, 2.85-1 and 2.80-1 on the same site (trixie,
  bookworm, bullseye, buster) for new options.
- **[LOG]** changelog of 2.43 to 2.93, <https://thekelleys.org.uk/dnsmasq/CHANGELOG>.
- **[OLD]** changelog up to 2.42, `CHANGELOG.archive` of the Debian source package,
  <https://sources.debian.org/data/main/d/dnsmasq/2.93-3/CHANGELOG.archive>.
- **[KSK]** <https://www.iana.org/dnssec/files> and
  <https://data.iana.org/root-anchors/root-anchors.xml>: key tag 38696 signs the
  root zone since 2026-10-11, 20326 did until then, 19036 was revoked in 2019.
- RFC 1918 (private IPv4), RFC 4193 (private IPv6), RFC 6598 (shared IPv4), RFC
  4033 to 4035 (DNSSEC; the AD bit is only as good as the way to the server).

The upstream source browser asks visitors to prove that they are human. It was not
used.

## How dnsmasq reads the file

| Case | Rule | Source | This crate |
|---|---|---|---|
| Names | long options without the leading dashes, one per line | [MAN] | exact letter case. Leading dashes and unknown names: own findings, line not judged |
| Comment | `#` at the start of a line or after white space | [OLD] 2.6 | the same, outside quotes |
| White space | leading space is tolerated; spaces around commas are ignored; the manual and the example file show lines with blanks around `=` | [OLD] 2.36, 2.39, [MAN], example file | the same; also at the end of a line (assumption) |
| Quotes | between `"`, the characters `, : . #` lose their meaning | [MAN] | the same. `/` still separates |
| Escapes | `\\ \" \t \e \b \r \n`, only between quotes | [MAN] | the same; others: finding, taken literally |
| Quote without end | not documented | | finding; the rest of the line counts as quoted |
| No value where one belongs | in general switches the function off | [MAN] | finding, judged as not set. Only `local-service` counts as switched off by such a line of `interface`, `except-interface`, `listen-address` or `auth-server`. `user=` and `group=` count as root. `conf-file=` and `pid-file=` without a finding |
| Value where none belongs | not documented | | finding; the option counts as set |
| Repetition | "options which may only be specified once" exist, illegal repetition is an error. For them, the file wins over the command line | [MAN], [LOG] 2.43 | see below |
| Unknown option | error; dnsmasq does not start | task, exit code 1 in [MAN] | finding |
| NUL byte, UTF-16, byte order mark | not documented | | finding; lines with NUL and UTF-16 files are not judged |

### Repeated options

| Options | Rule | Source |
|---|---|---|
| `server`, `local`, `address`, `addn-hosts`, `dhcp-range`, `dhcp-relay`, `dhcp-host`, `host-record`, `cname`, `cache-rr`, `conf-file`, `leasequery`, `bridge-interface` | add up | [MAN] |
| `resolv-file` | first replaces the default, the others are added | [MAN] |
| `dhcp-hostsfile`, `dhcp-optsfile` | add up | [LOG] 2.56 |
| `interface`, `except-interface` | lists with commas; order does not matter | [OLD] 2.17, [MAN] |
| `listen-address`, `trust-anchor`, `no-dhcp-interface`, `auth-server`, `enable-tftp`, `tftp-root`, `rebind-domain-ok`, `conf-dir`, `conf-script`, `servers-file` and the like | taken to add up; the manual implies it at most | assumption |
| flags | repeating changes nothing | assumption |
| `port`, `query-port`, `cache-size`, `user`, `group`, `dhcp-script`, `dhcp-luascript`, `dhcp-scriptuser`, `local-service`, `dnssec-check-unsigned`, `log-queries`, `dumpfile` and other single values | **not documented** which one counts | finding, and every value is judged, so that the worst one shows |

### Interfaces

- Without `interface` and `listen-address`: all interfaces except those in
  `except-interface` [MAN].
- `interface` adds the loopback interface; `listen-address` alone does not [MAN].
- Order does not matter, `except-interface` wins [MAN]. **Contradiction:** [LOG] 2.67
  says that `listen-address` wins over `except-interface`. A listed address is
  therefore judged without regard to `except-interface`.
- A trailing `*` is a wildcard [MAN]. With `bind-interfaces` or `bind-dynamic`,
  labels such as `eth1:0` are compared instead of names [MAN]. `interface=eth1:0`
  counts as `eth1`; `except-interface=eth1:0` does not protect `eth1`.
- `bind-interfaces` and `bind-dynamic` change how sockets are bound, not who gets an
  answer [MAN]. No finding.
- `local-service` works only without `interface`, `except-interface`,
  `listen-address` and `auth-server`. It is off in dnsmasq itself; packages may set
  it on the command line [MAN]. `host` as a value is in the page of 2.90, not in that
  of 2.85.
- `auth-server` answers authoritatively on the interfaces it names and replaces the
  normal service there [MAN].
- `no-dhcp-interface` switches off DHCP, TFTP and router advertisements;
  `no-dhcpv4-interface` and `no-dhcpv6-interface` only a part [MAN]. With a list of
  its own, `enable-tftp` decides about TFTP [MAN], [LOG] 2.67.
- `port=0` switches DNS off [MAN].

### Defaults that matter

`stop-dns-rebind`, `dnssec`, `domain-needed`, `bogus-priv`, `tftp-secure` are off.
`dnssec-check-unsigned` is on since 2.80, before that off [MAN]. `user` is `nobody`.
The DHCP script runs as root unless `dhcp-scriptuser` is set [MAN].

## Public API (sketch)

```rust,ignore
pub fn audit<const FINDINGS: usize>(files: &[&[u8]], policy: &Policy<'_>) -> Findings<FINDINGS>;

Policy::new(outside: &[&str], inside: &[&str])   // interfaces, trailing *, or addresses
    .with_version(Version::new(2, 90))
    .with_firewall()            // a firewall refuses DNS and TFTP from outside
    .with_all_files()           // files holds everything that conf-file and so on read

struct Finding { severity, kind, option: Option<&'static str>, place: Option<Place>,
                 related: Option<Place>, count }
struct Place { file: usize, line: u32 }
```

## Input/output formats

Input: texts as bytes, in the order in which dnsmasq reads them. Output: `Findings`
with `iter`, `contains` (`None` if findings were dropped and it is not known),
`dropped`, `highest_severity`. `Display` gives one line per finding.

An interface that is in neither list is reported as unknown. `lo` and `lo0` count as
inside. A public IPv4 address that is in neither list counts as outside. Every other
unlisted address is unknown.

## Severities

This crate's own. High: open to everybody in reach, or not judged completely.
Medium: a protection is missing, or the text does not mean what it seems to say.
Low: could be better, or a detail is unclear. Info: worth knowing. The codes and
conditions are in the package's `README.md`.

Agreement with `openwrt-config-audit`: rebinding protection off is Medium and DHCP
outside is Medium in both. DNS without `local-service` is Low there, because the
firewall of the router is audited next to it. Here it is Low with
`Policy::with_firewall` and High without.

## Invariants

- No text of the input in a result, `Debug`, `Display` or panic message.
- No panic on any input.
- What cannot be judged gives a finding: unknown option, malformed value, unseen file,
  unknown interface, too many names.
- An unknown version is judged like the oldest one.

## Resource limits

`FINDINGS` findings. At most 16 names in `except-interface`, 16 in the three
`no-dhcp*-interface` options together and 16 in `auth-server`; more give a High finding.
The texts are walked a fixed number of times plus once per outside interface of the
policy. No heap, no recursion.

## Error model

No errors. Everything is a finding.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` in the fuzz package. Features
`alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0. Option names, defaults and effects are facts of dnsmasq's interface,
taken from its manual page and changelog and compared with its example file. No code or text of dnsmasq (GPL) is used.

## Threat model

The input is the owner's own file and may be damaged or prepared to hide something. The
crate must not panic, run long or print content, and must not stay silent about what it
did not understand.

## Synthetic examples

```text
interface=br-lan
local-service
stop-dns-rebind
rebind-localhost-ok
```

With `br-lan` as inside and `wan0` as outside interface: `DMQ-LOCAL-SERVICE-OFF` at
line 2 (see line 1), `DMQ-REBIND-LOCALHOST` at line 4, and hints (`DMQ-DNSSEC-OFF`,
`DMQ-UPSTREAM-NOT-SEEN`, twice `DMQ-QUERIES-LEAK`).

## Acceptance cases

1. Every code occurs in the expected result of a test.
2. An empty text gives the open defaults, not a clean result.
3. Wildcards, labels, lists, quotes and comments reach the right interface.
4. `except-interface` does not excuse a listed address.
5. Old root anchors alone are reported.
6. No text of the input occurs in the output, also for truncated and damaged texts.
7. Arbitrary bytes do not panic, and a small capacity loses no severity.

## Validation status

NOT_RUN.
