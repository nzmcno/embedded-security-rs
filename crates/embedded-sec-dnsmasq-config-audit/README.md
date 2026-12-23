# embedded-sec-dnsmasq-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of dnsmasq on your own gateway or in your own firmware image. You supply the text of `dnsmasq.conf` and of the files it includes, and name the interfaces that lead outside. You get findings with a stable code, a severity, an option name and a line number. The crate opens no files and no network connection.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_dnsmasq_config_audit::{audit, FindingKind, Policy, Version};

let config: &[u8] = b"local-service
interface=br-lan
server=192.0.2.53
";
let policy = Policy::new(&["wan0", "ppp*"], &["br-lan"]).with_version(Version::new(2, 90));

// Room for 48 findings.
let findings = audit::<48>(&[config], &policy);

// `local-service` does nothing next to `interface`.
assert_eq!(findings.contains(FindingKind::LocalServiceOff), Some(true));
```

`examples/audit.rs` audits `examples/dnsmasq.conf`. Worked out by hand:

```text
[info] DMQ-DHCP-AUTHORITATIVE: file 0, line 9: dhcp-authoritative: DHCP server acts as the only one on its networks
[info] DMQ-DNSSEC-OFF: dnssec: DNSSEC is not checked
[info] DMQ-SERVER-ALL: file 0, line 6: all queries, or those of a whole top-level domain, go to a server set here
```

## API

- `audit::<FINDINGS>(files, policy)`. `files` are the texts in the order in which dnsmasq reads them. File numbers in findings count from 0, lines from 1.
- **Options on the command line are not in the file.** Packages often set some there, such as `--local-service`, `--user` or `--conf-dir`. Give them as one more text, one option per line without the leading dashes.
- `Policy::new(outside, inside)`: names of interfaces, perhaps with `*` at the end, or IP addresses of this machine. Outside is every network that you do not control, also a guest network or the tunnel of a VPN provider. What is in neither list is reported as unknown. In both lists, it counts as outside.
- `with_version`: without it, the oldest version is assumed where a default changed.
- `with_firewall`: a firewall refuses DNS and TFTP from outside, for IPv4 **and** IPv6. Test this from outside first. These findings are Low then.
- `with_all_files`: the texts include everything that `conf-file`, `conf-dir`, `servers-file` and `conf-script` read.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.

## Before you change a gateway

If you change a gateway from a distance, a mistake can leave the network without DNS and DHCP.

1. Keep a copy of the old file. Have a way to log in by IP address, not by name, and give the computer you work on a fixed address for the time.
2. Check each new file with `dnsmasq --test` before the restart. It checks the syntax only.
3. **Limit the interfaces.** Name every network that needs DNS or DHCP with `interface=`, also VPN and container networks. The others get no more answers.
4. **Before `no-resolv`**, make sure that a `server=` line works. Without one, dnsmasq has no upstream server.
5. **`stop-dns-rebind`** also blocks names that legitimately have private addresses, for example those of a company network behind a VPN. Exempt these domains, and only these, with `rebind-domain-ok`.
6. **`dhcp-ignore-names`** removes the names of your own devices from the DNS, too. Name those you need with `dhcp-host`.
7. **`dnssec`** needs a correct clock, a current trust anchor and an upstream server that passes on signatures. Test a signed and an unsigned domain.

## What stays out of the results

Names, addresses, paths and every other text of the input. Option names come from the crate's own table, so an unknown option is not named. `Policy` prints only counts. The internal types for values have no `Debug`.

A finding still tells where a gateway is open. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: open to everybody in reach, or not judged completely. Medium: a protection is missing, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

### Text and options

| Code | Severity | When |
|---|---|---|
| `DMQ-NO-FILE`, `DMQ-UTF16`, `DMQ-NUL-BYTE` | High | no text; text or line not judged |
| `DMQ-FILE-EMPTY` | Low | no settings in a text. The defaults are judged all the same |
| `DMQ-BYTE-ORDER-MARK`, `DMQ-MISLEADING-CHAR` | Medium | UTF-8 byte order mark; control, invisible or text direction characters |
| `DMQ-CARRIAGE-RETURN` | Low | Windows line ends |
| `DMQ-QUOTE-OPEN`, `DMQ-ESCAPE-UNKNOWN` | Medium, Low | quote without an end; backslash sequence that the manual does not list |
| `DMQ-OPTION-UNKNOWN` | Medium | not in the manual of 2.93. dnsmasq refuses to start, or it is newer. Letter case counts |
| `DMQ-OPTION-DASHES`, `DMQ-OPTION-COMMAND` | Medium | `--name` or `-x`; `help`, `test`, `version` |
| `DMQ-OPTION-VERSION` | Medium; Info without a version | option is newer than the version of the policy, or than 2.80 |
| `DMQ-OPTION-REPEATED` | Medium | see [Repeated options](#repeated-options) |
| `DMQ-VALUE-MISSING`, `DMQ-VALUE-UNEXPECTED`, `DMQ-VALUE-MALFORMED` | Medium | judged as not set, but an empty `interface`, `except-interface`, `listen-address` or `auth-server` switches `local-service` off; judged as set; not judged. DHCP ranges without an address count as open. A root `trust-anchor` with a key tag that IANA has never published is malformed, too |
| `DMQ-TOO-MANY-NAMES` | High | more than 16 names in `except-interface`, in `no-dhcp-interface` with its variants, or in `auth-server` |
| `DMQ-INCLUDE` | High; Medium for `servers-file`; Info with `with_all_files` | `conf-file`, `conf-dir`, `conf-script`, `servers-file` |
| `DMQ-DATA-FILE` | Low | `addn-hosts`, `hostsdir`, `dhcp-hostsfile`, `dhcp-hostsdir`, `dhcp-optsfile`, `dhcp-optsdir`, `read-ethers` |
| `DMQ-NO-EFFECT` | Medium for `trust-anchor` and `dnssec-check-unsigned`, else Low | the option it needs is missing. See below |

`DMQ-NO-EFFECT` covers: `rebind-localhost-ok`, `rebind-domain-ok` without `stop-dns-rebind`; `trust-anchor`, `dnssec-*` without `dnssec`; `tftp-root`, `tftp-secure`, `tftp-no-fail`, `tftp-unique-root` without `enable-tftp`; `dhcp-scriptuser`, `script-arp`, `script-on-renewal` without a script; `dumpmask` without `dumpfile`; `dhcp-authoritative`, `dhcp-ignore`, `dhcp-ignore-names`, `enable-ra` without a `dhcp-range` (`enable-ra`: for IPv6); `auth-zone`, `auth-sec-servers` without `auth-server`.

### Who gets an answer

| Code | Severity | When |
|---|---|---|
| `DMQ-DNS-OFF` | Info | `port=0` |
| `DMQ-DNS-EVERYWHERE` | High; Low with a firewall | neither `interface` nor `listen-address` nor an exception, or `interface=*` |
| `DMQ-DNS-OUTSIDE` | High; Low with a firewall | an outside interface or address is served |
| `DMQ-DNS-LOCAL-SUBNETS` | Info | `local-service` is in effect. It also answers neighbours in the outside subnet |
| `DMQ-ALL-BUT-EXCLUDED` | Low | everything is served except what is named. A new interface is served at once |
| `DMQ-INTERFACE-UNKNOWN` | Medium | a served interface or address is not in the policy, or the policy names no outside interface. Not with `local-service=host`, unless TFTP or a `dhcp-range` is there |
| `DMQ-LOCAL-SERVICE-OFF` | Low | `local-service` next to `interface`, `except-interface`, `listen-address` or `auth-server` |
| `DMQ-AUTH-SERVER`, `DMQ-ZONE-TRANSFER` | Info, Low | `auth-server`; `auth-sec-servers` without `auth-peer` |
| `DMQ-DHCP-OUTSIDE`, `DMQ-RA-OUTSIDE` | Medium | DHCP or router advertisements where an outside interface is served |
| `DMQ-DHCP-AUTHORITATIVE` | Info; Medium if DHCP is open outside | `dhcp-authoritative` |
| `DMQ-RELAY-REPLIES` | Low | `dhcp-relay` without an interface, or with `*` |
| `DMQ-LEASEQUERY` | Low | `leasequery` without an address, or with a prefix shorter than /8 |
| `DMQ-CLIENT-NAMES` | Low; Info if limited by tags | DHCP without `dhcp-ignore-names` |
| `DMQ-CLIENT-ROUTING` | Info | `dhcp-option` sets router, DNS server, static routes or proxy to another machine |

`DMQ-DHCP-OUTSIDE` says that DHCP is not switched off there. dnsmasq needs an address on that interface that fits the range before it hands out leases; the text does not show this.

### DNS

| Code | Severity | When |
|---|---|---|
| `DMQ-REBIND-OFF` | Medium | no `stop-dns-rebind` |
| `DMQ-REBIND-LOCALHOST` | Low | `rebind-localhost-ok` |
| `DMQ-REBIND-DOMAIN` | Info; Medium for a top-level domain | `rebind-domain-ok` |
| `DMQ-DNSSEC-OFF` | Info | no `dnssec` |
| `DMQ-DNSSEC-PROXY` | Medium; Low with `dnssec` | `proxy-dnssec`: worth as much as the way to the upstream server |
| `DMQ-ANCHOR-MISSING`, `DMQ-ANCHOR-OLD` | Medium | no complete `trust-anchor` for the root; root anchors without key 38696 |
| `DMQ-ANCHOR-NEGATIVE` | Low; Medium for the root or a top-level domain | `trust-anchor` with a name only |
| `DMQ-DNSSEC-UNSIGNED` | Medium | `dnssec-check-unsigned=no`, or missing in versions before 2.80 |
| `DMQ-DNSSEC-NO-TIME`, `DMQ-DNSSEC-DEBUG`, `DMQ-DNSSEC-CACHE` | Low, Medium, Medium | `dnssec-no-timecheck`; `dnssec-debug`; `cache-size` below 150 |
| `DMQ-QUERY-PORT` | Medium | `query-port`, or a source port in `server` |
| `DMQ-SERVER-ALL`, `DMQ-SERVER-NAMES` | Info | `server`, `local`, `rev-server` with a server. Reported once with the number of lines |
| `DMQ-SERVER-BY-NAME` | Low | host name instead of an address |
| `DMQ-ANSWER-ALL` | Medium | `address` for all names or a top-level domain; `server` for one without a server |
| `DMQ-ANSWER-NAMES` | Info | `address`, `host-record`, `dynamic-host`, `cname`, `synth-domain`, `alias`. Once with the number of lines |
| `DMQ-NAMES-BLOCKED` | Info | `address` with no address, `#`, a null or loopback address. Once with the number of lines |
| `DMQ-RESOLV-CONF` | Low | servers are set, but `no-resolv` is missing |
| `DMQ-UPSTREAM-NOT-SEEN`, `DMQ-NO-UPSTREAM` | Info | servers come from `resolv.conf`; `no-resolv` without a server |
| `DMQ-ALL-SERVERS`, `DMQ-STRICT-ORDER` | Info; Low for both together | `all-servers`; `strict-order` |
| `DMQ-CLIENT-IDENTITY` | Low | `add-mac`, `add-cpe-id`, `umbrella`, `add-subnet` with more than 0 bits |
| `DMQ-QUERIES-LEAK` | Info | no `domain-needed`; no `bogus-priv` |
| `DMQ-RUNTIME-CONTROL` | Low | `enable-dbus`, `enable-ubus` |

A redirected name is a hint, not proof of an attack. The line number leads to it. Top-level domains are recognised if they have two letters or are one of twelve common ones (`com`, `net`, `org` and the like).

### TFTP, programs, rights

| Code | Severity | When |
|---|---|---|
| `DMQ-TFTP-OUTSIDE` | High; Low with a firewall | TFTP where an outside interface is served, or on one that `enable-tftp` names |
| `DMQ-TFTP-NO-ROOT` | High; Medium with a working `tftp-secure`, or if every root is for one interface only | no `tftp-root` for all interfaces |
| `DMQ-TFTP-ROOT-BROAD` | High for `/` and paths with `..`; Medium for `/etc`, `/root`, `/home` and similar | |
| `DMQ-TFTP-CONTENT` | Low | always with `enable-tftp`. **Whether the directory holds keys, passwords or firmware with secrets cannot be seen from the text.** Everybody in reach can read it |
| `DMQ-TFTP-NOT-SECURE`, `DMQ-TFTP-AS-ROOT` | Low, Medium | no `tftp-secure`; dnsmasq keeps root rights |
| `DMQ-TFTP-NO-FAIL`, `DMQ-TFTP-UNIQUE` | Low, Info | `tftp-no-fail`; `tftp-unique-root` |
| `DMQ-SCRIPT-ROOT`, `DMQ-SCRIPT` | Medium, Info | `dhcp-script` or `dhcp-luascript` as root, which is the default; with another `dhcp-scriptuser` |
| `DMQ-PROGRAM-REPLACEABLE` | High | program below `/tmp`, `/var/tmp`, `/dev/shm`, or a path with `..` |
| `DMQ-CONF-SCRIPT` | Medium | `conf-script` |
| `DMQ-RUNS-AS-ROOT` | Medium; Low for `group` | `user` or `group` is `root`, 0 or empty; `no-daemon` |
| `DMQ-DUMPFILE` | Medium | `dumpfile` |
| `DMQ-LOG-QUERIES`, `DMQ-LOG-DHCP` | Info | `log-queries`, `log-dhcp`. Log data about persons; frequent writing wears out flash |

## Repeated options

[MAN], [LOG] and [OLD] are the manual page of 2.93, the changelog and the old changelog; see the specification.

| Options | Rule | Source |
|---|---|---|
| `interface`, `except-interface` | all count; commas allowed; order does not matter | [MAN], [OLD] 2.17 |
| `server`, `local`, `address`, `addn-hosts`, `dhcp-range`, `dhcp-relay`, `host-record`, `cname`, `conf-file`, `leasequery`, `bridge-interface` | all count | [MAN] |
| `resolv-file` | the first replaces the default, others are added | [MAN] |
| `dhcp-hostsfile`, `dhcp-optsfile` | all count | [LOG] 2.56 |
| `listen-address`, `auth-server`, `auth-peer`, `auth-sec-servers`, `no-dhcp*-interface`, `enable-tftp`, `tftp-root`, `rebind-domain-ok`, `trust-anchor`, `rev-server`, `dhcp-option`, `dhcp-option-force`, `dhcp-ignore-names`, `dynamic-host`, `synth-domain`, `alias`, `conf-dir`, `conf-script`, `servers-file`, `hostsdir`, `dhcp-hostsdir`, `dhcp-optsdir` | all count | assumption; the manual implies it at most |
| options without a value | once is enough | assumption |
| `port`, `query-port`, `cache-size`, `user`, `group`, `local-service`, `dnssec-check-unsigned`, `dhcp-script`, `dhcp-luascript`, `dhcp-scriptuser`, `add-mac`, `add-subnet`, `add-cpe-id`, `umbrella`, `enable-dbus`, `enable-ubus`, `tftp-unique-root`, `log-queries`, `dumpfile` and all other single values | not documented which one counts, or whether dnsmasq refuses to start ([LOG] 2.43: illegal repetition is an error) | finding, and every value is judged |

## Limitations

- **A result without High or Medium findings does not mean that the router is safe.** It covers only the texts you supplied and only what is listed above.
- Distributions may build dnsmasq with other defaults, start it with options of their own or generate the file. OpenWrt generates it from `/etc/config/dhcp`: audit the generated file, not only your own additions.
- For options that are allowed only once, the manual says that the configuration file wins over the command line. This crate does not know which text is the command line. It judges every value.
- Only the key tag and the length of a root `trust-anchor` are checked. Compare the digest with the one that IANA publishes.
- A `dhcp-relay` or `dhcp-split-relay` that listens on an outside address is not reported.
- Domains such as `co.uk`, under which others register names, are not recognised as broad.
- **Tags are not evaluated.** An option with `tag:` is judged as if it always applied. `dhcp-ignore=tag:!known` does not lower a finding.
- The manual says that `except-interface` wins over everything, the changelog of 2.67 that `listen-address` wins. A listed address is judged without regard to `except-interface`.
- `bind-interfaces` and `bind-dynamic` give no finding: they decide how sockets are bound, not who gets an answer. Without them, a list of sockets shows port 53 on all addresses even if `interface` is set.
- `auth-server` with an address instead of an interface does not make another finding milder.
- `interface=eth1:0` is judged as `eth1`. `except-interface=eth1:0` does not protect `eth1`.
- An unlisted public IPv4 address counts as outside. Every other unlisted address, also each IPv6 address, is unknown.
- `local-service=host` appears in the manual of 2.90, not in that of 2.85. The exact version was not found.
- Versions before 2.80 were not studied. Only their changelog entries were used.
- **Not checked:** number ranges, `min-port`, `max-port`, `port-limit` and other limits, `edns-packet-max`, `bogus-nxdomain`, `filter-*`, `ipset`, `nftset`, `shared-network`, `dhcp-host`, `dhcp-ignore`, `dhcp-boot` and PXE options (they choose what clients boot), `dhcp-split-relay`, `dhcp-proxy`, `log-facility`, `pid-file`, TTL options.
- **Not visible:** command line, `/etc/hosts`, `/etc/ethers`, `resolv.conf`, lease file, file permissions, firewall, whether the running dnsmasq uses this file.
- dnsmasq has had serious vulnerabilities. The text says nothing about them. Compare the installed version with the advisories, for example with `embedded-sec-advisory-match`.

`embedded-sec-openwrt-config-audit` judges `/etc/config/dhcp`, from which OpenWrt generates such a file. Rebinding protection off and DHCP outside are Medium in both. An open DNS server is Low there, because it is reported next to the firewall; here it is High without `with_firewall`.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<48>` | about 1.9 KB (40 bytes each) |
| Other stack | about 4 to 5 KB: 2.3 KB for the places of 193 options, 1.2 KB for exceptions |
| Flash | about 5 KB for the option table, plus code and messages |
| Time | linear in the length of the texts: about 25 walks, plus one per outside interface of the policy |

The texts have to be in memory as a whole.

## Reused and new

No existing crate was found that judges `dnsmasq.conf`. `dnsmasq-conf` 0.0.0 parses it by its description; `adnix` writes such files. Everything here is new. dnsmasq is under the GPL: only facts from its manual page and changelog were used, and no text was copied. Its source code was not opened. The author did not open the example configuration; the reviewer compared facts with it on 2026-12-23. See `../../specifications/dnsmasq-config-audit.md`.

## Validation

NOT_RUN. See `docs/validation.md`.
