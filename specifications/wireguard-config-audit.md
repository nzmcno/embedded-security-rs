# Specification: embedded-sec-wireguard-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-50 |

## Problem

A WireGuard configuration is short, and most mistakes in it are silent: a key
copied from a manual page, a prefix that two peers claim, IPv6 traffic that
bypasses a tunnel meant for everything. The owner of a gateway, or of an ESP32
node with a WireGuard port, checks the configuration before using it.

Input: the text that `wg setconf` or `wg-quick` reads, as bytes, or typed records
for firmware that keeps its settings in code. Output: typed findings with stable
codes, severities and line numbers.

## Non-goals

- Any network function, key generation, tunnel set-up, or writing configurations.
- Curve25519. **Not checked, therefore: whether a private key belongs to a public
  key**, and whether a peer has the interface's own public key.
- Anything that returns, prints, hashes or compares a secret. This excludes some
  useful checks: the same preshared key on two peers, a private key pasted as a
  public key, a private key that `wg genkey` cannot have produced.
- Judging hooks. Their presence and line are reported, never their text.
- Name resolution, or the state of the host (addresses, routes, firewall).

## Evidence of gap

Checked 2026-12-23: crates.io API queries `wireguard`, `wireguard config`,
`wg-quick`, `wireguard conf parser`, `wg conf`, `wireguard audit`, `wireguard
lint`, `wireguard no_std`; then docs.rs pages. Nothing was built. Negative search
results are not proof of absence.

| Crate | Version, licence (crates.io) | no_std | What it does | Missing |
|---|---|---|---|---|
| [`rusty_wires_conf`](https://docs.rs/rusty_wires_conf/0.2.0/src/rusty_wires_conf/file.rs.html) | 0.2.0, MIT OR Apache-2.0 | no (`std::io`, `std::net`) | Closest: parses the whole wg-quick format; errors have a line and no key | stops at the first mistake; keeps both secrets, and the derived `Debug` of `PeerSection` prints the preshared key; repeated keys are accepted silently; no findings |
| [`wireguard-conf`](https://docs.rs/wireguard-conf/2.0.0) | 2.0.0, MIT or Apache-2.0, Rust 1.88 | no (`std::fmt` in the docs) | Generates configurations | `Display` prints the private key; no audit |
| [`wg-config`](https://docs.rs/wg-config/0.0.8) | 0.0.8, MIT | no `no_std` attribute in `lib.rs` | Edits configuration files, calls `wg` | `WgKey` is a string with `ToString`; no audit |
| [`defguard_wireguard_rs`](https://docs.rs/defguard_wireguard_rs/0.12.7) | 0.12.7, Apache-2.0, Rust 1.95 | no (manages OS interfaces) | Interface management | private key is a `String`; no audit |
| [`boringtun`](https://docs.rs/boringtun/0.7.1/src/boringtun/lib.rs.html) | 0.7.1, BSD-3-Clause | no `no_std` attribute in `lib.rs` | Protocol implementation | no configuration file |
| [`onetun`](https://crates.io/crates/onetun) | 0.3.10, MIT | not checked | Port forwarder | judged by its description only |
| [`wiresmith`](https://docs.rs/wiresmith/0.4.5) | 0.4.5, MIT | no (Consul, networkd) | Mesh set-up | no audit |
| [`qanah`](https://crates.io/crates/qanah) | 0.1.5, **GPL-2.0-or-later** | source not read because of the licence | VPN that reads WireGuard files | — |
| [`wg-appliance-core`](https://docs.rs/wg-appliance-core/0.1.9), [`aphrody-wireguard`](https://docs.rs/aphrody-wireguard/1.4.7) | 0.1.9 MIT OR Apache-2.0; 1.4.7 Apache-2.0, Rust 1.97 | no | Tokenizer or parser inside a VPN product | no audit, by their documentation |
| [`esp-wireguard`](https://docs.rs/esp-wireguard/0.1.1), `microtun`, `wirefeather`, `wg-proto`, `wireguard-sans-io` | — | some are | Protocol implementations | no configuration file, by their descriptions |

Decision: **CREATE**. The gap is the audit, and a parser that does not keep the
secrets.

## Sources

wireguard-tools (`wg`, `wg-quick`) is GPL-2.0. **Its source was not read.** The
kernel module was not read either.

- **[WG8]**, **[WGQ8]** manual pages wg(8) and wg-quick(8), as rendered on
  2026-12-13 at https://man7.org/linux/man-pages/man8/wg.8.html and
  https://man7.org/linux/man-pages/man8/wg-quick.8.html .
- **[XP]** https://www.wireguard.com/xplatform/ , the protocol that `wg` speaks to
  user space implementations.
- **[WP]** the WireGuard whitepaper, https://www.wireguard.com/papers/wireguard.pdf ,
  section 2 (cryptokey routing), 2.1 (endpoints), 3 (send and receive flow).
- **[QS]** https://www.wireguard.com/quickstart/ ; **[HOME]** https://www.wireguard.com/ .
- **[WIN]** WireGuard for Windows, `conf/parser.go`, commit
  `6ece77bc487c8aa697e3c092197621c4f3e5ccb8`, MIT.
- **[APPLE]** WireGuard for iOS and macOS,
  `Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift` and
  `Sources/WireGuardKit/Endpoint.swift`, commit
  `2fec12a6e1f6e3460b6ee483aa00ad29cddadab1`, MIT.
- **[ANDROID]** `tunnel/src/main/java/com/wireguard/config/{Config,Attribute,Interface,Peer,InetEndpoint,InetNetwork}.java`,
  commit `e7b3a3c118836e112620b1302a8ba1873ad4daac`, Apache-2.0.
- **[GO]** wireguard-go `device/allowedips.go`, `device/uapi.go`, commit
  `b3bc704ef0ee21a36298601a9e1e5ff90377ac52`, MIT.
- RFC 8200 section 5 (IPv6 needs a link MTU of 1280).

[WIN], [APPLE] and [ANDROID] are official clients that read the same files. They
are used as evidence for what the manual pages leave open. They are **not** proof
of what `wg` and `wg-quick` do. Read, not copied or translated.

## Syntax: what is documented, and what this crate does

| Case | Manual pages | Official clients | This crate |
|---|---|---|---|
| Line | "based on INI" | split at line feed, then trimmed | the same; a carriage return before the line feed is whitespace |
| Other control characters, U+2028, bidirectional controls | — | [APPLE] also splits at these line ends | finding `WGA-MISLEADING-CHAR`, also in comments |
| Comment | from `#` on ([WG8]) | the same; [WIN] keeps `#` in hooks | the same; a hook with `#` gives a finding |
| Letter case of sections and keys | **open** | any case | any case; other than the manual's spelling gives one Info |
| Letter case of `off`, `auto`, `true` | written in lower case | [WIN] exact | exact, otherwise a finding |
| Whitespace inside a name or value | **open** | refused | finding (unknown key, malformed value) |
| Quotes | not mentioned | refused | finding |
| Unknown key or section | **open** | refused | finding; lines of an unknown section are not evaluated |
| Line before any section | **open** | [WIN], [ANDROID] refuse | finding, not evaluated |
| Second `[Interface]` | "only one" | [WIN], [ANDROID] merge, [APPLE] refuses | finding, merged |
| Repeated `AllowedIPs`, `Address`, `DNS`, hooks | allowed | [WIN]: only the last hook counts | all values |
| Other key repeated | **open** | [WIN], [ANDROID]: last value; [APPLE]: error | finding; every value is checked alone, comparisons use the last |
| Empty value | only for `wg set … allowed-ips ""`: removes all | [WIN], [ANDROID] refuse | finding |
| `a,,b` or a trailing comma | **open** | [WIN] refuses | finding |
| `AllowedIPs` without a length | "with CIDR masks" | single address | single address, and a finding |
| `AllowedIPs` with `+` or `-` in front | for `wg set` only | refused | finding (malformed) |
| Host bits set | used in [WG8]'s own example | [GO] clears them; [WP] lists that example cleared | cleared, and a finding |
| `Endpoint` | IP or host name, colon, port; [XP]: `[IP]:port` for IPv6, with a zone | brackets required by [WIN] | the same; IPv6 without brackets has its own finding; `::ffff:a.b.c.d` is taken as the IPv4 address |
| `ListenPort` 0 | random ([WG8], `wg set`) | accepted | random |
| `PersistentKeepalive` | 1 to 65535, 0, `off` | [ANDROID], [APPLE] refuse `off` | as the manual |
| `FwMark` | 32 bits, `0x`, 0, `off` | refused or ignored | as the manual |
| Numbers with sign or leading zeros | **open** | [WIN] accepts them, except below zero | finding (malformed) |
| `Table` | `off`, `auto`, otherwise "the routing table" | [WIN]: also `main` or a number | a number is accepted, a name gives a Low finding |
| `MTU` | no range | [WIN]: 576 to 65535 | range of [WIN] |
| `DNS` | addresses are servers, everything else is a search domain | the same | the same; something that looks like a mistyped address is a finding |
| `SaveConfig` | saves if `true` | not supported | `true` Info, `false` nothing, anything else a finding |
| Byte order mark | **open** | [WIN] tries other encodings | UTF-8: finding, read on. UTF-16: finding, nothing evaluated |
| Key text | base64 | [WIN]: 32 bytes | 43 digits and `=`, unused bits zero |

## Keys

`PrivateKey` and `PresharedKey` become a `KeyStatus`: `Missing`, `AllZero`,
`Malformed`, `PublishedExample`, `Set`. They are classified digit by digit from
the caller's text; no decoded copy is made. A value without `=` or with stray
bits in the last digit is malformed, unless a tolerant reader would get an all
zero or published key from it; then it is reported as that.

- All zero private key: [XP] "indicates that the private key should be removed".
- All zero preshared key: the same for the preshared key, so it equals none.
- Published examples: one list for all three kinds of key, in `src/key.rs`, with
  the source of each. From [WG8], [WGQ8], [HOME], [XP], the ESP-IDF component
  `trombik/esp_wireguard` (Kconfig defaults), `smartalock/wireguard-lwip`
  (README), and the documentation of `wireguard-conf` and
  `defguard_wireguard_rs`. For two of the public keys the private key is
  published too ([WP] section 2, [HOME]).

Public keys are kept while the audit runs, to compare peers, and are not
returned.

## Which peer gets the traffic

- **Identical prefixes: the later peer wins.** [XP]: "If an identical value already
  exists as part of a prior peer, the allowed IP entry will be removed from that
  peer and added to this peer." Prefixes are compared after clearing host bits,
  so `10.0.0.2/24` and `10.0.0.3/24` are identical.
- **Different lengths: the more specific prefix wins**, in any order ([GO]
  `lookup`; [WP] only says that an address resolves to one peer). The table
  decides for both directions: a packet from a peer is dropped if its source
  address belongs to another peer.
- A prefix that more specific prefixes of other peers cover completely is never
  used, for example `0.0.0.0/0` next to `0.0.0.0/1` and `128.0.0.0/1`.
- Two sections with the same public key are treated as one peer here. [XP]: "The
  same public key value may not repeat during a single message." [APPLE] refuses
  it. What `wg` does is not documented.

"Default route" is judged by coverage, not by spelling: more than half of the IPv4
space, or more than half of 2000::/3 (global unicast) for IPv6. This recognises
the two /1 prefixes and lists that leave out private networks. The threshold is
this crate's own.

`wg-quick` derives routes from `AllowedIPs` and treats only a literal `0.0.0.0/0`
or `::/0` specially ([WGQ8]). With `Table` other than `auto`, with `wg` alone, and
for typed records, the routes are unknown. The routing findings are then Info.

## Public API (sketch)

```rust,ignore
pub fn audit_text<const PEERS: usize, const PREFIXES: usize, const FINDINGS: usize>(
    text: &[u8], consumer: Consumer) -> Findings<FINDINGS>;
pub fn audit_settings<const PEERS: usize, const PREFIXES: usize, const FINDINGS: usize>(
    interface: &InterfaceSettings, peers: &[PeerSettings<'_>]) -> Findings<FINDINGS>;

enum Consumer { WgQuick, Wg }
KeyStatus::{from_base64, from_bytes}; PublicKey::{from_base64, from_bytes};
Prefix::{new, from_netmask};
struct Finding { severity, kind, location, related, count }
```

There is no public parsed configuration.

## Finding codes

High: a key is public, missing or unusable, or the input was not evaluated
completely. Medium: official readers refuse the value, or traffic does not go
where the text suggests. Low: unusual, check it. Info: worth knowing. The
severities are this crate's own.

| Code | Severity | Condition |
|---|---|---|
| `WGA-PRIVATE-KEY-MISSING` | High; Low with a `PreUp` or `PostUp` hook in a text for `wg-quick` | no `PrivateKey`. [WGQ8] shows a hook that sets it |
| `WGA-INTERFACE-MISSING` | Low | text for `wg` with peers but no `[Interface]`, and no skipped line that may belong to it. Usual for `wg addconf`, which appends ([WG8]). Replaces `WGA-PRIVATE-KEY-MISSING` and `WGA-PORT-RANDOM` |
| `WGA-PRIVATE-KEY-ZERO`, `-EXAMPLE` | High | see Keys |
| `WGA-PUBLIC-KEY-MISSING`, `-ZERO`, `-EXAMPLE` | High | peer without a usable key of its own |
| `WGA-PSK-ZERO`, `WGA-PSK-EXAMPLE` | Medium | adds no protection |
| `WGA-VALUE-MALFORMED` | High for `PrivateKey` and `PublicKey`, otherwise Medium | value cannot be read |
| `WGA-VALUE-EMPTY` | High for the same two, Low for `AllowedIPs`, otherwise Medium | nothing after `=` |
| `WGA-VALUE-RANGE` | Medium | port, keepalive, mark, MTU or prefix length out of range; endpoint port 0 |
| `WGA-LIST-GAP` | Medium | empty entry in a list |
| `WGA-KEY-REPEATED` | Medium | key given twice that takes one value |
| `WGA-KEY-UNKNOWN`, `WGA-KEY-SECTION` | Medium | unknown key; key of the other section. Not evaluated |
| `WGA-KEY-QUICK-ONLY` | Medium | `wg-quick` key in a file for `wg` |
| `WGA-KEY-CASE` | Info, once | spelling differs from the manual in letter case |
| `WGA-LINE-MALFORMED` | Medium | neither section nor `key = value` |
| `WGA-LINE-OUTSIDE` | Medium, once | line before the first section |
| `WGA-SECTION-UNKNOWN` | Medium | not `[Interface]` or `[Peer]` |
| `WGA-SECTION-REPEATED` | Medium | another `[Interface]` |
| `WGA-MISLEADING-CHAR` | Medium | see Syntax |
| `WGA-BYTE-ORDER-MARK` | Medium | UTF-8 mark at the start |
| `WGA-UTF16` | High | UTF-16 mark; nothing evaluated |
| `WGA-TOO-MANY-PEERS`, `WGA-TOO-MANY-PREFIXES` | High | capacity exceeded; the rest is not compared |
| `WGA-ADDRESS-MISSING` | Low | `wg-quick` without `Address` |
| `WGA-DNS-NOT-ADDRESS` | Medium | looks like an address, is none, and becomes a search domain |
| `WGA-DNS-NO-SERVER` | Low | only search domains |
| `WGA-MTU-IPV6` | Medium | MTU below 1280 with an IPv6 address or prefix |
| `WGA-TABLE-UNCLEAR`, `WGA-SAVE-UNCLEAR` | Low | value the manual does not describe |
| `WGA-SAVE-CONFIG` | Info | `SaveConfig = true` |
| `WGA-HOOK` | Info, once per hook key | runs commands; first line and count. Only for `wg-quick` |
| `WGA-HOOK-HASH` | Low | `#` in a hook line |
| `WGA-NO-PEERS` | Low | no `[Peer]` |
| `WGA-PORT-RANDOM` | Medium | no fixed `ListenPort`, and a peer without endpoint must connect here |
| `WGA-PEER-REPEATED` | Medium | public key used before |
| `WGA-PEER-NO-PREFIX` | Low | endpoint, but no `AllowedIPs` |
| `WGA-PEER-UNREACHABLE` | Medium | neither endpoint nor `AllowedIPs` |
| `WGA-PREFIX-NO-LENGTH`, `WGA-PREFIX-HOST-BITS` | Low | see Syntax |
| `WGA-PREFIX-REPEATED` | Info | same prefix twice on one peer |
| `WGA-PREFIX-TAKEN`, `WGA-DEFAULT-TAKEN` | Medium | a later peer has the same prefix; the second code for length 0 |
| `WGA-PREFIX-SHADOWED` | Medium | covered completely by other peers |
| `WGA-PREFIX-SPLIT` | Info | other peers have more specific parts of it; once per prefix |
| `WGA-DEFAULT-NO-ENDPOINT` | Medium / Info | default route to a peer without endpoint |
| `WGA-BYPASS` | Medium / Info | default route for one IP version only |
| `WGA-ENDPOINT-IN-TUNNEL` | Medium / Info | endpoint address inside a prefix longer than 0 |
| `WGA-ENDPOINT-IPV6-BARE`, `-NO-PORT`, `-UNUSABLE` | Medium | no brackets; no port; unspecified, multicast or broadcast address |
| `WGA-ENDPOINT-NAME` | Info, once | host name; resolved when loaded ([WG8], `WG_ENDPOINT_RESOLUTION_RETRIES`), its address is not checked |
| `WGA-KEEPALIVE-OFF` | Info, once | peers with endpoint and without keepalive. [QS]: most users do not need it |

## Typical configurations

| Set-up | Findings |
|---|---|
| Road warrior, `0.0.0.0/0, ::/0`, DNS, endpoint as address, keepalive 25 | 0 |
| The same with a host name and without keepalive | 2 Info |
| Site to site, both ends with `ListenPort` and an endpoint address, no keepalive | 1 Info |
| Server with `ListenPort`, `PostUp`, `PostDown`, 20 peers with one /32 and one /128 each | 2 Info |
| ESP32 node, typed records, one peer, keepalive 25, endpoint address | 0 |

`tests/typical.rs` states the same numbers.

## Invariants

- No panic on any input. Work is linear in the text, plus at most quadratic in
  the number of peers and prefixes that fit the capacity.
- No output depends on a secret beyond its `KeyStatus`, for a text whose lines are
  intact. No output ever contains text from the input.
- `len + dropped` is the number of findings.

## Resource limits

Estimates, not measurements: 32 bytes per prefix, about 96 per peer, about 36 per
finding. `audit_text::<8, 32, 32>` therefore uses a little over 3 KB of stack. No heap, no
recursion.

## Error model

The audit has no error: whatever cannot be read is a finding. `PrefixError` for
the two constructors of `Prefix`.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Written from the manual pages and the behaviour described above. Example keys are
facts and are cited. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: no type holds a secret. Remaining: the caller's text; a `-ZERO` or
  `-EXAMPLE` finding says that a key is one of a few public values; if a line break
  is inserted into a key, the kind of finding for the second half depends on that
  text (malformed line or unknown key), but not more.
- A wrong "fine": everything not understood has a finding. Known gaps are listed in
  the README.

## Acceptance cases

Every finding present and absent, every row of the syntax table, both consumers,
precedence of prefixes compared with a brute-force table, capacity limits, output
searched for the secrets, no panic on arbitrary bytes, the typical configurations.

## Validation status

NOT_RUN.
