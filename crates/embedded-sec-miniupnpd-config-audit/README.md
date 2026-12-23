# embedded-sec-miniupnpd-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks `miniupnpd.conf` of your own router. miniupnpd is the service that opens ports of a router for programs in the home network, over UPnP, NAT-PMP or PCP, without asking anybody. You supply the text and what you know about the router. You get findings with a stable code, a severity, the name of the setting and a line number. Each message says what to do. The crate opens no file and sends nothing.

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
use embedded_sec_miniupnpd_config_audit::{audit, FindingKind, Network, Setup, Version};

let config: &[u8] = b"ext_ifname=wan0
listening_ip=br-lan
allow 1024-65535 192.168.1.0/24 1024-65535
deny 0-65535 192.168.1.60/32 0-65535
deny 0-65535 0.0.0.0/0 0-65535
";
let home: Vec<Network> = Network::new([192, 168, 1, 0], 24).into_iter().collect();
let setup = Setup::unknown()
    .with_version(Version::new(2, 3, 14))
    .with_home_networks(&home);

// Room for 48 findings.
let findings = audit::<48>(config, &setup);
// The first `deny` comes too late.
assert_eq!(findings.contains(FindingKind::DenyPartly), Some(true));
```

`examples/audit.rs` audits `examples/miniupnpd.conf`. Two of the 15 lines, worked out by hand:

```text
[medium] UPD-RULE-MASK-MISSING: line 18: without a mask, the rule is for this one address and not for a network; add the mask, such as /24, or /0 for all
[low] UPD-DENY-PARTLY: line 14: a rule before this one already allows a part of what it denies; move it to the front (see line 12)
```

## API

| Item | Meaning |
|---|---|
| `audit::<N>(text, &setup)` | judges the whole file and keeps up to `N` findings |
| `Setup::unknown()` | nothing is known; everything is judged like the worst case |
| `with_version` | version of miniupnpd. It decides whether `secure_mode` is on by default |
| `with_firewall` | `Netfilter` (iptables, nftables), `Pf` or `Other`. Finds settings for another one |
| `with_home_networks` | IPv4 networks whose devices may ask for ports |
| `Findings` | `iter`, `contains`, `len`, `dropped`, `highest_severity` |

`contains` returns `None` if the kind is not stored but findings were dropped.

## How miniupnpd reads the file

These points decide most findings:

- **A request that fits no rule is accepted.** Without a last `deny` for everything, the rules before it limit nothing.
- **The first rule that fits decides.** Put the exceptions first.
- **An address without `/n` is one address.** `0.0.0.0` alone is not "all". `0/0` is.
- **`secure_mode`** lets a program open ports only for its own device, over UPnP. It is on by default since 2.3.4 and off before. Write `secure_mode=yes`, which is right in every version.
- **A comment needs its own line.** In `secure_mode=yes # on`, the comment belongs to the value, and the setting does nothing before 2.3.4.
- **A wrong line stops the service since 2.2.3.** Before, the line was left out, and the service ran without it.
- **The rules do not hold for IPv6.** There, a program can open ports for its own device only.

## Before you change a router

The most secure setup is none: if no program needs open ports, do not run the service. Before you switch it off or make the rules narrower:

- **Games, telephony, video calls, file sharing, remote access to a storage device and some backup programs** use these ports. They may stop, or work worse, without a clear message. Look at the list of open ports of the router first, and note which device uses which.
- **Do not lock yourself out.** If you reach the router or your home from outside through such a port, set up another way first, best a VPN.
- **Closing ports for remote control** (3389, 5900, 8080, 8443) also stops programs that use these numbers for something else.
- **`ipv6_disable=yes` switches off everything over IPv6,** also for programs that work only this way.
- **`clean_ruleset_interval`** closes ports without traffic. A program that waits quietly may lose its port. The service does this only if there are more open ports than `clean_ruleset_threshold`, 20 by default.
- **Test the text.** A wrong line can stop the service. Keep the old file.
- **Some systems create this file** at each start, for example from their own settings page. Then change it there.

A setup that gives only two notes (Info). Put in your own names, networks and number:

```text
ext_ifname=wan0
listening_ip=br-lan
enable_upnp=yes
enable_natpmp=yes
secure_mode=yes
clean_ruleset_interval=600
uuid=0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b

# Nothing for the camera
deny 0-65535 192.168.1.60/32 0-65535
# Remote control and administration
deny 0-65535 0.0.0.0/0 3389
deny 0-65535 0.0.0.0/0 5900
deny 0-65535 0.0.0.0/0 8080
deny 0-65535 0.0.0.0/0 8443
allow 1024-65535 192.168.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
```

Refuse UDP 1900, UDP 5351 and the web port of the service from outside in the firewall in any case. The crate cannot see whether you do.

## What stays out of the results

Findings hold codes, names of settings from the table of this crate, line numbers and counts. Names of interfaces, addresses, paths, unknown names and values of the text appear nowhere, also not in `Debug`. `Setup` shows in `Debug` only how many networks you stated.

## Findings

**High**: programs can open ports to devices that are not their own, or the text was not judged. **Medium**: a protection is missing, or the text does not mean what it seems to say. **Low**: weaker than it could be, or unclear. **Info**: worth knowing.

"Only for themselves" means that programs can surely open ports only for their own device: `secure_mode` is surely on or UPnP is off, and `pcp_allow_thirdparty` is not `yes` or NAT-PMP with PCP is off.

### Text and names

| Code | Severity | Meaning |
|---|---|---|
| `UPD-UTF16` | High | text is UTF-16, nothing was judged |
| `UPD-CHARACTER` | Medium | control, invisible or text direction characters, a zero byte, a byte order mark |
| `UPD-LINE-LONG` | Medium | more than 1023 bytes; the rest is a line of its own |
| `UPD-LINE-INVALID` | Medium | neither setting nor rule |
| `UPD-OPTION-UNKNOWN` | Medium | unknown name; letter case counts |
| `UPD-OPTION-NEW` | Medium | the stated version does not know the setting |
| `UPD-OPTION-FIREWALL` | Medium | setting for another firewall than the stated one |
| `UPD-OPTION-BUILD` | Info | the setting exists only in some builds |
| `UPD-VALUE-INVALID` | Low; Medium if the service does not start | unknown value |
| `UPD-VALUE-REPEATED` | Low | two different values |
| `UPD-VERSION-UNKNOWN` | Info | no version stated |

### Service

| Code | Severity | Meaning |
|---|---|---|
| `UPD-VERSION-UPNP` | Medium; High before 2.0 | UPnP is on, and the version is older than 2.3.11 (before 2.3.10 CVE-2026-5720 and older ones; the change log of 2.3.11 names a corrected heap overflow in the part for IPv6) |
| `UPD-VERSION-PCP` | Medium | NAT-PMP with PCP is on, and the version is older than 2.2.0 (CVE-2019-12111) |
| `UPD-NOTHING-ENABLED` | Info | all protocols are off |
| `UPD-PROTOCOLS-BOTH` | Info | UPnP and NAT-PMP with PCP are on |
| `UPD-SECURE-MODE-OFF` | High | UPnP is on, and `secure_mode` is off, or may be |
| `UPD-THIRD-PARTY` | High; Low if NAT-PMP with PCP is off | `pcp_allow_thirdparty=yes` |
| `UPD-IPV6-NO-RULES` | Info | IPv6 is not surely off |

### Interfaces and addresses

| Code | Severity | Meaning |
|---|---|---|
| `UPD-INTERFACE-MISSING` | Info | `ext_ifname` or `listening_ip` is missing, perhaps on the command line |
| `UPD-SAME-INTERFACE` | High | one interface is inside and outside |
| `UPD-LISTEN-PUBLIC` | High; Medium from 2.2.2 on, which refuses it | public address in `listening_ip` |
| `UPD-LISTEN-WIDE` | Medium; High with an empty mask | mask includes public addresses. `/0` and a `/` without a number are an empty mask |
| `UPD-LISTEN-ADDRESS` | Low | address instead of the name of an interface. Builds with IPv6 refuse it, since 2.3.11 only without `ipv6_disable=yes` |
| `UPD-LISTEN-SEVERAL` | Low | several `listening_ip` |
| `UPD-LISTEN-INVALID` | Medium | cannot be read |
| `UPD-EXT-IP-INVALID`, `UPD-EXT-IP-PRIVATE` | Medium | `ext_ip` is no public IPv4 address |
| `UPD-EXT-IP-STUN`, `UPD-STUN-HOST-MISSING` | Medium | the service does not start |
| `UPD-STUN` | Info | an external server is asked |
| `UPD-PRIVATE-OUTER` | Info | `ext_allow_private_ipv4=yes` |

### Leases, paths, identity

| Code | Severity | Meaning |
|---|---|---|
| `UPD-LIFETIME-ORDER` | Medium | `min_lifetime` is not below `max_lifetime` |
| `UPD-CLEAN-OFF` | Low | unused ports are never closed |
| `UPD-PATH-TEMPORARY` | Medium directly in `/tmp`, `/var/tmp` or `/dev/shm`, Low below | `lease_file`, `lease_file6`, `minissdpdsocket` |
| `UPD-PATH-RELATIVE` | Low | path without `/` at the start |
| `UPD-UUID-EXAMPLE`, `UPD-UUID-FORM` | Low | `uuid` is missing, all zeros or malformed |
| `UPD-DEVICE-DATA` | Info | serial number, model, names or addresses for everybody at home |
| `UPD-URL-CREDENTIALS` | Medium | user name or password in an address |

### Rules

| Code | Severity | Meaning |
|---|---|---|
| `UPD-RULES-NONE` | High; Medium if only for themselves | no readable rule |
| `UPD-RULES-OPEN-END` | High; Medium if only for themselves | some request fits no rule |
| `UPD-ALLOW-EVERYTHING` | High; Medium if only for themselves | rules together allow everything for the home networks, or for all addresses if none is stated |
| `UPD-RULES-TOO-MANY` | High; Medium if only for themselves | more than 64 rules |
| `UPD-RULES-TOO-COMPLEX` | High; Medium if only for themselves | not all rules could be compared |
| `UPD-ALLOW-OUTER-LOW` | Medium; Low for one address | outer ports below 1024 |
| `UPD-ALLOW-INNER-LOW` | Medium; Low for one address | inner ports below 1024 |
| `UPD-ALLOW-INNER-ADMIN` | Info | inner port 3389, 5900, 8080 or 8443 |
| `UPD-ALLOW-WIDE` | Medium; Info if only for themselves | addresses outside the home networks, or outside private ones if none is stated |
| `UPD-ALLOW-OTHER` | Medium; Low if only for themselves | only addresses that are not at home |
| `UPD-DENY-NO-EFFECT` | Medium | a rule before already allows all of it |
| `UPD-DENY-PARTLY` | Low | a rule before, which is not just an exception, allows a part |
| `UPD-RULE-NO-EFFECT` | Low | rules before decide everything |
| `UPD-RULE-UNREADABLE` | Medium | the version does not accept the rule, so it does not count. If no version is stated, an `allow` that versions before 2.3.11 accept still counts |
| `UPD-RULE-MASK-MISSING` | Medium for `deny`, Low for `allow` | address ends with `.0` and has no mask |
| `UPD-RULE-MASK-ODD` | Medium | mask with holes, such as `0.0.0.255` |
| `UPD-RULE-HOST-BITS` | Low | address of a device with the mask of a network |
| `UPD-RULE-OCTAL` | Low | `010` is 8 |
| `UPD-RULE-TEXT` | Low | rule with a text filter. The asking program chooses the text. As an `allow` it counts as if everybody sends the text, as a `deny` it does not count. Versions before 2.3.10 ignore the text; if such a version is stated, the rule counts for everybody |

## Limitations

- **Command line options are not seen.** They count more than the file: `-S0` switches `secure_mode` off since 2.3.4, `-S` switches it on before, `-A` adds rules behind those of the file, `-N` switches NAT-PMP on, `-i` and `-a` name interfaces. Look at the start script, too.
- The crate does not know the state of the router: whether the service runs, which ports are open, what the firewall does, which networks interfaces have.
- What a build knows is not in the text. `UPD-OPTION-BUILD` names only the first line.
- The two findings about versions are no list of all weaknesses. Distributions correct weaknesses without a new number. CVE-2026-107159, which concerns only strict builds before 2.3.12, is not reported. The change log of 2.3.12 also names a correction for deleting ranges of ports in secure mode, which is not reported either.
- Versions 1.8 to 2.3.14 were compared. Older ones are judged like 1.8. Rules are read in three ways: as up to 2.3.9, as in 2.3.10, and as since 2.3.11. Without a stated version, the newest way counts, and the older ones only for an `allow` that it refuses.
- Names of interfaces are compared as they are. Two names for one interface, a bridge that contains the outer one, and another uplink are not found.
- `deny` rules for addresses that no device has are not reported.
- `UPD-DENY-PARTLY` also comes if an earlier `allow` is meant as an exception but reaches beyond the `deny`.
- With several home networks, `UPD-ALLOW-EVERYTHING` comes only if all of them are open.
- Port 0 is left out.
- IPv6 addresses, chains, tables, anchors, bit rates and `set_learn_dscp` are not judged.
- No findings does not mean that a router is safe.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<48>` | about 1.6 KB (32 bytes each) |
| Other stack | about 7 KB: 1.6 KB for 64 rules, 2.6 KB for blocks that wait, 0.3 KB for what each rule opens, 1.6 KB for the home networks as rules |
| Flash | about 25 KB, of which 7 KB are messages |
| Time | about 100 walks over the text, and at most 1 000 000 comparisons with a rule. Usual files need a few thousand comparisons |

The text has to be in memory as a whole.

## Reused and new

No existing crate was found that judges `miniupnpd.conf`. The crates found are clients, services and simulators; see the specification. Everything here is new. miniupnpd is under BSD-3-Clause: its source was read for facts, and no text or code was copied.

## Validation

NOT_RUN. See `docs/validation.md`.
