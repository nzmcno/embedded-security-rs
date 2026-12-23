# embedded-sec-openwrt-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks configuration files of your own OpenWrt router. You supply the text of one file from `/etc/config/` and say which file it is: `wireless`, `firewall`, `dropbear`, `uhttpd`, `dhcp` or `rpcd`. You get findings with a stable code, a severity and a line number. The crate reads nothing from a device and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Before you change a router

A wrong change can lock you out, above all if you reach the router only over the network that you are about to change.

1. **Test another way in first.** Best is a computer on a LAN port by cable. Log in there once with SSH and once with the web interface.
2. **Save a backup** of the configuration (`sysupgrade -b <file>`, copied off the router, or in the web interface). It contains your keys and passwords.
3. **Before you switch off password logins**, store your SSH public key on the router and log in with it in a second session. Keep the first session open until this works.
4. **Before you restrict SSH, the web interface or the firewall**, make sure that the zone or interface you are connected through stays allowed. If you manage the router from outside, set up and test a VPN before you close the port. The VPN port must stay open: a finding about it is no reason to close it.
5. **Change one file at a time**, reload that service only, and test before the next change. Wi-Fi settings are best changed over cable: all devices need the new key or encryption, and old ones may not know WPA3.
6. **The way back is failsafe mode.** On most devices, press a button shortly after power-on, connect a computer by cable to a LAN port, give it an address such as 192.168.1.2, and log in with `ssh root@192.168.1.1`. `mount_root` makes the files writable. Not every device has a usable button, so look this up for yours *before* you need it. `firstboot` erases all settings.

Do not make such changes to a router that you cannot get to.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_openwrt_config_audit::{audit, ConfigFile, FindingKind, Policy};

let text = b"
config wifi-iface
    option device 'radio0'
    option ssid 'example'
";
// Networks that you do not trust, and the ports you manage the router by.
let policy = Policy::new()
    .with_outside_networks(&["wan", "wan6", "modem"])
    .with_management_ports(&[22, 443]);

// Room for 64 sections and 32 findings.
let findings = audit::<64, 32>(ConfigFile::Wireless, Some(text), &policy);

// Without `encryption` the network is open.
assert_eq!(findings.contains(FindingKind::WifiOpen), Some(true));
```

`examples/audit_firewall.rs` prints the findings for a firewall file. Worked out by hand:

```text
[info] OWA-FW-OUTPUT-ACCEPT: line 12, output: the router may connect to any address outside, as shipped (see line 2)
[high] OWA-FW-RULE-ALL: line 25: rule opens all ports of the router to the outside
[medium] OWA-FW-RULE-NO-EFFECT: line 28: an earlier rule decides about the same traffic (see line 20)
```

## API

- `audit::<SECTIONS, FINDINGS>(file, text, policy)`. Pass `None` as text if the file does not exist: this is a High finding, as an empty file is.
- `Policy`: names of the outside networks (default `wan` and `wan6`; `wan` always counts) and TCP management ports (default 22, 23, 80, 443). **Set the names if yours differ.** Without a matching zone you get `OWA-FW-OUTSIDE-MISSING`, but one unlisted network, such as a VPN provider's tunnel in a zone of its own, is taken for an inside one.
- `Finding::inactive`: the section is switched off (`disabled 1`, `enabled 0`, `enable 0`). It is judged as if it were on.
- `Findings::highest_severity` covers what is in effect, `highest_inactive_severity` what is switched off. Both include dropped findings.
- `Findings::contains` answers `None` if findings were dropped and it cannot know.
- `FindingKind::depends_on_firewall`: from outside, the problem exists only if the firewall lets the traffic in. Audit `firewall` as well; the crate does not compare files.

## What stays out of the results

Keys, passwords, SSIDs, addresses, names of hosts, zones and interfaces, and every other text of the file. A finding has only fixed texts, numbers and option names from the crate's own tables. The internal types for values have no `Debug`.

Your responsibility: the input still contains the secrets. `OWA-WIFI-KEY-EXAMPLE` says that a key is a common word or the network name, `OWA-LOGIN-EMPTY` that a login has no password. Keep such findings private until the value is changed.

## Findings

The severities are this crate's own. High: open to everybody in reach, or not judged completely. Medium: weak, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

### All files

| Code | Severity | When |
|---|---|---|
| `OWA-FILE-MISSING`, `OWA-FILE-EMPTY`, `OWA-UTF16` | High | nothing could be judged |
| `OWA-SECTION-MISSING` | Medium | no `wifi-iface`, `zone`, `dropbear`, `uhttpd`, `dnsmasq` or `login` section. Perhaps the wrong file |
| `OWA-TOO-MANY-SECTIONS` | High | more sections than `SECTIONS` |
| `OWA-SYNTAX` | High | a line that is no statement, or an option before the first section |
| `OWA-QUOTE-OPEN` | High | quote without an end |
| `OWA-QUOTE-LINES` | Medium | quoted value over several lines, usually a forgotten quote |
| `OWA-SEMICOLON` | Medium | `;` outside quotes |
| `OWA-BYTE-ORDER-MARK`, `OWA-MISLEADING-CHAR` | Medium | UTF-8 byte order mark; control or text direction characters |
| `OWA-CARRIAGE-RETURN` | Low | Windows line ends |
| `OWA-NAME-INVALID` | Medium | name with characters other than letters, digits and `_` |
| `OWA-PACKAGE-OTHER` | High | `package` with another name; its sections are not judged |
| `OWA-SECTION-UNKNOWN` | Low | unknown kind of section |
| `OWA-SECTION-REPEATED` | Medium | section name used before. With the same kind, both are read as one section |
| `OWA-OPTION-REPEATED` | Medium | the last value is judged |
| `OWA-OPTION-LIST-MIXED`, `OWA-LIST-UNEXPECTED` | Medium | `option` and `list` for one name; `list` for a single value |
| `OWA-OPTION-IGNORED` | Medium | other letter case; in `firewall` also unknown and no longer supported options |
| `OWA-VALUE-EMPTY` | Medium | empty value. Judged as missing; as `accept` for firewall policies and rule targets |
| `OWA-VALUE-UNCLEAR` | Info to Medium | value that this crate cannot judge |
| `OWA-BOOL-UNCLEAR` | Medium | not a known yes or no |

### `wireless`

| Code | Severity | When |
|---|---|---|
| `OWA-WIFI-OPEN`, `OWA-WIFI-WEP` | High; Medium if the router is the client | no encryption, or none given; WEP |
| `OWA-WIFI-ENCRYPTION-UNCLEAR` | High; Medium if only an addition is unknown | unknown text |
| `OWA-WIFI-WPA1`, `OWA-WIFI-TKIP` | Medium | WPA1 allowed, also in mixed modes; TKIP named |
| `OWA-WIFI-OWE`, `OWA-WIFI-WPA2-ALLOWED` | Info | encrypted without a password; WPA3 with WPA2 |
| `OWA-WIFI-PMF-OFF` | Low | WPA2 with `ieee80211w` 0 or missing |
| `OWA-WIFI-PMF-CONFLICT` | Medium for 0, Low for 1 | less than WPA3 or OWE requires |
| `OWA-WIFI-KEY-EXAMPLE` | High | common word, one repeated character, or the SSID |
| `OWA-WIFI-KEY-SHORT` | Medium; Low for WPA3 only | below 12 characters, or below 16 with digits only |
| `OWA-WIFI-KEY-INVALID` | Medium | WPA2 key without 8 to 63 characters or 64 hexadecimal digits |
| `OWA-WIFI-KEY-MISSING` | Low | no `key`; it may be in another section or file |
| `OWA-WPS-BUTTON`, `OWA-WPS-PIN` | Low, Medium | `wps_pushbutton`; `wps_label` or `wps_pin` |
| `OWA-WIFI-ISOLATE-OFF` | Low | open or OWE network, or "guest" in a name, without `isolate` |

### `firewall`

"Outside" is a zone called `wan` or like an outside network, or one that contains an outside network. A zone with exclusions only, such as `!guest`, contains all other networks and is outside too, unless it excludes an outside network or an outside zone comes before it.

`OWA-VALUE-UNCLEAR` (Medium) for `proto` means a protocol that this crate does not know, such as `tcp,udp`, or a `!` in a redirect, which firewall4 ignores.

| Code | Severity | When |
|---|---|---|
| `OWA-FW-SECTION-SKIPPED` | Medium | firewall4 ignores the whole section because of the named option: unknown value, wrong limit or number, unknown zone, unexpected list, missing name |
| `OWA-FW-DEFAULTS-INVALID` | High | unknown value in the first `defaults` section. firewall4 does not skip this one: it ends with an error and loads no rules. After a restart the router has no firewall. Found by reading the source, not tried |
| `OWA-FW-DEFAULTS-MISSING`, `OWA-FW-DEFAULTS-IGNORED` | Low, Medium | no `defaults` section; a second one |
| `OWA-FW-DEFAULT-INPUT`, `OWA-FW-DEFAULT-FORWARD` | Medium, High | `ACCEPT` in `defaults` |
| `OWA-FW-ZONE-REPEATED` | Medium | zone name used before; the first zone counts |
| `OWA-FW-ZONE-UNCLEAR` | Info | not known whether the zone is outside: it is given by device or subnet, has exclusions, or uses `masq` |
| `OWA-FW-TOO-MANY-ZONES` | High | more than 16 zones |
| `OWA-FW-OUTSIDE-MISSING` | High | no outside zone found |
| `OWA-FW-NETWORK-NO-ZONE` | Info; High if the defaults accept | an outside network of the policy is in no zone |
| `OWA-FW-INPUT-ACCEPT` | High | outside zone accepts input, itself or through the defaults |
| `OWA-FW-FORWARD-ACCEPT` | Low | outside zone accepts forwarding. This is about networks inside the zone, not about the way to `lan` |
| `OWA-FW-OUTPUT-ACCEPT` | Info | outside zone accepts output, as shipped |
| `OWA-FW-ONE-FAMILY` | Info; High if the defaults accept | outside zone for IPv4 or IPv6 only |
| `OWA-FW-FORWARDING` | High; Low to another outside zone | `forwarding` from outside |
| `OWA-FW-RULE-ALL` | High; Medium for UDP only | accepting rule without a port, with 65,000 ports or more, or with `proto 'all'`, where ports do not count |
| `OWA-FW-RULE-MANAGEMENT` | High | accepting rule includes a management port |
| `OWA-FW-RULE-PORT` | Info; Medium above 1000 ports | another port |
| `OWA-FW-RULE-INSIDE` | High; Medium with `dest_ip` | accepting rule to another zone without a port, or with 65,000 ports or more |
| `OWA-FW-RULE-FORWARD` | Info; Medium above 1000 ports or for a management port | the same with a port |
| `OWA-FW-RULE-NO-TARGET` | Low | rule without `target` |
| `OWA-FW-RULE-NO-SOURCE` | Low | `DROP` or `REJECT` without `src` and `dest`: this stops what the router sends, not what arrives |
| `OWA-FW-RULE-NO-EFFECT` | Medium if it should block and the earlier rule accepts, else Info | an earlier rule covers it |
| `OWA-FW-RULE-ONE-FAMILY` | Medium | blocks one IP version while the policy accepts the other |
| `OWA-FW-REDIRECT-MANAGEMENT` | High to the router, Medium to a host | redirect to a management port |
| `OWA-FW-REDIRECT-ALL` | High to the router, Medium to a host | redirect without a port |
| `OWA-FW-REDIRECT-PORT` | Info; Medium above 1000 ports or without `src_dport` | another redirect. Without `src_dport` every outside port leads to `dest_port` |
| `OWA-FW-INCLUDE` | Low | `include` section |

An opening for narrow `src_ip` ranges (at least /8 for IPv4, /16 for IPv6) or for `src_mac` is Low. Hardware addresses are easy to forge.

### Services

| Code | Severity | When |
|---|---|---|
| `OWA-SSH-ROOT-PASSWORD` | High on an outside network, Medium on all interfaces, else Low | root may use a password; also the default |
| `OWA-SSH-PASSWORD` | Medium, Low, Info | only other users may |
| `OWA-SSH-ALL-INTERFACES`, `OWA-SSH-OUTSIDE` | Low, Medium | no `Interface`; `Interface` names an outside network |
| `OWA-SSH-GATEWAY-PORTS` | Low | `GatewayPorts` on |
| `OWA-PORT-NOT-LISTED` | Info | port is not in the policy, so the firewall audit does not treat it as a management port. Add it there |
| `OWA-HTTP-ONLY` | Medium | no HTTPS listener |
| `OWA-HTTP-NO-REDIRECT`, `OWA-HTTP-NO-CERT` | Low | `redirect_https` off; HTTPS without `cert` or `key` |
| `OWA-HTTP-ALL-ADDRESSES`, `OWA-HTTP-NO-LISTENER` | Low | listener without an address, `0.0.0.0` or `[::]`; no listener |
| `OWA-HTTP-RFC1918-OFF` | Low | `rfc1918_filter` off or missing |
| `OWA-HTTP-CGI`, `OWA-HTTP-UBUS` | Info | a prefix is set. The web interface LuCI needs them |
| `OWA-HTTP-UBUS-CORS`, `OWA-HTTP-UBUS-NO-AUTH` | Medium, High | `ubus_cors`, `no_ubusauth` on |
| `OWA-DNS-REBIND-OFF`, `OWA-DNS-NOT-LOCAL` | Medium, Low | `rebind_protection`, `localservice` off |
| `OWA-DHCP-OUTSIDE` | Medium | `dhcp` section for an outside network without `ignore` |
| `OWA-LOGIN-EMPTY` | High | empty `password`: rpcd accepts any |
| `OWA-LOGIN-PLAIN`, `OWA-LOGIN-WEAK-HASH` | Medium | no known hash prefix such as `$6$` or `$p$`; MD5 hash |
| `OWA-LOGIN-FULL-ACCESS` | Low | user other than root with `list write '*'` |

A firewall file with the settings that firewall4 ships gives one Info finding, `OWA-FW-OUTPUT-ACCEPT`.

## Which OpenWrt is meant

`firewall` is read as firewall4 does, the default since OpenWrt 22.03, at the state of December 2026. Older releases use firewall3 and iptables: options reported here as ignored may work there, and other rules apply to invalid values.

Defaults for missing options:

| File | Option | Assumed | Known from |
|---|---|---|---|
| `wireless` | `encryption` | none | documentation |
| `wireless` | `ieee80211w` | off for WPA2, optional for WPA2 with WPA3, required for WPA3 and OWE | LuCI. For Wi-Fi 7 radios it now shows optional for WPA2 |
| `firewall` | policies in `defaults` | `drop` | firewall4. The documentation says `REJECT` |
| `firewall` | policies of a zone | those of `defaults` | firewall4 |
| `dropbear` | `enable`, `PasswordAuth`, `RootPasswordAuth`, `RootLogin` | on | documentation, LuCI |
| `dropbear` | `Port` | 22 | documentation |
| `uhttpd` | `redirect_https`, `rfc1918_filter` | off | the server's own defaults; the start script was not read |
| `dhcp` | `rebind_protection`, `localservice` | on | documentation |

Installed packages come with their own files. Whether an option is set there differs between releases, so audit the file from your router and not an example.

## Limitations

- **Parts of the UCI syntax are assumptions.** libuci (LGPL) was not read. The documentation does not say what `;`, a backslash, a quoted line end, a repeated option or a repeated section name mean. All but the backslash give a finding. The router's own `uci show <file>` tells you how it reads a file.
- The pages of openwrt.org refuse automated access. Statements marked "documentation" come from search results that summarise them. Compare them before you rely on a detail.
- The start scripts of dropbear and uhttpd and the Wi-Fi scripts (GPL) were not read. In `wireless`, only `1`, `true`, `0` and `false` count as certain.
- **Firewall parts that are invisible here:** files in `/etc/nftables.d/`, included files, rules that programs add at run time (UPnP, VPN and container software), `nat` and `ipset` sections.
- Invalid times, marks, addresses, device names, helpers, ICMP types and sets also make firewall4 skip a section, and so do addresses that do not fit `family`. They are not checked, so a rule judged here may not exist on the router. Check with `fw4 print` there: it names the skipped sections.
- What nftables does with an unknown protocol name was not checked. It may refuse the whole ruleset.
- `device`, `limit`, `ipset`, `mark`, times and `src_port` do not lower a severity.
- Rules without `src` (what the router sends) and rules for protocols other than TCP and UDP are not judged.
- The order of rules is compared with the first 16 simple rules only: zone, protocol, ports and IP version. Rules with repeated or empty options are left out, and nothing is compared if a line of the file cannot be read. A rule covered by several others together is not found. A zone that is switched off is not judged.
- A redirect to an address of the router itself is taken for one to a host.
- Findings about syntax and option names are never marked inactive.
- Wi-Fi: RADIUS settings, WEP keys, SAE password files, fast roaming and the radio's own options are not judged. A `psk` network without a named cipher is not reported for TKIP. `wps_pin` alone may not switch WPS on.
- A key without a finding is not a strong key. The list has 27 common words.
- `dhcp`: only the listed options. `dhcpv4 'disabled'` is not taken for `ignore`, and `odhcpd` is not judged.
- `rpcd`: a `$p$` password refers to `/etc/shadow`. Check that file with `embedded-sec-account-file-audit`. An empty root password there also opens SSH and the web interface.
- `upnpd`, `snmpd` and `network` are not covered.

## Resource estimates

Counted by hand for a 32-bit target, rounded, not measured.

| Item | Size |
|---|---|
| Section | about 44 bytes; 64 sections 2.8 KB |
| Finding | about 32 bytes; 32 findings 1 KB |
| Firewall tables, 16 zones and 16 rules | about 2 KB |

All of it is on the stack, about 6 KB in total for `audit::<64, 32>` with `firewall`, plus call frames. No heap, no recursion. The time grows with the length of the text, multiplied by the number of options, zones, radios, outside networks and management ports. Very long files should be refused by the caller.

## Reused and new

Reused: nothing at run time. `ucifer` is GPL-3.0-or-later, `uci_rs` needs `std`, copies every value and stops at the first error, `ubus-zero` talks to a running router. New: the bounded reader and all judgements. Details and sources are in `../../specifications/openwrt-config-audit.md`.

## License

MIT OR Apache-2.0, at your option.
