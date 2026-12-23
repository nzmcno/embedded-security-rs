# embedded-sec-wireguard-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks your own WireGuard configuration for mistakes before you use it. Give it the text that `wg setconf` or `wg-quick` reads, or typed records if your firmware keeps the settings in code. It reports missing and published keys, prefixes that two peers claim, IP versions that bypass the tunnel, unusable endpoints, hooks and lines that it does not understand. Every finding has a stable code, a severity and, for text, a line number. It performs no network I/O and does not write configurations.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## The secrets stay out

`PrivateKey` and `PresharedKey` are reduced to a `KeyStatus` while they are read: `Missing`, `AllZero`, `Malformed`, `PublishedExample` or `Set`. No type holds one, and no function returns, prints, hashes or compares one. Findings never contain text from the input. Public keys, addresses and endpoints are not returned either, and `Debug` leaves them out.

What remains your responsibility:

- **The input still contains the keys.** Do not log it next to the findings, and do not pass it on a command line. The crate does not erase it.
- `WGA-PRIVATE-KEY-EXAMPLE`, `WGA-PRIVATE-KEY-ZERO` and the same for `PSK` tell a reader that the key is one of a few public values. Keep such findings private until the key is replaced.

How to replace such a key:

- **Private key:** generate a new one with `wg genkey` on the device that uses it, and enter the new public key (`wg pubkey`) at every peer. Do not take another key from a document.
- **Public key of a peer (`WGA-PUBLIC-KEY-EXAMPLE`):** that peer needs a new key pair. Its private key may be public too, so anybody could connect as this peer. Another text in this line alone does not help.
- **Preshared key:** generate one with `wg genpsk` and enter it on both sides, or remove the line on both sides. Without it the tunnel only lacks the additional protection.

The tunnel is down until both sides have the new keys. If you reach the device only through this tunnel, arrange another way in first.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_wireguard_config_audit::{audit_text, Consumer, FindingKind};

let text = b"[Interface]
Address = 10.0.0.1/24
ListenPort = 51820
PrivateKey = PRIVATE+PRIVATE+PRIVATE+PRIVATE+PRIVATE+KEY=
[Peer]
PublicKey = PEER0001PEER0001PEER0001PEER0001PEER0001KEY=
AllowedIPs = 10.0.0.2/24
[Peer]
PublicKey = PEER0002PEER0002PEER0002PEER0002PEER0002KEY=
AllowedIPs = 10.0.0.3/24
";
// Up to 8 peers, 32 prefixes and 32 findings.
let findings = audit_text::<8, 32, 32>(text, Consumer::WgQuick);

// Both peers claim 10.0.0.0/24, so the second one gets all of it.
assert!(findings.contains(FindingKind::PrefixTaken));
```

`examples/audit_config.rs` prints all findings of a similar text. One of them, worked out by hand:

```text
[medium] WGA-PREFIX-TAKEN: line 8, peer 1, entry 1: a later peer takes the same prefix (see line 12, peer 2, entry 1)
```

Firmware without a text uses `audit_settings`:

```rust
use core::net::Ipv4Addr;
use embedded_sec_wireguard_config_audit::{
    audit_settings, InterfaceSettings, KeyStatus, PeerSettings, Prefix, PublicKey,
};

let private_key = KeyStatus::from_base64(b"PRIVATE+PRIVATE+PRIVATE+PRIVATE+PRIVATE+KEY=");
let gateway = PublicKey::from_base64(b"PEER0001PEER0001PEER0001PEER0001PEER0001KEY=");
let network = Ipv4Addr::new(192, 168, 4, 0);
let allowed_ips = [Prefix::from_netmask(network, Ipv4Addr::new(255, 255, 255, 0)).unwrap()];
let peers = [PeerSettings::new(gateway, &allowed_ips)
    .with_endpoint("198.51.100.2", 51820)
    .with_keepalive(25)];

let findings = audit_settings::<1, 1, 8>(&InterfaceSettings::new(private_key), &peers);
assert!(findings.is_empty());
```

## API

- `audit_text`: audits a text for `Consumer::WgQuick` or `Consumer::Wg`. The two accept different keys.
- `audit_settings`: audits `InterfaceSettings` and `PeerSettings`.
- The const parameters are the numbers of peers, of `AllowedIPs` entries and of findings. If they are too small, `WGA-TOO-MANY-PEERS`, `WGA-TOO-MANY-PREFIXES` (both High) or `Findings::dropped` say so. Lines beyond the capacity are still checked on their own.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

## Findings

The severities are this crate's own. High: a key is public, missing or unusable, or the input was not evaluated completely. Medium: an official WireGuard program refuses the value, or traffic does not go where the text suggests. Low: unusual, check it. Info: worth knowing.

| Code | Severity | When |
|---|---|---|
| `WGA-PRIVATE-KEY-MISSING` | High; Low if `wg-quick` runs a `PreUp` or `PostUp` hook, which may set it | no private key |
| `WGA-INTERFACE-MISSING` | Low | text for `wg` with peers but no `[Interface]`, as for `wg addconf`. Private key and port are not checked |
| `WGA-PRIVATE-KEY-ZERO`, `WGA-PRIVATE-KEY-EXAMPLE` | High | all zero; printed in public documentation |
| `WGA-PUBLIC-KEY-MISSING`, `-ZERO`, `-EXAMPLE` | High | the same for the key of a peer |
| `WGA-PSK-ZERO`, `WGA-PSK-EXAMPLE` | Medium | the same for a preshared key; it then adds no protection |
| `WGA-VALUE-MALFORMED` | High for `PrivateKey` and `PublicKey`, else Medium | the value cannot be read |
| `WGA-VALUE-EMPTY` | the same, but Low for `AllowedIPs` | nothing after `=` |
| `WGA-VALUE-RANGE` | Medium | port, keepalive, mark, MTU (576 to 65535) or prefix length out of range |
| `WGA-LIST-GAP` | Medium | empty entry in a list |
| `WGA-KEY-REPEATED` | Medium | a key that takes one value is given twice |
| `WGA-KEY-UNKNOWN`, `WGA-KEY-SECTION` | Medium | unknown key; key of the other section. Not evaluated |
| `WGA-KEY-QUICK-ONLY` | Medium | a `wg-quick` key in a text for `wg` |
| `WGA-KEY-CASE` | Info, once | letter case differs from the manual |
| `WGA-LINE-MALFORMED` | Medium | neither a section nor `key = value` |
| `WGA-LINE-OUTSIDE` | Medium, once | line before the first section. Not evaluated |
| `WGA-SECTION-UNKNOWN` | Medium | neither `[Interface]` nor `[Peer]`. Its lines are not evaluated |
| `WGA-SECTION-REPEATED` | Medium | another `[Interface]` |
| `WGA-MISLEADING-CHAR` | Medium | control character, line separator or text direction character, also in comments |
| `WGA-BYTE-ORDER-MARK` | Medium | UTF-8 byte order mark |
| `WGA-UTF16` | High | UTF-16 byte order mark; nothing was evaluated |
| `WGA-TOO-MANY-PEERS`, `WGA-TOO-MANY-PREFIXES` | High | capacity exceeded |
| `WGA-ADDRESS-MISSING` | Low | text for `wg-quick` without `Address` |
| `WGA-DNS-NOT-ADDRESS` | Medium | a `DNS` entry looks like an address, is none, and becomes a search domain |
| `WGA-DNS-NO-SERVER` | Low | `DNS` has only search domains |
| `WGA-MTU-IPV6` | Medium | MTU below 1280 with an IPv6 address or prefix |
| `WGA-TABLE-UNCLEAR`, `WGA-SAVE-UNCLEAR` | Low | a value that the manual does not describe |
| `WGA-SAVE-CONFIG` | Info | `SaveConfig = true` overwrites the file |
| `WGA-HOOK` | Info, once per key | `PreUp`, `PostUp`, `PreDown`, `PostDown` run commands; only for `wg-quick` |
| `WGA-HOOK-HASH` | Low | `#` in a hook line; the rest may be cut off |
| `WGA-NO-PEERS` | Low | no peer |
| `WGA-PORT-RANDOM` | Medium | no fixed `ListenPort`, but a peer without endpoint has to connect here |
| `WGA-PEER-REPEATED` | Medium | public key used by an earlier peer |
| `WGA-PEER-NO-PREFIX` | Low | endpoint but no `AllowedIPs` |
| `WGA-PEER-UNREACHABLE` | Medium | neither endpoint nor `AllowedIPs` |
| `WGA-PREFIX-NO-LENGTH`, `WGA-PREFIX-HOST-BITS` | Low | `10.0.0.2`; `10.0.0.2/24` |
| `WGA-PREFIX-REPEATED` | Info | same prefix twice on one peer |
| `WGA-PREFIX-TAKEN`, `WGA-DEFAULT-TAKEN` | Medium | a later peer has the same prefix and gets all of its traffic; the second code for `/0` |
| `WGA-PREFIX-SHADOWED` | Medium | more specific prefixes of other peers cover this one completely |
| `WGA-PREFIX-SPLIT` | Info, once per prefix | they cover a part of it |
| `WGA-DEFAULT-NO-ENDPOINT` | Medium; Info if the routes are unknown | default route to a peer without endpoint |
| `WGA-BYPASS` | the same | default route for one IP version only; the other one bypasses the tunnel |
| `WGA-ENDPOINT-IN-TUNNEL` | the same | endpoint address inside a prefix other than `/0` |
| `WGA-ENDPOINT-IPV6-BARE`, `WGA-ENDPOINT-NO-PORT`, `WGA-ENDPOINT-UNUSABLE` | Medium | no brackets; no port; unspecified, multicast or broadcast address |
| `WGA-ENDPOINT-NAME` | Info, once | host name; the address behind it was not checked |
| `WGA-KEEPALIVE-OFF` | Info, once | endpoint but no keepalive. Only needed behind NAT or a firewall |

"Default route" means more than half of the IPv4 addresses, or of 2000::/3 for IPv6. This also recognises `0.0.0.0/1, 128.0.0.0/1` and lists that leave out private networks. The routes are unknown for `Consumer::Wg`, for typed settings and with a `Table` other than `auto`.

Typical configurations without mistakes give few findings:

| Set-up | Findings |
|---|---|
| Road warrior, `0.0.0.0/0, ::/0`, DNS, endpoint address, keepalive 25 | 0 |
| The same with a host name and without keepalive | 2 Info |
| Site to site with `ListenPort` and an endpoint address, no keepalive | 1 Info |
| Server with `ListenPort`, `PostUp`, `PostDown` and 20 peers with one /32 and one /128 each | 2 Info |
| ESP32 node, typed settings, one peer, endpoint address, keepalive 25 | 0 |

## Resource use (estimates, not measurements)

32 bytes per prefix, about 96 per peer, about 36 per finding, and about 300 bytes besides. `audit_text::<8, 32, 32>` therefore needs a little over 3 KB of stack, more if the compiler copies the result. No heap, no recursion. Work is linear in the text, plus at most quadratic in the number of peers and prefixes that fit the capacity.

## Limitations

**The source of `wg` and `wg-quick` was not read**, because it is GPL-2.0. The rules come from the manual pages wg(8) and wg-quick(8), the WireGuard paper and web site. They leave these cases open:

| Case | This crate | Official clients for Windows, Apple, Android |
|---|---|---|
| Letter case of sections and keys | any, with an Info finding | any |
| Key that takes one value, given twice | finding; checks between lines use the last value | Windows and Android: last value. Apple: error |
| Unknown key, unknown section, line before the first section | finding, not evaluated | error, with exceptions |
| Several `[Interface]` sections | finding, evaluated as one | Windows and Android: merged. Apple: error |
| Two peers with the same public key | finding, compared as one peer | Apple: error |
| Numbers with a plus sign or leading zeros | finding | Windows: accepted. Others: not checked |
| Spaces inside values, quotes | finding | mostly errors |
| `#` in a hook | finding; the hook counts as present | Windows keeps the text after `#` |
| MTU limits | those of the Windows client | |

`wg` and `wg-quick` may accept or refuse any of these.

Not checked:

- **Whether a private key belongs to a public key.** This needs Curve25519, which the crate does not contain. For the same reason it does not notice a peer with the interface's own public key.
- Checks that would compare secrets: the same preshared key on two peers, a private key pasted as a public key. A private key that `wg genkey` cannot have produced is not reported either.
- `Set` does not mean random or secret. The list of published keys is not complete.
- The text of hooks.
- Host names: whether they exist, and whether their address lies in the tunnel. `WGA-ENDPOINT-IN-TUNNEL` works for addresses only.
- DNS queries outside the tunnel, a server address outside `AllowedIPs`, an MTU that is too large for the path.
- An endpoint inside the network of the interface's own `Address`. Its packets may also be routed into the tunnel.
- An endpoint that exists only in documentation (such as 192.0.2.1), loopback addresses, public keys of small order.
- A prefix inside a wider one of the same peer; the interface's own `Address` in `AllowedIPs` of a peer.
- IPv4-mapped prefixes such as `::ffff:10.0.0.0/104` are compared as IPv6. Endpoints in this form are taken as IPv4.

Also:

- A file for `wg addconf` with peers only gives `WGA-INTERFACE-MISSING`. This is expected there. For `wg setconf` it is a mistake: wg(8) says that `PrivateKey` is required. The crate cannot tell the two apart.
- `WGA-PRIVATE-KEY-MISSING` is Low with any start hook, also with one that only sets firewall rules.
- After `WGA-TOO-MANY-PEERS` or `WGA-TOO-MANY-PREFIXES`, and if a prefix cannot be read, `WGA-BYPASS` is not reported.
- UTF-16 without a byte order mark gives `WGA-MISLEADING-CHAR` and many other findings, not `WGA-UTF16`.
- Typed settings carry no addresses of the interface, no DNS, no hooks and no mark.

## Reused crates vs. new code

No runtime dependencies. `rusty_wires_conf` parses the wg-quick format with line numbers, but needs `std`, stops at the first mistake and keeps both secrets. Other crates generate configurations or implement the protocol. None audits. See `../../specifications/wireguard-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the WireGuard project.
