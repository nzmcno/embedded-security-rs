# embedded-sec-ipsec-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the strongSwan settings of your own device: `swanctl.conf`, `strongswan.conf`, `ipsec.conf` and `ipsec.secrets`. You supply the texts and say which file each one is. You get findings with a stable code, a severity, the name of the setting and a line number. The crate opens no files, no network connection and no control socket.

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
use embedded_sec_ipsec_config_audit::{audit, FindingKind, Format, Policy, Source, Version};

let secrets = b"a.example b.example : PSK \"winter\"\n";
let sources = [Source::new(Format::IpsecSecrets, secrets)];
let policy = Policy::new().with_version(Version::new(5, 9, 14));

// Room for 64 findings.
let findings = audit::<64>(&sources, &policy);

assert_eq!(findings.contains(FindingKind::SecretShort), Some(true));
```

`examples/audit.rs` audits `examples/swanctl.conf`. Three of the eleven lines of its output, worked out by hand:

```text
[low] IPS-LOCAL-OPEN: file 0, line 15: local_ts: peer may reach every address through this device
[medium] IPS-PSK-SHARED: file 0, line 11: auth: pre-shared key for peers at many addresses, who knows it can pretend to be the other side
[info] IPS-SECRET-IN-TEXT: file 0, line 28: secrets are in the text, only root may read the file
```

## API

- `audit::<FINDINGS>(sources, policy)`. File numbers in findings count from 0, lines from 1. Within one format, later texts change earlier ones, as if they stood in one file. Erase texts with secrets from memory afterwards.
- `Source::new(format, text)`. Give files that are included as sources of their own, where the `include` stands. `within("charon.plugins")` is for an `include` inside a section, as `strongswan.conf` has for the files in `strongswan.d/charon`.
- `Policy::with_version`: without it, the worst default of the versions 5.5.1 to 6.2 is assumed. `6.0.1` is `Version::new(6, 0, 1)`.
- `Policy::with_all_files`: the texts include everything that strongSwan reads.
- `Policy::with_own_side`: whether `left` or `right` is this device in `ipsec.conf`, for all connections. Set it if you use that file. Without it, `left` is taken. If your device is `right`, the findings about peers are then about the wrong side, and a pre-shared key that is open to everybody can be missed.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.

## What a peer can choose

A proposal is an offer. If a list has a good and a weak one, the order does not protect you: a peer that only offers the weak one, or an attacker who controls the peer, gets it. So every algorithm in the list is judged, not the first. IKE and ESP are judged apart, since a strong IKE connection does not improve a weak ESP proposal.

In `ipsec.conf`, the daemon adds its own proposals to yours unless there is a `!` at the end. In `swanctl.conf`, only the word `default` or a missing setting does that.

Defaults that changed, as documented:

| Version | Change |
|---|---|
| 5.6.1 | the default proposals lost some old parts, such as MD5 and 1024-bit groups |
| 6.1.0 | a missing `version` means IKEv2; before, both versions |
| 6.2.0 | a missing `remote.auth` means a certificate or public key; before, any method. The default proposals lost 3DES, SHA-1 and short integrity values |

## Before you change a device

A mistake can cut you off if you manage the device through the tunnel. Keep a copy of the old files and a second way in.

1. **Algorithms**: add the strong proposal on both sides first. Check that the running connection uses it, then remove the weak one on both sides.
2. **A key exchange for ESP** (`esp_proposals = aes256gcm16-ecp384`) is only used when keys are renewed, not for the first keys with IKEv2. If the two sides do not agree, the tunnel comes up and fails later. Trigger a renewal while you watch.
3. **`remote.id`** has to be in the certificate of the peer, usually as a subject alternative name. Look at the certificate first.
4. **`revocation = strict`** refuses the peer if no fresh answer can be had. The server with the revocation list must be reachable *without* the tunnel, and before the clock of the device is far off.
5. **`start_action = trap`** holds traffic back until the tunnel is up. With `remote_ts = 0.0.0.0/0`, this includes your own access from another network. A child with `mode = pass` and the management network in `remote_ts` keeps it open. It needs `start_action = trap` of its own, or it is not installed. Load this child first and test it, then add the trap for the tunnel. It gives `IPS-BYPASS`, as Low.
6. **Pre-shared keys**: 32 random bytes, written as Base64 after `0s`, one key for each pair of devices. If peers have no fixed address, use certificates: a key that all clients know lets each of them pretend to be the gateway.
7. **Another user than root** needs a build of strongSwan that supports it, and `updown` scripts may stop working. Test this apart from the other changes.

## What stays out of the results

Names of connections, addresses, identities, paths, secrets and every other text of the input. Names of settings come from the crate's own tables, so an unknown setting is not named. About a secret, a finding says at most "empty", "shorter than recommended", "cannot be decoded" or "printed in public documentation", never how long it is.

A finding still tells how a device can be attacked. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: open to everybody in reach, or not judged completely. Medium: a protection is missing, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

### Text and settings

| Code | Severity | When |
|---|---|---|
| `IPS-NO-FILE`, `IPS-UTF16`, `IPS-NUL-BYTE` | High | no text; text or line not judged |
| `IPS-FILE-EMPTY` | Low | no settings in a text |
| `IPS-BYTE-ORDER-MARK`, `IPS-MISLEADING-CHAR` | Medium | UTF-8 byte order mark; control, invisible or text direction characters |
| `IPS-CARRIAGE-RETURN` | Low | Windows line ends |
| `IPS-PRIVATE-KEY-IN-TEXT` | Medium | the header of a private key, also in a comment |
| `IPS-VERSION-OLD`, `IPS-VERSION-NEW` | Medium, Info | version of the policy is outside 5.5.1 to 6.2 |
| `IPS-LINE-MALFORMED` | Medium | not read, or read as it was probably meant |
| `IPS-QUOTE-OPEN`, `IPS-BRACE-UNMATCHED` | High | the text after it may mean something else. In `ipsec.conf`, also a value that goes on after a backslash at the end of the line: only its first line is judged. Write it in one line |
| `IPS-BRACE-IN-VALUE` | Medium | `a = b }` in one line, or `${name}` |
| `IPS-NAME-WITH-DOT` | Medium | see the table of formats below |
| `IPS-HASH-IN-VALUE` | Low | `a = b#c` without quotes |
| `IPS-TOO-LARGE` | High | see [Limits](#limits) |
| `IPS-INCLUDE` | High; Info with `with_all_files` | `include` |
| `IPS-REFERENCE-MISSING` | Medium | `name : other {` or `also=other` without such a section |
| `IPS-SECTION-UNUSED` | Medium | section at the top with an unknown name that nothing refers to |
| `IPS-SECTION-REPEATED` | Low | same name twice in one place; not for sections at the top of `swanctl.conf`, and not for `strongswan.conf` |
| `IPS-SETTING-REPEATED` | Low; Medium in `ipsec.conf` | the later one is judged. The manual of `ipsec.conf` does not say which one counts |
| `IPS-SETTING-UNKNOWN` | Medium | name of a setting, a section or a kind of secret |
| `IPS-VALUE-MALFORMED` | Medium | the worse meaning is judged as well |
| `IPS-NO-EFFECT` | Low | `aggressive` with IKEv2 |
| `IPS-NOT-LOADED` | Info | `ipsec.conf`: no `auto`, or `auto=ignore`, and no `also` that refers to it |
| `IPS-SIDES-ASSUMED` | Info | `ipsec.conf`: `left` names an address or a host, and `with_own_side` is not set. Reported once with a count |
| `IPS-NOT-JUDGED` | Info | `mediation`; settings of `strongswan.conf` that this crate does not judge, with a count |
| `IPS-NO-CONNECTIONS` | Info | |

### Algorithms

After RFC 8221, RFC 8247 and RFC 9395.

| Code | Severity | When |
|---|---|---|
| `IPS-NO-ENCRYPTION` | High | `null`, AES-GMAC for ESP, AH |
| `IPS-NO-INTEGRITY` | High | ESP with a cipher that needs an integrity algorithm, without one |
| `IPS-CIPHER-BROKEN`, `IPS-GROUP-BROKEN` | High | DES; groups with 768 bits or less |
| `IPS-CIPHER-SMALL-BLOCK` | Medium | 3DES, Blowfish, CAST |
| `IPS-GROUP-WEAK` | Medium | groups 2 and 22 |
| `IPS-GROUP-OLD` | Low | groups 5, 23, 24 and `ecp192` |
| `IPS-MD5` | Low | MD5 for integrity or keys. No practical attack is known for this use; both RFCs forbid it |
| `IPS-SHA1` | Info | the same with SHA-1. Both RFCs still allow it. For signatures, see `IPS-WEAK-SIGNATURE` |
| `IPS-SHORT-TAG` | Info | AES-GCM and CCM with 64 bits |
| `IPS-NO-PFS` | Low | ESP or AH without a group, with `none`, or with the default proposals |
| `IPS-ALGORITHM-UNKNOWN` | Medium | unknown word, also in capital letters |
| `IPS-PROPOSAL-INCOMPLETE` | Medium | for example AES-GCM for IKE without `prf…`, IKE without a group, classic and combined ciphers in one proposal |
| `IPS-PROPOSAL-DEFAULT` | Medium before 5.6.1 or without a version, Low before 6.2.0 | `default` or no setting in `swanctl.conf`. No finding from 6.2.0 |
| `IPS-PROPOSAL-NOT-STRICT` | the same, but Info from 6.2.0 | `ipsec.conf` without `!` |

Additional key exchanges (`ke1_mlkem768`) are known and cannot make a result worse. That none is there gives no finding.

### Peers

| Code | Severity | When |
|---|---|---|
| `IPS-IKEV1` | Low | IKEv1 is used or accepted |
| `IPS-AGGRESSIVE-PSK` | High | aggressive mode, IKEv1 and a pre-shared key |
| `IPS-AGGRESSIVE-MODE` | Low | without one |
| `IPS-PEER-UNDEFINED` | High if an address or host is named, else Medium | connection without a `remote` section |
| `IPS-PEER-ANY-METHOD` | Medium | `auth = any`; no `auth` before 6.2.0; an unknown method |
| `IPS-PEER-ANY-NAME` | High if an address or host is named, also next to `%any`, a network, `rightallowany` or a `%` in front of the host; Low if only `%any`, networks or ranges are allowed | certificate without `id`, `certs`, `pubkeys`, `groups` or `cert_policy`. Wildcards such as `fqdn:*` and `0.0.0.0/0` as `id` count as missing. In `ipsec.conf`, the host name in `right` is the identity if `rightid` is missing |
| `IPS-PSK-SHARED` | Medium | pre-shared key, any identity, and any address, a network or a range |
| `IPS-EAP-UNPROTECTED` | High; Medium if the policy of the peer is unclear | EAP with a password while the server does not use a certificate |
| `IPS-EAP-PASSWORD` | Low | MD5, MSCHAPv2 or GTC on the side of the server |
| `IPS-XAUTH`, `IPS-XAUTH-UNCHECKED` | Low, Medium | XAuth; `xauth-noauth` |
| `IPS-WEAK-SIGNATURE` | Medium | MD5 or SHA-1 in `auth`. SHA-1 signatures are forbidden by RFC 8247 |
| `IPS-WEAK-KEY` | Medium | RSA below 2048 or ECDSA below 256 bits in `auth` |
| `IPS-NO-REVOCATION` | Low; Info for `ifuri` | `revocation` or `strictcrlpolicy` is not strict, and the certificate is not named. Reported once with a count |
| `IPS-PPK-OPTIONAL` | Low | `ppk_id` without `ppk_required = yes` (RFC 8784) |

### Traffic

| Code | Severity | When |
|---|---|---|
| `IPS-REMOTE-OPEN` | Medium; Info with `if_id_out` or a mark for outgoing traffic | `remote_ts` for everything, and peers from any address, a network or a range |
| `IPS-LOCAL-OPEN` | Low; Info with `if_id_in` or a mark for incoming traffic | `local_ts` for everything. Normal for a gateway to the Internet |
| `IPS-TRANSPORT-MODE` | Info | |
| `IPS-BYPASS` | Medium for everything, else Low | `mode = pass`, `type=passthrough`; not for loopback |
| `IPS-RULE-NOT-INSTALLED` | Medium for `drop`, Low for `pass` | `mode = pass` or `drop` without `trap` in `start_action`; `type=passthrough` or `drop` without `auto=route`. By the documentation, traps are what installs them. `swanctl --install` does it by hand |
| `IPS-NO-TRAP` | Low; Info with a mark for outgoing traffic | an address or host is named, no trap. Not with `if_id_out`: the interface drops what has no tunnel |
| `IPS-NO-POLICIES` | Medium | `policies = no`, `installpolicy=no` |
| `IPS-NO-REPLAY-PROTECTION` | Medium | `replay_window = 0` |
| `IPS-NO-REKEY` | Low | renewal off, and no limit instead. Also `life_time = 0` alone, since `rekey_time` then follows from it, and 0 for `ikelifetime` or `lifetime` in `ipsec.conf`, whose meaning is not documented |
| `IPS-PROGRAM` | Info | `updown` |
| `IPS-FILE-REPLACEABLE` | Medium; Low for logs | path below `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` and similar, or with `..` |

Networks shorter than /8 (IPv4) or /16 (IPv6) count as everything, so that two halves do not pass. The private and link-local ranges of IPv6 are excepted. With marks or interface IDs, wide selectors are normal. An `if_id_…` of a child replaces that of the connection, also if it is 0. The setting `interface` changes no severity: it limits policies, and other traffic still leaves.

`if_id_out` only protects if the interface with this ID exists and the routes lead into it. Neither is visible here.

### Secrets

| Code | Severity | When |
|---|---|---|
| `IPS-SECRET-IN-TEXT` | Info | reported once with a count. These files are made for secrets; protect them |
| `IPS-SECRET-EMPTY` | High; Medium for passwords | |
| `IPS-SECRET-SHORT` | Medium for pre-shared keys below 16 bytes (`0x`, `0s`) or 22 characters; Low for post-quantum keys below 32 bytes or 43 characters, and for passwords below 12 characters | a long secret can still be easy to guess |
| `IPS-SECRET-PUBLISHED` | High | example of the manual pages or of docs.strongswan.org. 18 are known |
| `IPS-SECRET-MALFORMED` | Medium | `0x` or `0s` with other characters |
| `IPS-SECRET-ANY-PEER` | Low | no identity, or `%any`. In `ipsec.secrets`, also a single selector: by the manual, it is only compared with the name of this device. In `swanctl.conf`, a single `id` gives no finding, although it could be the name of this device, which fits every peer |
| `IPS-PSK-NOT-SEEN` | Info | a connection uses a pre-shared key and no text has one |

### `strongswan.conf`

| Code | Severity | When |
|---|---|---|
| `IPS-CONTROL-SOCKET` | High; Medium for loopback | `socket = tcp://…` of a plugin. The VICI protocol has no authentication |
| `IPS-LOAD-TESTER` | High | |
| `IPS-KEYS-SAVED` | Medium | plugin `save-keys` with `esp` or `ike` |
| `IPS-LOG-SECRETS`, `IPS-LOG-RAW` | Medium, Low | log level 4 and more; 3. Also in `charondebug` |
| `IPS-AGGRESSIVE-PSK-ALLOWED` | Medium | the switch with the long name |
| `IPS-REVOCATION-OFF` | Medium; Low if only CRL or only OCSP is off | plugin `revocation` |
| `IPS-RISKY-SWITCH` | Medium | `accept_unencrypted_mainmode_messages`, `x509.enforce_critical = no`, `ignore_missing_ca_basic_constraint` |
| | Low | `accept_private_algs`, `accept_crls`, `hash_and_url`, `signature_authentication = no`, `signature_authentication_constraints = no`, `rdn_matching` |
| | Info | `send_vendor_id`; `copy_dscp = yes` or `in` in `swanctl.conf` |
| `IPS-FLOOD-LIMIT` | Low | `cookie_threshold`, `cookie_threshold_ip`, `block_threshold`, `half_open_timeout`: 0, or more than ten times the default. What 0 means is not documented |
| `IPS-RUNS-AS-ROOT` | Info; Low for `user = root` | root is the default, and many devices need it |

## Limits

160 sections, 320 settings, 8 sections that one inherits from (with itself), 4 rounds of authentication for each side, and 512 connections and children for all texts together. What does not fit gives `IPS-TOO-LARGE`. For `strongswan.conf` with all files of `strongswan.d`, 320 settings may be too few; then leave out files that only have comments or `load = yes`.

## Limitations

- **A result without High or Medium findings does not mean that the tunnel is safe.** It covers only the texts you supplied and only what is listed above. Silence means "nothing found in what was read".
- **Not visible:** certificates and their names, file permissions, the firewall, routes, plugins that are built in, connections that other programs load over VICI, and whether the running daemon uses these files.
- **Differences to strongSwan** when reading: quoted values must end on their line, although `ipsec.conf` allows more lines. Such a value gives a High finding, and the lines that continue it are skipped. After an open quote or a wrong bracket, the rest may be read differently; the finding is High for this reason. Settings of `also` count in the documented order, with the last one first.
- In `ipsec.conf`, `left` is taken as this device unless `with_own_side` says otherwise. strongSwan compares both sides with its own addresses and may swap them, unless `charon.plugins.stroke.allow_swap = no`. `IPS-SIDES-ASSUMED` only appears if `left` names an address or a host. An address of this device in `right` with `left` missing or `%any` gives no hint.
- Libreswan and Openswan have an `ipsec.conf` with other names and defaults. Do not use this crate for them.
- Host names are not resolved. A peer with a host name counts as a peer with an address.
- A pre-shared key with any identity and one fixed address gives no finding. Whoever knows the key and can send from that address is accepted.
- With several `remote` sections, each is judged alone. A second one without `id` is High even if the first one names the peer.
- Secrets that are tried by an attacker: only the length is judged. The words of a sentence are easier to guess than their number of characters suggests.
- `leftauth` or `rightauth` takes precedence over `authby` here. The manual calls `authby` deprecated and does not say what happens with both.
- `rightca`, `cacerts` and `ca_id` do not limit the name of a peer and are not judged. A CA that only issues the certificate of the gateway makes `IPS-PEER-ANY-NAME` harmless.
- **Known and not judged:** `mobike`, `fragmentation`, `childless`, `send_cert`, `send_certreq`, `dpd_*`, `unique`, `pools`, `vips`, `ipcomp`, `hw_offload`, `label`, `priority`, `sha256_96`, `tfc_padding`, `ocsp`, `close_action`, `copy_df`, `copy_ecn`, `leftprotoport`, `leftfirewall`, `lefthostaccess`, the addresses in `pools` and `authorities`, and the values of ports, times and marks beyond zero. In a `ca` section, only the names and the path of `cacert` are checked, without `also`. Dead peer detection gives no finding: a missing one is about availability.
- Most of `strongswan.conf` is not judged. `IPS-NOT-JUDGED` counts those settings.
- strongSwan has had vulnerabilities. The text says nothing about them. Compare the installed version with the advisories, for example with `embedded-sec-advisory-match`.

## Resource estimates

Estimates from the source, by hand, not measured.

| Resource | 32-bit target | 64-bit host |
|---|---|---|
| Heap | none | none |
| `Findings<64>` | about 2.6 KB (40 bytes each) | about 4.6 KB |
| Tables, one format at a time | about 15 KB | about 28 KB |
| Memory for equal findings | about 2 KB | about 3.5 KB |

Use a task with at least 24 KB of free stack on a chip. Without optimisation, the tables may be there twice for a moment. The texts have to be in memory as a whole. The time grows with the length of the texts; what references can multiply is limited as described above.

## Reused and new

No existing library was found that judges these files. `pq-doctor` is a program that reads them only to see whether ML-KEM is used. Everything here is new. strongSwan is under the GPL: only facts from its documentation were used, no text was copied, and no source code was opened. See `../../specifications/ipsec-config-audit.md`.

## Validation

NOT_RUN. See `docs/validation.md`.
