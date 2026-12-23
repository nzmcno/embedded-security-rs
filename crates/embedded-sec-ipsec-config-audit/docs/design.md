# Design

Experimental. Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

## Structure

| Module | Task |
|---|---|
| `text` | words, numbers, networks, identities, paths, without a copy |
| `reader` | lines, checks of characters and private keys, small checks of values |
| `table` | sections and settings of all texts of one format, with inheritance |
| `syntax` | fills the table from the format with curly brackets |
| `proposal` | words of a proposal and what is wrong with them |
| `auth` | methods of authentication, and how two sides fit together |
| `traffic` | traffic selectors and modes |
| `secret` | length and published examples |
| `swanctl`, `strongswan`, `ipsec_conf`, `secrets_file` | one file each |
| `totals` | what is reported once, the budget, shared helpers |
| `policy` | what the caller knows |
| `finding` | results |

## Decisions

- **The caller names the format.** `ipsec.secrets` read as `swanctl.conf` would only give errors in the syntax, and guessing would hide mistakes.
- **A table first, then the judgement.** Settings come from references, `also`, `%default` and later files. Judging line by line would miss them. The table holds slices of the input and has a fixed size.
- **One table at a time.** Each format is read and judged in a function that is not inlined, so that its table leaves the stack.
- **IKE and the two protocols for traffic share the types, not the rules.** A missing group is an error for IKE and a missing protection for ESP.
- **Two questions about the address of a peer.** Can this device connect to a named host, and are peers at other addresses let in? A list such as `gw.example, %any` answers yes to both. A single answer would hide one of the two dangers.
- **The sides of `ipsec.conf` are a fact for the caller.** Only strongSwan knows the addresses of the device. Judging both ways would double the findings, and half of them would be wrong. Without the fact, `left` counts, and an Info finding says so if `left` names an address.
- **A value over several lines is not joined.** The table holds slices of the input, and a joined value needs a copy. It gives a High finding, and the lines that continue it are skipped, so that they are not taken for settings.
- **Every word in every proposal counts.** The peer takes part in the choice.
- **Missing settings are judged** with the default of the version, or with the worst known one.
- **Unknown words are not weak or strong.** They give a finding of their own, and the check for a complete proposal is skipped, since the unknown word may be what is missing.
- **Equal findings once.** A section that 20 connections inherit would give 20 equal findings. The last 48 different ones are remembered.
- **A budget of 512** for connections and their children. References could otherwise multiply a short text into very much work.
- **Networks shorter than /8 or /16 count as everything**, so that two halves of all addresses do not pass.
- **Published secrets as FNV-1a fingerprints**: no text from the documentation is in the crate, and a match by accident is very unlikely (18 in 2^64).
- **`strongswan.conf` only in part.** It has several hundred settings, most of them without a meaning for security. The others are counted in one finding.

## Severities compared with other packages

| Subject | Here | Elsewhere | Reason |
|---|---|---|---|
| No encryption or integrity; DES | High | no protection is High in `embedded-sec-openvpn-config-audit`, Critical in `embedded-sec-tls-policy` | this crate has no Critical |
| Ciphers with small blocks | Medium | Medium in both | same |
| Group with 1024 bits | Medium | weak groups are High in `embedded-sec-tls-policy` | RFC 8247 says SHOULD NOT and not MUST NOT for group 2. Groups with 768 bits are High here |
| MD5 for integrity | Low | Low in `embedded-sec-openvpn-config-audit`, High in `embedded-sec-tls-policy` | no practical attack on HMAC-MD5 is known. In TLS, it only comes with suites that are broken in other ways |
| SHA-1 for integrity | Info | no finding there | RFC 8221 and 8247 still allow it but expect that this ends |
| SHA-1 for signatures | Medium | High for certificates in `embedded-sec-tls-policy`, Medium for host keys in `embedded-sec-ssh-policy` | a collision must be made for one handshake while it runs |
| Peer that is not checked by name | High for a device that connects to one gateway | client without a check of the server is High in `embedded-sec-openvpn-config-audit` | same |
| Control interface on TCP | High, Medium on loopback | the same for the management port of OpenVPN | same |
| Keys in the log | Medium | Medium there | same |
| Secrets in the text | Info | Medium there | `ipsec.secrets` and the section `secrets` are made for them. In an OpenVPN configuration they can stand in a file of their own |
| Known pre-shared key | High | High for a published private key, Medium for a published pre-shared key in `embedded-sec-wireguard-config-audit` | with WireGuard, the pre-shared key is a second protection. Here it is the only one |
| Runs as root | Info; Low if written down | `user root` is Medium in `embedded-sec-openvpn-config-audit` | root is the documented default, and the daemon needs rights for its scripts |
| No strict check for revocation | Low | Low in `embedded-sec-openvpn-config-audit`, Medium in `embedded-sec-swupdate-config-audit` | without `strict`, strongSwan still refuses a certificate that it knows to be revoked. Only the case that nothing can be learned is open. Where the check is switched off (`IPS-REVOCATION-OFF`), it is Medium |
| Further file not given; text that cannot be read safely | High | High | same |

## Alternatives not chosen

- Extending `pq-doctor`: it is a program without a library, needs Rust 1.89, and asks one question about key exchanges.
- Reading the loaded settings over VICI: needs the socket, a running daemon and its rights. Texts can be checked before they are installed.
- A reader for Libreswan in the same package: the same names have other defaults, and the results would be wrong without a sign of it.
- One finding for each setting of `strongswan.conf` that is not judged: they would hide the others.
- A larger table: 160 sections and 320 settings already need about 15 KB on a 32-bit chip.
