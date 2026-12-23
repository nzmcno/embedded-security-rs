# Specification: embedded-sec-ipsec-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-91 |

Experimental. Code and tests authored but not compiled or executed. ESP32
compatibility is a design target, not a verified claim. Not ready for production
use.

## Problem

strongSwan is the usual IPsec software of gateways and Linux devices. A tunnel can
come up and still protect little: an old proposal that the peer may choose, a peer
that may be anybody with a certificate of the same authority, a pre-shared key that
all clients know, an aggressive mode that hands out material for guessing the key,
traffic that leaves in the clear while the tunnel is down, or a control socket on
the network. Several defaults changed between 5.5 and 6.2, among them who is
accepted if `remote.auth` is missing.

The owner supplies the texts of `swanctl.conf`, `strongswan.conf`, `ipsec.conf` and
`ipsec.secrets`. The result is a list of typed findings with a stable code, a
severity, a file index and a line.

## Non-goals

- Opening files, network, the VICI socket, the kernel's policies, certificates.
- Names of connections, addresses, identities, secrets or paths in the output.
- Cracking or guessing secrets. Only the length, and equality with secrets printed
  in the public documentation, are looked at.
- Checking that strongSwan accepts the text, or that two peers fit together.
- Libreswan and Openswan, whose `ipsec.conf` has other names and defaults.
- Judging all of `strongswan.conf`.

## Evidence of gap

Checked 2026-12-23 with the API of crates.io (client name `crate-research/1.0`) and
the search of GitHub. Descriptions, API data and READMEs only; no source was opened
and nothing was built. lib.rs was not asked. A negative search is not proof of
absence.

| Crate | Version, licence | What it does | Missing |
|---|---|---|---|
| `pq-doctor` | 0.52.0, MIT | program; reads proposals of strongSwan and Libreswan to see whether ML-KEM is used | no library; no other setting |
| `strongswan`, `strongswan-sys` | 0.1.0, GPL-2.0-or-later | access to VICI | no files, no judgement |
| `rustici` | 1.1.1, LGPL-2.1-or-later | VICI client | the same |
| `rsvici`, `serde_vici` | 0.1.5, MIT | VICI client, encoding | the same |
| `ipsec-parser` | 0.7.0, MIT/Apache-2.0 | IKEv2 packets | no files |
| `ryke`, `shuli-ipsec`, `fynx-proto`, `jkipsec` | various | IKE implementations | no files of strongSwan |

Searches for `swanctl` and `ipsec.conf` had no hit. Outside of Rust, GitHub had no
linter for these files; `strongswan-manager` (Go, AGPL-3.0) is a management program
with a score, not a library for texts.

## Public API (sketch)

```rust
pub enum Format { Swanctl, Strongswan, IpsecConf, IpsecSecrets }
pub struct Source<'a>;            // new(format, text), within("charon.plugins")
pub struct Version;               // new(major, minor, patch)
pub enum Side { Left, Right }     // of ipsec.conf
pub struct Policy;                // new(), with_version, with_all_files, with_own_side
pub fn audit<const FINDINGS: usize>(sources: &[Source<'_>], policy: &Policy)
    -> Findings<FINDINGS>;
pub struct Findings<const N: usize>; // iter, contains, len, is_empty, dropped, highest_severity
pub struct Finding { severity, kind, option, place, related, count }
```

## Input/output formats

Input: bytes, one slice per file, with its format. A file that an `include` inside a
section reads is given with the section it belongs to. Output: findings with fixed
texts, file index, line and count.

## Invariants

- No panic on any input. No recursion deeper than 8.
- No text from the input in any output, including `Debug`.
- A text, line, name, value or part that could not be read or judged gives a finding.
- The number of findings (stored and dropped) and the highest severity do not depend
  on the capacity.
- A missing setting is judged with the default of the stated version; without a
  version, with the worst default known for 5.5.1 to 6.2.
- In `ipsec.conf`, `left` is this device unless the policy says otherwise. If `left`
  names an address and the policy says nothing, a finding tells about the assumption.
- Every algorithm in a list counts, not only the first.

## Resource limits

160 sections, 320 settings, 8 inherited sections each, 4 rounds of authentication
each, 512 pairs of connection and child. What does not fit gives a finding of
severity High. Stack, estimated by hand: about 28 KiB on a 64-bit host and 15 KiB on
a 32-bit chip for the tables, 3.5 KiB and 2 KiB for the memory of equal findings,
plus the findings themselves.

## Error model

No `Result`: every problem with the input is a finding.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` in the separate fuzz package.
Features `alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0. strongSwan is GPL-2.0-or-later, its online documentation CC BY 4.0:
only the documentation, manual pages, `NEWS` and release announcements were read, for
facts. Names of settings and
algorithms are used as the interface requires. Secrets printed there are kept as
64-bit fingerprints, not as text.

## Threat model

The text comes from the owner and may be damaged or misleading; an attacker who can
write it already controls the VPN. The findings may be shown to others, so they must
not contain secrets, names or addresses. The number of a line and the code
`IPS-SECRET-SHORT` still tell a reader where to look.

## Synthetic examples

Addresses from RFC 5737 and RFC 3849, names under `.example`, made-up secrets.

## Acceptance cases

1. A connection with version 2, one modern proposal for IKE and ESP each, a peer
   with certificate and name, strict revocation and a trap gives no finding.
2. A weak algorithm after good ones is found, separately for IKE and ESP.
3. A missing `remote.auth` is reported for 6.1 and for an unknown version, not for
   6.2.
4. Aggressive mode with a pre-shared key is High; with version 2 it is a setting
   without effect.
5. `0.0.0.0/1,128.0.0.0/1` counts like `0.0.0.0/0`.
6. A setting that comes through a reference, `also` or `%default` is judged.
7. Without `!`, a proposal in `ipsec.conf` is reported as extended by defaults.
8. An empty, short or published secret is found, without a word about its content.
9. An `include` is High unless the caller states that all files were given.
10. No run of eight characters of a secret value appears in any output.
11. A gateway that is named next to `%any` is judged like a gateway and like an open
    list: a missing name of the peer is High, a pre-shared key for everybody Medium.
12. A rule with `mode = drop` that is not installed at the start is Medium.

## Validation status

NOT_RUN. See `crates/embedded-sec-ipsec-config-audit/docs/validation.md`.
