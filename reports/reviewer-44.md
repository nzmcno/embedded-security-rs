# reviewer-44 — independent static review of ssh-policy

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run; no
state-changing git commands. Every compile statement is an **estimate**.

Scope: `crates/embedded-sec-ssh-policy`, `specifications/ssh-policy.md`, `tasks/ssh-policy.md`, `reports/agent-40.md`.

## Result

| | Count |
|---|---|
| Definite compile errors | 0 |
| Behaviour errors fixed | 2 |
| Wrong citations fixed | 1 |
| Documentation gaps closed | 5 |

Compile confidence (estimate): high, about 90 %.

## Fixed: behaviour

1. `src/algorithm.rs:273` — the `gss-*` families also matched names with `@`, so `gss-group14-sha256-x@example.com`
   was rated Acceptable. The IANA note on key exchange names limits `*` entries to names without `@`. Now Unknown.
   The `ecdh-sha2-*` curves were not affected, because they are matched exactly.
2. `src/algorithm.rs:399` — `ssh-rsa-cert-v00@openssh.com` and `ssh-dss-cert-v00@openssh.com` were missing and
   therefore only Low. OpenSSH 6.9 still had them in `myproposal.h` and `sshkey.c`. Now Weak with a SHA-1 signature.

Tests: `tests/classification.rs` (`unknown_names_are_unknown`, `host_key_properties`).

## Fixed: documentation

1. `src/algorithm.rs:683` — UMAC-128 cited OpenSSH `PROTOCOL` section 1.1, which describes UMAC-64 only. Now the
   6.2 release notes.
2. `src/negotiate.rs`, README, specification — differences from implementations that were not stated:
   - OpenSSH ignores server names after the 40th (`MAX_PROP` in `match.c`); Dropbear ends the connection above 50.
   - OpenSSH and Dropbear know only the `-v00@openssh.com` strict KEX markers.
   - RFC 4253 section 7 also counts different preferred host key algorithms as a wrong guess (specification and
     `negotiate` documentation only).
3. `src/negotiate.rs`, README, specification — `is_terrapin_exposed` is false for CBC with an unknown MAC, and
   `relies_on_unknown_names` does not show it. An assertion in `tests/negotiation.rs` records this limit.
4. `src/policy.rs` — `none` in `prohibited` also matches compression `none`.
5. `THIRD_PARTY_NOTICES.md` — licence of `libfuzzer-sys` as checked by the coordinator; sources read by this review.

The specification status changed from "STATIC_REVIEWED (self-review only)" to STATIC_REVIEWED.

## Checked and found correct

- **Names.** Every table name was found in the IANA registry, a cited document, or the source of an implementation.
  All algorithm names of OpenSSH master, Dropbear and libssh2 are covered.
- **Ratings.** Key exchange ratings agree with RFC 9142 table 12.

  | Name | Rating | Reason it holds |
  |---|---|---|
  | `hmac-sha1` | Acceptable | RFC 6194 section 3.3; still offered by OpenSSH |
  | `diffie-hellman-group14-sha1` | Legacy | RFC 9142 says MAY; OpenSSH 8.2 removed it from the defaults |
  | AES-CBC | Legacy | RFC 4344 section 6.2; OpenSSH 6.7 and 7.6 |
  | `umac-64` | Acceptable, plus SSH-MAC-SHORT | nothing cited discourages it; the short tag is reported |
  | 64-bit block ciphers | Weak | OpenSSH 7.4. RFC 4344 still recommends `3des-ctr`, so this is a judgement |
  | `ssh-dss`, `ssh-rsa` | Weak | RFC 8332; OpenSSH 7.0 and 8.8 |

- **Negotiation.** Client preference, same first guess, host key needs, `ecmqv-sha2`, `gss-*` with `null`, implicit
  MAC, RFC 5647 names, markers, strict KEX pairs. The affected modes agree with section 2.2 of the strict KEX draft.
- **Framing.** 255/256, 8192/8193, 16 to 35000 bytes, alignment, padding, and `Truncated` against final errors.
- **Weak offers.** None can pass silently, with one documented exception: MAC names are not rated if every cipher of
  the direction is a known AEAD cipher. `reviewed` cannot override a rating.
- **Compile risks named in the task.** Function pointer coercions, closure captures and lifetimes in `policy.rs`
  were traced; no error found.
- **Wording.** "Offered" is never presented as "used". The crate is passive: no sockets, nothing to send.

## Open

- Go's `ssh-mldsa-44/65/87-cert-v01@golang.org` are not in the tables. They are reported as unknown (Low).
- From memory, not verified: `ssh-xmss@openssh.com`, older Kyber names and names of ssh.com are missing as well.
- RFC 4462 section 5: a server must not offer `null` next to other host key algorithms. There is no finding for it.
- The OpenSSH limit of 40 names is documented, not modelled. For longer lists the real choice may differ.
- `tests/classification.rs` has array literals wider than 60 characters. `cargo fmt --check` will probably object.
- The sizes in the specification (about 155 entries, 10 KiB) remain estimates.

## Sources opened

IANA registry, the RFCs and drafts cited by the crate, OpenSSH release notes, and sources of OpenSSH, Dropbear, libssh2
and Go `x/crypto/ssh` (all permissive). To find out the licence of wolfSSH I fetched its licence file and the start of
its README; both belong to a GPLv3 repository. No wolfSSH source file was opened. Of libssh (LGPL) only the public
feature page was read. The code and database of `ssh-audit` were not opened.
