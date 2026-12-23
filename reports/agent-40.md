# Report agent-40 — ssh-policy

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No
state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| ssh-policy (P2) | CREATE `embedded-sec-ssh-policy` | crate, `specifications/ssh-policy.md`, `tasks/ssh-policy.md` |

`no_std` KEXINIT parsers exist (`sunset`; with `alloc` also `puressh` and `jflib-netpkt`), but none was
found that rates the algorithms. The crates with findings are network scanners on `std`. The table with versions,
licences and evidence is in the specification.

## Choices the sources leave open

- `hmac-sha1` is Acceptable (RFC 6194 section 3.3, still offered by OpenSSH); `diffie-hellman-group14-sha1` is
  Legacy (RFC 9142: MAY); CBC with a 128-bit block is Legacy; 64-bit blocks are Weak in any mode.
- A MAC list is rated only if an offered cipher may need a MAC.
- Rejecting a marker as chosen method is stated by RFC 8308 for `ext-info-*` and applied to the others by analogy.
- The "same first guess" rule is taken literally: the method is then chosen even without a usable host key, and
  the host key choice fails.
- Own limits: 256 names per list, 8192 bytes before the identification string.

## Static self-review

Read as compiler and reviewer: imports, lifetimes, closure captures (disjoint fields in `assess_name`), `const fn`
with struct update, exhaustive matches, MSRV of library calls, fixture lengths, and the expected result of every
test, derived by hand. `prop_assert!` was read in the proptest 1.12.0 source.

Fixes made during review:

1. `tests/assessment.rs`: comparison of a `Vec` with `[]` had no inferable type; slices of different length inside
   an array of tuples now have a declared type.
2. `tests/properties.rs`: braces inside `prop_assert!` would have been read as a format string; prefixes moved to
   a constant.
3. `tests/negotiation.rs`: leftover closure removed; the unknown-MAC case used an AEAD cipher, so it tested nothing.
4. `src/algorithm.rs`: the `-cert` names of the composite signatures now cite OpenSSH, where they were found,
   instead of the draft.
5. Specification: `ecmqv-sha2` host key rule is in RFC 5656 section 5, not 6.4.

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: closures coerced to `fn` pointers in `negotiate` and
  `tests/negotiation.rs`; two `&mut` captures in `ListAssessment::assess_name`; `impl Iterator + 'a` returned from
  `NameList` methods that take `self`.
- Formatting was not checked with rustfmt; some table lines probably need reformatting.
- proptest 1.12.0 declares Rust 1.88, above the library's floor of 1.81.
- Negotiation was not compared with a real implementation. The known OpenSSH deviation is documented.
- Names from Internet-Drafts may change. The ML-KEM, ML-DSA and composite signature drafts were cited through the
  IANA registry and not read.
- Licences of the compared crates are crates.io metadata; `ssh-parser` and `ssh-packet` sources were not opened.
- The `ssh-audit` database and code were not opened.
