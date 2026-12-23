# Report agent-50 — wireguard-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, no test, example or fuzz target was
run. No state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| wireguard-config-audit (P2) | CREATE `embedded-sec-wireguard-config-audit` | crate, `specifications/wireguard-config-audit.md`, `tasks/wireguard-config-audit.md` |

`rusty_wires_conf` 0.2.0 is the closest crate. It parses the wg-quick format with line numbers, but
needs `std`, stops at the first mistake, and the derived `Debug` of its peer type prints the
preshared key. The other crates generate configurations or implement the protocol. None audits. The
comparison is in the specification. `onetun` was judged by its description, the GPL crate `qanah` by
its metadata only.

## Sources

- Read: wg(8), wg-quick(8), wireguard.com (home, quick start, cross-platform protocol), the paper;
  the parsers of the official clients for Windows and Apple (MIT) and Android (Apache-2.0);
  `allowedips.go` and `uapi.go` of wireguard-go (MIT). Commits are in the specification. Nothing was
  copied.
- **Not read: wireguard-tools and the kernel module (GPL-2.0).** What `wg` and `wg-quick` do where
  the manual pages are silent is therefore unknown. The three clients differ among themselves. The
  README has a table of these cases; each gives a finding.

## Choices

- No parsed configuration in the API, only findings. Private and preshared keys become a status
  while they are read, without a decoded copy.
- Identical prefixes: the later peer wins (cross-platform document). Different lengths: the more
  specific prefix wins (wireguard-go).
- Default routes are recognised by the covered address space (more than half), so the two `/1`
  prefixes and lists without private networks count. The threshold is this crate's own.
- Severities are this crate's own. The MTU limits are those of the Windows client.
- Routing findings are Info if the routes are unknown (`wg` alone, `Table` not `auto`, typed
  settings).

## Checks made with tools (text only, no Rust tools)

- The 22 published keys in `src/key.rs` were searched for in saved copies of the cited pages and
  files: all found. Their lengths were checked, and the lengths of the synthetic keys.
- The 55 finding codes in `src/finding.rs` equal those in the specification, and each one occurs in
  the expected results of a test.
- Licence files equal the root files (`cmp`). Delimiters are balanced in all Rust files.

## Static self-review

Read as compiler and reviewer: imports, exhaustive matches, borrows of the `Reader` and `Model`
fields, const functions, integer widths, temporaries, MSRV of the library calls. The expected results
of `tests/syntax.rs`, `tests/routing.rs` and `tests/typical.rs` were worked through by hand.

Fixes made during review:

1. `tests/routing.rs`: two temporary arrays were borrowed by `PeerSettings` and dropped too early
   (E0716). They now have names.
2. `tests/properties.rs`: `!0u8.wrapping_shr(..)` negates last, so the host bits were not cleared.
   Replaced by a shifted mask.
3. `fuzz_targets/audit_text.rs`: a `[Peer]` directly after a byte order mark broke an assertion.
4. `src/value.rs`: an endpoint `[::ffff:10.0.0.9]:51820` was compared as IPv6 and not found in an
   IPv4 tunnel. It is now taken as the IPv4 address, with a test.
5. `src/key.rs`: explicit integer types for the accumulators.

## Unresolved issues / assumptions

- Nothing compiled. Least certain: coercion of `&[]` in the test tables of `tests/syntax.rs` and
  `tests/routing.rs`.
- Behaviour of `wg` and `wg-quick` in the open cases, see above. `docs/validation.md` describes a
  comparison on a test machine.
- Two peers with the same public key are compared as one peer. This is an assumption.
- Not checked: whether a private key belongs to a public key, a peer with the interface's own key,
  the same preshared key on two peers, the text of hooks, addresses behind host names. The full list
  is in the README.
- A file for `wg addconf` with peers only gives `WGA-PRIVATE-KEY-MISSING` as High.
- The list of published keys is not complete.
- RAM figures are estimates.
- `wireguard-conf` and `defguard_wireguard_rs`: licence from crates.io metadata only; one example key
  of each is quoted.
- `libfuzzer-sys`: licence as recorded in the brief, not checked again.

## Registry record

```json
{
  "id": "wireguard-config-audit",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://docs.rs/rusty_wires_conf/0.2.0/src/rusty_wires_conf/file.rs.html",
    "https://docs.rs/wireguard-conf/2.0.0",
    "https://docs.rs/wg-config/0.0.8",
    "https://docs.rs/defguard_wireguard_rs/0.12.7",
    "https://docs.rs/boringtun/0.7.1/src/boringtun/lib.rs.html",
    "https://docs.rs/wiresmith/0.4.5",
    "https://crates.io/crates/onetun",
    "https://crates.io/crates/qanah"
  ],
  "gap": "No crate found audits a WireGuard configuration; the closest parser needs std, stops at the first mistake and keeps both secrets.",
  "target": "PORTABLE_NO_STD",
  "license_review": "DONE",
  "owner": "agent-50",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-wireguard-config-audit",
  "dependencies": [
    {"name": "proptest", "version": "1", "license": "MIT OR Apache-2.0", "optional": "dev"},
    {"name": "libfuzzer-sys", "version": "0.4", "license": "(MIT OR Apache-2.0) AND NCSA", "optional": "fuzz package only"}
  ],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 31,
  "tests": "70 authored, not run: 27 unit, 43 integration including 4 property tests; 1 fuzz target"
}
```
