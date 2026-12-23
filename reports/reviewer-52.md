# reviewer-52 — wireguard-config-audit

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or repository
scripts were run; no state-changing git commands. Some text edits were made with inline `perl` and `python3` commands.
The compile statement is an **estimate**.

| Package | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|
| embedded-sec-wireguard-config-audit | 0 found | 2 | high |

## Fixed

1. `src/text.rs`, `src/model.rs`, `src/finding.rs`: a text for `wg` with peers only (normal for `wg addconf`) gave
   `WGA-PRIVATE-KEY-MISSING` as High and, for a peer without endpoint, `WGA-PORT-RANDOM` as Medium. The README mentioned
   only the first. Both values are unknown there, not missing. New finding `WGA-INTERFACE-MISSING` (Low) replaces both.
   The old findings stay for `wg-quick`, for a text without peers, and if a line was skipped that may belong to the
   interface (line before the first section, unknown section, interface key under `[Peer]`).
2. `src/text.rs`, `read_field`: hooks in a text for `wg` lowered `WGA-PRIVATE-KEY-MISSING` to Low and gave `WGA-HOOK`,
   although `wg` does not document hooks. They now give `WGA-KEY-QUICK-ONLY` (and `WGA-HOOK-HASH`) only.
3. `README.md`: "Replace it" was too short. For a private key every peer needs the new public key; for a published public
   key the peer needs a new key pair; a preshared key changes on both sides; the tunnel is down in between, which can
   lock out an operator who has no other access.
4. `README.md`, table of open cases: numbers with a sign or leading zeros were "mostly errors". The Windows client accepts
   them (`strconv.Atoi`), as the specification already said. The specification now excludes numbers below zero.
5. `README.md`, "Not checked": an endpoint inside the network of the interface's own `Address` was not listed.

Tests added: `peers_without_an_interface_section`, `wg_runs_no_hook_that_could_set_the_private_key` (`tests/syntax.rs`),
`keys_without_their_name` (`tests/redaction.rs`). Specification, design notes, changelog and validation notes updated.

## Checked without a finding

- `src/key.rs`: byte 31 uses digits 41 and 42 and drops the two stray bits. The panics are reached only from constants and
  tests. The key `AAEC...Hg8=` decodes by hand to 00..0F F0 E1 .. 1E 0F, as `tests/common/mod.rs` says. I found no
  source that prints one key in hex and base64, so that comparison was not made. The hexadecimal keys equal the cross-platform
  page by eye; the base64 keys from wireguard.com, esp_wireguard, wireguard-lwip and the two docs.rs pages were found by
  text search, those of wg(8) and wg-quick(8) compared by eye.
- `Coverage`: disjoint blocks can only overflow at exactly 2^128, so `is_everything` is right. Wide IPv6 prefixes are
  counted as 2000::/3 and sort before the prefixes inside it.
- `check_precedence`: identical, nested and disjoint prefixes, three changes of owner, repeated public keys.
- Later identical prefix wins: cross-platform page and `allowedips.go` (`insert`). More specific wins: `lookup`.
  Paper, sections 2 and 3: one table for both directions, packets to a peer without a known endpoint are dropped, and the
  two published key pairs `yAnz`/`HIgo` and `gI6E`/`gN65`.
- No path from key text to a public type, `Debug`, `Display`, a finding or a panic message, also for a key without its name.
- The five typical configurations give the numbers in the README. A `wg showconf` output of a server with known endpoints
  gives 1 Info (keepalive), if no peer has a default route.

## Open

- Any start hook lowers `WGA-PRIVATE-KEY-MISSING` to Low, also one that only sets firewall rules, which is common on
  servers. wg-quick(8) shows only `PreUp` for the key. Medium, or `PreUp` only, may be better. Now stated in the README.
- `WGA-INTERFACE-MISSING` is also Low for a file meant for `wg setconf`, where wg(8) requires `PrivateKey`. A separate
  `Consumer` for `addconf` would tell the two apart, but changes the API.
- Android exports may contain `ExcludedApplications` and `IncludedApplications`. They give `WGA-KEY-UNKNOWN` (Medium).
- What `wg` and `wg-quick` do in the cases that the manual pages leave open is still unknown.
- Not read: wireguard-tools, the kernel module, the paper beyond sections 2 and 3. The evidence of gap was not checked again.
- `reports/agent-50.md` counts 70 tests and 55 finding codes. There are now 73 and 56. Neither that report nor the
  registry was changed.
