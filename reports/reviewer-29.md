# reviewer-29 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests,
examples or scripts were run; no state-changing git commands. Every
"compiles" judgement below is an **estimate**, not a compilation result.

Assigned crate: `embedded-sec-ndp-observation`.

## embedded-sec-ndp-observation

Read: `Cargo.toml`, `src/{lib,addr,checksum,error,finding,mac,message,monitor,option,state,validate}.rs`,
`tests/{common/mod,parse,monitor,properties}.rs`, `examples/watch_segment.rs`,
`fuzz/{Cargo.toml,fuzz_targets/observe_ndp.rs}`, `README.md`, `docs/{design,validation}.md`,
`THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`.

### Definite errors fixed: 3

| File:line | Issue | Fix |
|---|---|---|
| `tests/parse.rs:80` | `let m = parse_ndp(&na(0xC0, HOST, None)).expect(..)`: the `Vec` temporary is dropped at the end of the `let` while `m` (which borrows it) is used on the next lines (E0716; no temporary lifetime extension through a call argument). | Bind the vector to a local `rs_flags` first. |
| `src/monitor.rs:414` (`observe_message`, RA branch) | RA Source Link-Layer Address options were never learned as neighbour bindings. README ("NS/RS/RA SLLA applied"), `docs/design.md` and `LearnSource::RouterAdvertisement` document it, and `tests/monitor.rs::first_full_ra_learns_state_and_reports_new_router_only` asserts `m.neighbor(&ROUTER)` with `learned_from == RouterAdvertisement` — the test would fail. | After `observe_ra`, call `learn(meta.source, mac, LearnSource::RouterAdvertisement, None, ..)` for `summary.slla`. Re-checked every RA test (router TTL / expiry counts, eviction, overflow, time going backwards, redirects): unaffected (default neighbour TTL 0, no conflicting router MACs). |
| `src/validate.rs` | `Violation` is the `Err` type of `validate` but did not implement `core::error::Error` (standards/api.md). | `impl core::error::Error for Violation {}`. |

### Checked and found consistent

- RFC wire formats (fetched from rfc-editor.org: RFC 8781, 4191, 8106, 8910; RFC 4861 from knowledge): RA fixed fields and flag bits (M 0x80, O 0x40, H 0x20, Prf 0x18 → `>> 3`, P 0x04), NS/NA/Redirect offsets, NA R/S/O bits; option length in 8-octet units with length 0 rejecting the whole message; PIO length 4 and field offsets (prefix length, L/A/R, valid @4, preferred @8, reserved @12, prefix @16); MTU length 1; RIO length 1/2/3 by prefix length, reserved preference ignored (error), >128 rejected; RDNSS `len ≥ 3 && (len-1) % 2 == 0`; DNSSL `len ≥ 2`, labels ≤ 63 (rejects 0xC0 compression pointers), names ≤ 255 incl. terminator, zero padding; captive portal NUL padding; PREF64 length 2, 13-bit scaled lifetime × 8 (max 65 528), PLC 0..5 → /96,/64,/56,/48,/40,/32, 6/7 rejected.
- Validation rules vs RFC 4861 §6.1.1/§6.1.2/§7.1.1/§7.1.2/§8.1 and RFC 6980 §5: hop limit 255, code 0, checksum, RA/Redirect link-local source, `::` source without SLLA, `::`-sourced NS to solicited-node, multicast targets, S flag with multicast destination, Redirect destination not multicast, target link-local or equal to destination.
- Checksum known answers re-derived by hand with the full pseudo-header (src, dst, u32 upper-layer length, 3 zero octets, next header 58): RS 8 octets fe80::2 → ff02::2: fe80+ff02 = 1fd82 → fd83; +2+2 = fd87; +0008 = fd8f; +003a = fdc9; +8500 = 182c9 → 82ca; ~ = **0x7d35**. RS + SLLA 02:00:00:00:00:01 (len 16): fd87+0010+003a+8500 → 82d2; +0101+0200+0000+0001 = 85d4; ~ = **0x7a2b**. Both correct.
- Compile risks flagged by the author:
  - `Some(&array)` as an `Option<&[T]>` struct-literal field (tests, example, doc): the field's expected type propagates through the `Some` constructor call to its argument, which is then a coercion site; compiles.
  - `Ipv6Addr` constants as patterns in `matches!`: core 1.81 `ip_addr.rs` (fetched) has `#[derive(Copy, Clone, PartialEq, Eq, Hash)]` on `Ipv6Addr`, no manual `PartialEq`; `MacAddr` derives `PartialEq, Eq`. Structural match OK.
  - const fn `Finding::severity` → `change.severity()` on `&ConfigChange` (const fn, `&self`): OK.
  - `index.and_then(|i| self.routers.get_mut(i))`: closure kind deduced as `FnOnce` from `and_then`'s bound, so the reborrow may escape; OK.
  - `slot.is_some_and(..)` on `&mut Option<T>` with `T: Copy`: by-value receiver through auto-deref of a Copy type; OK.
  - `[None; N]` in const fns (`Option<Finding>`, `Option<NeighborBinding>`, etc. are Copy); Debug/Clone derives over generic arrays; `first_chunk` (1.77), `split_at_checked` (1.80), `core::error::Error` (1.81) within MSRV.
- Fixture arithmetic: `RA_FULL` 176 octets with options at 16/24/32/64/88/112/128/152/168; lifetimes 2 592 000 / 604 800 / 3600 / 1800; DNSSL "example.org" 13 wire octets; PREF64 0x0708 → 225 × 8 = 1800 s; DNSSL 255/256/257-octet boundaries; truncation expectations at every prefix.
- Monitor logic boundaries recomputed: flip-flop window inclusive (600 000 → flip-flop, 600 001 → plain change); O=0 claim reported `applied: false` and not applied, and never counted as flip-flop; stale replacement at exactly TTL; prefix expiry inclusive (19 998 → 0, 19 999 → 1 after re-advertisement at 9 999); expired-in-place prefix counted once and re-added as `PrefixAdded`; DAD window inclusive (3000 defended, 3001 not, `expire(3001)` purges 1); simultaneous probe; DAD eviction vs expired-slot reuse; router TTL (999 known, 1999 new, expire 2998/2999); allowlist with optional MAC (mismatch uses link source first, then SLLA; neither present → accepted, documented); deprecation only for authorized routers previously advertising lifetime > 0; lifetime 0 from unauthorized/unknown router; change detection ignores absent options; bounded tables with free → expired → least-recent slot choice.
- Scope: no packet construction/transmission API (`icmpv6_checksum` computes over supplied bytes only). No input-reachable panics found (all reads via `get`/`first_chunk`/`split_at_checked`, bounded loops, saturating counters).

### Open

- Identifiers (IPv6, MAC, RDNSS addresses) are `Debug`-printed in full, consistent with `embedded-sec-arp-observation`; standards/security.md asks to offer truncation or keyed pseudonymisation before export — no helper offered.
- `libfuzzer-sys` license expression UNVERIFIED in THIRD_PARTY_NOTICES (fuzz package only).
- DNSSL with padding only (zero names) is accepted (`Ok(0)`); RFC 8106 implies ≥ 1 name. Lenient by design and pinned by a test.

Compile confidence (estimate): **high** after the fixes.
