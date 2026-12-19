# Report agent-06

Date: 2026-12-19. Capabilities: `dns-observation`, `dhcp-observation` (P0). Decision for both: **CREATE**. Validation: **NOT_RUN** (nothing compiled or executed; no cargo/rustc invoked).

## Research summary

Crate sources were downloaded from `static.crates.io` and `Cargo.toml`/`src/lib.rs` read (no build). Evidence tables are in `specifications/dns-observation.md` and `specifications/dhcp-observation.md`.

- DNS: `domain` 0.13.1 (BSD-3, no_std, general codec, coarse errors), `simple-dns` 0.13.1 (MIT, no_std needs `alloc`), `hickory-proto` 0.26.4 (needs `alloc`), `dns-parser` 0.8.0 (std, 2018), `dnsparse` 0.3.0 (no_std, `pub unsafe fn`, single pointer error), `flex-dns` 1.0.1, `edge-mdns` 0.9.0 (responder on `domain`). None reports typed malformation/suspicion findings.
- DHCP: `dhcproto` 0.15.0 (MIT, needs `alloc`), `edge-dhcp` 0.8.1 (no_std client/server, no overload handling found), `smoltcp` 0.14.0 (0BSD, overload constant only), `dhcparse` 1.0.0 (Apache-2.0, zero-copy, uses `unsafe`, no policy), `littlecore-dhcp` 0.1.0 (client). None provides lease/addressing/rogue-server findings.

Both packages have zero runtime dependencies (dev: `proptest`; fuzz: `libfuzzer-sys`).

## Static self-review (every file re-read as reviewer/compiler)

Fixed during review:
1. Removed `Error::UnsupportedLabelType` (unreachable: length octets 0x40..=0xBF are reported as `LabelTooLong`, documented); spec updated.
2. `Error::ForwardPointer`/`PointerLoop` docs corrected (self-pointer is `PointerLoop`).
3. Derived `Debug` on `Record`, `Message`, `Entries`, `EdnsOptions` would have dumped the whole message/option bytes; replaced with manual `Debug` printing lengths only. TXT and EDNS option contents redacted; DHCP `chaddr`, client identifier and unknown option data redacted.
4. Pointer-rule bug found while designing: "target < pointer position" alone does not prevent loops (pointer into its own label run). Rule is now "target < start of current label run", which strictly decreases and guarantees termination; unit tests cover self, forward, into-own-run and two-pointer cycles.
5. DHCP `view()` closure using `?` with late-inferred return type rewritten with an explicit return type; constant array indexing in `Options::new` replaced by an array literal.
6. Test expectation fixes found by hand-evaluation: `ServerTable::expire` test thresholds; `log2(3)` comment value (1622.96).
7. Spec API sketches aligned with code (`Report::dropped`, `is_well_formed`, `Policy::conflict_window_ms`, `observe(.., window_ms)`).

Checked: no `unwrap`/`expect`/`panic!`/input-derived indexing outside `#[cfg(test)]` (grep), checked/saturating arithmetic, bounded loops, no recursion, MSRV-1.81-compatible APIs only (`first_chunk`/`split_first_chunk` 1.77, `core::net` 1.77, `core::error::Error` 1.81, let-else), `[None; N]` only on `Copy` element types, `#[non_exhaustive]` config structs adjusted by field assignment (allowed outside the crate), imports used.

## Unresolved issues / assumptions

- Nothing compiled: residual type-inference or borrow-check errors are possible (highest-risk spots: `Message::entries().collect::<Result<Vec<_>,_>>()` inference in a DNS test, NLL acceptance in `ServerTable::observe`'s `match existing { .. None => self.entries.get_mut(..) }`).
- Policy defaults (TTL 30 s, 32 answers, entropy 3.80 bits/octet on labels ≥ 20, lease 300 s..7 d, conflict window 10 s) are crate choices, not RFC values.
- DNS answer-name check assumes CNAME-before-target ordering and tracks ≤ 8 names (advisory false positives possible). SRV compressed targets are accepted silently.
- DHCP: RFC 3396 concatenation not implemented; server table keeps only the latest xid per server (approximate conflict detection); BOOTP without cookie rejected; client REQUESTs naming a rogue server id are not flagged (open question).
- RFC section numbers are cited from memory of the public RFCs and paraphrased; a reviewer should spot-check RFC 2131 §4.1 (overload processing order) and Table 3.
- `libfuzzer-sys` license recorded as UNVERIFIED at exact version.
