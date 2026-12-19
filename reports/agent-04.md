# Report agent-04

Date: 2026-12-19. Capabilities: `capture-records`, `capture-redaction` (both P0).
Validation: NOT_RUN — nothing was compiled, tested, fuzzed or executed.

## Decisions

| Capability | Decision | Package | Gap |
|---|---|---|---|
| capture-records | CREATE | `crates/embedded-sec-capture-records` | No no_std, allocation-free classic pcap writer into caller buffers / `embedded-io`, nor a bounded no_std reader; `pcap-file` 3.0.0 uses `std::io::Write` (MSRV 1.85), `pcap-parser` 0.17.0 has no `no_std` declaration and only an allocating experimental writer, `pcap` 2.5.0 binds libpcap. |
| capture-redaction | CREATE | `crates/embedded-sec-capture-redaction` | No no_std, in-place, policy-driven frame redaction with conservative fallback; `pcap-anon` 0.1.1 is a host CLI, `crypto-pan` 0.1.0 maps IPs only (MSRV 1.89). |

Evidence URLs and the date are recorded in `specifications/capture-records.md`
and `specifications/capture-redaction.md`.

## Dependencies

- capture-records: optional `embedded-io = "0.6.1"` (MIT OR Apache-2.0; `Write`
  trait API checked on docs.rs 0.6.1). Own write loop because 0.6.1's provided
  `write_all` panics on `Ok(0)`.
- capture-redaction: optional (`pseudonymize`) `hmac = "0.12"`, `sha2 = "0.10"`,
  `zeroize = ">=1.6, <1.9"`, all `default-features = false`, per the
  coordinator's MSRV rule (Rust 1.81). `Mac` API verified against local
  `digest-0.10.7/src/mac.rs`; `sha2-0.10.9` present locally. hmac 0.12 source was
  not available locally; the `hmac::{Hmac, Mac}` re-export and `Hmac<Sha256>`
  usage follow the 0.12 README pattern (UNVERIFIED against 0.12.1 source).
- dev: `proptest = "1"`; fuzz: `libfuzzer-sys = "0.4"`.

## Static self-review (every file re-read as reviewer/compiler)

Fixed during review:

1. `walk::ethernet` VLAN loop allowed three tags although `MAX_VLAN_TAGS = 2`
   (loop ran `0..=MAX` iterations, each consuming a tag). Added an explicit tag
   counter; the unit test `vlan_limit_is_enforced` expects the third TPID
   (offset 20) to be reported as Unsupported.
2. `pseudonym.rs` re-exported `PseudonymKey` as `pub(crate)` unconditionally,
   which would make `pub use pseudonym::PseudonymKey` in `lib.rs` a
   private-re-export error with the feature on. Split into cfg'd `pub use` /
   `pub(crate) use`.
3. Removed a closure with `&mut Ctx<'_>` parameters in `ieee80211_data`
   (lifetime inference risk) in favour of direct calls.
4. Checksum fold comment corrected (bound is ≤ 0x1_0001, not 0x1_FFFE); the
   arithmetic itself was already overflow-free.
5. Intra-doc link to a private fn in a private module replaced by plain code
   formatting; long signatures reformatted.
6. Cargo pins changed to the coordinator's MSRV rule (`hmac 0.12`, `sha2 0.10`,
   `zeroize >=1.6,<1.9`); specification, THIRD_PARTY_NOTICES and README updated.

Checked and believed correct (not compiler-verified):

- No `unwrap`/`expect`/`panic!`/input-derived slicing in non-test code (grep
  plus manual read); all variable-offset access via `get`/`get_mut`,
  `array_at`, `checked_add`/`saturating_add`. Constant indexing only on
  fixed-size local arrays.
- MSRV 1.81 features only: let-else, `is_some_and` (1.70), `#[default]` enum
  variants (1.62), `core::error::Error` (1.81), `dep:` features (1.60). No
  let-chains, no `is_none_or`.
- Const fns: only const-callable operations (`to_le_bytes`, `matches!`,
  `Option::is_none`, struct update from a const fn).
- Hand-derived known answers: pcap headers (LE µs Ethernet, BE ns radiotap),
  record header bytes, metadata encoding, IPv4 checksum 0x8E90 (original) and
  0x7ACD (addresses zeroed), derivations in comments.
- Redacting `Debug`: `SliceSink`, `PcapWriter`, `PcapReader`, `PcapRecord`
  (lengths only), `PseudonymKey` (`[REDACTED]`), `Redactor` (`keyed: bool`).
- Fixtures: locally administered MACs, RFC 5737/3849 addresses, synthetic SSID
  "example"; no real captures.

## Unresolved issues / assumptions

- Nothing compiled; type inference in a few test literals (heterogeneous
  `&[u8; N]` inside tuple arrays coerced to `&[u8]`) relies on expected-type
  coercion and should be checked first if tests fail to build.
- `embedded-io` 0.7.1 (MSRV 1.81) exists; adapter targets 0.6.1 as instructed.
- Reader is strict: rejects pcap < 2.4, non-zero reserved LinkType bits and an
  FCS length without the P bit; may reject some real-world files.
- `hmac` 0.12.1 API not checked against local source (only digest 0.10.7).
- sha2 0.10 on Xtensa: soft backend expected via `cpufeatures`/`cfg-if`;
  unverified.
- Redaction keeps radiotap headers, TCP options, VLAN IDs, ports; IPv6
  Destination Options and Routing headers fall back rather than being masked.
- IPv4 options are zeroed whenever `ipv4 != Keep`, even for `MaskToPrefix(32)`.
- Licence files of dependencies at exact versions not inspected (UNVERIFIED in
  THIRD_PARTY_NOTICES).
