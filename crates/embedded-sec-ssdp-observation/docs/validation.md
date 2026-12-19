# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example observe
cd fuzz && cargo +nightly fuzz run parse_validate_observe -- -max_total_time=600
```

## Hardware validation plan

- Measure `size_of::<SsdpMessage<'_, 32>>()`, `size_of::<DeviceInventory<16>>()`
  and stack use of `validate` on ESP32-S3.
- Receive-only socket bound to 239.255.255.250:1900 on an isolated lab network
  with synthetic advertisers; confirm no transmission.

## Authored tests

- `src/message.rs`: NOTIFY/M-SEARCH/response parsing, bare LF, missing final
  line, start-line errors, header errors, obs-fold, line-length / header-count /
  message-length boundaries, body counting, duplicates, redacted Debug.
- `src/fields.rs`: decimal boundaries (0, u32::MAX, overflow, 11 digits),
  `max-age` variants, NTS, USN forms and type matching, UUID text, LOCATION
  parsing (schemes, userinfo, ports 0/65535/65536, IPv6, zone id, whitespace),
  strict IPv4, address classes at range edges, SERVER token, multicast HOST.
- `src/validate.rs`: Display, MX 0/1/5/6/x, severity aggregation, BOOTID and
  CONFIGID boundaries.
- `src/inventory.rs`: bounded copies, saturating expiry.
- `tests/ssdp.rs`: valid fixtures, missing headers per type, UDA 1.1 policy,
  MAN, max-age bounds, LOCATION checks and length boundary, USN checks,
  duplicates, start-line findings, NTS/HOST, inventory alive/refresh/reboot/
  byebye/update/expiry/capacity/rejections, typed parse errors, redaction,
  proptest never-panic.
- `fuzz/fuzz_targets/parse_validate_observe.rs`.

## Static review (independent)

- Reviewer: reviewer-21. Date: 2026-12-19. Method: reading only; nothing was
  compiled, run or tested.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`,
  `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES. Looked for compile
  errors at MSRV 1.81 (const-generic header arrays, slice patterns,
  `strip_prefix`/`strip_suffix` with `&b".."[..]`, `rposition`, closures
  passed by path such as `<[u8]>::is_empty`, interleaved const/type generic
  parameters, trait-object sink), panics on input, borrow conflicts in
  `DeviceInventory::observe`, and traced every unit and integration test by
  hand (fixtures, `edit` helper, finding order, expiry arithmetic).
- Checked against the UPnP Device Architecture 2.0 PDF (OCF, 2020-04-17):
  §1.2.2 `CONFIGID.UPNP.ORG` devices assign 0..=16 777 215 (2^24 − 1), higher
  values reserved; `BOOTID.UPNP.ORG`/`NEXTBOOTID.UPNP.ORG` non-negative
  31-bit decimal; `CACHE-CONTROL` max-age "should be" ≥ 1800 s; §1.3.2 `MAN`
  is `"ssdp:discover"` with quotes, `MX` ≥ 1 and "should be" ≤ 5, required
  for multicast M-SEARCH; §1.2.3/§1.2.4/§1.3.3 header lists for byebye,
  update and the search response match `validate`. `MAX_CONFIG_ID` doc and
  README limitation updated to cite §1.2.2 instead of "paraphrased, re-check".
- No definite compile or logic errors found; no code changes besides docs.
- Open: UDA 2.0 §1.3.2 marks `CPFN.UPNP.ORG` required in multicast
  M-SEARCH; not modelled (documented in README). UDA says recipients ignore
  leading zeros in BOOTID/CONFIGID; `parse_decimal_u32` rejects values with
  more than 10 digits even if they are zero-padded. UDA 2.0 marks BOOTID and
  CONFIGID "Required" on alive; the default policy does not require them
  (documented design choice).

## Follow-up (coordinator)

- Added opt-in UDA 2.0 `CPFN.UPNP.ORG` requirement for multicast `M-SEARCH`
  (`require_uda20_cpfn`, default `false`) and the `KnownHeader::Cpfn`
  variant; test `cpfn_required_only_when_enabled_and_multicast`. Not
  compiled, not run. Validation: NOT_RUN.
