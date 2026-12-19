# reviewer-21: independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests,
examples or project scripts were run, and no git state was changed. The
compile-confidence ratings below are estimates, not compilation results.

Scope: `crates/embedded-sec-mdns-inventory`, `crates/embedded-sec-ssdp-observation`,
`crates/embedded-sec-ntp-observation`. Every file in `src/`, `tests/`, `examples/`
and `fuzz/` was read, plus Cargo.toml, README, docs and THIRD_PARTY_NOTICES.

External sources checked:
- RFC 9327 §2 Table 1 (rfc-editor.org): the mode 6 opcodes.
- The public ntpd `include/ntp_request.h` (GitHub mirror): the mode 7
  constants only.
- UPnP Device Architecture 2.0 (OCF PDF, 2020-04-17): clause 1.
- RFC 6762 §10.2, §17 and §18.14 (rfc-editor.org).

## embedded-sec-ntp-observation

| Location | Issue | Status |
|---|---|---|
| `src/packet.rs` `ControlHeader::is_write_like` | Opcode 31 (unset trap address/port, RFC 9327 Table 1) changes server state but was not flagged. The doc comment also called opcode 9 "save configuration"; RFC 9327 names it "export configuration to file". | **Fixed**: the match is now `3 \| 5 \| 6 \| 8 \| 9 \| 31`, and the doc comment uses the RFC names. |
| `src/packet.rs` tests | No test covered the full opcode table. | **Added** `write_like_opcodes_match_rfc9327`, which covers opcodes 0..=31. |
| `docs/validation.md` | The cross-check list named the opcodes as 3, 5, 6, 8, 9. | **Fixed**: the list now includes 31. A static-review section was appended. |
| Brief's opcode hints | The brief suggested 5 = set trap, 6 = unset trap, 8 = write clock and 9 = set trap. RFC 9327 shows these are wrong: 5 = write clock variables, 6 = set trap, 8 = runtime configuration, 9 = export configuration, 31 = unset trap. The author's table was right except for the missing 31. | Verified |
| Mode 7 monlist | The ntpd header confirms `REQ_MON_GETLIST` = 20, `REQ_MON_GETLIST_1` = 42 and `IMPL_XNTPD` = 3. It also confirms the header bit layout: R 0x80, M 0x40, VN bits 3–5, A 0x80, seq 0x7F, err high nibble, 12-bit nitems and itemsize. | Verified |
| `src/time.rs`, `tests/ntp.rs` | Every offset and delay expectation was re-derived by hand. Known answer: offset 0x4000_0000, delay 0x1_8000_0000. Era rollover gives the same values. Negative delay: -0x8000_0000 with offset 0x4000_0000. A 65-bit delay saturates. Also re-derived: Unix/era KATs, `to_unix_seconds_near` for the 1950, 1970 and 2036 references, root distance 1001 ms, and the 16-field walk bound. | All correct |
| `src/analyze.rs` / README | `ZeroTransmitTimestamp` also fires for non-server modes. The README table says it applies "in a server response". | Open (doc wording) |

Compile confidence: **high** (estimate). No compile errors were found.

## embedded-sec-ssdp-observation

| Location | Issue | Status |
|---|---|---|
| `src/validate.rs` `MAX_CONFIG_ID` doc, README limitations | They said the CONFIGID limit was "paraphrased, re-check". UDA 2.0 §1.2.2 confirms that devices assign 0..=16777215 and that higher values are reserved. | **Doc updated** to cite §1.2.2. |
| README | UDA 2.0 §1.3.2 marks `CPFN.UPNP.ORG` as required in multicast M-SEARCH. The crate does not model it. | Documented as a limitation (open) |
| `src/fields.rs` `parse_decimal_u32` | UDA says recipients ignore leading zeros in BOOTID and CONFIGID. Zero-padded values longer than 10 digits are rejected. | Open (edge case) |
| Policy default | UDA 2.0 marks BOOTID and CONFIGID "Required" on alive messages. `require_uda11_headers` defaults to false. | Open (documented design choice) |
| Everything else | The following checks found nothing: header-array construction with `[empty; H]`, slice patterns, the `strip_*` calls, `rposition`, function-path closures, interleaved const/type generics, the sink trait object, and the borrow in `DeviceInventory::observe`. Every unit and integration test was traced, including fixtures, the `edit` helper, finding order and expiry math. MX 1..=5, MAN with quotes, max-age ≥ 1800 and the per-type mandatory header lists all match UDA 2.0 §1.2–§1.3. | OK |

Compile confidence: **high** (estimate). No definite errors were found, and the only changes were to docs.

## embedded-sec-mdns-inventory

| Location | Issue | Status |
|---|---|---|
| `src/name.rs` `read_name` pointer rule | Verified as correct. A valid RFC 1035 pointer to a prior name always lands before the start of its own run. A target in `[run_start, pointer)` either re-enters the run (a loop) or points into label bytes. So only loops, pointers into labels and forward pointers are rejected. `run_start` strictly decreases on every jump, so the reader terminates. A 16-jump cap is applied on top. | OK |
| `src/message.rs`, `src/finding.rs` | RFC 6762 §17's 9000-octet limit counts the IP and UDP headers. The docs implied it applied to the DNS payload alone. | **Doc fixed**: the check is now documented as slightly lenient. The threshold is unchanged. |
| Author-flagged risks | The findings sink is reborrowed implicitly at every helper call, which is OK. The table scans after conditional `get_mut`/`entry_mut` compile under NLL because no reference escapes. Disjoint-field closure capture covers `self.types` alongside `self.stats`. The slice-vs-array assertions use core impls that exist. | OK |
| RFC 6762/6763 | Checked and OK: QU and cache-flush bits, goodbye TTL 0 with a 1 s grace period, SRV compression (§18.14), and the TXT rules (a single zero octet is an empty TXT, key charset, first occurrence wins, strings starting with `=` are ignored). | OK |
| `ObserveSummary::cache_flush_records` | It also counts known-answer records in queries. RFC 6762 §10.2 sets that bit only in responses. | Open (statistic only) |
| Tests | Traced by hand: the byte offsets of the PTR fixture and the example datagram, FNV-1a("a") = 0xaf63dc4c8601ec8c, 255/256-octet names, 16/17 jumps, and all `tests/inventory.rs` expectations (expiry, goodbye grace, conflicts, watchlist, capacity, ignored-record counter = 4). | All correct |

Compile confidence: **medium-high** (estimate). No definite errors were found. The remaining risk is the more involved borrow/trait-object patterns, which were reasoned through but not compiled.
