# Report reviewer-05 (independent static review)

Date: 2026-12-19. Method: reading only. Nothing was compiled, formatted, tested or executed, and Validation stays NOT_RUN. Confidence figures are estimates, not compilation results.

Scope: `crates/embedded-sec-dns-observation` and `crates/embedded-sec-dhcp-observation`. I read every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`.

## embedded-sec-dns-observation

Definite errors found: none.

| Location | Issue | Status |
|---|---|---|
| `tests/messages.rs:67` | Author's note: `msg.entries().collect::<Result<_, _>>().unwrap()` relies on inference. The only `FromIterator<Result<A, E>>` impl for `Result` pins `E`, and the `let entries: Vec<_>` annotation pins `V`, so it most likely compiles. | HARDENED: now `collect::<Result<Vec<_>, _>>()`. No behaviour change; not counted as an error. |
| `src/name.rs:61-143` | RFC 1035 compression check. Pointers are matched by top bits `11` with the 14-bit offset `((len & 0x3F) << 8) \| lo`. A pointer to itself or into the current run gives `PointerLoop`; a target after the pointer gives `ForwardPointer`. Each jump strictly lowers `run_start`, so decoding terminates, and `max_pointer_jumps` adds a second bound. The 255 limit counts length octets and the root, not pointers. `0x40..=0xBF` is rejected. | OK |
| `src/entropy.rs` test `log2_non_powers_are_close` | Strict monotonicity of `log2_q10` over 1..255 depends on Q16 truncation error staying below about 2 LSB (the smallest true step is about 5.8 LSB). | OPEN (plausible; unverified until run) |

Also checked and found OK:

- MSRV APIs: `first_chunk`, `core::net`, let-else, `is_some_and`, `core::error::Error`.
- `const fn` bodies, the `[None; N]` Copy requirements, and array derives for generic `N`.
- Derives that tests need: `PartialEq + Debug` on `Entry`, `Record`, `RData` and `Edns`.
- Integration tests assign fields of `#[non_exhaustive]` structs, which is allowed.
- Debug output is redacted for TXT, EDNS options and whole messages.
- I re-derived every fixture offset and expected value by hand: CNAME chain offsets 33/45/51/67, SRV 5060, EDNS extended RCODE 16, entropy 400/500/100, permille 750, escape text, and the 1020-octet text bound.

Compile-confidence estimate: **high**.

## embedded-sec-dhcp-observation

Definite errors found: none.

| Location | Issue | Status |
|---|---|---|
| `src/servers.rs:114-143` | Author's note on the borrow of `match existing { Some(entry) => .., None => self.entries.get_mut(self.len) .. }`. `existing`'s `&mut` is not used in the `None` arm and is not returned from the function. That is NLL problem case #2 (accepted), not #3. `iter_mut().take(self.len)` borrows disjoint fields. | OK: no restructuring needed |
| `src/options.rs:439-450` `advance_field` | RFC 2131 §4.1 order: `options`, then `file` if the overload value is 1 or 3, then `sname` if it is 2 or 3. Only a valid single-octet 52 in `options` is honoured; 52 inside `file` is ignored and tested. | OK |
| `src/analysis.rs:436` `read_options` | `while let Some(item) = options.next()`, where the iterator is not used in the loop body. `clippy::while_let_on_iterator` would fail the documented `clippy -D warnings` run. | FIXED: `for item in options.by_ref()`. Lint only, no behaviour change. |

Also checked and found OK:

- The cookie comparison `&[u8] != [u8; 4]` (std provides that impl).
- `Policy<'static>::DEFAULT` used for `Policy<'_>`, which is covariant.
- `&CONST` promotion for allowlists in tests and the example.
- Slice patterns `[v]` and `[v @ 1..=3]`, and the tuple let-else in `Options::next`.
- MSRV APIs: `split_first_chunk`, `leading_ones`.
- Integration tests use only the public API.
- Debug output redacts `chaddr`, client-id and unknown options.
- I re-derived every fixture by hand: `good_offer` has 8 options, the `file`/`sname` overload offsets are 108/44, `header_and_option_hygiene` yields 8 findings, conflict windows, expiry compaction, the /31 exemption, mask cases and lease boundaries.

Compile-confidence estimate: **high**.

## Files changed

- `crates/embedded-sec-dns-observation/tests/messages.rs` (inference hardening), `CHANGELOG.md`, `docs/validation.md`
- `crates/embedded-sec-dhcp-observation/src/analysis.rs` (clippy hygiene), `CHANGELOG.md`, `docs/validation.md`
- `reports/reviewer-05.md`
