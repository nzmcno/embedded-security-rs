# reviewer-51 — review of embedded-sec-eap-policy

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or scripts of the
repository were run; no state-changing git commands. Every compile statement is an **estimate**.

| Compile errors found | Logic errors fixed | Compiles (estimate) |
|---|---|---|
| 0 | 7 | high |

Sources read: RFC 3748, 4186, 4187, 4851, 5216, 5281, 5931, 9048, 9140, 9190, 9846, 9930 (relevant sections), the IANA EAP
registry (2026-12-03), hostapd at `6ab70d2c` (BSD), `core::str::pattern` of Rust 1.81.0, Microsoft advisory 2743314, and the
CVE records 2003-1096, 2019-9497 to 9499 and 2023-52160. No GPL source was opened.

## Compiling

- `array().map(u8::from_be_bytes)`: the argument type of the function fixes `N`.
- `inspect_err` closures: the parse result does not borrow the observer, so the mutable borrow is free.
- `Method` derives `PartialEq` and `Eq`, so its constants are valid patterns.
- `rsplit_once(['!', '\\'])`: `CharArraySearcher` implements `ReverseSearcher` in 1.81.0.

## Fixed (line numbers after the changes are near these functions)

1. `src/exchange.rs`, `judge_success`: `EAP-SUCCESS-EARLY` (Medium) came for every capture that starts within a TLS session or
   lacks the ServerHello. It now needs the start packet, no gap, and no TLS data from the server.
2. `src/exchange.rs`, `response` and `judge_success`: `EAP-SUCCESS-WITHOUT-METHOD` (High) came although a method was used, if its
   Request was missing or one or two rounds were lost. A Response without its Request, a jump in the identifiers and a
   second method now count as a gap, and the Success must have the identifier of the last Request. Cost: a server or
   attacker that adds one or two gets the Low finding.
3. `src/exchange.rs`, `response`: a repeated Response after the next Request or after the Success gave protocol and TLS
   findings, and after the Success a second Success was counted.
4. `src/exchange.rs`, `offer`: a second handshake after a new start packet was ignored, so an old TLS version could stay
   unreported.
5. `src/exchange.rs`, `request`: an Identity Request that reuses the last identifier of a cut-off session gave an anomaly.
6. `src/tls.rs`, `from_extension`: a version list of only GREASE was silent. Now the version is unknown.
7. `src/packet.rs`, `parse_pwd_identity`: a fragment acknowledgement (RFC 5931 section 4) counted as malformed.

Tests: 5 new in `tests/exchange.rs`, 2 changed there; new cases in `tests/parsing.rs` and `src/tls.rs`.

## Findings of a normal session, by hand

| Session | Findings |
|---|---|
| EAP-TLS, TLS 1.3, anonymous | 1 Info |
| EAP-TLS, TLS 1.2, anonymous | 1 Low, 1 Info |
| PEAP, TTLS, TEAP, anonymous | 2 Info |
| the same after a Nak to EAP-TLS | 1 Low, 2 Info |
| the same after a Nak to MD5-Challenge | 1 Medium, 2 Info |

Nothing here is alarming. The table is now in the README as text.

## Ratings and severity

- The advisory on MSCHAPv2 could be read. It confirms that a recorded handshake can reveal the credentials, but names PPTP
  only. The step to EAP is now marked as a conclusion of the crate, and the reason text follows the advisory.
- The other cited sources support their ratings. CVE-2019-9495 is listed in the specification but was not checked.
- High for a Success without a method is defensible, but it is not always an attack: RFC 3748 section 4.2 allows it for guest
  access, and `wpa_supplicant.conf` describes switches that do it on purpose. Added to the README.

## Privacy

No path from a correctly framed packet to a public type was found. `SECURITY.md` said that only single bytes can leak with
misaligned input. That was wrong: an expanded type takes 7 bytes, and a payload read as a Nak shows which byte values occur
in it. Corrected.

## Open

See "Static review (independent)" in the crate's `docs/validation.md`.
