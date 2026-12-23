# followup-04: ble-tracker-detect open items (2026-12-23)

Method: static editing and reading only. No cargo, rustc, tests, examples or
project scripts were run, and no state-changing git commands were used.
Nothing here has been compiled. **Validation: NOT_RUN.**

A previous worker made the edits to `src/fingerprint.rs`, `src/follow.rs`,
`src/rules.rs` and `tests/classify_formats.rs`; the coordinator fixed six
E0716 errors in the last file. This worker checked those edits, corrected
some comments and finished the rest. Resolves the five open issues of
reviewer-26.

## Behaviour changes and citations

| # | Change | Citation |
|---|---|---|
| 1 | DULT payload is a correlation fragment only from 6 octets, otherwise the address is used. New public variant `FragmentRule::RestAtLeast { offset, min_len }`. | draft-ietf-dult-accessory-protocol-01 §3.8 |
| 2 | FMDN 0x40 is `NotIndicated` / `Low` (was `NearOwner` / `Medium`), so the default policy counts it. | Google FHN specification, "Unwanted tracking protection mode" and DULT guidelines |
| 3 | Apple short form matches only the 4-octet body `12 02 xx xx`; other undocumented type-0x12 bodies are `UnknownRegistered`. | AirGuard 2022 §2.2.2, Table 1 |
| 4 | Tile 0xFEEC added, `NotIndicated` / `Low`. 10 built-in rules (was 9); FMDN rules moved from indices 5-8 to 6-9. | Bluetooth SIG `member_uuids.yaml` |
| 5 | Follow span across uncounted periods: behaviour unchanged, now documented and pinned by a test. | PoPETs 2024 §2.4.1 |

## Citation checks (sources read 2026-12-23)

- **DULT §3.8: confirmed, with a limit.** The 6-byte minimum applies when a
  resolvable private address is used; the field then lets the platform
  recognise an owned accessory. It is not a general uniqueness guarantee, so
  using 6 octets as the threshold is a reasoned choice. The code comment says so.
- **SIG list: confirmed.** 0xFEEC and 0xFEED are both "Tile, Inc.". 0xFEEE,
  the negative fixture, is Polar Electro Oy. AirGuard's Tile filter uses only
  0xFEED, so nothing corroborates actual use of 0xFEEC.
- **FHN specification:** only UTP is mapped to a DULT state (separated). UTP
  is activated by a relayed request. EID and address rotate together, every
  1024 s on average.
- **PoPETs 2024 §2.4.1:** three locations / 60 min, 5 / 120, 2 / 30 confirmed.
  Only detections in a threat state are stored; no continuity requirement is
  stated.
- **AirGuard 2022 §2.2.2:** confirms that the nearby state omits the second
  key part. It does **not** print the length value 0x02. AirGuard's source
  only tests "not 0x19". reviewer-26 called `12 02` corroborated by that
  source; this worker could not confirm that.

## Corrections to the earlier edits (comments only)

- `src/rules.rs`: the FMDN comment said the specification ties neither frame
  type to proximity; it does map UTP to "separated". The Apple comment now
  says that 0x02 is not printed in the cited papers. SIG check date updated.
- `src/follow.rs`: a PoPETs quotation was not verbatim; fixed. The Find My
  claim about different keys per state now rests on what the code does
  (address key vs. key-octet key). FMDN 0x40 "rarely reaches T" is now
  "does not alert until UTP" for tags that follow the rotation rules.

## Files brought in line

- `README.md`, `docs/design.md`, `docs/validation.md`, `CHANGELOG.md`,
  `THIRD_PARTY_NOTICES.md`, `src/lib.rs`, `src/classify.rs`.
- `specifications/ble-tracker-detect.md`: table renumbered to 0-9, follow
  rule, threat model, acceptance cases. Also fixed: the S10 row had the
  section numbers of Manufacturer Specific Data (§1.4) and Service Data
  (§1.11) swapped; the code already used them this way round. This one is
  from knowledge of the CSS, not re-read.
- `examples/follow.rs`: now a separated DULT accessory (alerts), a near-owner
  DULT accessory (never alerts) and a Tile (alerts, state not indicated).

## Tests (authored, not executed)

- `tests/follow_rule.rs`:
  - `classified_not_indicated_trackers_follow_by_default_not_separated_only`:
    Tile 0xFEED, Tile 0xFEEC and FMDN 0x40, from bytes to finding.
  - `fmdn_without_utp_forms_a_new_identity_per_eid`.
  - `span_covers_uncounted_near_owner_period`.
  - `near_owner_never_alerts_by_default` uses SmartTag instead of FMDN.
- `tests/proptest_never_panics.rs`: DULT fragment expectation is now
  `payload_len >= 6`; the FMDN property covers 0x40 and 0x41; new property
  `apple_type_12_short_bodies` for bodies of 2..=26 octets.
- Counts by source reading: 36 unit, 32 + 26 integration, 6 properties.

## Static self-review

- `FragmentRule` is matched only in `FragmentRule::extract`, which handles all
  four variants. The fuzz target and other modules do not match on it.
- Every call in the `BUILTIN_RULES` builder chain is a `const fn` on `Copy`
  data; `DULT_MIN_FRAGMENT_LEN` is a plain `u8` constant.
- The only rule index used in code is `BUILTIN_RULES[0]` (DULT, unchanged).
  The table-length assertion is 10.
- New fixtures: AD Length octets and body lengths recomputed by hand.
  Follow-rule expectations stepped through `observe` by hand (span 60 min;
  200 min with 2 h idle expiry).
- No borrowed temporaries outlive their statement in the new tests (E0716);
  no byte-string slices in const initialisers.

## Still open

1. **FMDN 0x40 rarely benefits from change 2.** A tag that follows the FHN
   rotation rules changes identity after about 1024 s, below T in every preset
   (shortest 30 min). It is counted but does not alert until it enters UTP.
2. No cited source prints the Apple length value 0x02. (The furiousMAC
   continuity notes on Find My, checked by the coordinator on 2026-12-23,
   list only the 0x19 form.) Coordinator analysis: S4 §2.2.2 does establish
   that a type-0x12 frame without the full key means "near owner", so only
   the length value is uncertain. If the real value differs, this rule never
   matches and the frame becomes `UnknownRegistered`, which the default
   policy counts. A wrong value therefore errs towards alerting. What does
   suppress alerts is a tracker that falsely advertises the near-owner form,
   a documented limitation of every format with a state bit.
3. Tile's use and layout of 0xFEEC are undocumented.
4. DULT payloads of 6 or more octets that are identical in several
   accessories would still merge them into one identity.
5. A companion's Tile counts at all times and can raise an alert; there is no
   owner-accessory suppression in this crate.
6. FMDN 0x41 without the hashed-flags octet is still accepted, although the
   specification allows omission only outside UTP. Harmless.
7. `tasks/ble-tracker-detect.md` (not owned here) still lists the old test
   counts and "confirm FMDN 0x40 state mapping" as a next action.
