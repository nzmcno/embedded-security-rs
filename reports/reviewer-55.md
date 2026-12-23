# reviewer-55: embedded-sec-ble-mesh-provisioning-audit

Date: 2026-12-23. Independent static review by reading. **Nothing was compiled, run or tested.**

Read: the whole crate and `specifications/ble-mesh-provisioning-audit.md`; Mesh Protocol v1.1 (3.10.2, 3.11.3, 3.11.4,
5.4.1 to 5.5.1, 8.7, 8.13); Mesh Security Overview v1.0 (3.1 to 3.8, 7.5, 8, 9.4); CERT/CC VU#799380; the record of
CVE-2020-26559; the SIG notices on the AuthValue leak and on impersonation (as summaries by a fetch tool); the cited
lines of Zephyr v4.5.1 and ESP-IDF v5.5.7.

## Errors fixed

| Place | Error | Fix |
|---|---|---|
| `src/session.rs` `leave_attempt`, `src/assess.rs` `assess_attempts` | A completed, unprotected attempt before a good one showed only as `MESH-EARLIER-ATTEMPTS` (Low, "not covered") | `Summary::unprotected_attempts`, `unprotected_completed_attempts`; finding `MESH-EARLIER-NOT-PROTECTED` (High if completed, else Low); test |
| `src/assess.rs` `assess_choice` | `MESH-NOT-OFFERED` for an OOB public key although a certificate was announced; 5.4.2.3 counts such a key as available out of band | Not reported if beacon bit 7 or a Records List announces a certificate; test |
| `src/assess.rs` `assess_start` | With an OOB public key, static, short or undefined values were Medium, no OOB value only Low. Tables 3.1 and 3.2 know no weakness for any of them | Low; tests |
| `src/assess.rs`, text of `PublicKeyInBand` | "the device offers no other way" is wrong for a device with a certificate | "the Capabilities name no other way" |
| `src/policy.rs`, `static_oob_vouched` | Did not exclude a value that was used with the old algorithm and a key in band, which an attacker can compute (CVE-2020-26559) | Condition added |
| `src/error.rs` | "never PDU contents" is wrong for a wrongly cut PDU: the first octet is shown | Text; test that errors of correctly cut PDUs show nothing else |
| README, advice | Only network keys were to be refreshed; application keys stay unchanged then (3.11.4). Reuse of a static value was not mentioned. No advice for devices that cannot reach 40 bits | Rewritten |
| README, limits | Joined recordings, Record Response as a leak path for wrongly cut PDUs, copies in memory, certificate known by another way | Added |
| README, table | Zephyr's device compares public keys only with an OOB key (`provisionee.c`:375-387) | Corrected |
| `src/pdu.rs`, design, specification | Section 5.4.1 was given as source of the type values; it refers to the Assigned Numbers | Corrected |

## Answers to the points of the task

- `bit_set!`, `Held`, `Sides`, `get_or_insert`, the borrows in `compare`, the closure with `prop_assert!`, array slices
  and `uniform11`: no error found.
- Tables, sections, field layouts and CVE numbers agree with the sources.
- Verdict: agrees with Tables 3.1 and 3.2 in all 16 combinations. An OOB key with the old algorithm has no known
  weakness there. "If sufficient entropy is provided" is the verdict `DependsOnOobValue`.
- Cut, reordered, repeated and interleaved recordings give `Unknown` or `NotProtected`. Two pieces that fit together without a gap can
  give a favourable verdict; the PDUs do not show it.
- Certificate and the bit in Capabilities: no rule found in v1.1 that the device must set it.
- 40 bits and 3 attempts are labelled as own numbers in README, policy and (40 bits) specification. The severities are
  now labelled as well.
- Withheld octets: no path found for correctly cut PDUs. Errors carry type and lengths only.

## Open

1. Joined recordings, see above. Documented.
2. The session does not notice that a static value was exposed by an earlier attempt with the old algorithm. The new
   finding shows that attempt, but does not name the static value.
3. Not read: Assigned Numbers, v1.1.1, the SIG notices on CVE-2020-26556 and -26557.
4. `registry/` and `tasks/ble-mesh-provisioning-audit.md` may need new counts: 29 finding codes, 4 more integration
   tests (3 in `exchange`, 1 in `parse`).

## Compile confidence

High. This is an estimate from reading, not a compilation result.
