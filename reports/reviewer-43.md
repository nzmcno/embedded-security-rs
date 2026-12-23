# Report reviewer-43: thread-dataset-audit

Date: 2026-12-23. Independent static review of `crates/embedded-sec-thread-dataset-audit`. Nothing was compiled, run or
tested. No state-changing git commands.

## Result

| | Count |
|---|---|
| Definite compile errors | 0 |
| Behaviour errors fixed | 2 |
| Documentation errors fixed | 3 groups |

Compile confidence: high (an estimate, not a compilation result).

## Fixed: behaviour

1. `src/audit.rs`, `check_timing`: `TDA-MISSING-ACTIVE-TS` was Low for a pending dataset. OpenThread drops such a dataset
   when the delay timer expires (`dataset_manager.cpp:933`), and a leader refuses it (`dataset_manager_ftd.cpp:68`). This
   is the same effect for which a missing delay timer is Medium. Now Medium for pending, still Low for active.
2. `src/secret.rs`, `src/audit.rs`: published values were missing.
   - ot-br-posix 9e1af51, `src/rest/openapi.yaml`: network key at line 2337, PSKcs at 2369 and 2474. The dataset at 2474
     has the name, PAN ID, extended PAN ID and network key that the web form presets. Its PSKc is therefore probably the
     one that the preset passphrase gives; I did not compute that.
   - Zephyr v4.3.0, `modules/openthread/Kconfig.thread`: name `ot_zephyr`, PAN ID 0xABCD. Its network key has no default.

## Fixed: documentation

1. **Redaction.** With damaged framing, a secret can be read as any element. A key TLV with type 3 is returned and printed
   completely as the network name, if the dataset has no other name. README, design and specification named only a type,
   a length or (part of) the name; the crate documentation said nothing and `Dataset` was called safe to print. Offsets
   can depend on secret bytes too. Now a highlighted paragraph in the README and a section in `src/lib.rs`. A new test
   pins the limit.
2. **Differences from OpenThread that were not stated:**

   | Input | OpenThread v2026.12.0 | Crate |
   |---|---|---|
   | Name with overlong UTF-8, surrogates, values above U+10FFFF | accepts (`string.cpp:382-439`) | `TDA-NAME-INVALID` |
   | Empty name | build option | `TDA-NAME-INVALID` |
   | Channel mask with other pages only | 2.4 GHz build refuses (`meshcop_tlvs.cpp:151`) | at most `TDA-CHANNEL-NOT-IN-MASK` |
   | Channels 1 to 10 on page 0 | build for both bands accepts (`mle_tlvs.cpp:279`) | `TDA-CHANNEL-RANGE` |
   | Empty dataset | valid, deletes the stored one | `TDA-E-EMPTY` |
   | Values longer than expected | accepts, except the name | `TDA-E-LENGTH`; was stated, but not in the README |

3. **Meaning of findings.** Missing PSKc: a border agent that never had one uses 16 zero bytes (`border_agent.cpp:177-178`,
   `key_manager.cpp:210`). Commercial commissioning without bit `R` keeps devices without CCM from becoming routers
   (`mle_ftd.cpp:90-97`). Delay timers are Low although OpenThread changes them; the definition of Medium now says so.

## Checked and found correct

- TLV types, short and extended length, duplicates, minimum lengths, maximum 254, timestamp fields, mask bit order.
- All policy masks and their polarity, the default for a missing second byte, limits of 2 h, 672 h, 30 s and 72 h.
- `TDA-SP-THRESHOLD-UNUSED` and `TDA-SP-NON-CCM-ROUTERS` follow `mle_ftd.cpp:87-109`.
- `MAX_FINDINGS` = 26: secrets 2, identity 4, channels 3, timing 3, policy 12, structure 2. The dataset in the test
  reaches all 26 and has 117 bytes.
- All 21 example constants are at the cited places. ESP-IDF v6.0 and master have the same defaults as v5.5.1.
- With intact framing, truncation, wrong lengths, duplicates, extended lengths and bad digits give no secret byte.
  `SecretStatus` tells what the documentation admits. There is no comparison with a value from the caller.
- Fixtures: two invented ASCII secrets, otherwise published examples.
- A dataset from `dataset init new` gives one Low and three Info findings. That is usable.

## Open

1. A version threshold too high for every current router is not reported (now documented).
2. The PAN ID 0xdead of the ot-docs guide is not listed; the name, extended PAN ID and keys of that guide are.
3. Whether a missing PSKc should be High. It depends on what the device had before, which the dataset does not show.
4. Least certain for compilation: type inference in the test tables that start with `&[...][..]`, and comparisons of a
   `Vec` with `[]`. I expect both to compile.
5. The Thread specification was not read. The table of other crates in the specification was not checked again.
