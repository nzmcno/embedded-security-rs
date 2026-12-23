# reviewer-91 — ipsec-config-audit

Date: 2026-12-23. Scope: `crates/embedded-sec-ipsec-config-audit` and `specifications/ipsec-config-audit.md`, both by agent-91.
Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were run; no state-changing
git commands. The compile statement is an **estimate**.

| Package | Compile errors | Dangers without a finding or too low | Compiles (estimate) |
|---|---|---|---|
| embedded-sec-ipsec-config-audit | 0 definite found | 7, repaired | about 85 % |

Tests after the review, counted by text search: 45 unit, 58 integration (5 of them property tests), 1 documentation example,
1 fuzz target. None was run. The crate now has 87 finding codes (before: 85).

## Sources

- docs.strongswan.org (CC BY 4.0): swanctl.conf, strongswan.conf, identities, proposals, security recommendations, route-based
  VPN, introduction, FAQ
- manual pages of `ipsec.conf`, `ipsec.secrets` and others on manpages.debian.org
- release announcements of 6.1.0 and 6.2.0, file `NEWS`

No source code, test or example configuration of strongSwan, Libreswan or Openswan was opened.

## Fixed

| Place | Before | Now |
|---|---|---|
| `src/text.rs`, addresses of the peer | a gateway next to `%any`, a network, `rightallowany` or as `%host` counted as "from anywhere": `IPS-PEER-ANY-NAME` Low, `IPS-NO-TRAP` missing | two questions, "is a host named" and "are others let in": High, and the trap is checked |
| the same | a pre-shared key without an identity for a network, and `remote_ts` for everything from a network, were silent | `IPS-PSK-SHARED`, `IPS-REMOTE-OPEN` |
| `src/text.rs`, identities | `0.0.0.0/0`, `fqdn:*` and similar counted as a name | count as any name |
| `src/swanctl.rs`, `src/ipsec_conf.rs`, rules without a tunnel | `mode = drop` or `pass` without a trap was silent | new `IPS-RULE-NOT-INSTALLED`, Medium for `drop`, Low for `pass` |
| `src/swanctl.rs`, marks and interfaces | `interface`, `if_id_in` or any mark suppressed `IPS-NO-TRAP`; an ID of 0 in a child did not replace that of the connection | only `if_id_out` suppresses it; a mark for outgoing traffic makes it Info |
| `src/swanctl.rs`, lifetimes | `life_time = 0` alone was silent | `IPS-NO-REKEY` |
| `src/policy.rs`, `src/ipsec_conf.rs`, sides | `left` was always this device, only a sentence in the limitations | `Policy::with_own_side`, new `IPS-SIDES-ASSUMED` (Info) if `left` names an address and the policy is silent |
| `src/auth.rs` | `ike:` in the middle of `auth` gave a wrong alarm | read as documented |
| `src/ipsec_conf.rs`, quoted values | lines that continue a value were read as settings | skipped. The value stays High, since only its first line is judged. Joining needs a copy |
| README, step 5 | advised a child with `mode = pass`, without the trap that installs it: the owner could be locked out | trap named, and the order of the steps |
| `THIRD_PARTY_NOTICES.md`, specification | the documentation was listed as GPL | CC BY 4.0 |

Tests: two new unit tests and five new integration tests, and further cases in existing ones. Ten codes that only unit tests
covered now have an integration test. The fuzz target and one property test now use `with_own_side`, too.

## Checked without error

| Topic | Result |
|---|---|
| Fingerprints of published secrets | all 18 calculated again with another script from the published pages, all match. No further published secret was found on the pages read |
| Names of settings | connections and children agree with the documentation |
| Defaults | `version` since 6.1.0, `remote.auth` and default proposals since 6.2.0, `revocation`, flood limits, `accept_crls`, `hash_and_url`. A policy without a version uses the worst known one |
| Expected values | the new and changed tests; most cases of `typical.rs`, `swanctl.rs`, `ipsec_conf.rs` and `syntax.rs` |
| Output | findings hold no text of the input and no length of a secret |
| Stack | the README states about 15 KB plus 2 KB, and 24 KB free for a task. This is a calculation, not a measurement |

## Open

| Issue | Effect |
|---|---|
| Sides without a hint | the address of this device in `right`, and `left` missing or `%any`: no `IPS-SIDES-ASSUMED`. In the README |
| A single `id` in `secrets.ike` | may be the name of this device, so that the key fits every peer. No finding. In the README |
| Pre-shared key, any identity, one fixed address | no finding. In the README |
| Second `remote` section without `id` | High, also if the first one names the peer. May be too strict |
| `cacerts`, `ca_id`, `rightca` | not judged. A CA for one gateway makes the High finding harmless |
| Not documented | 0 for flood limits and for lifetimes in `ipsec.conf`; which repeated value counts; `leftauth` next to `authby`; `start` for `pass` and `drop` |
| `IPS-SECRET-PUBLISHED` | no test with a real published text, since these are not copied |

## Not checked

- Nothing was compiled or compared with a running strongSwan, above all not how it goes on after a syntax error.
- The names in `strongswan.conf` beyond those that are judged.
- Patched versions of router vendors, and Libreswan or Openswan.
- Sizes, stack use and run time.
