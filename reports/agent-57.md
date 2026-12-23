# Report agent-57 — hostapd-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only owned
paths were written; downloads went to the session scratchpad. Small text scripts outside the repository were used to
extract the names of settings from the hostap source, to apply edits and to compare codes with the README. They did not run
any code of the package.

## Decision

| Capability | Decision | Output |
|---|---|---|
| hostapd-config-audit (P2) | CREATE `embedded-sec-hostapd-config-audit` | crate, `specifications/hostapd-config-audit.md`, `tasks/hostapd-config-audit.md` |

`shuli-ap` 0.5.0 has its own typed settings, `wifi-ctrl` 0.3.0 talks to running programs, `lanfold` 0.0.1 is a start of a web
panel, `wifi-station` 0.10.1 writes a file. None judges a configuration. Both halves of the task are included; the
wpa_supplicant half was not dropped.

## Sources read

- hostap, commit `6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5` (2.13-devel): `hostapd/config_file.c`, `src/ap/ap_config.c`,
  `src/utils/config.c`, `wpa_supplicant/config_file.c`, `wpa_supplicant/config.c`, both annotated example files, and parts of
  the WPS, EAP and driver code. BSD-3-Clause. Nothing copied except names of settings and published example secrets.
- Sources of the four crates above. `wpactrl`, `supplicant-rs`, `ucifer` and `uci_rs` by metadata only.
- One example secret each from FreeRADIUS `clients.conf` and an ESP-IDF example.

Not read: the 802.11 and WPA3 specifications (not freely available or not opened). Statements about required management
frame protection rest on hostap's checks and comments.

## Decisions the task left open

- Two functions, one list of findings. No option for ignoring errors: a refused line is reported and the rest is judged.
- "Missing", "unreadable" and "set" are separate states, so an unreadable value never leads to a conclusion from a default.
- A name is evaluated, known without influence (no finding), known but not judged (Info), or unknown (Low).
- `network = {` and similar are High, because the contents are not judged.
- One finding covers all rules for weak secrets. It names the limits, not which one applied.
- EAP passwords are not rated. RADIUS secrets are, because hostapd.conf holds them.
- A static `ap_pin` is Medium although hostapd limits guessing; the published PIN is High.

## Static self-review

Every source file was checked after writing for types, borrows, exhaustive matches and MSRV 1.81. The expected findings in the tests
were derived by hand from the numbered lines of the fixtures.

Changed on the way:

1. `pmf` outside 0 to 2 was reported as refused. wpa_supplicant accepts any number there; it is now "no documented meaning".
2. A second value for the same WEP key is refused by hostapd, not replaced; an empty one removes the key.
3. `group_cipher` accepts one cipher only, in `hostapd.conf`.
4. `cred` and `identity` blocks were skipped without a finding in the first draft.
5. `radius_require_message_authenticator` was missing from the extracted names, because its comparison spans two lines.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: lifetimes of the `&mut dyn FnMut(Finding)` in `Audit`, type inference of
  `&[][..]` in test tables. Formatting was not checked with rustfmt.
- No comparison with a running hostapd or wpa_supplicant.
- Which settings exist and which defaults apply depends on version and build. The crate assumes TKIP support and all options.
- The lists of known names need an update with new hostap versions.
- Combinations that hostapd refuses are reported only in part (README).
- The rating of secrets is simple. The example list has 14 passphrases, 3 keys and 1 PIN; the Raspberry Pi example could not
  be verified and was left out.
- The band is known from `op_class` only.
- Size figures are estimates.

## Registry record

```json
{
  "id": "hostapd-config-audit",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://crates.io/crates/shuli-ap",
    "https://crates.io/crates/wifi-ctrl",
    "https://crates.io/crates/lanfold",
    "https://crates.io/crates/wifi-station",
    "https://git.w1.fi/cgit/hostap/"
  ],
  "gap": "No crate found that reports weak settings in the text of hostapd.conf or wpa_supplicant.conf",
  "target": "PORTABLE_NO_STD",
  "license_review": "DONE",
  "owner": "agent-57",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-hostapd-config-audit",
  "dependencies": [
    {"name": "proptest", "version": "1", "license": "MIT OR Apache-2.0", "optional": true},
    {"name": "libfuzzer-sys", "version": "0.4", "license": "(MIT OR Apache-2.0) AND NCSA", "optional": true}
  ],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 32,
  "tests": "22 unit, 39 integration (4 property), 1 fuzz target"
}
```
