# Report agent-90 — wpa-supplicant-config-audit

Date: 2026-12-23. Phase: research only. No crate was written. Nothing was compiled, run or tested. No state-changing git
commands. Only the three owned documents were written; downloads went to the session scratchpad.

## Decision

EXTEND `embedded-sec-hostapd-config-audit`. The gap check ended there, as the task asks: that crate has a public function
`audit_wpa_supplicant` which reads and judges this file, with tests. The registry entry of this capability says that the
crate covers the access point only; this is wrong and was the reason for the task.

The external crates (`supplicant-rs`, `wifi-station`, `network`, `wifi-ctrl`, `wpactrl`, `supplicant`) do not judge the file.
`supplicant-rs` 0.1.0 contains 74 lines and no function.

## Result

`specifications/wpa-supplicant-config-audit.md` compares the goal with the existing crate, gives 14 facts with their sources,
proposes 14 findings, and lists what changes in the existing code and tests.

Most important gaps in the existing crate:

1. `ca_cert="probe://"` or a malformed `hash://server/...`, together with a name check, gives no finding, although the login
   cannot work. An existing test expects silence for `hash://server/sha256/00`.
2. An open network without `ssid` gives `HCA-OPEN`, but not that it accepts every open access point.
3. `phase1` and `phase2` give only Info: TLS 1.0 switched on, checks switched off and inner PAP are not told apart from
   harmless words.
4. No finding for an open network that is preferred by `priority`, for the login name in the clear, or for secrets in plain
   text.

One assumption of the task was corrected: a block without `ssid` joins only access points without WPA, not all networks.

## Sources read

hostap commit `6eb51e8f` (BSD licence, `COPYING` and `README` read): parts of `wpa_supplicant/{config,events,interworking,
ctrl_iface_unix,ctrl_iface_udp}.c`, `config.h`, `config_ssid.h`, `defconfig`, the example file, the ChangeLog,
`src/eap_peer/eap_{tls_common,ttls,peap,fast}.c`, `src/crypto/tls_openssl.c`. Tags 2.10, 2.11 and 2.12: `eap_peap.c`,
`eap_ttls.c` and `config_ssid.h`, searched for single lines. Nothing was copied. No GPL or LGPL source was opened.

## Not checked

- Versions 2.6 and 2.9; their ChangeLog entries were searched for single words, not read. Changes of the defaults of `ieee80211w`, `pmf`, `sae_pwe`, `sae_groups`, `ocsp`
  and `eapol_flags` between versions.
- TLS libraries other than OpenSSL. EAP-PWD, TEAP and LEAP beyond the parts named above.
- Lynis, OpenSCAP and other tools outside of Rust, beyond one web search. `wpa_core` by its description only.
- The existing tests of the crate were read, not traced again.
- Whether the owner of the existing crate agrees with the proposed severities.
