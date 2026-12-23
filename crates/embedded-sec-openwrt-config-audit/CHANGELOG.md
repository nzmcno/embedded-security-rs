# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the OpenWrt files `wireless`, `firewall` (as firewall4 reads it), `dropbear`, `uhttpd`, `dhcp` and `rpcd`, bounded reader for the UCI text format, results without text of the input, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After the independent static review: new findings `OWA-FW-DEFAULTS-INVALID` and `OWA-FW-RULE-NO-SOURCE`; limits, numbers and unknown protocols are checked; negated protocols, zones with exclusions only, repeated options and nearly complete port ranges are judged as firewall4 reads them; `OWA-FW-RULE-NO-EFFECT` only if both rules are certain; stricter reading of `encryption` and of rpcd passwords.
