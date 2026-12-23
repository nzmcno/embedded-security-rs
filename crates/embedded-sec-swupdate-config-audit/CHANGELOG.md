# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of SWUpdate's `swupdate.cfg` and of a `sw-description` in libconfig or JSON, following the documentation of 2026.12.1: signatures, hashes, older images, revocation, servers, web server, handlers, scripts, encryption, hardware, fallback, secrets in the text; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review (reviewer-80): `SWU-SIGNER-NAME-BYPASS` is High and covers GHSA-68fx-rv4m-vh4r; new `SWU-SETTING-UNUSED`; hooks are reported in every list; `gptpart` needs a file and changes no layout; `uniqueuuid` changes none either; a later empty value replaces an earlier one; a bracket after `@include` is not lost; files in a list next to a link need a hash; `/var/run` counts as `/run`; stricter loopback addresses; `;` separates ciphers; `digest-provider` is known; names in quotes are not compared in libconfig. README: `trustlist.txt` with GnuPG and CMS, and `forced-signer-name` only with 2026.05.2 or newer.
