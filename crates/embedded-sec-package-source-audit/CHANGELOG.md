# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the package sources and options of opkg (OpenWrt and Yocto), apt (`*.list`, `*.sources`, `apt.conf`) and apk (repositories, configuration), several files in the order of the package manager, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Static review: for the opkg of OpenWrt, switches with `0` that lower a check count as on; `force_checksum` makes a missing check of certificates serious; `force_signature` and `no_check_certificate` are unknown options for Yocto; names in quotation marks and options for the verifier are judged. apt: values and addresses in quotation marks, settings for one program or host as serious as for all, `RootDir`, `Dir::Bin::Methods`, `Assert-Pubkey-Algo`, `SSLKey`, `DSelect::Options`, `Ignore-Trust-Violations`. apk: `allow-untrusted` counts with every value except `no`. Hooks: programs behind `timeout`, `env` and similar. The repair table was corrected.
