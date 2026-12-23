# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 1.12.0, as recorded in `tasks/AGENT_BRIEF.md` (both texts included); not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Documentation read for behaviour, not copied: the manual pages of iptables 1.8.13 and nft, RFC 4890, RFC 4861, the Iptables Tutorial 1.2.1, the Packet Filtering HOWTO, the Docker documentation, IANA registries. The list with addresses is in `../../specifications/firewall-ruleset-audit.md`. The rulesets in the tests are synthetic; two of them imitate the structure that ufw and Docker produce.

**Not read:** the source of iptables, ipset, nftables and the Linux kernel (GPL).
