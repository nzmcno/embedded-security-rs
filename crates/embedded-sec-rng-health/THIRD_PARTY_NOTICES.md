# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23, `Cargo.toml`, `LICENSE-MIT` and `LICENSE-APACHE` of local copy 1.12.0; its own dependencies not inspected |

No runtime dependencies. No code was copied. The sources of the crates listed in the specification were read to
compare features.

Publications consulted (cited, not copied):

- NIST SP 800-90B, *Recommendation for the Entropy Sources Used for Random Bit Generation*, January 2018, sections 4.2
  to 4.5. https://doi.org/10.6028/NIST.SP.800-90B (US government publication). The values of Table 2 and the worked
  examples of section 4.4.1 are used as test expectations.
- NIST, *SP 800-90B Errata* (potential updates), last updated 2025-05-29.
  https://csrc.nist.gov/files/pubs/sp/800/90/b/final/docs/sp800-90b_errata_potential_updates.pdf
- J. E. Hill (UL), *NIST Special Publication 800-90B Comments*, revision 1.9, December 2019, comments 9 and 10.
  http://www.untruth.org/~josh/sp80090b/UL%20SP800-90B-final%20comments%20v1.9%2020191212.pdf
- Espressif, *ESP32-S3 Technical Reference Manual*, version 1.8, chapter 25.
- Espressif, *ESP-IDF Programming Guide* v6.1.1 for ESP32-S3, "Random Number Generation".
- jitterentropy library, `src/jitterentropy-health.c`: read for its comment on the cutoff formula.
  https://github.com/smuellerDD/jitterentropy-library
- Square root by bitwise search and Bonferroni's inequalities: textbook methods.
