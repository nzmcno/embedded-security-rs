# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `audit`: findings `DTA-001` to `DTA-053` for U-Boot control trees and Linux device trees.
- After the review by reviewer-67: `DTA-053`, weak options of dm-verity in `DTA-041`, `rng-seed` of zeros is Medium,
  `/config` with a unit address and `required` without NUL are uncertain, long values count in the budget for regions.
- `find_trees`: places of device trees in a larger file.
- `Tree`, `Node`, `Property`: bounded reader for versions 16 and 17 with the lookup rules of libfdt.
