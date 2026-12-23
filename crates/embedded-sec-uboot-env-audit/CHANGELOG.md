# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: parentheses, escaped line ends, blanks before names, `verify` values, four more
  variables with commands, `UEA-078` for backslashes. Not compiled or run.
- Kernel arguments, after the review of `embedded-sec-device-tree-audit`. Not compiled or run.
  - Weak options of dm-verity are reported as `UEA-069`. Before, they counted as a good check.
  - `ro=1` no longer hides `rw`. `selinux=` and `enforcing=` need a number; other values are unresolved
    (`UnresolvedReason::ValueUnclear`).
  - New: `UEA-079` (no console named) and `UEA-080` (1024 bytes or more).
  - An empty `bootargs` counts as "not seen". Blanks in the value of a referenced variable end the argument, and
    all white space of the kernel separates arguments.
  - Text around a reference is no longer searched again for each variable of the same name.
