# reviewer-46 — review of changes made after the independent reviews

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or scripts were
run; no state-changing git commands. Every compile statement is an **estimate**.

Scope: only the changes and the code they touch.

| Package | Commit | Code errors | Changed by this review | Compiles (estimate) |
|---|---|---|---|---|
| http-policy | d06b87c6 | 0 | documentation | high |
| config-audit | d06b87c6 | 0 | validation notes only | high |
| dependency-manifest | d06b87c6 | 0 | comments | high |
| rng-health | b8b23e19 | 0 | documentation, 1 test | high |
| ssh-policy | 63da856c | 0 | comment, 1 test | high |
| crl-inspect | cd01978c | 0 | validation notes only | high |
| tls-policy | cd01978c | 0 | 1 assertion | high |

## embedded-sec-http-policy

Sources: CSP Level 3, RFC 6797, draft-ietf-httpbis-rfc6265bis-22, Chromium.

Correct: fallback `script-src-elem` / `script-src-attr` → `script-src` → `default-src` (§6.8.3); `eval()` uses the last two
only (§4.4.1); nonce, hash and `'strict-dynamic'` cancel `'unsafe-inline'` (§6.7.3.2); first duplicate directive wins;
several policies are combined separately for elements and handlers; HSTS and cookie rules.

Fixed:

- `README.md:33`, `specifications/http-policy.md` (Invariants): the separate evaluation of elements and handlers and
  `'strict-dynamic'` were missing.
- `README.md` (Limitations): `'wasm-unsafe-eval'` and `'trusted-types-eval'` are not evaluated.

Open, extra findings only: `script-src https:` plus `script-src data:` in two policies; `ws:`/`wss:` do not match
`http(s)` in Chromium; Chromium accepts `includeSubDomains=` with an empty value.

## embedded-sec-config-audit

Source: `esp-idf-kconfig` v3.15.0. The claims hold. No input found where the new code errs in the other direction.

Open: `# CONFIG_X is not set` for a non-boolean option is ignored by ESP-IDF, but stored as `Bool(false)`. The type is
not in the file.

## embedded-sec-dependency-manifest

Source: Cargo 1.92.0. `[root]` is inserted as the first package in every lockfile version (`encode.rs` 166-172). A package
without `source` and without a matching path dependency is skipped. How it is resolved again was not checked.

Fixed: `src/lock.rs:210`, `src/error.rs:11` and `:59` spoke of `[[package]]` only.

## embedded-sec-rng-health

The search, the comparison `count >= C` and the window handling are right. Confirmed by hand, default / strict:

- `W = 1024`: `H = 1` 589 / 590.
- `W = 512`, `alpha = 2^-20`: `H = 1` 311 / 311, `H = 2` 177 / 178, `H = 4` 62 / 63, `H = 8` 13 / 14, `H = 16` 3 / 4,
  `H = 32` 2 / 2.
- `W = 512`, `alpha = 2^-30`: `H = 8` 16 / 17, `H = 16` 4 / 5.
- `W = 512`, `alpha = 2^-40`: `H = 8` 19 / 20, `H = 16` 5 / 6, `H = 32` 2 / 3.

Not confirmed: Table 2 for `H` = 0.2, 0.4, 0.6, 0.8 (binary) and 0.5 (non-binary).

Fixed:

- `docs/design.md`, `specifications/rng-health.md`: `C / (W p)` was given as the factor over `alpha`. It is the factor over
  the tail of the published formula. For `H = 16` it is 384, but the rate is 32 times `alpha`.
- README, specification, `docs/validation.md`: strict cutoff added where it was missing.
- `src/cutoff.rs`: new test `strict_cutoffs_for_one_bit_by_hand` (590 and 311).

Open: whether the strict cutoff should be the default.

## embedded-sec-ssh-policy

`src/negotiate.rs:104`: the cases are right. `Some(true)` needs one direction known to be open, `Some(false)` both known to
be closed or strict KEX.

Fixed: the comment said that every failed choice gives `None`. A missing MAC next to a CTR cipher gives `Some(false)`,
which is right, because the MAC does not matter there. New test
`terrapin_exposure_without_a_mac_depends_on_the_cipher`.

## embedded-sec-crl-inspect

`src/assess.rs:143`: condition and severity (Info) are right; 26 kinds fit in `MAX_FINDINGS` (32). README, specification,
changelog and test agree. Only the outer algorithm is judged; a difference gives `CRL-SIGALG-MISMATCH` (High).

## embedded-sec-tls-policy

`src/evaluate.rs:260`: condition and severity (Info) are right. The specification says that a self-issued root gets no
`SignatureHashNotEvaluated`, but only SHA-1 was tested. Assertion added to `weak_signature_hash`.

RFC 4055 §3.1, read for both packages: `hashAlgorithm` defaults to SHA-1, and signers must omit the field when SHA-1 is
used. The citation holds.

## Not verified

- Only Chromium's source was read, not that of other browsers. Kconfig behaviour comes from v3.15.0 only.
- The numbers above are calculations by hand, not output of a program.
