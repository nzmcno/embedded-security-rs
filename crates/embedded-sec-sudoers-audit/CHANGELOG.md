# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the texts of sudoers files with includes, aliases, tags and `Defaults`, and of `doas.conf`, with a policy for program, version, administrators and shared groups; own table of 400 programs; 163 options of sudo; 70 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After an independent static review: 194 more programs, names with a variant such as `vim.tiny`, and fixed arguments that open an editor or take over prepared files; harmless names only in the usual directories; more serious findings for later commands of a list; CVE-2023-27320; settings of a broken line do not count; a rule for root takes no refusal back; a last rule of `doas.conf` without a line feed is an error; `%h` in includes; more variables and paths. See `docs/validation.md`.
