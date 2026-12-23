# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Borrowed records for MUD files (RFC 8520) and the parts of the ACL model (RFC 8519) they use.
- Three-valued evaluation of observed flows with a caller-supplied `Resolver`; `ClassTable` as a simple one.
- Findings `MUD-001` to `MUD-030`.
- Independent static review: stricter URL authorities, thresholds for `MUD-029` and `MUD-030`, `MUD-027` for addresses in
  place of names, completed JSON mapping.
- `MUD-014` also covers a policy whose access lists have no entries.
