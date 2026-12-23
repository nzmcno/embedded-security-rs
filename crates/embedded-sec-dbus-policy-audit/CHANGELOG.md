# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the configuration files of a D-Bus bus, one or several together: names, calls, eavesdropping, replies, denies without effect, connections to a session bus, addresses, authentication, user, limits, includes, broken XML, secrets and misleading characters; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After an independent review: more spellings of an allow that lifts a deny; rules with an attribute that has no meaning next to the others are judged; the order of files goes by directories; a prefix with one part is High; `unix:tmpdir=` in a temporary directory is `DBP-PATH-TEMPORARY`; declared encodings that Expat does not know are reported. Not compiled, tests not run.
