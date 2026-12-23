# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `mender.conf` and `mender-connect.conf`, each with its fallback file, with the settings and defaults of the update client 2.6.1 to 5.2.1 and of `mender-connect` 1.0.0 to 3.1.1: signatures, servers, certificates, tokens, intervals, terminal, file transfer, port forwarding, secrets in the text; own JSON reader; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: `pkcs11:` for a key for signatures or for `ServerCertificate` is reported, a key for signatures without an absolute path is High, sessions of `mender-connect` before 3.0.0 without a limit are reported also if `StopExpired` is on, `DeviceTier` is checked in both files, a missing `RetryPollIntervalSeconds` is reported for the versions without a default, and short pauses between retries are Low.
