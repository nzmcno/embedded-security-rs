# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `mosquitto.conf` and of the ACL file for Mosquitto 1.6, 2.0, 2.1 and an unknown version; 57 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Static review (reviewer-62), logins that were missed or judged too mildly:
  - Up to 2.0, the default listener with `per_listener_settings` and without `allow_anonymous` gives `MOSQ-ANONYMOUS`.
  - 1.6 with a plugin and without `allow_anonymous` gives `MOSQ-ANONYMOUS` instead of `MOSQ-LOGIN-UNCLEAR`.
  - With `per_listener_settings`, the last of `allow_anonymous` and `listener_allow_anonymous` counts.
  - `port` with a malformed number counts as a listener.
  - An unknown version is judged like the worst one: `MOSQ-LOGIN-UNCLEAR` is High for open listeners, a certificate without `cafile` does not count as TLS, the default for the TLS version is reported, and so is `per_listener_settings` when it is switched off again.
- Lines that a broker refuses and that were not reported: `mount_point` without a `listener` line, and `per_listener_settings true` repeated after an option that depends on it (both before 2.1).
- README: the steps for closing an open broker no longer lock out devices if `listener` or `allow_anonymous` is missing in the old file, and name the `cafile` that 1.6 needs.
