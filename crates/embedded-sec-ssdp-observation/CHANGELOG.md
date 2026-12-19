# Changelog

## Unreleased

- `KnownHeader::Cpfn` (`CPFN.UPNP.ORG`) and opt-in
  `SsdpPolicy::with_require_uda20_cpfn` report a multicast `M-SEARCH` without
  it (UDA 2.0 §1.3.2; default off). `KnownHeader::ALL` grows to 19 entries.
  Gap noted by reviewer-21. Unit test added. Not run.

## 0.1.0 — unreleased

- Initial experimental source: bounded SSDP/HTTPU parser (message, line and
  header limits), typed field helpers (`max-age`, `NTS`, `USN`, `LOCATION`,
  IPv4 classification, `SERVER` product token, multicast `HOST`), validation
  findings with caller policy, bounded `DeviceInventory<N>` keyed by `USN`.
- Not compiled, tests not run, hardware compatibility unverified.
