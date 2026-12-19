# Changelog

## Unreleased

- Docs (followup-02): recorded the crates.io `rust_version` check for `embedded-can` 0.4.x (none declared) and `nb` 1.x (1.1.0 declares 1.60). Both are within MSRV 1.81, so the `embedded-can = "0.4"` requirement is unchanged.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `CanId`, `FrameMeta` (classic, remote, FD with DLC→length mapping), payload digest.
- Bit-length / duration estimation (`frame_bits`, `frame_duration_ns`) with stuffing assumptions.
- `CanObserver` with bounded per-ID statistics, allowlist / period / DLC policy, bus-load
  estimate, error-frame bursts and fault-confinement state findings.
- Optional `embedded-can` 0.4 adapter.
