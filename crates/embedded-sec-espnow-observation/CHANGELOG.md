# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `inspect_frame`: metadata of 802.11 action frames, ESP-NOW versions 1.0 and 2.0, three-level guess for protected frames.
- `LinkTracker<L, H>` with a caller-supplied `Baseline` and findings ENO-001 to ENO-016.
- Fuzz target `observe_frames`.
- After the independent review: a finding that does not fit into the buffer is given again; a group address as sender is
  an unknown sender; ENO-003 says how well the earlier frames matched.
