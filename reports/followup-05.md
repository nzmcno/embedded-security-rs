# followup-05: nvs-inspect, reviewer-27 open issues (2026-12-23)

Method: static editing and reading only. No cargo, rustc, tests, examples or project
scripts were run, and no state-changing git command was used. Nothing has been compiled.
Validation remains **NOT_RUN**. Text edits used the edit tool and shell text utilities;
ESP-IDF sources (Apache-2.0) were fetched read-only from
`raw.githubusercontent.com/espressif/esp-idf/<tag>/components/nvs_flash/`.

| # | Issue | Status |
|---|---|---|
| 1 | Value bytes decoded after an inconsistent header | FIXED for the reported case; one related case open (below) |
| 2 | `EmptyEntryNotErased` stricter than ESP-IDF | DOCUMENTED, behaviour kept |
| 3 | Newer version byte hidden by the state finding | FIXED |
| 4 | First release with item types 0x24/0x28 | RESOLVED: v6.1 |

## 1. Withheld entries

Source: `src/nvs_page.cpp` at v6.1.1. Lines 767-774 (active) and 847-854 (full/freeing)
call `eraseEntryAndSpan` and continue with the next entry; lines 480-493 erase only that one
entry when its header is inconsistent. Lines 785-802 and 866-877 step over the whole span
when only the bitmap is incomplete.

Changes:

- `src/item.rs`: `verified_raw`, `claimed_entries`, `claimed_end`. A CRC-valid header claims
  the larger of its span field and, for variable-length types, `ceil(size / 32) + 1`, clamped
  to the page. `entries_used` returns 1 for every inconsistent item.
- `src/page.rs`: `Entries` tracks the claimed run. Written entries in it become the new
  `EntryRecord::Withheld { location }` and are never decoded into an `Item`. A withheld entry
  that verifies extends the run by its own claim; without this, the value of a real item
  starting inside the run and ending past it would be decoded. `Debug` for `Entries` is now
  hand-written and omits the end of the run.
- `src/finding.rs`, `src/assess.rs`: `Finding::EntriesWithheld { location, withheld }`
  (Medium), emitted directly after the header's own finding; `AuditReport::withheld_entries`.
- `src/summary.rs`: `Summary::withheld_entries()`.

ESP-IDF stepping is kept in this sense: every step ESP-IDF takes inside a run is covered by
the run, so decoding resumes at an entry its walk also visits.

Behaviour change: after `SpanNotWritten` the entries in the span are now reported one by one
(`Withheld`, `Empty`, `Erased`) instead of skipped. The existing tests
`span_entries_not_written` and `span_not_written_reports_each_claimed_entry` (renamed) were
updated for this.

Tests: the requested case is `crafted_payload_after_inconsistent_header_is_withheld` in
`tests/assess.rs` (span 3, then an entry whose item CRC is built with `nvs_crc32`), with a
positive control showing that the same entry is decoded and detected when nothing claims it.
It checks record, item accessor, summary, report and finding output under all three
redaction settings. Other tests cover every kind of claiming header, partly written spans,
run extension, five real items behind a crafted header (count 5), and the page boundary. A
property test varies type, span and size.

## 2. Empty entries

Source: `nvs_page.cpp` lines 674-728. The earlier description was slightly off: on ACTIVE
pages ESP-IDF starts at the first empty entry and keeps going, reading the first word of
each entry and marking non-erased ones erased, until it meets an entry whose first word is
0xFFFFFFFF. It does not stop after one entry.

Decision: document. This is the smaller change (no API or behaviour change). An opt-in would
need a new policy flag and would by default hide leftover data on full pages or past the
first word. The finding is Low severity and carries only a location. Documented on the
variant, in README, `docs/design.md` and the specification; test
`empty_entry_check_covers_all_bytes_and_full_pages` pins the behaviour.

## 3. Version check independent of state

Source: `nvs_page.cpp` lines 70-77 (state copied, then `mVersion < NVS_VERSION` returns
`ESP_ERR_NVS_NEW_VERSION_FOUND`) before the state switch at lines 79-92; `NVS_VERSION` is
0xFE (`private_include/nvs_constants.h` line 30). `nvs_pagemanager.cpp` lines 26-30 return
that error for the whole partition.

`UnknownVersion` (High) is now emitted for every page whose header CRC verifies, before any
state finding for that page. As in ESP-IDF it is not emitted for uninitialized pages (lines
42-66) or on a header CRC failure (lines 67-68). The page still counts once in
`invalid_pages`. Tests: `unknown_version_is_reported_in_any_state`,
`version_is_not_judged_where_esp_idf_ignores_it`.

## 4. Float/double

First released in **v6.1**. Checked `include/nvs.h` for `NVS_TYPE_FLOAT`/`NVS_TYPE_DOUBLE`:

- absent: v5.0, v5.1, v5.2, v5.3, v5.3.6, v5.4, v5.4.5, v5.5, v5.5.1 to v5.5.7, v6.0,
  v6.0.1, v6.0.2, v6.0.3, and the v6.0-dev and v6.1-dev tags;
- present: v6.1-beta1, v6.1-rc1, v6.1, v6.1.1, v6.2-beta1.

The commit is `a5443bbb9450465c2da7939c6a685c85b3380591` (committed 2026-03-31). v6.0.3
and v5.5.7 reject unknown type bytes in `checkHeaderConsistency` (`src/nvs_types.cpp`), so
such entries are invalid there; the initial v5.3 has no such check. Later patch releases of
v5.x/v6.0 could still backport the types.

## Static self-review

- Fixed during review: the derived `Debug` of `Entries` would have printed the run end, which
  can come from a value's span byte; the span field alone was not a sufficient claim when the
  size field is the correct one.
- No new panics: `get`, saturating arithmetic, claims clamped to 126. `withheld_ahead`
  re-walks one run per inconsistent header; runs do not overlap, so a page is walked at most
  about twice.
- Internal `match`es on `EntryRecord` and `Finding` cover the new variants. Both enums are
  `#[non_exhaustive]`, so external matches already need a wildcard.
- Tests were read for E0716: no borrowed view is built from a temporary.
- New expected finding lists were derived by hand from the emission order.

## Still open

- **Lost header.** If a value's header fails its CRC, or is marked erased while its data
  entries stay written, nothing reliable claims those entries. They are examined as headers,
  as in ESP-IDF, and one that passes the item CRC (2^-32 for unrelated data, or crafted) is
  still shown as key, type and size. The issue asked for claims from CRC-verified headers
  only. Honouring an unverified span would hide real items after ordinary corruption. This
  is stated in the crate docs, README, design and specification.
- **Run length.** When a withheld entry verifies, its span or size byte can influence how
  many entries are withheld. No byte is printed, but the count depends on it.
- Items withheld by a crafted header are counted, not assessed: a sensitive key among them is
  not reported, and undefined-namespace or missing-chunk findings may be side effects.
- `NoValidPages` text says no header verifies, also when headers verify but every page was
  rejected for state or version. This predates this change and was left alone.
