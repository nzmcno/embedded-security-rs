# Changelog

## 0.1.0 — unreleased

- Initial experimental source: typed config values/entries/table, table-driven rules
  (11 check kinds), value-free findings with bounded buffer, constant-time known-default
  secret check via `subtle`, bounded `sdkconfig` parser, JSON export, illustrative ESP-IDF
  rule set example. Not compiled, tests not run, hardware compatibility unverified.
- `parse_sdkconfig` no longer reports values that an ESP-IDF build does not use: a carriage return inside a line
  (`StrayCarriageReturn`) and an indented assignment (`IndentedAssignment`) are errors, text after `is not set`
  is accepted, and the block of deprecated options never replaces another value (`SdkconfigStats::deprecated`).
- More differences from ESP-IDF removed (reviewer-39): unquoted text is `ConfigValue::Unquoted` instead of `Str`, and
  so is a decimal number with a leading zero; an indented `# KEY is not set` is an error; the markers of the
  deprecated block are found with any white space behind them. New counter `SdkconfigStats::repeated`.
