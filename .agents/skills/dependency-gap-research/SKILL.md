---
name: dependency-gap-research
description: Decide whether an embedded-security capability needs a new package or can reuse an existing crate. Use before writing any new package or adding a dependency.
---

# Dependency gap research

## Inputs
- Capability id and scope row from `MASTER_PLAN.md` §3 / `registry/capabilities.json`.
- Target class (PORTABLE_NO_STD, ESP32_ADAPTER, EXTERNAL_HARDWARE, HOST_ONLY).

## Procedure
1. Search crates.io (`https://crates.io/api/v1/crates?q=<terms>` with a generic User-Agent, no personal data), docs.rs, lib.rs and GitHub with at least three distinct query phrasings (protocol name, RFC/standard number, "no_std" + protocol).
2. For each plausible candidate record: name, exact version, URL, SPDX license, last release date, `#![no_std]` evidence (quote the line or Cargo feature from source — never infer from the name), default features, transitive dependencies of concern, allocation behaviour, maintenance signal.
3. Classify the gap: missing no_std support, missing bounds/validation, missing analysis/policy layer, unsuitable license, unmaintained, or none.
4. Decide: REUSE (fits as is), WRAP (thin adapter adds embedded ergonomics), EXTEND (prefer an upstream contribution; record the proposal), CREATE (verified functional gap), PORT (re-implement from a public spec — never translate copyleft code), HOST_ONLY, HARDWARE_REQUIRED, BLOCKED_LICENSE, BLOCKED_TECHNICAL.
5. Write evidence into `specifications/<capability>.md` §Evidence of gap with the date checked.

## Outputs
- Candidate comparison table, decision, one-sentence gap statement, dependency list with versions and licenses.

## Stop conditions
- Stop and record REUSE when a candidate fully covers the scope under an acceptable license.
- Stop and record BLOCKED_LICENSE when only copyleft implementations exist and an independent spec-based implementation is not feasible.
- Never state "no crate exists"; state "no candidate found with queries X, Y, Z on <date>".
