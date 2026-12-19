# Specification: pcap-stream (decision record)

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | REUSE (covered by `embedded-sec-capture-records`, this repository) |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |

## Question

MASTER_PLAN.md §3: "Evaluate allocation-free streaming capture file gaps" for classic libpcap files.

## Evidence (2026-12-19, collected by agent-04 for capture-records)

| Candidate | Finding |
|---|---|
| pcap-file 3.0.0 (https://docs.rs/crate/pcap-file/3.0.0/source/src/lib.rs) | Uses `std::io`; MSRV 1.85 |
| pcap-parser 0.17.0 (https://docs.rs/crate/pcap-parser/0.17.0/source/src/lib.rs) | Does not declare `no_std`; writer allocates |
| pcap (crates.io) | Binds libpcap (host only) |

## Decision

The gap is real, and it is already filled by `crates/embedded-sec-capture-records`, which provides an allocation-free classic pcap streaming writer (caller buffers or optional `embedded-io` 0.6) and a bounded no_std reader/validator for both byte orders and both timestamp magics. pcapng is covered separately by `crates/embedded-sec-pcapng-stream`. Creating a third package would duplicate code (DRY/YAGNI), so no `embedded-sec-pcap-stream` package is created.

## Follow-up

If a future consumer needs only the reader without capture metadata types, consider splitting the reader module out of capture-records rather than writing a new one.
