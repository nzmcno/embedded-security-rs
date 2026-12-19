# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Classic pcap 2.4 file/record header codecs (both byte orders, µs and ns magic).
- `PcapWriter` over the in-crate `ByteSink` trait with `SliceSink` (caller buffer, chunked streaming), `Vec<u8>` (`alloc`) and `EmbeddedIoSink` (`embedded-io` 0.6) sinks; SnapLen truncation preserving original length.
- `PcapReader` lazy bounded iterator and `validate_pcap` summary.
- `LinkType` / `LinkTypeField` (FCS length bits), `Timestamp`, `CaptureRecordMeta` 28-byte metadata record codec.
