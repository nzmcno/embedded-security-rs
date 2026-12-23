# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `UnprovisionedBeacon`, `parse_pdu` for the 14 PDU types of Mesh Protocol v1.1, `ProvisioningSession` with `Summary`, `Protection` verdict, `EntropyEstimate`, `Policy`, and `assess` with 29 finding codes.
- Independent review: `MESH-EARLIER-NOT-PROTECTED` added; no `MESH-NOT-OFFERED` for an OOB public key if a certificate is announced; static, short and unknown OOB values are Low with an OOB public key.
