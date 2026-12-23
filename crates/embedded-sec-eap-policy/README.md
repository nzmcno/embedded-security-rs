# embedded-sec-eap-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Reads the EAPOL frames or EAP packets of an 802.1X login (wired or WPA-Enterprise) and reports which EAP methods the
server offers, which the client refuses, and which one is used, measured against a policy. For authorized, defensive use:
your own network, or a device you develop.

**It sends nothing and builds no packets.** The caller supplies the bytes.

**It returns no authentication values.** Challenges, responses, hashes, nonces, MICs and keys are skipped, and an
identity is reduced to a class such as "anonymous". See `SECURITY.md`.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |

## Example

```rust,ignore
use embedded_sec_eap_policy::{assess, EapPolicy, Exchange};

let mut exchange = Exchange::new();
for frame in frames_of_one_client {
    // Starts at the EAPOL version byte. For bare EAP packets: `observe_eap`.
    // Unreadable frames are counted and reported by `assess`.
    let _ = exchange.observe_eapol(frame);
}
assess(&exchange, &EapPolicy::new(), |finding| {
    println!("{:?} {finding}", finding.severity());
});
```

Pass the packets in the order they were sent, from both sides, and use one `Exchange` per client. The crate does not look
at addresses. `examples/audit_session.rs` contains a whole session.

## Reading the results

**No finding does not mean a safe configuration.** The most common real weakness is invisible here: a client that does
not check the certificate of the server gives its login data to any access point with the same name, and the exchange looks
the same. Check that in the configuration of the client:

- wpa_supplicant: set `ca_cert`, and `domain_suffix_match` or `domain_match`. Without `ca_cert` or `ca_path` the
  certificate is not verified.
- ESP-IDF: call `esp_eap_client_set_ca_cert` and `esp_eap_client_set_domain_name`. In the version read (commit
  `910013c2`), mbedTLS runs with `MBEDTLS_SSL_VERIFY_NONE` if there is neither a CA certificate nor the certificate
  bundle. `esp_eap_client_set_eap_methods` limits the methods.

Also:

- **The inner method of a tunnel is encrypted.** PEAP, TTLS, TEAP and FAST may carry MSCHAPv2, GTC or a plain password.
- **Offered is not used.** The text of a finding says "offered", "requested by the client" (in a Nak) or "used".
- **"Used" means that the client answered**, not that the login worked.
- **One session is a sample.** A server offers its next method only after a Nak, and may treat other users differently.
- **Unrated is not fine.** `EAP-METHOD-UNKNOWN` says that this crate has no opinion. After checking the method, list it in
  `EapPolicy::allowed`; the list then has to name all accepted methods.

| Code | Severity | Meaning |
|---|---|---|
| EAP-METHOD-BELOW-POLICY | High, Medium, Low | rated below `min_rating`. Weak: High if used, else Medium. Others: Medium if used, else Low |
| EAP-METHOD-NOT-ALLOWED | Medium, Low | missing in `allowed`; Medium if used |
| EAP-METHOD-UNKNOWN | Medium, Low | no rating; Medium if used |
| EAP-DOWNGRADE | High, Medium, Low | after a Nak the server offered a method with a lower rating: weak, legacy, other |
| EAP-SUCCESS-WITHOUT-METHOD | High | Success although no method was used |
| EAP-SUCCESS-UNEXPLAINED | Low | the same, but packets seem to be missing from the input |
| EAP-SUCCESS-EARLY | Medium | Success in a TLS-based method before the ServerHello |
| EAP-TLS-VERSION-SELECTED | High, Medium | server chose a version below `min_tls`; High below TLS 1.2 |
| EAP-TLS-VERSION-OFFERED | Medium, Low | client offers a version below `min_tls`; Medium below TLS 1.2 |
| EAP-TLS-UNKNOWN | Low | the version of one side is not known, or its list has an unknown value |
| EAP-CLIENT-CERT-READABLE | Low | EAP-TLS below TLS 1.3 shows the client certificate, unless privacy mode is used |
| EAP-IDENTITY-PERMANENT | Medium | identity looks IMSI-based |
| EAP-IDENTITY-EXPOSED | Low | identity with a user part |
| EAP-IDENTITY-UNKNOWN | Low | identity could not be judged |
| EAP-IDENTITY-REQUESTED | Low | server asks for the permanent SIM identity |
| EAP-IDENTITY-PROVISIONING | Info | identity of a client without credentials (RFC 9965, RFC 9140) |
| EAP-MALFORMED | Medium | packets that could not be read completely |
| EAP-PROTOCOL | Low | departure from the EAP rules; the text says which |
| EAP-REAUTHENTICATION | Low | RFC 6696 was used, which is not evaluated |
| EAP-NO-METHOD | Low | no method was seen |
| EAP-LIMIT | Medium | storage was too small, the findings are incomplete |
| EAP-OFFER-OPEN | Info | the input shows no answer to an offer |
| EAP-SERVER-CHECK-UNSEEN | Info | given for every TLS-based method in use, see above |
| EAP-INNER-METHOD-UNSEEN | Info | given for every tunnel in use |

An exposed identity is fixed on the client: `anonymous_identity="@example.org"` in wpa_supplicant (with your own realm),
`esp_eap_client_set_identity` in ESP-IDF. ESP-IDF sends the user name if no identity is set. The server needs the realm if
it forwards logins.

## Ratings

The ratings and severities are **the judgement of this crate**. No standard ranks EAP methods. Each rating names its
source in `MethodRating::reference`.

| Rating | Methods |
|---|---|
| Weak | MD5-Challenge, OTP, GTC, LEAP, EAP-MSCHAPv2 (types 26 and 29), each outside a tunnel |
| Legacy | EAP-SIM, EAP-FAST |
| Unrated | everything else, including vendor methods such as WPS |
| Conditional | EAP-TTLS, PEAP, TEAP (server certificate check and inner method), EAP-pwd (patched implementation), EAP-NOOB (out-of-band step) |
| Acceptable | EAP-TLS, EAP-AKA, EAP-AKA' |

By default everything below Conditional is reported. Acceptable is not a recommendation; it means that the cited sources
say nothing against the method.

## Resource use (estimates, not measurements)

- No heap, no recursion, no copy of a packet.
- `Exchange` is about 700 bytes and `EapInfo` about 110 bytes on a 32-bit target.
- Work is linear in the packet length.
- Storage for 4 methods with numbers outside the IANA range per set, and 8 different method changes.

## Limitations and unsupported cases

- **TLS version.** Only the first record of the first message is read. If `supported_versions` lies in a later fragment
  or record, the version is unknown. A client without that extension shows only its highest version. Only the first hello
  of each side counts, per method run.
- **Identity classes are guesses from the text.** An encrypted or random name counts as a user part. Names of 14 or 15
  digits, or of 16 digits with a leading 0, 1 or 6, count as an IMSI. A SIM pseudonym made only of digits is taken for a permanent identity. Names that MD5-Challenge,
  LEAP, EAP-GPSK and others carry in their own fields are not judged.
- **TEAP, FAST, TTLS and PEAP with a client certificate** can also show it below TLS 1.3. Only EAP-TLS is reported.
- **EAP-FAST** can set up its tunnel without authenticating the server. The crate does not tell whether that happened.
- The order of methods in a Nak is not kept.
- EAPOL-Key, MKA, announcements and EAP re-authentication are not evaluated.
- The input is not authenticated. Anyone in range can forge EAP packets.
- The EAPOL part follows hostapd and other sources. IEEE 802.1X itself was not read.

Differences from real clients and servers (hostapd/wpa_supplicant, commit `6ab70d2c`):

| Case | hostapd/wpa_supplicant | This crate |
|---|---|---|
| EAPOL length shorter than the EAP packet | tolerated as a workaround for WPS | `EAP-MALFORMED` |
| TLS-based method without flags octet | taken as an acknowledgement | `EAP-MALFORMED`, method counted |
| TLS message length smaller than the fragment | packet ignored | `EAP-MALFORMED`, method counted |
| Same identifier, other content | compared by hash | repetition if the type is the same |
| Success whose identifier does not follow the last Request | ignored | counted; without a method `EAP-SUCCESS-UNEXPLAINED` |
| Vendor methods in a Nak | ignored by the server | reported as requested |
| Unknown EAP code | ignored | `EAP-PROTOCOL` |

## Reused crates vs. new code

All code is new and has no runtime dependencies. `packet-dissector-eap` decodes more fields, but needs an allocator, hands
out identities and challenges, and rates nothing. The comparison is in the specification.

## License

Licensed under either of MIT or Apache-2.0 at your option.
