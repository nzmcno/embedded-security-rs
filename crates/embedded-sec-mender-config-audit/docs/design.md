# Design

## Structure

| Module | Task |
|---|---|
| `text` | characters of a JSON string, escapes resolved without a buffer |
| `json` | strict reader that gives one event after the other |
| `context` | version, program, and how that program reads JSON |
| `key` | the 79 settings: form of the value, versions that know them |
| `document` | reads one file, keeps the last value of each setting, reports what is wrong with the form |
| `settings` | both files together |
| `servers` | addresses, certificates, tokens |
| `client` | the other findings about `mender.conf` |
| `connect` | findings about `mender-connect.conf` |
| `address`, `path` | what an address or a path means, judged by its text |
| `finding` | public types |

`Document` has a fixed place for each setting. It borrows the text and does not leave the crate. A list is kept as the place where it begins and is read again.

## Decisions

- **An own JSON reader.** The crate needs the line of each name, repeated names, names in another letter case, and the text up to an error. The readers without `std` that were found need a newer Rust than 1.81, declare none, or hide some of this. The reader has a fixed state and one bit for each open level.
- **Three ways to read.** Go, C++ and unknown. The same text can mean different things: a wrong type stops one program and is ignored by the other. The version decides, and without one the worse result counts.
- **The caller states what is known about each file.** Most weak settings are defaults. A default can only be judged if it is known that the other file does not set it. `NotSupplied` gives a finding, so an incomplete audit does not look like a good one.
- **A value in the main file hides that of the fallback file,** also a dangerous one. The programs do the same. `MENDER-FALLBACK-REPLACED` says that there are two values.
- **A damaged file is judged up to the error,** but nothing is said about what is missing.
- **One High finding for one cause.** Several servers without TLS are one finding with a count. A wrong type that makes Go refuse the file is not followed by a finding about the default.
- **Unknown names are findings,** since both programs ignore them without a message. Known names in the wrong place have their own code: `HttpsClient.SkipVerify` looks right and does nothing.
- **Strings are searched for secrets** wherever they stand, also below unknown names. After a syntax error, the rest is searched byte by byte.
- **No parsed configuration in the API.** It would hold tokens, addresses and perhaps a PIN.

## Severities compared

Compared with `embedded-sec-rauc-config-audit` and `embedded-sec-swupdate-config-audit`:

- `MENDER-UNSIGNED` is High as in both, although the documentation of Mender calls signatures an additional layer. Without them, the server alone decides what runs on the device.
- `MENDER-PLAIN-HTTP` and `MENDER-CERT-NOT-CHECKED` stay High with a signature, unlike in the crate for SWUpdate. The connection also carries the authentication of the device and the report about its state.
- `MENDER-TERMINAL-ROOT` and `MENDER-FILES-NO-LIMITS` are High for the same reason as a missing signature: they let the server control the device, whatever the signature of updates says.
- `MENDER-PORT-FORWARD-ON` is Medium. It opens the network of the device, but the services there have their own checks.
- `MENDER-TENANT-TOKEN` is only Info. The token has to stand in this file, and the server accepts a new device only after somebody agrees, unless that is automated.
- `MENDER-KEY-REPEATED` is Medium, not High as for RAUC. Mender accepts the file and takes the last value.
- `MENDER-SIGNATURE-BYPASS` is Medium. According to the advisory, the server refuses such artifacts, and the update modules that Mender ships are not affected.
- `MENDER-PATH-UNCLEAR` is High for a key for signatures without a `/` at the start. A relative path, `pkcs11:` or the text of a key probably means that the program does not find the key.
- `MENDER-POLL-TOO-OFTEN` is Low for retries, also for 0. They stop after a few times, while questions for updates without a pause never do.
- `MENDER-CHROOT-CHECK-OLD` is Medium. The change log of 3.1.1 names the improvement.

## Alternatives not chosen

- Reading keys and certificates: other packages do this.
- A caller-defined policy: more API without a known need. Findings can be filtered by code.
- One function for all four files: `mender.conf` and `mender-connect.conf` have different versions and are read by different programs.
