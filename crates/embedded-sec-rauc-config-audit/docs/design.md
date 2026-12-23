# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines and values of a key file, split as GLib does it |
| `key` | groups and keys of RAUC 1.15.2: form of the value, first version |
| `document` | reads the text once, keeps the last value of each key, reports what is wrong with the form |
| `config` | findings about `system.conf`, except for slots |
| `slots` | findings about slots, boot names and parents |
| `manifest` | findings about a bundle manifest |
| `path` | where a path leads, judged by its text |
| `version`, `finding` | public types |

`Document` has a fixed place for each key of the groups that exist once, and 24 places for groups with a name. It borrows the text and does not leave the crate.

## Decisions

- **No parsed configuration in the API.** It would hold paths, names and perhaps a PIN.
- **Each value is missing, invalid or set.** An invalid value has its own finding. It is not taken for a missing one, so there is no second finding about a default.
- **The version is optional.** Without it, a finding assumes the worst version. This matters for `plain` bundles, for unknown keys and for streaming.
- **One table for the keys.** It has the form and the first version of each. The first versions were read from the sources of the releases.
- **Unknown keys are High for a known version,** because RAUC then refuses the file. Without a version, the key may belong to a newer RAUC, so it is Medium.
- **The text is evaluated in spite of errors.** RAUC would refuse the whole file. The owner should see everything in one run.
- **A line is searched for secrets before it is parsed,** so comments and unknown keys are covered.
- **Slots are compared by class, not by name.** Fallback needs two slots that can be started. The rest of the tree is compared with the slot at the top of each branch.
- **24 groups with a name.** Enough for two systems with several child slots each. More would cost about 300 bytes of stack each (estimate). A file with more gets a finding of severity High, since a silent limit would hide slots.
- **`check-purpose=smimesign` does not count as a limit.** OpenSSL also accepts certificates without any extended key usage for it. It is close to what happens without the key. `any` checks nothing, so it is reported like a purpose for TLS.
- **A repeated key is High, also with equal values.** RAUC refuses the file: it removes each key it knows and accepts no rest, and GLib removes only one of two equal keys.

## Severities compared

- `RAUC-PLAIN-ALLOWED` is High up to 1.15.1, because the check of the signature could be bypassed. From 1.15.2 on, no such way is known, but both advisories concerned this format only, so it stays Medium.
- `RAUC-NO-REVOCATION-CHECK` and `RAUC-OLDER-BUNDLES` are Medium although they are defaults. An old signed bundle with a known weakness is a realistic way into a device.
- `RAUC-SIGNERS-NOT-LIMITED` is only Low: with an own certificate authority for updates, all its certificates are meant to sign.
- `RAUC-REVOCATION-LIST-NEEDED` and `RAUC-STREAMING` are Info. They are no weakness, but the owner has to plan for them.
- Handlers are Info, since many products need them. A handler or certificate in a temporary directory is High: any program on the device could replace it.
- `RAUC-ONE-BOOT-SLOT` is Medium, not High. The device works, but one failed update can end it.
- `RAUC-BUNDLE-HANDLER` and `RAUC-INSTALL-CHECK-HOOK` are Low. The program is signed, but it replaces checks of RAUC.

## Alternatives not chosen

- Reading certificates and revocation lists: other packages do this. Whether they fit the configuration is a question for the device.
- Checking a manifest against a configuration: `compatible` and slot classes could be compared, but RAUC does this itself before it writes.
- A caller-defined policy: more API without a known need. Findings can be filtered by code.
