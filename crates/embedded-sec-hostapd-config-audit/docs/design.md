# Design

## Structure

| Module | Task |
|---|---|
| `text` | encoding, lines, comments, words, escapes and hexadecimal digits |
| `eap` | meaning of `phase1`, `phase2` and `ca_cert` |
| `value` | numbers as both programs read them, key management methods, ciphers |
| `secret` | rating of secrets, published examples |
| `field` | settings that are evaluated, sets of them |
| `names` | settings that are known but not evaluated |
| `hostapd`, `supplicant` | reading of one file, conclusions for each network |
| `finding` | results |

Each file is read line by line. A small state holds what is known about the current network. When the network ends, `judge` draws the conclusions and the state starts again. This is why the number of networks is not limited.

## Decisions

- **Findings, no parsed configuration.** A parsed form would have to hold or omit the secrets.
- **Two functions, one list of findings.** The files share the cryptographic settings but not the syntax: hostapd accepts no indentation and reads `wpa=yes` as 0; wpa_supplicant accepts comments behind a value and refuses `ieee80211w=yes`.
- **Three states for a setting:** missing, unreadable, set. Only a missing one leads to conclusions from a default.
- **Three classes of names:** evaluated, known without influence, and known but not judged. The last class gives an Info finding, and any other name a Low one. So the audit does not stay silent about a setting that it does not understand. The exception are groups of radio settings such as `he_*`, of which only the beginning is listed.
- **Files are judged as if errors were ignored,** although the programs then refuse the file. The owner sees all problems at once.
- **Values for the whole file first.** `driver` and `op_class` in `hostapd.conf`, and `pmf` in `wpa_supplicant.conf`, count for networks before them. hostapd's are searched in advance; for `pmf` the whole reading runs twice, the first time without output, because only this shows which lines are outside of blocks. The first reading also finds the lowest `priority` of a protected network. This one number is enough for `HCA-WEAK-PREFERRED`, so the number of networks stays unlimited and their order does not matter.
- **An exact start of a block.** `network = {` would otherwise be read as a series of unknown settings, and a network without protection would not be noticed. It is High because nothing in it was judged.
- **Severities follow the protection that is left.** Less protection never ranks below more, and a weak default ranks like the same weakness written out. A test in `finding` holds the order.
- **One finding for a weak secret.** Separate findings for length, digits and variety would reveal more about it.
- **Words are searched, not split.** wpa_supplicant finds `tls_disable_tlsv1_0=0` in `phase1` at any position, also inside a longer word. `text::Decoded` gives the bytes of a value one by one, whatever its form, and the search compares them. Nothing is stored; only the resulting `Phase1` and `Phase2` stay until the block ends. The methods in `phase2` follow other rules, and EAP-TTLS reads them in another way than PEAP, so there are two results.
- **Conclusions about a login wait for the end of the block.** Whether a word matters depends on `eap` and `key_mgmt`, which may come later.
- **Two kinds for an inner password in plain text.** The severity depends on the kind alone, and it matters whether the server is checked.
- **`HCA-CA-UNUSABLE` is not a missing check.** The login fails, so nothing is lost at once. The danger is the repair: without the line the login works and nobody checks the server. The message says so.
- **No finding "the file contains secrets".** It would be there for every correct configuration with a passphrase and say nothing new.
- **Sets of settings are a type of their own.** `FieldSet` has 128 bits. A constant that is checked when the crate is compiled makes sure that every listed setting has one, so the shift cannot overflow.
- **Names of `p2p_*` settings one by one.** With the beginning only, neither a real setting nor a misspelled one gave a finding.
- **PSK default for clients.** The default of `key_mgmt` allows passphrase and 802.1X. The other settings of the block decide which one is judged.

## Alternatives not chosen

- A dictionary of common passphrases: large, never complete, and a false comfort.
- A finding for each refused combination: hostapd reports them itself when it starts.
- `Option` for the kind of file, guessed from the text: a wrong guess would hide findings.
