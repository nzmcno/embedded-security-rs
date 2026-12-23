# Design

## Structure

| Module | Task |
|---|---|
| `version` | releases, and the nearest compared one |
| `text` | lines of a key file |
| `key` | files, sections, keys, first releases |
| `value` | what a release makes of a value |
| `settings` | the last setting of each key, findings about lines without effect |
| `judge` | what is in effect, and what that means |
| `finding` | results |

## Effect before text

BlueZ hardly complains. A wrong value, a wrong section or a malformed line leaves the default in place, and the service starts. So the crate first finds out what is in effect, and only then judges it. A refused value gives two findings where the default is weak: one for the line and one, without a line, for the default.

A malformed line makes GLib refuse the file. Then nothing else in it is reported, since nothing else counts. Reporting more would suggest that the other lines work.

## Releases

- Each default and each way of reading a value belongs to a release. `value` gets the release as a parameter, `judge` holds the four defaults that changed: `AlwaysPairable`, `Encryption`, `AutoEnable` and `ClassicBondedOnly`.
- Without a release, a value is read as three releases do it. Together they cover every known change except the errors of 5.67 to 5.69 with numbers, which would make almost every number doubtful. For a limited `PairableTimeout` there is an Info finding instead. If the results differ, there is a finding, and the newest way is judged.
- Without a release, a setting that protects gives a finding if older releases do not use it. For `ClassicBondedOnly` and `AlwaysPairable` it is Medium, because without them the result would be High. For the others it is Info, like the default they replace.
- The oldest compared release is 5.22. Up to 5.50, BlueZ allows pairing without an agent after each start. That is High, like `AlwaysPairable=true` later, also if `PairableTimeout` limits it: the device is open to everybody during that time.

## Decisions

- **Two kinds for unbonded input.** One for the line that says so, one for the default. The second can be wrong for a package of a distribution, and callers may want to treat it differently.
- **Defaults are reported.** They are what most devices run with. Those of the newest release are Info, except for unlimited pairing, which is Low.
- **No judgement across files.** The API takes one file. Taking three would need a rule for files that the caller does not have.
- **Keys without a judgement are listed, not checked.** Checking their values would need the ranges of about 70 keys that have mostly nothing to do with the purpose.
- **Letter case is the only spelling that is recognised as a mistake.** Other typing errors are unknown keys, Low, and the default of the intended key is judged anyway.
- **Escapes are not resolved.** No accepted value needs one. A value with a backslash is reported as refused.
- **Own limits:** more than an hour of visibility is long, a day or longer counts like no limit.

## Severities compared

- High: `AlwaysPairable=true`, `JustWorksRepairing=always`, open input, no permissions in GATT. In each case nobody is asked. Network connections without encryption are High as a missing protection, `SecureConnections=off` is Medium as a weaker one.
- Unlimited visibility is Medium: it helps to find the device, but since 5.51 pairing still needs an agent.
- Unlimited pairing is Low: it is the default, and the agent decides. Where no agent is needed, there is a High finding of its own.
- Experimental interfaces are Low, test interfaces Medium, since `bluetoothd(8)` says that these are for nothing but tests.

## Relation to other packages

`embedded-sec-rauc-config-audit` has a larger reader for the same file format. This crate has its own smaller one: no lists, no escapes, no named groups. `embedded-sec-ble-pairing-audit` judges recorded pairings, this crate the configuration of a host. There is no dependency between them.

## Alternatives not chosen

- Asking `bluetoothd` over D-Bus: shows the real state, but only on the running device.
- A general reader for INI files: comments, repeated keys and letter case differ from GLib.
- A parsed configuration in the API: it would hold `SIRK` and names.
