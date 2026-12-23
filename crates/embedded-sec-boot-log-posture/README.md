# embedded-sec-boot-log-posture

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Heuristic, read-only extraction of security-relevant facts from **supplied** ESP32-S3
console log lines (ROM, ESP-IDF second-stage bootloader, application start-up) that an
authorized assessor captured. Each fact records the boot stage it was seen in, a
confidence, and a citation to the ESP-IDF v6.1.1 source line or documentation behind the
pattern. Findings have stable codes.

Read this before using the results:

1. **A missing message is never proof.** Log levels can suppress any message. Such findings
   say "not reported" and are at most medium confidence.
2. **Log text can be forged.** An application can print a line that looks like a bootloader
   message, or even a whole fake boot. Security claims seen after the application visibly
   started have low confidence, and no security claim ever has high confidence. A hostile
   application can still reach medium confidence; see "Limitations".

The eFuses are the authority. Use this crate to decide what to check, not to conclude.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none |
| MSRV | 1.81 (edition 2021) |
| Log source | ESP32-S3, ESP-IDF v6.1.1; a few older line forms shown in its documentation |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | none (template parity) |
| `std` | no | implies `alloc`; no API change |

## Example

```rust,ignore
use embedded_sec_boot_log_posture::{AnalyzerConfig, BootLogAnalyzer, CaptureStart};

// Only state BeforeReset if the device was off or held in reset when the capture began.
let config = AnalyzerConfig::new().with_capture_start(CaptureStart::BeforeReset);
let mut analyzer = BootLogAnalyzer::<64>::new(config);
analyzer.push_log(captured_bytes);

for record in analyzer.facts() {
    println!("line {} [{}, {}] {:?}", record.line, record.stage, record.confidence, record.fact);
}
for finding in analyzer.report().iter() {
    println!("{} {}: {}", finding.code, finding.evidence.confidence, finding.code.description());
}
```

See `examples/assess_log.rs`.

With `embedded-sec-serial-records` (no dependency between the crates), pass `record.data` to
`push_line`, or to `push_truncated_line` when its `truncated`, `split` or `continuation`
flag is set. Analyse each console with its own analyzer.

## Facts

ROM identity, reset reason and boot mode, bootloader and application ESP-IDF version, chip
revision, partition rows, loaded application offset, Secure Boot V2 messages,
flash-encryption messages with the remaining plaintext-flash count, skipped hardening steps,
emulated eFuses, application name, version, secure version, compile time and ELF hash
prefix, OTA and rollback messages, and crashes. `citations()` lists every pattern.

## Stages and confidence

`Unknown`, `Rom`, `Bootloader`, `Handoff`, `AppStartup`, `AppMain`. `Handoff` begins after
"Loaded app from partition": the bootloader prints its Secure Boot and flash-encryption
state there, but an application with silent start-up looks the same.

| Seen in | Security claim | Other fact |
|---|---|---|
| ROM output, first boot, `CaptureStart::BeforeReset` | (none exist) | high |
| Bootloader or hand-off | medium | medium |
| Application start-up | low | medium |
| `app_main` running, or stage unknown | low | low |
| Any later boot | as above, at most medium | as above, at most medium |
| Boot recognised only by a bootloader banner, unless it opens a `BeforeReset` capture | low | low |

A pattern without a source (`waiting for download`) is at most medium.

## Findings

| Code | Meaning | Severity |
|---|---|---|
| BLP-001 | Secure Boot state not reported (per boot) | medium |
| BLP-002 | Flash-encryption state not reported (per boot) | medium |
| BLP-003 | Secure Boot reported as not enabled | high |
| BLP-004 | Flash encryption reported as not enabled, or enabling it failed | high |
| BLP-005 | Flash encryption reported in development mode | medium |
| BLP-006 | eFuse emulation reported | high |
| BLP-007 | Image signature rejected | high |
| BLP-008 | Hardening step reported as skipped | medium |
| BLP-009 | Bootloader-only security message after the application started | medium |
| BLP-010 | Repeated resets (default: 3 boot starts within 200 lines) | low |
| BLP-011 | Watchdog, brown-out, glitch or similar reset | low |
| BLP-012 | ROM download mode | low |
| BLP-013 | OTA selection or rollback trouble, or GPIO-triggered boot path | low |
| BLP-014 | Application crash | low |
| BLP-015 | No boot start recognised | info |
| BLP-016 | Truncated or garbage lines, or facts beyond capacity | info |

Severity assumes the finding is confirmed; always read it together with the confidence.

## Resource use (estimates, not measurements)

- `BootLogAnalyzer<FACTS>`: about 60 to 70 bytes per fact plus about 500 bytes. No heap.
- Stack: about 300 bytes for the cleaned line plus call frames.
- Work per line: at most the line length, about 70 pattern comparisons and `FACTS`
  comparisons.

## Limitations and unsupported cases

- ESP32-S3 with ESP-IDF only. Secure Boot V1, TEE, Key Manager and other chips' ROM text are
  not recognised. ESP-IDF changes messages between versions; an unknown message yields no
  fact.
- A malicious bootloader can print anything.
- A malicious application can get **medium** confidence for a false claim in two ways:
  - It imitates a reset. A forged `rst:` or `ESP-ROM:` line followed by the claim is enough; a
    complete fake boot is not needed. The earlier genuine boot is still judged separately.
  - It is built without start-up logs and speaks directly after the bootloader, or directly
    after the ROM when the bootloader is silent too. Its lines then belong to the genuine
    boot: they can state a protection as enabled and **clear `BLP-001` and `BLP-002`** for it.
    An absent finding is therefore no evidence of protection.
- A reset is not noticed when both the ROM and the bootloader banner are silent.
- "0 plaintext flashes left" does not prove release mode. A development-mode device that was
  re-flashed once in plaintext prints it too, and `BLP-005` is then not raised from that line.
- On the first boot with Secure Boot, ESP-IDF prints "not enabled yet" before it enables Secure
  Boot, so `BLP-003` is raised although the same boot may end with it enabled.
- Not recognised although relevant: the ROM's own Secure Boot verdict.
- A number at the end of a line that was cut in transit cannot be detected unless the caller
  marks the line as truncated.
- A ROM banner glued to unfinished application output is missed; the following `rst:` line
  still starts the boot.
- Lines longer than 256 bytes after cleaning, and truncated lines, yield no facts.
- Only CSI and two-byte escape sequences are removed.
- Extracted names and versions are chosen by whoever built the firmware. They are reduced to
  printable ASCII but remain untrusted text, and can identify a product.

## Reused crates vs. new code

All code is new; there are no runtime dependencies. `bootintel-detectors` (std, regex) covers
SoC and version identification only. See `../../specifications/boot-log-posture.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
