//! Checks of the tree that Linux gets: `/chosen` and the devices.

use crate::audit::{Auditor, Paid};
use crate::finding::{FindingKind, Place, Severity};
use crate::kernel::{
    has_open_quote, has_secret_value, is_for_user_space, is_integrity_hint, is_secret, is_shell_path,
    judge, judge_init_word, same_name, weak_verity, Argument, Arguments, Effect,
};
use crate::text::{contains_ignore_case, Text};
use crate::tree::{Node, Step};

/// Property look-ups in `/chosen`, rounded up.
const CHOSEN_LOOKUPS: u64 = 10;

/// Work for each device: `status`, and a few searches in `compatible`.
const DEVICE_LOOKUPS: u64 = 8;

/// Shortest `COMMAND_LINE_SIZE` that is known here. Architectures differ.
const SHORT_COMMAND_LINE: usize = 1024;

const SEEDS: [&str; 2] = ["kaslr-seed", "rng-seed"];

/// What a list of kernel arguments has shown so far.
#[derive(Default)]
struct Seen {
    /// After `--`, words go to init.
    init_words: bool,
    console: bool,
    root: bool,
    network_root: bool,
    writable: bool,
    integrity: bool,
}

impl<'a> Auditor<'a> {
    /// Judges `/chosen`.
    pub(crate) fn chosen(&mut self) -> Paid<()> {
        let (root, root_place) = self.root();
        let Some((chosen, place)) = self.find_node(&root, root_place, "chosen")? else {
            self.add(FindingKind::KernelArgumentsNotSeen, root_place);
            return Ok(());
        };
        self.pay(CHOSEN_LOOKUPS, place)?;
        for name in SEEDS {
            let Some(seed) = self.value(&chosen, place, name).filter(|seed| !seed.is_empty())
            else {
                continue;
            };
            // A `kaslr-seed` of zeros is a placeholder for the loader, and Linux does not use it. It mixes in
            // every `rng-seed` and by default counts it as random.
            let placeholder = name == "kaslr-seed" && seed.iter().all(|byte| *byte == 0);
            let severity = if placeholder {
                Severity::Info
            } else {
                Severity::Medium
            };
            self.report(FindingKind::SeedStored, severity, Some(name), place.with(name));
        }
        let console = self.boot_arguments(&chosen, place)?;
        if console != Some(true) {
            let from_tree = self.console_from_tree(&chosen, place);
            if console == Some(false) && !from_tree {
                let severity = self.by_stage();
                self.report(FindingKind::ConsoleByDefault, severity, None, place);
            }
        }
        Ok(())
    }

    /// Judges `bootargs`. Returns whether there is a `console=` parameter, or `None` without arguments.
    fn boot_arguments(&mut self, chosen: &Node<'a>, place: Place<'a>) -> Paid<Option<bool>> {
        let list: &'a [u8] = match self.text(chosen, place, "bootargs") {
            Text::Missing => &[],
            // Linux copies such a value as well, without its last byte.
            Text::Unterminated => match chosen.property("bootargs").and_then(<[u8]>::split_last) {
                Some((_, list)) => list,
                None => &[],
            },
            Text::Value(list) => list.as_bytes(),
        };
        let place = place.with("bootargs");
        // Each byte is looked at by a fixed number of searches.
        self.pay_units(u64::try_from(list.len()).unwrap_or(u64::MAX), place)?;
        if Arguments::new(list).next().is_none() {
            self.add(FindingKind::KernelArgumentsNotSeen, place);
            return Ok(None);
        }
        if list.len() >= SHORT_COMMAND_LINE {
            self.add(FindingKind::KernelArgumentsLong, place);
        }
        if has_open_quote(list) {
            self.add(FindingKind::KernelQuoteOpen, place);
        }
        // In the whole list, because the running system shows words for init as well.
        if has_secret_value(list) {
            self.add(FindingKind::SecretInKernelArguments, place);
        }
        let mut seen = Seen::default();
        for argument in Arguments::new(list) {
            self.argument(&argument, &mut seen, place);
        }
        if !seen.network_root && !seen.integrity {
            if seen.writable {
                self.add(FindingKind::RootWritable, place);
            } else if seen.root {
                self.add(FindingKind::RootIntegrityNotSeen, place);
            }
        }
        Ok(Some(seen.console))
    }

    fn argument(&mut self, argument: &Argument<'a>, seen: &mut Seen, place: Place<'a>) {
        let (name, value) = (argument.name, argument.value);
        if seen.init_words {
            let word = value.is_none().then(|| judge_init_word(name)).flatten();
            if let Some(word) = word {
                self.report(FindingKind::MaintenanceShell, Severity::High, Some(word), place);
                return;
            }
            // Other programs read some parameters all the same, and everybody can read a secret.
            if !is_for_user_space(name) && !is_secret(name) {
                return;
            }
        }
        if name == b"--" && value.is_none() {
            seen.init_words = true;
            return;
        }
        let text = value.unwrap_or(&[]);
        for init in ["init", "rdinit"] {
            if same_name(name, init) {
                if is_shell_path(text) {
                    self.report(FindingKind::InitShell, Severity::High, Some(init), place);
                } else if !text.is_empty() {
                    self.report(FindingKind::InitReplaced, Severity::Low, Some(init), place);
                }
                return;
            }
        }
        // Linux ignores `rw` and `ro` with a value.
        if same_name(name, "rw") && value.is_none() {
            seen.writable = true;
        } else if same_name(name, "ro") && value.is_none() {
            seen.writable = false;
        } else if same_name(name, "root") {
            seen.root = true;
        } else if same_name(name, "console") && value.is_some() {
            // Even `console=null` keeps Linux from using `stdout-path`.
            seen.console = true;
        }
        seen.integrity |= is_integrity_hint(name, text);
        if is_secret(name) && !text.is_empty() {
            self.add(FindingKind::SecretInKernelArguments, place);
        }
        for (option, severity) in weak_verity(name, text) {
            self.report(FindingKind::ProtectionOff, severity, Some(option), place);
        }
        let Some((known, effect)) = judge(name, value) else {
            return;
        };
        let (kind, severity) = match effect {
            Effect::MaintenanceShell => (FindingKind::MaintenanceShell, Severity::High),
            Effect::ProtectionOff(severity) => (FindingKind::ProtectionOff, severity),
            Effect::Debugger => {
                (FindingKind::KernelDebugger, self.unless_development(Severity::High))
            }
            Effect::SysRq(severity) => {
                (FindingKind::KernelSysRq, self.unless_development(severity))
            }
            Effect::NetworkRoot => {
                seen.network_root = true;
                (FindingKind::RootOnNetwork, Severity::High)
            }
            Effect::Console => (FindingKind::KernelConsole, self.by_stage()),
            Effect::Verbose => (FindingKind::KernelVerbose, Severity::Info),
            Effect::NotJudged => (FindingKind::KernelParameterNotJudged, Severity::Info),
            Effect::ValueUnclear => (FindingKind::KernelValueUnclear, Severity::Medium),
        };
        self.report(kind, severity, Some(known), place);
    }

    /// `stdout-path`, or its old name if there is no `stdout-path`. Returns whether one of them names a
    /// console.
    fn console_from_tree(&mut self, chosen: &Node<'a>, place: Place<'a>) -> bool {
        for name in ["stdout-path", "linux,stdout-path"] {
            match self.text(chosen, place, name) {
                Text::Missing => continue,
                Text::Value(path) if path.as_bytes().is_empty() => return false,
                Text::Value(_) | Text::Unterminated => {
                    let severity = self.by_stage();
                    let place = place.with(name);
                    self.report(FindingKind::ConsoleFromTree, severity, Some(name), place);
                    return true;
                }
            }
        }
        false
    }

    /// Walks through all nodes that are not disabled and not below a disabled one.
    pub(crate) fn devices(&mut self) -> Paid<()> {
        let (_, mut place) = self.root();
        self.pay(DEVICE_LOOKUPS, place)?;
        let mut depth = 0u32;
        // Depth of the outermost disabled node that is still open.
        let mut off_at = None;
        for step in self.tree.walk() {
            match step {
                Step::Open(node) => {
                    // The root node is not part of a place and is no device.
                    if depth > 0 {
                        place = place.node(&node);
                        if off_at.is_none() && !self.device(&node, place) {
                            off_at = Some(depth);
                        }
                    }
                    depth = depth.saturating_add(1);
                }
                Step::Close => {
                    depth = depth.saturating_sub(1);
                    if off_at == Some(depth) {
                        off_at = None;
                    }
                    place = place.parent();
                }
            }
        }
        Ok(())
    }

    /// Judges one node and returns whether it is enabled.
    fn device(&mut self, node: &Node<'a>, place: Place<'a>) -> bool {
        match status(self.text(node, place, "status")) {
            Status::On => {}
            Status::Off => return false,
            Status::Unclear => {
                self.add(FindingKind::StatusUnclear, place.with("status"));
                return false;
            }
        }
        let Some(compatible) = self.value(node, place, "compatible") else {
            return true;
        };
        let device = classify(node.name().as_bytes(), compatible);
        if let Some(debug) = device.debug {
            let severity = self.by_stage();
            self.report(FindingKind::DebugNodeEnabled, severity, Some(debug), place);
        } else if device.serial {
            self.add(FindingKind::SerialPortEnabled, place);
        }
        if let Some(firmware) = device.firmware {
            self.report(FindingKind::SecureFirmware, Severity::Info, Some(firmware), place);
        }
        true
    }
}

/// What Linux makes of a `status` property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// Missing, `okay`, or the old `ok`. A text without NUL counts as enabled, because kernels differ.
    On,
    /// A defined value that means "do not use".
    Off,
    /// An undefined value. Linux does not use the device.
    Unclear,
}

pub(crate) fn status(text: Text<'_>) -> Status {
    let Text::Value(name) = text else {
        return Status::On;
    };
    match name.as_bytes() {
        b"okay" | b"ok" => Status::On,
        b"disabled" | b"reserved" | b"fail" => Status::Off,
        other if other.starts_with(b"fail-") => Status::Off,
        _ => Status::Unclear,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Device {
    debug: Option<&'static str>,
    firmware: Option<&'static str>,
    serial: bool,
}

/// Parts of `compatible` that show debug or trace hardware.
const DEBUG: [(&str, &str); 5] = [
    ("coresight", "CoreSight"),
    ("jtag", "JTAG"),
    ("arm,embedded-trace-extension", "trace"),
    ("arm,trace-buffer-extension", "trace"),
    ("arm,dcc", "debug communications channel"),
];

/// Starts of `compatible` that show an interface to firmware. The first match counts.
const FIRMWARE: [(&str, &str); 6] = [
    ("linaro,optee-tz", "OP-TEE"),
    ("arm,psci", "PSCI"),
    ("arm,scmi", "SCMI"),
    ("qcom,scmi", "SCMI"),
    ("qcom,scm", "Qualcomm SCM"),
    ("intel,stratix10-svc", "Stratix 10 service layer"),
];

/// Judges a device by its node name and the list in `compatible`.
fn classify(name: &[u8], compatible: &[u8]) -> Device {
    let base = name.split(|byte| *byte == b'@').next().unwrap_or(name);
    let mut device = Device {
        serial: base == b"serial" || contains_ignore_case(base, b"uart"),
        ..Device::default()
    };
    for entry in compatible.split(|byte| *byte == 0) {
        device.serial |= contains_ignore_case(entry, b"uart");
        device.debug = device.debug.or_else(|| {
            DEBUG
                .iter()
                .find(|(part, _)| contains_ignore_case(entry, part.as_bytes()))
                .map(|(_, label)| *label)
        });
        device.firmware = device.firmware.or_else(|| {
            FIRMWARE
                .iter()
                .find(|(start, _)| {
                    entry
                        .get(..start.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(start.as_bytes()))
                })
                .map(|(_, label)| *label)
        });
    }
    device
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_of(bytes: &'static [u8]) -> Status {
        status(Text::from_property(Some(bytes)))
    }

    #[test]
    fn a_missing_status_means_enabled() {
        assert_eq!(status(Text::Missing), Status::On);
        assert_eq!(status_of(b"okay\0"), Status::On);
        assert_eq!(status_of(b"ok\0"), Status::On);
        assert_eq!(status_of(b"okay"), Status::On);
        for bytes in [&b"disabled\0"[..], b"reserved\0", b"fail\0", b"fail-sss\0"] {
            assert_eq!(status_of(bytes), Status::Off);
        }
        for bytes in [&b"\0"[..], b"OKAY\0", b"enabled\0", b"failed\0"] {
            assert_eq!(status_of(bytes), Status::Unclear);
        }
    }

    #[test]
    fn devices_are_known_by_compatible() {
        let debug = |compatible: &[u8]| classify(b"x@0", compatible).debug;
        assert_eq!(debug(b"arm,coresight-etm4x\0arm,primecell\0"), Some("CoreSight"));
        assert_eq!(debug(b"arm,primecell\0ARM,CoreSight-tmc\0"), Some("CoreSight"));
        assert_eq!(debug(b"vendor,jtag-bridge\0"), Some("JTAG"));
        assert_eq!(debug(b"arm,dcc\0"), Some("debug communications channel"));
        assert_eq!(debug(b"arm,armv8-timer\0"), None);

        let firmware = |compatible: &[u8]| classify(b"x", compatible).firmware;
        assert_eq!(firmware(b"linaro,optee-tz\0"), Some("OP-TEE"));
        assert_eq!(firmware(b"arm,psci-1.0\0arm,psci\0"), Some("PSCI"));
        assert_eq!(firmware(b"qcom,scmi-smc\0"), Some("SCMI"));
        assert_eq!(firmware(b"qcom,scm-sm8250\0qcom,scm\0"), Some("Qualcomm SCM"));
        assert_eq!(firmware(b"x,arm,psci\0"), None);
    }

    #[test]
    fn serial_ports_are_known_by_name_or_compatible() {
        assert!(classify(b"serial@1000", b"vendor,sci\0").serial);
        assert!(classify(b"console", b"snps,dw-apb-uart\0").serial);
        assert!(classify(b"uart0@0", b"vendor,x\0").serial);
        assert!(!classify(b"serializer@0", b"vendor,x\0").serial);
    }
}
