//! Typed findings with stable codes, and the bounded list that holds them.

use core::fmt;

use crate::tree::{node_name_at, Node, Tree};

/// Most findings kept in one report.
pub const MAX_FINDINGS: usize = 48;

/// Most levels of a path that are kept.
const MAX_LEVELS: usize = 8;

/// Ordered severity of a finding. The severities are the judgement of this project, not of a standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Minor weakness, or something unusual.
    Low,
    /// Weakness, contradiction or missing information that deserves a look.
    Medium,
    /// A protection is missing or off, or the input cannot be judged.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// One table for variant, code, severity and text, so that they cannot drift apart. For the kinds that
/// depend on the context, the severity is the one for an unknown context.
macro_rules! finding_kinds {
    ($($(#[$doc:meta])+ $name:ident, $code:literal, $severity:ident, $text:literal;)+) => {
        /// What was observed. Codes are never reused.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum FindingKind {
            $($(#[$doc])+ $name,)+
        }

        impl FindingKind {
            /// Every kind in the order of the codes.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            /// Stable code, such as `DTA-011`.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$name => $code,)+
                }
            }

            /// One line of text.
            #[must_use]
            pub const fn description(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)+
                }
            }

            pub(crate) const fn usual_severity(self) -> Severity {
                match self {
                    $(Self::$name => Severity::$severity,)+
                }
            }
        }
    };
}

finding_kinds! {
    /// `DTA-001`: the header states a larger size than the supplied bytes have. The blocks are complete.
    InputShorterThanTree, "DTA-001", Medium, "input is shorter than the device tree says";
    /// `DTA-002`: the structure block has a defect. Nodes after it were not read. See
    /// [`crate::Tree::defect`].
    StructureDamaged, "DTA-002", High, "structure block damaged, the rest was not read";
    /// `DTA-003`: the structure block goes on after its end token. Nobody reads these bytes.
    TrailingStructureData, "DTA-003", Low, "data after the end of the structure";
    /// `DTA-004`: a property comes after a subnode of the same node. libfdt does not see it, other tools
    /// may. It was not judged.
    PropertyAfterSubnode, "DTA-004", High, "property after a subnode, invisible to U-Boot and Linux";
    /// `DTA-005`: the structure block and the strings block share bytes. libfdt accepts that.
    BlocksOverlap, "DTA-005", Medium, "structure block and strings block overlap";
    /// `DTA-006`: a node that this crate judges exists twice, perhaps with a unit address. The first one was
    /// judged, as libfdt finds it.
    DuplicateNode, "DTA-006", High, "node exists more than once";
    /// `DTA-007`: a property that this crate judges occurs twice in a node. The first one was judged.
    DuplicateProperty, "DTA-007", High, "property occurs more than once in a node";
    /// `DTA-008`: a property that this crate judges is too short or has no NUL at the end, or it goes on
    /// after the first NUL.
    PropertyMalformed, "DTA-008", Medium, "property malformed or only partly used";
    /// `DTA-009`: the work budget ran out. Checks are missing.
    AnalysisIncomplete, "DTA-009", High, "analysis stopped at its work budget";
    /// `DTA-010`: the tree has a `/signature` node and was audited for Linux only, or it has kernel
    /// arguments or seeds and was audited as control tree only.
    OtherPurposeNotJudged, "DTA-010", Info, "content for the other purpose, not judged";

    /// `DTA-011`: a control tree without a `/signature` node, or without a key in it. U-Boot then boots FIT
    /// images without checking a signature, unless `CONFIG_FIT_REQUIRE_CONFIG_SIGS` is set.
    NoKeys, "DTA-011", High, "no public key, signatures of FIT images are not enforced";
    /// `DTA-012`: there are keys, but U-Boot insists on none of them. It boots unsigned images.
    NoRequiredKey, "DTA-012", High, "no key is required";
    /// `DTA-013`: keys are required for images only. Signed images can be combined at will.
    OnlyImageKeysRequired, "DTA-013", High, "keys are required for images, not for configurations";
    /// `DTA-014`: `required` is neither `conf` nor `image`. U-Boot ignores the requirement. A text without
    /// NUL counts here as well, although U-Boot may read it; `Enforcement` is then `Unknown`.
    RequiredUnrecognised, "DTA-014", High, "value of required that U-Boot ignores";
    /// `DTA-015`: a key without `required` next to others that have it.
    KeyNotRequired, "DTA-015", Info, "key that is not required";
    /// `DTA-016`: more than one key is required, and `required-mode` accepts any one of them.
    AnyKeyAccepted, "DTA-016", Low, "one of several required keys is enough";
    /// `DTA-017`: `required-mode` is neither `any` nor `all`. U-Boot asks for all.
    RequiredModeUnrecognised, "DTA-017", Low, "required-mode not known to U-Boot";
    /// `DTA-018`: the algorithm of a key is missing or unknown, a part of the key is missing, or
    /// `rsa,num-bits` is not the length that `algo` names.
    KeyUnusable, "DTA-018", Medium, "key incomplete, contradictory or of unknown algorithm";
    /// `DTA-019`: a key is used with MD5, SHA-1 or a CRC, or is an RSA key below 2048 bits.
    WeakKey, "DTA-019", Medium, "key with a weak hash or a short modulus";
    /// `DTA-020`: a key is required. The blob cannot show whether the U-Boot build checks signatures, and
    /// whether somebody can replace this tree.
    EnforcementNotProven, "DTA-020", Info,
        "key required; whether the build checks it and this tree is protected is not visible";
    /// `DTA-021`: `/image/pre-load/sig` asks for a signature header in front of every image that `bootm`
    /// starts. That holds only for a build with `CONFIG_CMD_BOOTM_PRE_LOAD`, and the variable
    /// `pre_load_sig_info_path` of the environment can name another node.
    PreloadMandatory, "DTA-021", Info, "pre-load signature is mandatory";
    /// `DTA-022`: `/image/pre-load/sig` exists without `mandatory = "yes"`, so images without the header
    /// are accepted.
    PreloadNotMandatory, "DTA-022", Medium, "pre-load signature is not mandatory";

    /// `DTA-023`: `/config/bootdelay` is 0 or more, so the console can stop the boot. Zero is not safe
    /// either. Low if a key string is needed, High if it is not, Info in development.
    AutobootInterruptible, "DTA-023", Medium, "console can stop the boot";
    /// `DTA-024`: `/config/bootdelay` is -1 or `/config/bootcmd` is empty: the device stops at the prompt.
    /// Info in development.
    AutobootDisabled, "DTA-024", High, "boot stops at the U-Boot prompt";
    /// `DTA-025`: `/config/bootdelay` is a negative number other than -1 and -2.
    BootDelayUnclear, "DTA-025", Medium, "bootdelay has no documented meaning";
    /// `DTA-026`: `/config` has no usable `bootdelay`, or its node has a unit address, which not every build
    /// finds. The environment or the build decides.
    BootDelayElsewhere, "DTA-026", Info, "bootdelay is decided by the environment or the build";
    /// `DTA-027`: `/config/bootcmd` replaces the boot command of the environment. Its content was not
    /// judged and is not shown.
    BootCommandInTree, "DTA-027", Info, "boot command in the tree, its content is not judged";
    /// `DTA-028`: `/config/bootsecure`: U-Boot runs a single command without its shell and without looking
    /// for a key. `bootdelay` then has no effect.
    SecureBootCommand, "DTA-028", Info, "boot command runs without shell and key check";
    /// `DTA-029`: `/config/bootsecure` is set, but `/config/bootcmd` is not, so the environment names the
    /// command.
    SecureCommandFromEnvironment, "DTA-029", Medium, "bootsecure with a command from the environment";
    /// `DTA-030`: `/config/load-environment` is not 0, so U-Boot loads its stored environment. That can
    /// change the boot command and, with `verify=no`, skip signature checks. Also if the node `/config` has a
    /// unit address, which not every build finds.
    EnvironmentLoaded, "DTA-030", Info, "U-Boot loads its stored environment, audit it as well";

    /// `DTA-031`: a seed is stored in `/chosen`. In a firmware image it is the same for every boot and every
    /// device that nobody gives a new one. Info for a `kaslr-seed` of zeros, a placeholder for the loader.
    SeedStored, "DTA-031", Medium, "random seed stored in the tree";
    /// `DTA-032`: `/chosen/bootargs` is missing or empty. The loader or the kernel configuration decides.
    KernelArgumentsNotSeen, "DTA-032", Low, "no kernel arguments in this tree";
    /// `DTA-033`: `bootargs` has 1024 bytes or more. Kernels for some architectures cut it there, and what
    /// is behind the cut has no effect.
    KernelArgumentsLong, "DTA-033", Low, "kernel arguments may be cut by the kernel";
    /// `DTA-034`: a kernel argument looks like a secret. The running system shows it to every user.
    SecretInKernelArguments, "DTA-034", High, "kernel argument looks like a secret";
    /// `DTA-035`: the kernel starts a shell instead of the init system.
    InitShell, "DTA-035", High, "kernel starts a shell";
    /// `DTA-036`: the kernel starts another program than the usual init.
    InitReplaced, "DTA-036", Low, "kernel starts another init program";
    /// `DTA-037`: the system starts into a rescue mode or shell.
    MaintenanceShell, "DTA-037", High, "system starts into a rescue mode or shell";
    /// `DTA-038`: the root file system is writable and no integrity check is visible.
    RootWritable, "DTA-038", Medium, "root file system writable, no integrity check visible";
    /// `DTA-039`: no integrity check of the root file system is visible in the arguments.
    RootIntegrityNotSeen, "DTA-039", Low, "no integrity check of the root file system visible";
    /// `DTA-040`: the root file system comes from the network.
    RootOnNetwork, "DTA-040", High, "root file system comes from the network";
    /// `DTA-041`: a kernel protection is switched off or weakened. High for access control and integrity
    /// checks, Medium if dm-verity checks each block only once, Low if a part of a protection is off or few
    /// devices rely on it. For dm-verity the subject is the option. The severity for settings of `/proc/sys`
    /// (`sysctl.*=`) depends on the value.
    ProtectionOff, "DTA-041", Medium, "kernel protection switched off";
    /// `DTA-042`: a kernel debugger is enabled. Info in development.
    KernelDebugger, "DTA-042", High, "kernel debugger enabled";
    /// `DTA-043`: the kernel uses a console. Medium in production, Info in development.
    KernelConsole, "DTA-043", Low, "kernel console";
    /// `DTA-044`: the kernel prints more than usual.
    KernelVerbose, "DTA-044", Info, "kernel prints more than usual";
    /// `DTA-045`: a kernel parameter whose effect is not judged here.
    KernelParameterNotJudged, "DTA-045", Info, "kernel parameter not judged";
    /// `DTA-046`: without `console=`, Linux takes `stdout-path` as its console. Medium in production, Info
    /// in development.
    ConsoleFromTree, "DTA-046", Low, "kernel console taken from the tree";

    /// `DTA-047`: a debug, JTAG or trace node is enabled. Medium in production, Info in development. Fuses
    /// and debug authentication decide about external access, not the tree.
    DebugNodeEnabled, "DTA-047", Low, "debug or trace node enabled";
    /// `DTA-048`: an enabled serial port. Whether anybody listens on it is not visible.
    SerialPortEnabled, "DTA-048", Info, "serial port enabled";
    /// `DTA-049`: a `status` that the Devicetree Specification does not define. Linux takes the device as
    /// disabled.
    StatusUnclear, "DTA-049", Low, "status value that the specification does not define";
    /// `DTA-050`: two regions under `/reserved-memory` share addresses. The place is the first of them.
    ReservedMemoryOverlap, "DTA-050", Medium, "reserved memory regions overlap";
    /// `DTA-051`: `/reserved-memory` or an entry in it has a form that Linux ignores, so the memory may be
    /// used for something else.
    ReservedMemoryUnusable, "DTA-051", Medium, "reserved memory that Linux may not reserve";
    /// `DTA-052`: the tree describes an interface to firmware such as OP-TEE. A fact, not a weakness.
    SecureFirmware, "DTA-052", Info, "interface to secure firmware";
    /// `DTA-053`: there are kernel arguments, but neither `console=` nor `stdout-path` names a console. Linux
    /// then uses the first one that registers, often a serial port. Medium in production, Info in development.
    ConsoleByDefault, "DTA-053", Low, "no console named, Linux takes the first one";
    /// `DTA-054`: functions of the SysRq key are enabled. With a keyboard or a serial console it can print
    /// dumps, send signals and restart the device, but it gives no shell. Medium for every function, dumps or
    /// signals, Info for sync, read-only and restart alone, Low for the rest. Info in development.
    KernelSysRq, "DTA-054", Medium, "SysRq key enabled";
    /// `DTA-055`: the value of a kernel parameter has no documented meaning, such as `selinux=no`. The kernel
    /// may keep its default.
    KernelValueUnclear, "DTA-055", Medium, "value of a kernel parameter has no documented meaning";
    /// `DTA-056`: the last double quote in `bootargs` is not closed. The kernel takes everything behind it as
    /// a part of one argument, so protections that stand there have no effect.
    KernelQuoteOpen, "DTA-056", Medium, "quote not closed, the kernel takes the rest as one argument";
}

impl FindingKind {
    /// `true` if the finding says that something could not be judged, not that it is weak.
    #[must_use]
    pub const fn is_unknown(self) -> bool {
        matches!(
            self,
            Self::StructureDamaged
                | Self::PropertyMalformed
                | Self::AnalysisIncomplete
                | Self::OtherPurposeNotJudged
                | Self::EnforcementNotProven
                | Self::BootDelayUnclear
                | Self::BootDelayElsewhere
                | Self::BootCommandInTree
                | Self::EnvironmentLoaded
                | Self::KernelArgumentsNotSeen
                | Self::KernelParameterNotJudged
                | Self::KernelValueUnclear
                | Self::ReservedMemoryUnusable
        )
    }
}

/// Where something was observed: a node, and perhaps a property of it.
///
/// `Display` gives `/signature/key-dev` or `/chosen (bootargs)`, with escaped names. At most eight levels
/// are shown; a deeper path ends with `/...`.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    structure: &'a [u8],
    /// Offsets of the nodes on the way from the root node, which is left out.
    path: [u32; MAX_LEVELS],
    depth: u32,
    property: Option<&'static str>,
}

impl<'a> Place<'a> {
    /// The root node.
    pub(crate) const fn root(tree: &Tree<'a>) -> Self {
        let (structure, _) = tree.root().location();
        Self { structure, path: [0; MAX_LEVELS], depth: 0, property: None }
    }

    /// The subnode `node` of this node.
    pub(crate) fn node(mut self, node: &Node<'a>) -> Self {
        let (_, offset) = node.location();
        if let Some(slot) = usize::try_from(self.depth)
            .ok()
            .and_then(|depth| self.path.get_mut(depth))
        {
            *slot = u32::try_from(offset).unwrap_or(u32::MAX);
        }
        self.depth = self.depth.saturating_add(1);
        self.property = None;
        self
    }

    /// The parent of this node. The root node stays the root node.
    pub(crate) const fn parent(mut self) -> Self {
        self.depth = self.depth.saturating_sub(1);
        self
    }

    /// With the name of a property.
    pub(crate) const fn with(mut self, property: &'static str) -> Self {
        self.property = Some(property);
        self
    }

    /// The property, if the finding is about one.
    #[must_use]
    pub const fn property(&self) -> Option<&'static str> {
        self.property
    }
}

impl fmt::Display for Place<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let depth = usize::try_from(self.depth).unwrap_or(usize::MAX);
        if depth == 0 {
            f.write_str("/")?;
        }
        for offset in self.path.iter().take(depth) {
            let name = usize::try_from(*offset)
                .ok()
                .and_then(|offset| node_name_at(self.structure, offset));
            match name {
                Some(name) => write!(f, "/{name}")?,
                None => f.write_str("/?")?,
            }
        }
        if depth > MAX_LEVELS {
            f.write_str("/...")?;
        }
        match self.property {
            Some(property) => write!(f, " ({property})"),
            None => Ok(()),
        }
    }
}

impl fmt::Debug for Place<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// A finding: what, how severe, how often, and where first.
///
/// `Display` gives one line and never shows a value from the tree.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Finding<'a> {
    /// What was observed.
    pub kind: FindingKind,
    /// How severe it is. If the finding was seen several times, the highest severity.
    pub severity: Severity,
    /// A name from this crate's own tables, such as the kernel parameter. Never text from the input.
    pub subject: Option<&'static str>,
    /// How often it was seen.
    pub count: u32,
    /// The first place.
    pub first: Place<'a>,
}

impl fmt::Display for Finding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}] {}", self.kind.code(), self.severity, self.kind.description())?;
        if let Some(subject) = self.subject {
            write!(f, ", {subject}")?;
        }
        write!(f, ": {}", self.first)?;
        if self.count > 1 {
            write!(f, " and {} more", self.count - 1)?;
        }
        Ok(())
    }
}

/// Findings, at most one for each pair of kind and subject.
#[derive(Clone, Copy)]
pub(crate) struct FindingList<'a> {
    slots: [Option<Finding<'a>>; MAX_FINDINGS],
    dropped: u32,
}

impl<'a> FindingList<'a> {
    pub(crate) const fn new() -> Self {
        Self { slots: [None; MAX_FINDINGS], dropped: 0 }
    }

    /// Adds a finding or counts it. In a full list it takes the place of the first of the least severe
    /// ones, if it is more severe itself.
    pub(crate) fn push(&mut self, finding: Finding<'a>) {
        for slot in &mut self.slots {
            match slot {
                Some(known) if known.kind == finding.kind && known.subject == finding.subject => {
                    known.count = known.count.saturating_add(finding.count);
                    known.severity = known.severity.max(finding.severity);
                    return;
                }
                Some(_) => {}
                None => {
                    *slot = Some(finding);
                    return;
                }
            }
        }
        self.dropped = self.dropped.saturating_add(1);
        let weakest = self
            .slots
            .iter_mut()
            .flatten()
            .min_by_key(|known| known.severity);
        if let Some(weakest) = weakest {
            if weakest.severity < finding.severity {
                *weakest = finding;
            }
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Finding<'a>> + '_ {
        self.slots.iter().flatten()
    }

    pub(crate) const fn dropped(&self) -> u32 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    /// `/ { a { b; }; };` with `a` at offset 8 and an escape character as the name of the inner node.
    const STRUCTURE: &[u8] = b"\0\0\0\x01\0\0\0\0\0\0\0\x01a\0\0\0\0\0\0\x01\x1b\0\0\0";

    fn place(path: &[u32], property: Option<&'static str>) -> Place<'static> {
        let mut all = [0; MAX_LEVELS];
        all[..path.len()].copy_from_slice(path);
        let depth = u32::try_from(path.len()).unwrap();
        Place { structure: STRUCTURE, path: all, depth, property }
    }

    fn finding(
        kind: FindingKind,
        severity: Severity,
        subject: Option<&'static str>,
    ) -> Finding<'static> {
        Finding { kind, severity, subject, count: 1, first: place(&[8], None) }
    }

    #[test]
    fn codes_follow_the_order_of_the_kinds() {
        assert_eq!(FindingKind::ALL.len(), 56);
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            assert_eq!(kind.code(), format!("DTA-{:03}", index + 1));
            assert!(!kind.description().is_empty());
        }
    }

    #[test]
    fn places_are_printed_as_paths() {
        assert_eq!(place(&[], None).to_string(), "/");
        assert_eq!(place(&[8], Some("status")).to_string(), "/a (status)");
        assert_eq!(place(&[8, 16], None).to_string(), "/a/\\x1b");
        assert_eq!(place(&[99], None).to_string(), "/?");
        assert_eq!(place(&[8, 16], None).parent().to_string(), "/a");
        assert_eq!(place(&[], None).parent().to_string(), "/");
        let deep = Place { depth: 9, ..place(&[8; MAX_LEVELS], None) };
        assert_eq!(deep.to_string(), "/a/a/a/a/a/a/a/a/...");
    }

    #[test]
    fn findings_are_one_line() {
        let mut one = finding(FindingKind::ProtectionOff, Severity::Medium, Some("nokaslr"));
        assert_eq!(
            one.to_string(),
            "DTA-041 [medium] kernel protection switched off, nokaslr: /a"
        );
        one.count = 3;
        one.subject = None;
        assert!(one.to_string().ends_with("switched off: /a and 2 more"));
    }

    #[test]
    fn equal_findings_are_counted() {
        let mut list = FindingList::new();
        list.push(finding(FindingKind::ProtectionOff, Severity::Medium, Some("nopti")));
        list.push(finding(FindingKind::ProtectionOff, Severity::High, Some("nopti")));
        list.push(finding(FindingKind::ProtectionOff, Severity::High, Some("selinux")));
        assert_eq!(list.iter().count(), 2);
        let first = list.iter().next().unwrap();
        assert_eq!((first.count, first.severity), (2, Severity::High));
        assert_eq!(list.dropped(), 0);
    }

    #[test]
    fn a_full_list_keeps_the_severe_findings() {
        let mut list = FindingList::new();
        for kind in FindingKind::ALL.iter().take(MAX_FINDINGS) {
            list.push(finding(*kind, Severity::Low, None));
        }
        assert_eq!((list.iter().count(), list.dropped()), (MAX_FINDINGS, 0));
        list.push(finding(FindingKind::NoKeys, Severity::Info, Some("weaker")));
        assert_eq!(list.dropped(), 1);
        assert!(list.iter().all(|known| known.severity == Severity::Low));
        list.push(finding(FindingKind::NoKeys, Severity::High, Some("stronger")));
        assert_eq!(list.dropped(), 2);
        assert_eq!(list.iter().count(), MAX_FINDINGS);
        let strongest = list.iter().max_by_key(|known| known.severity).unwrap();
        assert_eq!(strongest.subject, Some("stronger"));
    }
}
