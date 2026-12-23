//! What a single value means. Severities are this crate's own judgement; the meaning of the values
//! is that of the kernel documentation, see the specification.

use crate::finding::ValueProblem;
use crate::value::{is_blank, is_in_writable_place, is_plain_path, parse_number};
use crate::{DeviceRole, Setting, Severity};

/// Below this address a null pointer with a small offset ends up. One page; the limit is this
/// crate's own.
const ONE_PAGE: i64 = 4096;

/// Longest `core_pattern` that the kernel documentation names.
const MAX_CORE_PATTERN_LEN: usize = 127;

/// All documented bits of `sysrq`.
const SYSRQ_BITS: i64 = 0x1FF;
/// Dumps of processes, and signals to them.
const SYSRQ_STRONG_BITS: i64 = 8 | 64;
/// Sync, remount read-only, restart: for a clean end of a system that hangs.
const SYSRQ_RESTART_BITS: i64 = 16 | 32 | 128;

/// Whether the device forwards packets, as far as the files show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Forwarding {
    On,
    Off,
    Unknown,
}

/// What a judgement depends on besides the value.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Context {
    pub(crate) role: DeviceRole,
    pub(crate) ipv4: Forwarding,
    pub(crate) ipv6: Forwarding,
    /// IPv4 redirects are switched off for new interfaces.
    pub(crate) redirects_off: bool,
}

impl Context {
    pub(crate) const fn new(role: DeviceRole) -> Self {
        Self {
            role,
            ipv4: Forwarding::Unknown,
            ipv6: Forwarding::Unknown,
            redirects_off: false,
        }
    }

    const fn is_host(&self) -> bool {
        matches!(self.role, DeviceRole::Host)
    }

    const fn is_router(&self) -> bool {
        matches!(self.role, DeviceRole::Router)
    }

    /// Whether a value of the setting can be weak at all.
    pub(crate) const fn can_be_weak(&self, setting: Setting) -> bool {
        match setting {
            Setting::Ipv4Forwarding | Setting::Ipv6Forwarding | Setting::Ipv6ForceForwarding => {
                !self.is_router()
            }
            Setting::SendRedirects => !self.is_host(),
            Setting::SecureRedirects => !self.redirects_off,
            Setting::Ipv6AcceptSourceRoute => false,
            _ => true,
        }
    }
}

/// What a value means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judgement {
    Fine,
    /// Not weak, but worth knowing.
    Note,
    /// `Info` is used for values that only leave out something useful.
    Weak(Severity),
    Unclear(ValueProblem),
}

use Judgement::{Fine, Note, Unclear, Weak};

/// Judges the value of a line. The value has no blanks at its ends.
pub(crate) fn judge(setting: Setting, value: &[u8], context: &Context) -> Judgement {
    match setting {
        Setting::CorePattern => judge_core_pattern(value),
        Setting::Modprobe | Setting::Hotplug => judge_helper(setting, value),
        _ => match parse_number(value) {
            Ok(number) => judge_number(setting, number.value, context),
            Err(problem) => Unclear(problem),
        },
    }
}

/// Severity of a value that cannot be judged: that of the worst value of the setting, at least Low.
pub(crate) fn severity_if_unclear(
    setting: Setting,
    problem: ValueProblem,
    context: &Context,
) -> Severity {
    match setting {
        Setting::CorePattern | Setting::Modprobe | Setting::Hotplug => {
            if problem == ValueProblem::Empty {
                Severity::Low
            } else {
                Severity::High
            }
        }
        _ => worst_severity(setting, context).max(Severity::Low),
    }
}

/// Severity of the worst value of a setting that takes a number.
pub(crate) fn worst_severity(setting: Setting, context: &Context) -> Severity {
    // For every setting one of these is the worst value.
    [-1, 0, 1, 2]
        .into_iter()
        .filter_map(|value| match judge_number(setting, value, context) {
            Weak(severity) => Some(severity),
            _ => None,
        })
        .fold(Severity::Info, |worst, severity| worst.max(severity))
}

fn judge_number(setting: Setting, value: i64, context: &Context) -> Judgement {
    use Setting as S;
    use Severity::{High, Info, Low, Medium};

    // Assumed: apart from an address, the kernel keeps these settings in 32 bits and refuses more.
    if setting != S::MmapMinAddr && i32::try_from(value).is_err() {
        return Unclear(ValueProblem::OutOfRange);
    }
    let host_or = |on_host: Severity, otherwise: Severity| {
        Weak(if context.is_host() { on_host } else { otherwise })
    };
    match (setting, value) {
        (S::IpForward | S::Ipv4Forwarding | S::Ipv6Forwarding, 0) => {
            if context.is_router() {
                Note
            } else {
                Fine
            }
        }
        (S::Ipv6ForceForwarding, 0) => Fine,
        (S::IpForward | S::Ipv4Forwarding | S::Ipv6Forwarding | S::Ipv6ForceForwarding, 1) => {
            if context.is_router() {
                Fine
            } else {
                Weak(Medium)
            }
        }

        (S::RpFilter, 0) => host_or(Low, Medium),
        (S::RpFilter, 1) => Fine,
        (S::RpFilter, 2) => Note,

        (S::Ipv4AcceptRedirects | S::Ipv6AcceptRedirects, 0) => Fine,
        (S::Ipv4AcceptRedirects, 1) => Weak(Medium),
        (S::Ipv6AcceptRedirects, 1) => match context.ipv6 {
            Forwarding::On => Note,
            Forwarding::Off | Forwarding::Unknown => Weak(Medium),
        },
        (S::SecureRedirects, 0) => {
            if context.redirects_off {
                Fine
            } else {
                Weak(Low)
            }
        }
        // `shared_media` overrides it, and that is on by default.
        (S::SecureRedirects, 1) => {
            if context.redirects_off {
                Fine
            } else {
                Note
            }
        }
        (S::SendRedirects, 0) => Fine,
        (S::SendRedirects, 1) => {
            if context.is_host() {
                Fine
            } else {
                Weak(Low)
            }
        }
        (S::Ipv4AcceptSourceRoute, 0) => Fine,
        (S::Ipv4AcceptSourceRoute, 1) => Weak(Medium),
        // Negative: no routing header. Otherwise type 2 only.
        (S::Ipv6AcceptSourceRoute, _) => Fine,
        (S::LogMartians, 0) => Weak(Info),
        (S::LogMartians, 1) => Fine,

        (S::AcceptRa, 0) => Fine,
        (S::AcceptRa, 1) => match (context.ipv6, context.role) {
            (Forwarding::On, _) => Note,
            (_, DeviceRole::Host) => Fine,
            _ => Weak(Low),
        },
        (S::AcceptRa, 2) => host_or(Low, Medium),

        (S::ArpIgnore, 0) => host_or(Info, Low),
        (S::ArpIgnore, 1 | 2) => Fine,
        // 3 still answers for addresses of other interfaces, 8 answers nobody.
        (S::ArpIgnore, 3 | 8) => Note,
        (S::ArpAnnounce, 0) => Weak(Info),
        (S::ArpAnnounce, 1 | 2) => Fine,
        (S::RouteLocalnet, 0) => Fine,
        (S::RouteLocalnet, 1) => Weak(Medium),

        (S::TcpSyncookies, 0) => Weak(Medium),
        (S::TcpSyncookies, 1) => Fine,
        (S::TcpSyncookies, 2) => Weak(Low),
        (S::IcmpEchoIgnoreBroadcasts, 0) => Weak(Medium),
        (S::IcmpEchoIgnoreBroadcasts, 1) => Fine,
        (S::BridgeCallIptables | S::BridgeCallIp6tables | S::BridgeCallArptables, 0) => {
            host_or(Info, Low)
        }
        (S::BridgeCallIptables | S::BridgeCallIp6tables | S::BridgeCallArptables, 1) => Fine,

        (S::RandomizeVaSpace, 0) => Weak(Medium),
        (S::RandomizeVaSpace, 1) => Weak(Low),
        (S::RandomizeVaSpace, 2) => Fine,
        (S::KptrRestrict | S::BpfJitHarden, 0) => Weak(Low),
        (S::KptrRestrict | S::BpfJitHarden, 1 | 2) => Fine,
        (S::DmesgRestrict, 0) => Weak(Low),
        (S::DmesgRestrict, 1) => Fine,
        (S::PerfEventParanoid, ..=-1) => Weak(Medium),
        (S::PerfEventParanoid, 0 | 1) => Weak(Low),
        (S::PerfEventParanoid, 2..) => Fine,
        (S::MmapMinAddr, 0..) => {
            if value < ONE_PAGE {
                Weak(Medium)
            } else {
                Fine
            }
        }

        (S::ProtectedSymlinks | S::ProtectedHardlinks, 0) => Weak(Medium),
        (S::ProtectedSymlinks | S::ProtectedHardlinks, 1) => Fine,
        (S::ProtectedFifos | S::ProtectedRegular, 0) => Weak(Low),
        (S::ProtectedFifos | S::ProtectedRegular, 1 | 2) => Fine,
        (S::SuidDumpable, 0) => Fine,
        (S::SuidDumpable, 1) => Weak(High),
        (S::SuidDumpable, 2) => Weak(Low),

        (S::Sysrq, 0) => Fine,
        // Every function. It needs a keyboard or a serial console and gives no shell.
        (S::Sysrq, 1) => Weak(Medium),
        (S::Sysrq, 2..=SYSRQ_BITS) => {
            if value & SYSRQ_STRONG_BITS != 0 {
                Weak(Medium)
            } else if value & !SYSRQ_RESTART_BITS != 0 {
                Weak(Low)
            } else {
                Note
            }
        }

        (S::PtraceScope, 0) => Weak(Low),
        (S::PtraceScope, 1..=3) => Fine,
        (S::UnprivilegedBpfDisabled, 0) => Weak(Medium),
        (S::UnprivilegedBpfDisabled, 1 | 2) => Fine,
        (S::UnprivilegedUsernsClone, 0) => Fine,
        (S::UnprivilegedUsernsClone, 1) => Weak(Low),
        (S::KexecLoadDisabled, 0) => Weak(Low),
        (S::KexecLoadDisabled, 1) => Fine,
        (S::ModulesDisabled, 0) => Weak(Info),
        // Modules that are not loaded by now never will be.
        (S::ModulesDisabled, 1) => Note,

        (S::Panic | S::PanicOnOops, 0) => Note,
        (S::Panic, _) | (S::PanicOnOops, 1) => Fine,

        _ => Unclear(ValueProblem::OutOfRange),
    }
}

fn judge_core_pattern(value: &[u8]) -> Judgement {
    if value.is_empty() {
        return Unclear(ValueProblem::Empty);
    }
    if value.len() > MAX_CORE_PATTERN_LEN {
        return Unclear(ValueProblem::TooLong);
    }
    if let Some(command) = value.strip_prefix(b"|") {
        let program = command
            .split(|&byte| is_blank(byte))
            .next()
            .unwrap_or(command);
        return match program {
            b"/bin/false" | b"/usr/bin/false" | b"/bin/true" | b"/usr/bin/true" => Fine,
            _ if !is_plain_path(program) => Unclear(ValueProblem::NotAPath),
            _ if is_in_writable_place(program) => Weak(Severity::High),
            _ => Weak(Severity::Low),
        };
    }
    if matches!(value.first(), Some(b'"' | b'\'')) {
        return Unclear(ValueProblem::Quoted);
    }
    if let Some(socket) = value.strip_prefix(b"@") {
        // Newer kernels send the dump to a socket, with one or two of these characters in front.
        let socket = socket.strip_prefix(b"@").unwrap_or(socket);
        return if !is_plain_path(socket) {
            Unclear(ValueProblem::NotAPath)
        } else if is_in_writable_place(socket) {
            Weak(Severity::High)
        } else {
            Weak(Severity::Low)
        };
    }
    if is_in_writable_place(value) {
        Weak(Severity::Low)
    } else {
        Note
    }
}

/// Judges the path of a program that the kernel starts.
fn judge_helper(setting: Setting, path: &[u8]) -> Judgement {
    if path.is_empty() {
        // Switches the feature off, but not every tool writes an empty value.
        return Unclear(ValueProblem::Empty);
    }
    if !is_plain_path(path) {
        return Unclear(ValueProblem::NotAPath);
    }
    if is_in_writable_place(path) {
        return Weak(Severity::High);
    }
    match (setting, path) {
        (_, b"/bin/false" | b"/usr/bin/false" | b"/bin/true" | b"/usr/bin/true") => Fine,
        (
            Setting::Modprobe,
            b"/sbin/modprobe" | b"/usr/sbin/modprobe" | b"/bin/modprobe" | b"/usr/bin/modprobe",
        ) => Fine,
        (Setting::Hotplug, b"/sbin/mdev" | b"/bin/mdev" | b"/sbin/hotplug") => Note,
        _ => Weak(Severity::Low),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Context = Context::new(DeviceRole::Router);
    const HOST: Context = Context::new(DeviceRole::Host);
    const UNKNOWN: Context = Context::new(DeviceRole::Unknown);

    fn number(setting: Setting, value: i64, context: &Context) -> Judgement {
        judge_number(setting, value, context)
    }

    #[test]
    fn the_role_matters() {
        use Severity::{Info, Low, Medium};
        for (setting, value, router, host, unknown) in [
            (Setting::IpForward, 1, Fine, Weak(Medium), Weak(Medium)),
            (Setting::IpForward, 0, Note, Fine, Fine),
            (Setting::Ipv6ForceForwarding, 0, Fine, Fine, Fine),
            (Setting::RpFilter, 0, Weak(Medium), Weak(Low), Weak(Medium)),
            (Setting::SendRedirects, 1, Weak(Low), Fine, Weak(Low)),
            (Setting::AcceptRa, 1, Weak(Low), Fine, Weak(Low)),
            (Setting::AcceptRa, 2, Weak(Medium), Weak(Low), Weak(Medium)),
            (Setting::ArpIgnore, 0, Weak(Low), Weak(Info), Weak(Low)),
            (Setting::BridgeCallIptables, 0, Weak(Low), Weak(Info), Weak(Low)),
        ] {
            assert_eq!(number(setting, value, &ROUTER), router, "{setting} {value}");
            assert_eq!(number(setting, value, &HOST), host, "{setting} {value}");
            assert_eq!(number(setting, value, &UNKNOWN), unknown, "{setting} {value}");
        }
    }

    #[test]
    fn forwarding_matters_for_ipv6() {
        let mut context = ROUTER;
        context.ipv6 = Forwarding::On;
        assert_eq!(number(Setting::AcceptRa, 1, &context), Note);
        assert_eq!(number(Setting::AcceptRa, 2, &context), Weak(Severity::Medium));
        assert_eq!(number(Setting::Ipv6AcceptRedirects, 1, &context), Note);
        assert_eq!(
            number(Setting::Ipv6AcceptRedirects, 1, &ROUTER),
            Weak(Severity::Medium)
        );
        context.redirects_off = true;
        assert_eq!(number(Setting::SecureRedirects, 0, &context), Fine);
        assert_eq!(number(Setting::SecureRedirects, 0, &ROUTER), Weak(Severity::Low));
        assert_eq!(number(Setting::SecureRedirects, 1, &context), Fine);
        assert_eq!(number(Setting::SecureRedirects, 1, &ROUTER), Note);
    }

    #[test]
    fn every_setting_has_a_range() {
        for setting in Setting::ALL {
            let far_out = number(setting, 1_000_000, &HOST);
            match setting {
                Setting::CorePattern | Setting::Modprobe | Setting::Hotplug => {}
                Setting::Ipv6AcceptSourceRoute
                | Setting::PerfEventParanoid
                | Setting::MmapMinAddr
                | Setting::Panic => assert_eq!(far_out, Fine, "{setting}"),
                _ => assert_eq!(far_out, Unclear(ValueProblem::OutOfRange), "{setting}"),
            }
        }
        assert_eq!(
            number(Setting::MmapMinAddr, -1, &HOST),
            Unclear(ValueProblem::OutOfRange)
        );
        assert_eq!(number(Setting::MmapMinAddr, 4095, &HOST), Weak(Severity::Medium));
        assert_eq!(number(Setting::MmapMinAddr, 4096, &HOST), Fine);
        assert_eq!(number(Setting::PerfEventParanoid, -1, &HOST), Weak(Severity::Medium));
        assert_eq!(number(Setting::PerfEventParanoid, 1, &HOST), Weak(Severity::Low));
        assert_eq!(number(Setting::PerfEventParanoid, 2, &HOST), Fine);
        // More than 32 bits.
        for setting in [
            Setting::PerfEventParanoid,
            Setting::Panic,
            Setting::Ipv6AcceptSourceRoute,
        ] {
            assert_eq!(
                number(setting, 1 << 31, &HOST),
                Unclear(ValueProblem::OutOfRange),
                "{setting}"
            );
        }
    }

    #[test]
    fn sysrq_masks() {
        for (value, expected) in [
            (0, Fine),
            (1, Weak(Severity::Medium)),
            (2, Weak(Severity::Low)),
            (4, Weak(Severity::Low)),
            (8, Weak(Severity::Medium)),
            (16, Note),
            // The lowest bit has no documented meaning in a mask.
            (17, Weak(Severity::Low)),
            (32, Note),
            (64, Weak(Severity::Medium)),
            (128, Note),
            // 128 + 32 + 16: restart, read-only, sync.
            (176, Note),
            // 256 + 128 + 32 + 16 + 4 + 2: all but dumps and signals.
            (438, Weak(Severity::Low)),
            (254, Weak(Severity::Medium)),
            (256, Weak(Severity::Low)),
            // Every function, as with 1.
            (510, Weak(Severity::Medium)),
            (511, Weak(Severity::Medium)),
            (512, Unclear(ValueProblem::OutOfRange)),
            (-1, Unclear(ValueProblem::OutOfRange)),
        ] {
            assert_eq!(number(Setting::Sysrq, value, &HOST), expected, "{value}");
        }
    }

    #[test]
    fn core_patterns() {
        let long = [b'c'; 128];
        let cases: [(&[u8], Judgement); 17] = [
            (b"core", Note),
            (b"/var/crash/core.%p", Note),
            (b"/tmp/core.%p", Weak(Severity::Low)),
            (b"|/bin/false", Fine),
            (b"|/usr/lib/systemd/systemd-coredump %P %u", Weak(Severity::Low)),
            (b"|/tmp/handler %p", Weak(Severity::High)),
            (b"|/usr/../tmp/handler", Unclear(ValueProblem::NotAPath)),
            (b"| /bin/false", Unclear(ValueProblem::NotAPath)),
            (b"|", Unclear(ValueProblem::NotAPath)),
            (b"\"|/tmp/x\"", Unclear(ValueProblem::Quoted)),
            (b"@/run/dump.socket", Weak(Severity::Low)),
            (b"@@/run/dump.socket", Weak(Severity::Low)),
            (b"@@/tmp/dump.socket", Weak(Severity::High)),
            (b"@dump", Unclear(ValueProblem::NotAPath)),
            (b"", Unclear(ValueProblem::Empty)),
            (&long[..127], Note),
            (&long, Unclear(ValueProblem::TooLong)),
        ];
        for (value, expected) in cases {
            assert_eq!(judge(Setting::CorePattern, value, &HOST), expected);
        }
    }

    #[test]
    fn helper_programs() {
        for (setting, value, expected) in [
            (Setting::Modprobe, "/sbin/modprobe", Fine),
            (Setting::Modprobe, "/bin/true", Fine),
            (Setting::Modprobe, "/opt/modprobe", Weak(Severity::Low)),
            (Setting::Modprobe, "/tmp/modprobe", Weak(Severity::High)),
            (Setting::Modprobe, "//tmp/modprobe", Unclear(ValueProblem::NotAPath)),
            (Setting::Modprobe, "modprobe", Unclear(ValueProblem::NotAPath)),
            (Setting::Modprobe, "", Unclear(ValueProblem::Empty)),
            (Setting::Hotplug, "/sbin/mdev", Note),
            (Setting::Hotplug, "/sbin/modprobe", Weak(Severity::Low)),
        ] {
            assert_eq!(judge(setting, value.as_bytes(), &HOST), expected, "{value}");
        }
    }

    #[test]
    fn unclear_values_count_like_the_worst() {
        let severity = |setting, problem| severity_if_unclear(setting, problem, &UNKNOWN);
        let problem = ValueProblem::NotANumber;
        assert_eq!(severity(Setting::Sysrq, problem), Severity::Medium);
        assert_eq!(severity(Setting::SuidDumpable, problem), Severity::High);
        assert_eq!(severity(Setting::PerfEventParanoid, problem), Severity::Medium);
        assert_eq!(severity(Setting::AcceptRa, problem), Severity::Medium);
        assert_eq!(severity(Setting::Panic, problem), Severity::Low);
        assert_eq!(severity(Setting::Modprobe, ValueProblem::NotAPath), Severity::High);
        assert_eq!(severity(Setting::Modprobe, ValueProblem::Empty), Severity::Low);
    }
}
