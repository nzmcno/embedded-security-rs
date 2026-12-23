//! The settings that this crate judges.

use core::fmt;

/// A kernel setting that this crate judges.
///
/// `Display` and [`Setting::name`] give the name from the table of this crate, never text of the
/// input. A `*` stands for `all`, `default` or an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Setting {
    /// `net.ipv4.ip_forward`
    IpForward,
    /// `net.ipv4.conf.*.forwarding`
    Ipv4Forwarding,
    /// `net.ipv4.conf.*.rp_filter`
    RpFilter,
    /// `net.ipv4.conf.*.accept_redirects`
    Ipv4AcceptRedirects,
    /// `net.ipv4.conf.*.secure_redirects`
    SecureRedirects,
    /// `net.ipv4.conf.*.send_redirects`
    SendRedirects,
    /// `net.ipv4.conf.*.accept_source_route`
    Ipv4AcceptSourceRoute,
    /// `net.ipv4.conf.*.log_martians`
    LogMartians,
    /// `net.ipv4.conf.*.arp_ignore`
    ArpIgnore,
    /// `net.ipv4.conf.*.arp_announce`
    ArpAnnounce,
    /// `net.ipv4.conf.*.route_localnet`
    RouteLocalnet,
    /// `net.ipv4.tcp_syncookies`
    TcpSyncookies,
    /// `net.ipv4.icmp_echo_ignore_broadcasts`
    IcmpEchoIgnoreBroadcasts,
    /// `net.ipv6.conf.*.forwarding`
    Ipv6Forwarding,
    /// `net.ipv6.conf.*.force_forwarding`
    Ipv6ForceForwarding,
    /// `net.ipv6.conf.*.accept_redirects`
    Ipv6AcceptRedirects,
    /// `net.ipv6.conf.*.accept_source_route`
    Ipv6AcceptSourceRoute,
    /// `net.ipv6.conf.*.accept_ra`
    AcceptRa,
    /// `net.bridge.bridge-nf-call-iptables`
    BridgeCallIptables,
    /// `net.bridge.bridge-nf-call-ip6tables`
    BridgeCallIp6tables,
    /// `net.bridge.bridge-nf-call-arptables`
    BridgeCallArptables,
    /// `net.core.bpf_jit_harden`
    BpfJitHarden,
    /// `kernel.randomize_va_space`
    RandomizeVaSpace,
    /// `kernel.kptr_restrict`
    KptrRestrict,
    /// `kernel.dmesg_restrict`
    DmesgRestrict,
    /// `kernel.perf_event_paranoid`
    PerfEventParanoid,
    /// `kernel.core_pattern`
    CorePattern,
    /// `kernel.sysrq`
    Sysrq,
    /// `kernel.yama.ptrace_scope`
    PtraceScope,
    /// `kernel.unprivileged_bpf_disabled`
    UnprivilegedBpfDisabled,
    /// `kernel.unprivileged_userns_clone`, which only some distributions have
    UnprivilegedUsernsClone,
    /// `kernel.kexec_load_disabled`
    KexecLoadDisabled,
    /// `kernel.modules_disabled`
    ModulesDisabled,
    /// `kernel.modprobe`
    Modprobe,
    /// `kernel.hotplug`
    Hotplug,
    /// `kernel.panic`
    Panic,
    /// `kernel.panic_on_oops`
    PanicOnOops,
    /// `vm.mmap_min_addr`
    MmapMinAddr,
    /// `fs.protected_symlinks`
    ProtectedSymlinks,
    /// `fs.protected_hardlinks`
    ProtectedHardlinks,
    /// `fs.protected_fifos`
    ProtectedFifos,
    /// `fs.protected_regular`
    ProtectedRegular,
    /// `fs.suid_dumpable`
    SuidDumpable,
}

/// When a setting with `all`, `default` and interfaces is weak for one interface. `all` and "own"
/// are the two values that the kernel combines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Weak only if both are.
    BothWeak,
    /// Weak if one of them is.
    EitherWeak,
    /// `BothWeak` with forwarding, `EitherWeak` without.
    ByForwarding,
    /// `all` sets the value of every interface.
    AllDecides,
    /// The documentation does not say what `all` does.
    Undocumented,
}

impl Setting {
    /// All settings of the table, in the order of their declaration.
    pub const ALL: [Self; 43] = [
        Self::IpForward,
        Self::Ipv4Forwarding,
        Self::RpFilter,
        Self::Ipv4AcceptRedirects,
        Self::SecureRedirects,
        Self::SendRedirects,
        Self::Ipv4AcceptSourceRoute,
        Self::LogMartians,
        Self::ArpIgnore,
        Self::ArpAnnounce,
        Self::RouteLocalnet,
        Self::TcpSyncookies,
        Self::IcmpEchoIgnoreBroadcasts,
        Self::Ipv6Forwarding,
        Self::Ipv6ForceForwarding,
        Self::Ipv6AcceptRedirects,
        Self::Ipv6AcceptSourceRoute,
        Self::AcceptRa,
        Self::BridgeCallIptables,
        Self::BridgeCallIp6tables,
        Self::BridgeCallArptables,
        Self::BpfJitHarden,
        Self::RandomizeVaSpace,
        Self::KptrRestrict,
        Self::DmesgRestrict,
        Self::PerfEventParanoid,
        Self::CorePattern,
        Self::Sysrq,
        Self::PtraceScope,
        Self::UnprivilegedBpfDisabled,
        Self::UnprivilegedUsernsClone,
        Self::KexecLoadDisabled,
        Self::ModulesDisabled,
        Self::Modprobe,
        Self::Hotplug,
        Self::Panic,
        Self::PanicOnOops,
        Self::MmapMinAddr,
        Self::ProtectedSymlinks,
        Self::ProtectedHardlinks,
        Self::ProtectedFifos,
        Self::ProtectedRegular,
        Self::SuidDumpable,
    ];

    /// Returns the name with dots as separators. `*` stands for `all`, `default` or an interface.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IpForward => "net.ipv4.ip_forward",
            Self::Ipv4Forwarding => "net.ipv4.conf.*.forwarding",
            Self::RpFilter => "net.ipv4.conf.*.rp_filter",
            Self::Ipv4AcceptRedirects => "net.ipv4.conf.*.accept_redirects",
            Self::SecureRedirects => "net.ipv4.conf.*.secure_redirects",
            Self::SendRedirects => "net.ipv4.conf.*.send_redirects",
            Self::Ipv4AcceptSourceRoute => "net.ipv4.conf.*.accept_source_route",
            Self::LogMartians => "net.ipv4.conf.*.log_martians",
            Self::ArpIgnore => "net.ipv4.conf.*.arp_ignore",
            Self::ArpAnnounce => "net.ipv4.conf.*.arp_announce",
            Self::RouteLocalnet => "net.ipv4.conf.*.route_localnet",
            Self::TcpSyncookies => "net.ipv4.tcp_syncookies",
            Self::IcmpEchoIgnoreBroadcasts => "net.ipv4.icmp_echo_ignore_broadcasts",
            Self::Ipv6Forwarding => "net.ipv6.conf.*.forwarding",
            Self::Ipv6ForceForwarding => "net.ipv6.conf.*.force_forwarding",
            Self::Ipv6AcceptRedirects => "net.ipv6.conf.*.accept_redirects",
            Self::Ipv6AcceptSourceRoute => "net.ipv6.conf.*.accept_source_route",
            Self::AcceptRa => "net.ipv6.conf.*.accept_ra",
            Self::BridgeCallIptables => "net.bridge.bridge-nf-call-iptables",
            Self::BridgeCallIp6tables => "net.bridge.bridge-nf-call-ip6tables",
            Self::BridgeCallArptables => "net.bridge.bridge-nf-call-arptables",
            Self::BpfJitHarden => "net.core.bpf_jit_harden",
            Self::RandomizeVaSpace => "kernel.randomize_va_space",
            Self::KptrRestrict => "kernel.kptr_restrict",
            Self::DmesgRestrict => "kernel.dmesg_restrict",
            Self::PerfEventParanoid => "kernel.perf_event_paranoid",
            Self::CorePattern => "kernel.core_pattern",
            Self::Sysrq => "kernel.sysrq",
            Self::PtraceScope => "kernel.yama.ptrace_scope",
            Self::UnprivilegedBpfDisabled => "kernel.unprivileged_bpf_disabled",
            Self::UnprivilegedUsernsClone => "kernel.unprivileged_userns_clone",
            Self::KexecLoadDisabled => "kernel.kexec_load_disabled",
            Self::ModulesDisabled => "kernel.modules_disabled",
            Self::Modprobe => "kernel.modprobe",
            Self::Hotplug => "kernel.hotplug",
            Self::Panic => "kernel.panic",
            Self::PanicOnOops => "kernel.panic_on_oops",
            Self::MmapMinAddr => "vm.mmap_min_addr",
            Self::ProtectedSymlinks => "fs.protected_symlinks",
            Self::ProtectedHardlinks => "fs.protected_hardlinks",
            Self::ProtectedFifos => "fs.protected_fifos",
            Self::ProtectedRegular => "fs.protected_regular",
            Self::SuidDumpable => "fs.suid_dumpable",
        }
    }

    /// The last part of the name.
    pub(crate) fn leaf(self) -> &'static str {
        let name = self.name();
        name.rsplit_once('.').map_or(name, |(_, leaf)| leaf)
    }

    /// The rule for `all` and an interface, `None` for a setting that exists only once.
    pub(crate) const fn rule(self) -> Option<Rule> {
        match self {
            Self::RpFilter
            | Self::ArpIgnore
            | Self::ArpAnnounce
            | Self::LogMartians
            | Self::SecureRedirects
            | Self::Ipv4AcceptSourceRoute => Some(Rule::BothWeak),
            Self::SendRedirects => Some(Rule::EitherWeak),
            Self::Ipv4AcceptRedirects => Some(Rule::ByForwarding),
            Self::Ipv6Forwarding => Some(Rule::AllDecides),
            Self::Ipv4Forwarding
            | Self::RouteLocalnet
            | Self::Ipv6ForceForwarding
            | Self::Ipv6AcceptRedirects
            | Self::Ipv6AcceptSourceRoute
            | Self::AcceptRa => Some(Rule::Undocumented),
            _ => None,
        }
    }

    /// Whether this is an IPv4 setting with `all`, `default` and interfaces.
    pub(crate) fn is_ipv4_interface(self) -> bool {
        self.name().starts_with("net.ipv4.conf.")
    }

    /// The value that the kernel does not let anybody take back.
    pub(crate) const fn latch(self) -> Option<i64> {
        match self {
            Self::KexecLoadDisabled | Self::ModulesDisabled | Self::UnprivilegedBpfDisabled => {
                Some(1)
            }
            Self::PtraceScope => Some(3),
            _ => None,
        }
    }

    const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SettingSet(u64);

impl SettingSet {
    pub(crate) fn all() -> Self {
        Self(Setting::ALL.iter().fold(0, |bits, setting| bits | setting.bit()))
    }

    pub(crate) fn remove(&mut self, setting: Setting) {
        self.0 &= !setting.bit();
    }

    /// Whether the set contains the setting.
    #[must_use]
    pub const fn contains(self, setting: Setting) -> bool {
        self.0 & setting.bit() != 0
    }

    /// Number of settings in the set.
    #[must_use]
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterates over the settings in the order of [`Setting::ALL`].
    pub fn iter(self) -> impl Iterator<Item = Setting> {
        Setting::ALL
            .into_iter()
            .filter(move |&setting| self.contains(setting))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_names_and_bits_agree() {
        for (index, setting) in Setting::ALL.into_iter().enumerate() {
            assert_eq!(setting as usize, index);
            assert!(Setting::ALL
                .iter()
                .skip(index + 1)
                .all(|other| other.name() != setting.name()));
            // A rule belongs to exactly the names with a placeholder.
            assert_eq!(setting.rule().is_some(), setting.name().contains(".*."));
            assert!(!setting.leaf().contains('.'));
        }
        assert_eq!(Setting::RpFilter.leaf(), "rp_filter");
        assert!(Setting::RpFilter.is_ipv4_interface());
        assert!(!Setting::IpForward.is_ipv4_interface());
        assert!(!Setting::AcceptRa.is_ipv4_interface());
    }

    #[test]
    fn sets() {
        let mut set = SettingSet::all();
        assert_eq!(set.len(), 43);
        assert!(set.contains(Setting::SuidDumpable));
        set.remove(Setting::IpForward);
        set.remove(Setting::IpForward);
        assert_eq!(set.len(), 42);
        assert!(!set.contains(Setting::IpForward));
        assert_eq!(set.iter().next(), Some(Setting::Ipv4Forwarding));
        for setting in Setting::ALL {
            set.remove(setting);
        }
        assert!(set.is_empty());
        assert_eq!(set.iter().count(), 0);
    }
}
