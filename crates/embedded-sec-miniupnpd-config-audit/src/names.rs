//! The settings of miniupnpd up to 2.3.14: in which version each appeared, and
//! what the program must be built with.

use crate::setup::{Firewall, Version};

/// What the program must be built with, so that it knows a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needs {
    /// Always known, or switched on unless somebody switches it off.
    Nothing,
    /// An option that is off unless somebody switches it on.
    Option,
    /// iptables or nftables.
    Netfilter,
    /// pf.
    Pf,
    /// pf and an option.
    PfOption,
}

impl Needs {
    /// The firewall that the setting is for.
    pub(crate) const fn firewall(self) -> Option<Firewall> {
        match self {
            Self::Nothing | Self::Option => None,
            Self::Netfilter => Some(Firewall::Netfilter),
            Self::Pf | Self::PfOption => Some(Firewall::Pf),
        }
    }

    pub(crate) const fn is_option(self) -> bool {
        matches!(self, Self::Option | Self::PfOption)
    }
}

macro_rules! names {
    ($($name:ident $text:literal ($major:literal, $minor:literal, $patch:literal) $needs:ident;)*) => {
        /// A setting that miniupnpd knows.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Name {
            $($name,)*
        }

        impl Name {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$name,)*];

            pub(crate) const fn text(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }

            /// The first version that knows it. 0.0.0 stands for 1.8 or older.
            pub(crate) const fn since(self) -> Version {
                match self {
                    $(Self::$name => Version::new($major, $minor, $patch),)*
                }
            }

            pub(crate) const fn needs(self) -> Needs {
                match self {
                    $(Self::$name => Needs::$needs,)*
                }
            }
        }
    };
}

names! {
    // Interfaces and addresses.
    ExtIfname "ext_ifname" (0, 0, 0) Nothing;
    ExtIfname6 "ext_ifname6" (2, 2, 0) Option;
    ListeningIp "listening_ip" (0, 0, 0) Nothing;
    Ipv6ListeningIp "ipv6_listening_ip" (1, 9, 0) Option;
    Ipv6Disable "ipv6_disable" (2, 2, 0) Option;
    ExtIp "ext_ip" (0, 0, 0) Nothing;
    ExtAllowPrivateIpv4 "ext_allow_private_ipv4" (2, 3, 9) Nothing;
    ExtPerformStun "ext_perform_stun" (2, 2, 0) Nothing;
    ExtStunHost "ext_stun_host" (2, 2, 0) Nothing;
    ExtStunPort "ext_stun_port" (2, 2, 0) Nothing;

    // Protocols and what they may do.
    EnableUpnp "enable_upnp" (0, 0, 0) Nothing;
    EnableNatpmp "enable_natpmp" (0, 0, 0) Nothing;
    EnablePcpPmp "enable_pcp_pmp" (2, 3, 4) Nothing;
    SecureMode "secure_mode" (0, 0, 0) Nothing;
    PcpAllowThirdparty "pcp_allow_thirdparty" (1, 9, 0) Nothing;
    MinLifetime "min_lifetime" (1, 9, 0) Nothing;
    MaxLifetime "max_lifetime" (1, 9, 0) Nothing;
    CleanRulesetInterval "clean_ruleset_interval" (0, 0, 0) Nothing;
    CleanRulesetThreshold "clean_ruleset_threshold" (0, 0, 0) Nothing;

    // The service on this machine.
    Port "port" (0, 0, 0) Nothing;
    HttpPort "http_port" (1, 9, 0) Nothing;
    HttpsPort "https_port" (1, 9, 0) Option;
    NotifyInterval "notify_interval" (0, 0, 0) Nothing;
    MinissdpdSocket "minissdpdsocket" (0, 0, 0) Nothing;
    LeaseFile "lease_file" (0, 0, 0) Option;
    LeaseFile6 "lease_file6" (2, 2, 3) Option;
    PacketLog "packet_log" (0, 0, 0) Nothing;
    LogLevel "log_level" (2, 3, 13) Nothing;

    // What the router says about itself.
    Uuid "uuid" (0, 0, 0) Nothing;
    Serial "serial" (0, 0, 0) Nothing;
    ModelNumber "model_number" (0, 0, 0) Nothing;
    FriendlyName "friendly_name" (0, 0, 0) Option;
    ManufacturerName "manufacturer_name" (1, 9, 0) Option;
    ManufacturerUrl "manufacturer_url" (1, 9, 0) Option;
    ModelName "model_name" (1, 9, 0) Option;
    ModelDescription "model_description" (1, 9, 0) Option;
    ModelUrl "model_url" (1, 9, 0) Option;
    PresentationUrl "presentation_url" (0, 0, 0) Nothing;
    SystemUptime "system_uptime" (0, 0, 0) Nothing;
    BitrateUp "bitrate_up" (0, 0, 0) Nothing;
    BitrateDown "bitrate_down" (0, 0, 0) Nothing;
    ForceIgdDescV1 "force_igd_desc_v1" (2, 1, 0) Option;

    // The firewall.
    UpnpForwardChain "upnp_forward_chain" (0, 0, 0) Netfilter;
    UpnpNatChain "upnp_nat_chain" (0, 0, 0) Netfilter;
    UpnpNatPostroutingChain "upnp_nat_postrouting_chain" (2, 0, 0) Netfilter;
    UpnpTableName "upnp_table_name" (2, 3, 0) Netfilter;
    UpnpNatTableName "upnp_nat_table_name" (2, 3, 0) Netfilter;
    UpnpNftablesFamilySplit "upnp_nftables_family_split" (2, 3, 6) Netfilter;
    Anchor "anchor" (0, 0, 0) Pf;
    Queue "queue" (0, 0, 0) Pf;
    Tag "tag" (0, 0, 0) Pf;
    Quickrules "quickrules" (0, 0, 0) PfOption;
}

impl Name {
    /// Letter case counts, as in the program.
    pub(crate) fn find(text: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|name| name.text().as_bytes() == text)
    }

    /// Whether the version knows the setting. `true` if the version is not stated.
    pub(crate) fn exists_in(self, version: Option<Version>) -> bool {
        version.map_or(true, |version| version >= self.since())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_is_found_once() {
        assert_eq!(Name::ALL.len(), 52);
        for name in Name::ALL {
            assert_eq!(Name::find(name.text().as_bytes()), Some(*name));
        }
        assert_eq!(Name::find(b"Secure_Mode"), None);
        assert_eq!(Name::find(b""), None);
    }

    #[test]
    fn versions() {
        let old = Some(Version::new(2, 3, 3));
        assert!(!Name::EnablePcpPmp.exists_in(old) && Name::EnableNatpmp.exists_in(old));
        assert!(Name::EnablePcpPmp.exists_in(Some(Version::new(2, 3, 4))));
        assert!(Name::EnablePcpPmp.exists_in(None));
    }

    #[test]
    fn firewalls() {
        assert_eq!(Name::Anchor.needs().firewall(), Some(Firewall::Pf));
        assert_eq!(Name::UpnpNatChain.needs().firewall(), Some(Firewall::Netfilter));
        assert_eq!(Name::LeaseFile.needs().firewall(), None);
        assert!(Name::Quickrules.needs().is_option() && !Name::Anchor.needs().is_option());
    }
}
