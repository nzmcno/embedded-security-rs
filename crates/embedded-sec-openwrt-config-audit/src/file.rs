//! The files that can be judged, and the options that this crate knows.

/// A file below `/etc/config/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigFile {
    /// `wireless`: networks of the Wi-Fi radios.
    Wireless,
    /// `firewall`, as firewall4 reads it (OpenWrt 22.03 and later).
    Firewall,
    /// `dropbear`: the SSH server.
    Dropbear,
    /// `uhttpd`: the web server.
    Uhttpd,
    /// `dhcp`: dnsmasq, for DNS and DHCP.
    Dhcp,
    /// `rpcd`: logins of the web interface.
    Rpcd,
}

/// What is known about one file.
pub(crate) struct FileSpec {
    /// Name of the package, equal to the name of the file.
    pub(crate) package: &'static str,
    /// The kind of section without which nothing can be judged.
    pub(crate) main: &'static str,
    /// Kinds of sections that are judged.
    pub(crate) judged: &'static [KindSpec],
    /// Kinds that are known and passed over.
    pub(crate) other: &'static [&'static str],
}

/// What is known about one kind of section. `single` and `lists` together have at
/// most 64 names.
pub(crate) struct KindSpec {
    pub(crate) kind: &'static str,
    /// Options with one value.
    pub(crate) single: &'static [&'static str],
    /// Options that may be a list.
    pub(crate) lists: &'static [&'static str],
    /// Options that are accepted and have no effect.
    pub(crate) ignored: &'static [&'static str],
    /// The names are complete, so every other option has no effect either.
    pub(crate) complete: bool,
}

const fn kind(
    kind: &'static str,
    single: &'static [&'static str],
    lists: &'static [&'static str],
) -> KindSpec {
    KindSpec {
        kind,
        single,
        lists,
        ignored: &[],
        complete: false,
    }
}

/// A kind of firewall section: firewall4 names all options that it reads.
const fn firewall(
    kind: &'static str,
    single: &'static [&'static str],
    lists: &'static [&'static str],
    ignored: &'static [&'static str],
) -> KindSpec {
    KindSpec {
        kind,
        single,
        lists,
        ignored,
        complete: true,
    }
}

const WIRELESS: FileSpec = FileSpec {
    package: "wireless",
    main: "wifi-iface",
    judged: &[
        kind("wifi-device", &["disabled"], &[]),
        kind(
            "wifi-iface",
            &[
                "device",
                "mode",
                "ssid",
                "encryption",
                "key",
                "ieee80211w",
                "isolate",
                "disabled",
                "wps_pushbutton",
                "wps_label",
                "wps_pin",
            ],
            &["network", "wps_config"],
        ),
        kind("wifi-station", &["key"], &[]),
    ],
    other: &["wifi-vlan"],
};

const FIREWALL: FileSpec = FileSpec {
    package: "firewall",
    main: "zone",
    judged: &[
        firewall(
            "defaults",
            &[
                "input",
                "output",
                "forward",
                "drop_invalid",
                "tcp_reject_code",
                "any_reject_code",
                "syn_flood",
                "synflood_protect",
                "synflood_rate",
                "synflood_burst",
                "auto_helper",
                "flow_offloading",
                "flow_offloading_hw",
                "auto_includes",
            ],
            &[],
            &[
                "tcp_syncookies",
                "tcp_ecn",
                "tcp_window_scaling",
                "accept_redirects",
                "accept_source_route",
                "custom_chains",
                "disable_ipv6",
            ],
        ),
        firewall(
            "zone",
            &[
                "enabled",
                "name",
                "family",
                "input",
                "output",
                "forward",
                "masq",
                "masq_allow_invalid",
                "masq6",
                "mtu_fix",
                "log",
                "log_limit",
                "auto_helper",
                "counter",
            ],
            &[
                "network",
                "device",
                "subnet",
                "masq_src",
                "masq_dest",
                "helper",
            ],
            &["extra", "extra_src", "extra_dest", "custom_chains"],
        ),
        firewall(
            "forwarding",
            &["enabled", "name", "family", "src", "dest"],
            &[],
            &[],
        ),
        firewall(
            "rule",
            &[
                "enabled",
                "name",
                "_name",
                "family",
                "src",
                "dest",
                "device",
                "direction",
                "helper",
                "set_helper",
                "limit",
                "limit_burst",
                "utc_time",
                "start_date",
                "stop_date",
                "start_time",
                "stop_time",
                "weekdays",
                "mark",
                "set_mark",
                "set_xmark",
                "dscp",
                "set_dscp",
                "counter",
                "log",
                "log_limit",
                "target",
            ],
            &[
                "ipset",
                "proto",
                "src_ip",
                "src_mac",
                "src_port",
                "dest_ip",
                "dest_port",
                "icmp_type",
            ],
            &["extra", "monthdays"],
        ),
        firewall(
            "redirect",
            &[
                "enabled",
                "name",
                "_name",
                "family",
                "src",
                "dest",
                "helper",
                "src_ip",
                "src_port",
                "src_dip",
                "src_dport",
                "dest_ip",
                "dest_port",
                "limit",
                "limit_burst",
                "utc_time",
                "start_date",
                "stop_date",
                "start_time",
                "stop_time",
                "weekdays",
                "mark",
                "reflection",
                "reflection_src",
                "counter",
                "log",
                "log_limit",
                "target",
            ],
            &["ipset", "proto", "src_mac", "reflection_zone"],
            &["extra", "monthdays"],
        ),
        firewall(
            "include",
            &[
                "enabled",
                "path",
                "type",
                "fw4_compatible",
                "position",
                "chain",
            ],
            &[],
            &["family", "reload"],
        ),
    ],
    other: &["nat", "ipset"],
};

const DROPBEAR: FileSpec = FileSpec {
    package: "dropbear",
    main: "dropbear",
    judged: &[kind(
        "dropbear",
        &[
            "enable",
            "PasswordAuth",
            "RootPasswordAuth",
            "RootLogin",
            "GatewayPorts",
            "Interface",
            "DirectInterface",
            "Port",
        ],
        &[],
    )],
    other: &[],
};

const UHTTPD: FileSpec = FileSpec {
    package: "uhttpd",
    main: "uhttpd",
    judged: &[kind(
        "uhttpd",
        &[
            "redirect_https",
            "rfc1918_filter",
            "cert",
            "key",
            "cgi_prefix",
            "ubus_prefix",
            "ubus_cors",
            "no_ubusauth",
        ],
        &["listen_http", "listen_https"],
    )],
    other: &["cert"],
};

const DHCP: FileSpec = FileSpec {
    package: "dhcp",
    main: "dnsmasq",
    judged: &[
        kind("dnsmasq", &["rebind_protection", "localservice"], &[]),
        kind("dhcp", &["interface", "ignore"], &[]),
    ],
    // The other kinds describe hosts, names and DHCP options.
    other: &[
        "odhcpd",
        "host",
        "domain",
        "cname",
        "mxhost",
        "srvhost",
        "hostrecord",
        "dnsrr",
        "relay",
        "boot",
        "tag",
        "match",
        "userclass",
        "vendorclass",
        "mac",
        "circuitid",
        "remoteid",
        "subscrid",
        "ipset",
    ],
};

const RPCD: FileSpec = FileSpec {
    package: "rpcd",
    main: "login",
    judged: &[kind("login", &["username", "password"], &["read", "write"])],
    other: &["rpcd"],
};

impl ConfigFile {
    pub(crate) const fn spec(self) -> &'static FileSpec {
        match self {
            Self::Wireless => &WIRELESS,
            Self::Firewall => &FIREWALL,
            Self::Dropbear => &DROPBEAR,
            Self::Uhttpd => &UHTTPD,
            Self::Dhcp => &DHCP,
            Self::Rpcd => &RPCD,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_consistent() {
        for file in [
            ConfigFile::Wireless,
            ConfigFile::Firewall,
            ConfigFile::Dropbear,
            ConfigFile::Uhttpd,
            ConfigFile::Dhcp,
            ConfigFile::Rpcd,
        ] {
            let spec = file.spec();
            assert!(spec.judged.iter().any(|kind| kind.kind == spec.main));
            for kind in spec.judged {
                assert!(kind.single.len() + kind.lists.len() <= 64);
                let names = || kind.single.iter().chain(kind.lists).chain(kind.ignored);
                for name in names() {
                    assert_eq!(names().filter(|other| *other == name).count(), 1, "{name}");
                }
            }
        }
    }
}
