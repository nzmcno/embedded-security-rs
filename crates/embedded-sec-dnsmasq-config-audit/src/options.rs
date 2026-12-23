//! The options of dnsmasq(8) up to version 2.93, and which of them need another
//! one.

use crate::finding::Severity;

/// What may follow the name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// Nothing.
    Flag,
    /// Nothing or a value.
    Optional,
    /// A value. Without one, the function is off.
    Value,
    /// A value, or nothing to switch the function off, as documented.
    Switch,
    /// A decimal number.
    Number,
    /// Not meant for the file.
    Command,
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) name: &'static str,
    pub(crate) form: Form,
    /// The option has a single value, and the manual does not say which one counts
    /// if there are two.
    pub(crate) once: bool,
    /// Minor version of the first 2.x release that is known to have the option. 0
    /// if it is older than the changelog of 2.43 or not recorded there; then it is
    /// at least in 2.80.
    pub(crate) since: u8,
}

const fn entry(name: &'static str, form: Form, once: bool, since: u8) -> Entry {
    Entry {
        name,
        form,
        once,
        since,
    }
}

const fn flag(name: &'static str, since: u8) -> Entry {
    entry(name, Form::Flag, false, since)
}

/// May be given several times.
const fn list(name: &'static str, since: u8) -> Entry {
    entry(name, Form::Value, false, since)
}

const fn single(name: &'static str, since: u8) -> Entry {
    entry(name, Form::Value, true, since)
}

const fn number(name: &'static str, since: u8) -> Entry {
    entry(name, Form::Number, true, since)
}

const fn optional(name: &'static str, once: bool, since: u8) -> Entry {
    entry(name, Form::Optional, once, since)
}

/// Number of options.
pub(crate) const COUNT: usize = 193;

pub(crate) static TABLE: [Entry; COUNT] = [
    entry("help", Form::Command, false, 0),
    entry("test", Form::Command, false, 48),
    entry("version", Form::Command, false, 0),
    entry("conf-file", Form::Switch, false, 0),
    entry("pid-file", Form::Switch, true, 0),
    flag("all-servers", 0),
    flag("bind-dynamic", 63),
    flag("bind-interfaces", 0),
    flag("bogus-priv", 0),
    flag("clear-on-reload", 0),
    flag("conntrack", 0),
    flag("dhcp-authoritative", 0),
    flag("dhcp-client-update", 60),
    flag("dhcp-fqdn", 46),
    flag("dhcp-ignore-clid", 81),
    flag("dhcp-no-override", 0),
    flag("dhcp-rapid-commit", 80),
    flag("dhcp-sequential-ip", 58),
    flag("dns-loop-detect", 0),
    flag("dnssec", 69),
    flag("dnssec-debug", 69),
    flag("dnssec-no-timecheck", 69),
    flag("do-0x20-encode", 91),
    flag("domain-needed", 0),
    flag("enable-ra", 60),
    flag("expand-hosts", 0),
    flag("filter-A", 87),
    flag("filter-AAAA", 87),
    flag("filterwin2k", 0),
    flag("keep-in-foreground", 0),
    flag("leasefile-ro", 0),
    flag("localise-queries", 0),
    flag("localmx", 0),
    flag("log-debug", 85),
    flag("log-dhcp", 0),
    flag("log-malloc", 93),
    flag("no-0x20-encode", 91),
    flag("no-daemon", 0),
    flag("no-hosts", 0),
    flag("no-ident", 90),
    flag("no-negcache", 0),
    flag("no-ping", 0),
    flag("no-poll", 0),
    flag("no-resolv", 0),
    flag("no-round-robin", 88),
    flag("proxy-dnssec", 56),
    flag("quiet-dhcp", 67),
    flag("quiet-dhcp6", 67),
    flag("quiet-ra", 67),
    flag("quiet-tftp", 90),
    flag("read-ethers", 0),
    flag("rebind-localhost-ok", 53),
    flag("script-arp", 76),
    flag("script-on-renewal", 81),
    flag("selfmx", 0),
    flag("stop-dns-rebind", 0),
    flag("strict-order", 0),
    flag("strip-mac", 90),
    flag("strip-subnet", 90),
    flag("tftp-lowercase", 61),
    flag("tftp-no-blocksize", 0),
    flag("tftp-no-fail", 73),
    flag("tftp-secure", 0),
    flag("tftp-single-port", 81),
    optional("add-mac", true, 56),
    optional("add-subnet", true, 67),
    optional("bootp-dynamic", false, 0),
    optional("connmark-allowlist-enable", true, 86),
    optional("dhcp-alternate-port", true, 0),
    optional("dhcp-broadcast", false, 0),
    optional("dhcp-generate-names", false, 53),
    optional("dhcp-ignore-names", false, 0),
    optional("dhcp-proxy", false, 53),
    optional("dnssec-check-unsigned", true, 69),
    optional("enable-dbus", true, 0),
    optional("enable-tftp", false, 0),
    optional("enable-ubus", true, 0),
    optional("fast-dns-retry", true, 88),
    optional("leasequery", false, 92),
    optional("local-service", true, 69),
    optional("log-async", true, 0),
    optional("log-queries", true, 0),
    optional("tftp-unique-root", true, 0),
    optional("umbrella", true, 90),
    optional("use-stale-cache", true, 88),
    // Without a value, the change to another user or group is off.
    optional("group", true, 0),
    optional("user", true, 0),
    number("cache-size", 0),
    number("dhcp-lease-max", 0),
    number("dns-forward-max", 0),
    number("edns-packet-max", 0),
    number("max-port", 76),
    number("max-tcp-connections", 90),
    number("min-port", 0),
    number("port", 0),
    number("port-limit", 88),
    number("query-port", 0),
    number("tftp-max", 0),
    number("tftp-mtu", 76),
    single("add-cpe-id", 76),
    single("auth-soa", 0),
    single("auth-ttl", 0),
    single("dhcp-duid", 61),
    single("dhcp-leasefile", 0),
    single("dhcp-luascript", 0),
    single("dhcp-script", 0),
    single("dhcp-scriptuser", 0),
    single("dhcp-ttl", 76),
    single("dnssec-limits", 90),
    single("dnssec-timestamp", 73),
    single("dumpfile", 80),
    single("dumpmask", 80),
    single("local-ttl", 0),
    single("log-facility", 0),
    single("max-cache-ttl", 64),
    single("max-ttl", 53),
    single("min-cache-ttl", 73),
    single("mx-target", 0),
    single("neg-ttl", 0),
    single("tftp-port-range", 0),
    list("addn-hosts", 0),
    list("address", 0),
    list("alias", 0),
    list("auth-peer", 0),
    list("auth-sec-servers", 0),
    list("auth-server", 0),
    list("auth-zone", 0),
    list("bogus-nxdomain", 0),
    list("bridge-interface", 0),
    list("caa-record", 80),
    list("cache-rr", 90),
    list("cname", 46),
    list("conf-dir", 0),
    list("conf-script", 87),
    list("connmark-allowlist", 86),
    list("dhcp-boot", 0),
    list("dhcp-circuitid", 0),
    list("dhcp-host", 0),
    list("dhcp-hostsdir", 73),
    list("dhcp-hostsfile", 0),
    list("dhcp-ignore", 0),
    list("dhcp-mac", 0),
    list("dhcp-match", 0),
    list("dhcp-name-match", 80),
    list("dhcp-option", 0),
    list("dhcp-option-force", 0),
    list("dhcp-option-pxe", 91),
    list("dhcp-optsdir", 0),
    list("dhcp-optsfile", 0),
    list("dhcp-pxe-vendor", 85),
    list("dhcp-range", 0),
    list("dhcp-relay", 67),
    list("dhcp-remoteid", 0),
    list("dhcp-reply-delay", 77),
    list("dhcp-split-relay", 92),
    list("dhcp-subscrid", 0),
    list("dhcp-userclass", 0),
    list("dhcp-vendorclass", 0),
    list("dns-rr", 62),
    list("domain", 0),
    list("dynamic-host", 85),
    list("except-interface", 0),
    list("filter-rr", 90),
    list("host-record", 61),
    list("hostsdir", 0),
    list("ignore-address", 73),
    list("interface", 0),
    list("interface-name", 0),
    list("ipset", 66),
    list("listen-address", 0),
    list("local", 0),
    list("mx-host", 0),
    list("naptr-record", 43),
    list("nftset", 87),
    list("no-dhcp-interface", 0),
    list("no-dhcpv4-interface", 90),
    list("no-dhcpv6-interface", 90),
    list("ptr-record", 0),
    list("pxe-prompt", 0),
    list("pxe-service", 0),
    list("ra-param", 67),
    list("rebind-domain-ok", 53),
    list("resolv-file", 0),
    list("rev-server", 69),
    list("server", 0),
    list("servers-file", 69),
    list("shared-network", 81),
    list("srv-host", 0),
    list("synth-domain", 67),
    list("tag-if", 53),
    list("tftp-root", 0),
    list("trust-anchor", 69),
    list("txt-record", 0),
];

/// Options that switch `local-service` off.
pub(crate) const LIMITS: [&str; 4] =
    ["interface", "except-interface", "listen-address", "auth-server"];

/// Options that do nothing unless one of the others is there.
pub(crate) const NEEDS: [(&str, &[&str], Severity); 22] = [
    ("rebind-localhost-ok", &["stop-dns-rebind"], Severity::Low),
    ("rebind-domain-ok", &["stop-dns-rebind"], Severity::Low),
    ("trust-anchor", &["dnssec"], Severity::Medium),
    ("dnssec-check-unsigned", &["dnssec"], Severity::Medium),
    ("dnssec-no-timecheck", &["dnssec"], Severity::Low),
    ("dnssec-timestamp", &["dnssec"], Severity::Low),
    ("dnssec-limits", &["dnssec"], Severity::Low),
    ("dnssec-debug", &["dnssec"], Severity::Low),
    ("tftp-root", &["enable-tftp"], Severity::Low),
    ("tftp-secure", &["enable-tftp"], Severity::Low),
    ("tftp-no-fail", &["enable-tftp"], Severity::Low),
    ("tftp-unique-root", &["enable-tftp"], Severity::Low),
    ("dhcp-scriptuser", &["dhcp-script", "dhcp-luascript"], Severity::Low),
    ("script-arp", &["dhcp-script", "dhcp-luascript"], Severity::Low),
    ("script-on-renewal", &["dhcp-script", "dhcp-luascript"], Severity::Low),
    ("dumpmask", &["dumpfile"], Severity::Low),
    ("dhcp-authoritative", &["dhcp-range"], Severity::Low),
    ("enable-ra", &["dhcp-range"], Severity::Low),
    ("dhcp-ignore", &["dhcp-range"], Severity::Low),
    ("dhcp-ignore-names", &["dhcp-range"], Severity::Low),
    ("auth-zone", &["auth-server"], Severity::Low),
    ("auth-sec-servers", &["auth-server"], Severity::Low),
];

/// Index of an option in [`TABLE`].
pub(crate) fn position(name: &[u8]) -> Option<usize> {
    TABLE.iter().position(|entry| entry.name.as_bytes() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_plain() {
        for (index, entry) in TABLE.iter().enumerate() {
            assert_eq!(position(entry.name.as_bytes()), Some(index), "{}", entry.name);
            assert!(entry.name.len() > 1 && !entry.name.starts_with('-'));
            assert!(entry.since <= 93);
        }
    }

    #[test]
    fn needed_options_exist() {
        for (name, needed, _) in NEEDS {
            assert!(position(name.as_bytes()).is_some(), "{name}");
            assert!(!needed.is_empty());
            for other in needed {
                assert!(position(other.as_bytes()).is_some(), "{other}");
            }
        }
        for name in LIMITS {
            assert!(position(name.as_bytes()).is_some(), "{name}");
        }
    }

    #[test]
    fn names_are_exact() {
        assert!(position(b"filter-A").is_some());
        for unknown in ["filter-a", "Interface", "interf", "i", "", "--port"] {
            assert!(position(unknown.as_bytes()).is_none(), "{unknown}");
        }
    }
}
