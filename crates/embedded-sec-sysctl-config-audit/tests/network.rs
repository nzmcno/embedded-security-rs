//! How `all`, `default`, patterns and named interfaces combine.

mod common;

use common::{audit, host, router};
use embedded_sec_sysctl_config_audit::{DeviceRole, Tool};

const NOTHING: [&str; 0] = [];

fn systemd(text: &str) -> Vec<String> {
    audit(text, Tool::SystemdSysctl, DeviceRole::Router)
}

/// Lines `net.ipv4.conf.<scope>.<setting> = <value>`.
fn conf(setting: &str, values: &[(&str, &str)]) -> String {
    values
        .iter()
        .map(|(scope, value)| format!("net.ipv4.conf.{scope}.{setting} = {value}\n"))
        .collect()
}

#[test]
fn forwarding_depends_on_the_role() {
    let text = "net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n";
    assert_eq!(router(text), NOTHING);
    // Settings that exist once come first, then those of interfaces.
    assert_eq!(host(text), ["medium WEAK 1", "medium WEAK 2"]);
    assert_eq!(
        audit(text, Tool::ProcpsLoad, DeviceRole::Unknown),
        ["medium WEAK 1", "medium WEAK 2"]
    );
    assert_eq!(router("net.ipv4.ip_forward = 0"), ["info NOTE 1"]);
    assert_eq!(host("net.ipv4.ip_forward = 0"), NOTHING);
    assert_eq!(host("net.ipv6.conf.all.forwarding = 0"), NOTHING);
}

#[test]
fn reverse_path_filter_uses_the_maximum() {
    let check = |values: &[(&str, &str)]| router(&conf("rp_filter", values));
    assert_eq!(check(&[("all", "1")]), NOTHING);
    assert_eq!(check(&[("all", "2")]), ["info NOTE 1"]);
    assert_eq!(check(&[("all", "0")]), ["medium WEAK 1"]);
    assert_eq!(
        check(&[("all", "0"), ("default", "0")]),
        ["medium WEAK 1", "medium WEAK 2"]
    );
    // Interfaces that exist already do not get the value of `default`.
    assert_eq!(check(&[("all", "0"), ("default", "1")]), ["medium WEAK 1"]);
    // With a line for an interface it can be intended.
    assert_eq!(
        check(&[("all", "0"), ("default", "1"), ("eth0", "1")]),
        ["low INTERFACE 3", "low DEFAULT-ONLY 2"]
    );
    assert_eq!(check(&[("default", "1")]), ["low DEFAULT-ONLY 1"]);
    // The value for all interfaces is higher.
    assert_eq!(
        check(&[("all", "1"), ("eth0", "0")]),
        ["low INTERFACE 2", "info NO-EFFECT 2"]
    );
    assert_eq!(
        check(&[("all", "0"), ("eth0", "0")]),
        ["low INTERFACE 2", "medium WEAK 2", "medium WEAK 1"]
    );
    assert_eq!(
        check(&[("eth0", "1")]),
        ["low INTERFACE 1", "low NOT-SETTLED 1"]
    );
}

#[test]
fn redirects_need_both_values_without_forwarding() {
    let check = |values: &[(&str, &str)]| host(&conf("accept_redirects", values));
    assert_eq!(check(&[("all", "0")]), ["low NOT-SETTLED 1"]);
    assert_eq!(check(&[("all", "0"), ("default", "0")]), ["low DEFAULT-ONLY 2"]);
    assert_eq!(check(&[("all", "0"), ("default", "1")]), ["medium WEAK 2"]);
    assert_eq!(check(&[("all", "1"), ("default", "0")]), ["medium WEAK 1"]);
}

#[test]
fn redirects_need_one_value_with_forwarding() {
    let all = conf("accept_redirects", &[("all", "0")]);
    assert_eq!(router(&format!("net.ipv4.ip_forward = 1\n{all}")), NOTHING);
    // Without forwarding in the files it is not known which rule holds.
    assert_eq!(router(&all), ["low NOT-SETTLED 1"]);
    // An interface without forwarding is an exception.
    let exception = "net.ipv4.ip_forward = 1\nnet.ipv4.conf.all.accept_redirects = 0\n\
                     net.ipv4.conf.wan.forwarding = 0\n";
    assert_eq!(
        router(exception),
        ["low INTERFACE 3", "info NOTE 3", "low NOT-SETTLED 2"]
    );
}

#[test]
fn a_protection_that_all_undoes() {
    let text = "net.ipv4.ip_forward = 0\n\
                net.ipv4.conf.all.accept_redirects = 1\n\
                net.ipv4.conf.eth0.accept_redirects = 0\n";
    assert_eq!(
        host(text),
        ["low INTERFACE 3", "medium NO-EFFECT 3", "medium WEAK 2"]
    );
    let text = conf("send_redirects", &[("all", "1"), ("eth0", "0")]);
    assert_eq!(
        router(&text),
        ["low INTERFACE 2", "low NO-EFFECT 2", "low WEAK 1"]
    );
}

#[test]
fn source_routes_need_both_values() {
    let check = |values: &[(&str, &str)]| router(&conf("accept_source_route", values));
    assert_eq!(check(&[("all", "0")]), NOTHING);
    assert_eq!(check(&[("all", "1")]), ["medium WEAK 1"]);
    assert_eq!(check(&[("all", "0"), ("default", "1")]), NOTHING);
}

#[test]
fn settings_without_a_documented_rule() {
    let check = |values: &[(&str, &str)]| router(&conf("route_localnet", values));
    assert_eq!(check(&[("all", "1")]), ["medium WEAK 1"]);
    assert_eq!(check(&[("all", "0")]), ["low NOT-SETTLED 1"]);
    assert_eq!(check(&[("all", "0"), ("default", "0")]), ["low DEFAULT-ONLY 2"]);
    assert_eq!(
        check(&[("eth0", "1")]),
        ["low INTERFACE 1", "medium WEAK 1", "low NOT-SETTLED 1"]
    );
}

#[test]
fn settings_for_the_role() {
    let send = conf("send_redirects", &[("all", "1")]);
    assert_eq!(router(&send), ["low WEAK 1"]);
    assert_eq!(host(&send), NOTHING);

    let secure = conf("secure_redirects", &[("all", "0"), ("default", "0")]);
    assert_eq!(router(&secure), ["low WEAK 1", "low WEAK 2"]);
    // It has no effect while `shared_media` is on.
    assert_eq!(router(&conf("secure_redirects", &[("all", "1")])), ["info NOTE 1"]);
    let off = conf("accept_redirects", &[("all", "0"), ("default", "0")]);
    assert_eq!(router(&format!("{off}{secure}")), ["low DEFAULT-ONLY 2"]);
}

#[test]
fn router_advertisements() {
    let check = |role, text: &str| audit(text, Tool::ProcpsLoad, role);
    let accept = "net.ipv6.conf.all.accept_ra = 1\nnet.ipv6.conf.default.accept_ra = 1\n";
    assert_eq!(check(DeviceRole::Router, accept), ["low WEAK 1", "low WEAK 2"]);
    assert_eq!(check(DeviceRole::Host, accept), ["low DEFAULT-ONLY 2"]);
    // With forwarding they are ignored.
    assert_eq!(
        check(
            DeviceRole::Router,
            "net.ipv6.conf.all.forwarding = 1\nnet.ipv6.conf.wan0.accept_ra = 1"
        ),
        ["low INTERFACE 2", "info NOTE 2", "low NOT-SETTLED 2"]
    );
    // Unless the value is 2.
    assert_eq!(
        check(
            DeviceRole::Router,
            "net.ipv6.conf.all.forwarding = 1\nnet.ipv6.conf.wan0.accept_ra = 2"
        ),
        ["low INTERFACE 2", "medium WEAK 2", "low NOT-SETTLED 2"]
    );
}

#[test]
fn interface_names_with_a_dot() {
    let same = "net.ipv4.conf.eth0/100.rp_filter = 0\nnet/ipv4/conf/eth0.100/rp_filter = 1\n";
    assert_eq!(systemd(same), ["low OVERRIDDEN 1", "low NOT-SETTLED 1"]);
    assert_eq!(
        systemd("net.ipv4.conf.eth0.100.rp_filter = 0"),
        ["medium INTERFACE-NAME 1", "medium WEAK 1", "low NOT-SETTLED 1"]
    );
}

#[test]
fn patterns_of_systemd() {
    // The pattern covers what exists, `default` what comes later, and `all` is left alone.
    let text = "-net/ipv4/conf/all/arp_ignore\n\
                net/ipv4/conf/wan0/arp_ignore = 2\n\
                net/ipv4/conf/*/arp_ignore = 1\n\
                net/ipv4/conf/default/arp_ignore = 1\n";
    assert_eq!(systemd(text), ["info EXCLUDED 1"]);
    // The pattern matches `all` and `default` too.
    assert_eq!(systemd("net.ipv4.conf.*.accept_redirects = 0"), NOTHING);
    assert_eq!(systemd("net.ipv4.conf.*.accept_redirects = 1"), ["medium WEAK 1"]);
    // Their own lines go first, even if they are earlier.
    assert_eq!(
        systemd("net.ipv4.conf.all.send_redirects = 1\nnet.ipv4.conf.*.send_redirects = 0"),
        ["low WEAK 1"]
    );
    assert_eq!(
        systemd("net.ipv4.conf.eth*.rp_filter = 0"),
        ["medium PATTERN 1", "medium WEAK 1", "low NOT-SETTLED 1"]
    );
}

#[test]
fn exclusions_that_leave_something_open() {
    // Nothing sets the value of eth0.
    let pattern = "net.ipv4.conf.*.accept_redirects = 0\n";
    let excluded = format!("{pattern}-net.ipv4.conf.eth0.accept_redirects\n");
    assert_eq!(systemd(&excluded), ["info EXCLUDED 2", "low DEFAULT-ONLY 1"]);
    let with_own_line = format!("{excluded}net.ipv4.conf.eth0.accept_redirects = 0\n");
    assert_eq!(systemd(&with_own_line), ["info EXCLUDED 2"]);
    // It may take back the line before it.
    assert_eq!(
        systemd("kernel.sysrq = 0\n-kernel.sysrq"),
        ["info EXCLUDED 2", "medium ORDER 2"]
    );
}

#[test]
fn patterns_of_other_tools() {
    assert_eq!(
        router("net.ipv4.conf.*.rp_filter = 1"),
        ["medium PATTERN-VERSION 1", "low NOT-SETTLED 1"]
    );
    assert_eq!(
        router("net.ipv4.conf.*.rp_filter = 0"),
        ["medium PATTERN-VERSION 1", "medium WEAK 1"]
    );
    assert_eq!(
        router("-net.ipv4.conf.all.rp_filter"),
        ["medium PATTERN-VERSION 1", "info EXCLUDED 1"]
    );
}

#[test]
fn forwarding_after_other_settings() {
    let filter = "net.ipv4.conf.all.rp_filter = 1\n";
    let forward = "net.ipv4.ip_forward = 1\n";
    let after = format!("{filter}{forward}");
    let before = format!("{forward}{filter}");
    assert_eq!(router(&after), ["medium RESET 2"]);
    assert_eq!(router(&before), NOTHING);
    // In which order systemd writes is not documented.
    assert_eq!(systemd(&before), ["low RESET 1"]);
    // Zero is no change after the start of the kernel.
    let off = format!("{filter}net.ipv4.ip_forward = 0\n");
    assert_eq!(host(&off), NOTHING);
    // systemd writes only the last value, procps every one.
    let replaced = format!("{filter}{forward}net.ipv4.ip_forward = 0\n");
    assert_eq!(systemd(&replaced), ["low OVERRIDDEN 2", "info NOTE 3"]);
    assert_eq!(
        router(&replaced),
        ["low OVERRIDDEN 2", "info NOTE 3", "medium RESET 2"]
    );
    // Back to 0 is a change too, also if the first line was in the right place.
    let back = format!("{forward}{filter}net.ipv4.ip_forward = 0\n");
    assert_eq!(host(&back), ["low OVERRIDDEN 1", "medium RESET 3"]);
    // The same value again is none.
    assert_eq!(router(&format!("{forward}{filter}{forward}")), NOTHING);
}

#[test]
fn values_that_leave_out_a_log_are_only_noted() {
    assert_eq!(router(&conf("log_martians", &[("all", "0")])), ["info NOTE 1"]);
    assert_eq!(router(&conf("log_martians", &[("all", "1")])), NOTHING);
    // Not settled is not worse than switched off.
    assert_eq!(
        router(&conf("log_martians", &[("default", "1")])),
        ["info DEFAULT-ONLY 1"]
    );
}

#[test]
fn a_usual_gateway() {
    let text = "\
        net.ipv4.ip_forward = 1\n\
        net.ipv6.conf.all.forwarding = 1\n\
        net.ipv4.conf.all.rp_filter = 1\n\
        net.ipv4.conf.all.accept_redirects = 0\n\
        net.ipv4.conf.all.accept_source_route = 0\n\
        net.ipv4.conf.all.log_martians = 1\n\
        net.ipv4.tcp_syncookies = 1\n\
        net.ipv4.icmp_echo_ignore_broadcasts = 1\n\
        kernel.randomize_va_space = 2\n\
        kernel.dmesg_restrict = 1\n\
        kernel.kptr_restrict = 1\n\
        fs.protected_symlinks = 1\n\
        fs.protected_hardlinks = 1\n\
        fs.suid_dumpable = 0\n";
    assert_eq!(router(text), NOTHING);
}
