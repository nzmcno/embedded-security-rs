//! `dropbear`, `uhttpd`, `dhcp` and `rpcd`.

mod common;

use common::{list, list_with, run_with};
use embedded_sec_openwrt_config_audit::{ConfigFile, FindingKind, Policy};

fn ssh(lines: &[&str]) -> Vec<String> {
    let text = format!("config dropbear\n{}\n", lines.join("\n"));
    list(ConfigFile::Dropbear, &text)
}

#[test]
fn ssh_defaults() {
    assert_eq!(
        ssh(&[]),
        ["low OWA-SSH-ALL-INTERFACES 1", "medium OWA-SSH-ROOT-PASSWORD 1"]
    );
    let findings = run_with(ConfigFile::Dropbear, "config dropbear", &Policy::new());
    assert!(findings.iter().all(|f| f.kind.depends_on_firewall()));
}

#[test]
fn ssh_with_keys_only() {
    let lines = ["option PasswordAuth off", "option Interface lan"];
    assert!(ssh(&lines).is_empty());
    // Root has no password login, others would have.
    let lines = ["option RootPasswordAuth 0", "option Interface lan"];
    assert_eq!(ssh(&lines), ["info OWA-SSH-PASSWORD 1"]);
    // An unclear word is not a no.
    let lines = ["option PasswordAuth never", "option Interface lan"];
    assert_eq!(
        ssh(&lines),
        ["medium OWA-BOOL-UNCLEAR 2", "low OWA-SSH-ROOT-PASSWORD 1"]
    );
}

#[test]
fn ssh_outside() {
    assert_eq!(
        ssh(&["option Interface wan"]),
        ["medium OWA-SSH-OUTSIDE 2", "high OWA-SSH-ROOT-PASSWORD 1"]
    );
    // DirectInterface wins.
    assert_eq!(
        ssh(&["option Interface wan", "option DirectInterface lan"]),
        ["low OWA-SSH-ROOT-PASSWORD 1"]
    );
}

/// Every section is a server of its own.
#[test]
fn several_ssh_servers() {
    let text = "config dropbear\noption Interface lan\noption PasswordAuth off\n\
                config dropbear\noption Interface wan\noption Port 2222\n";
    assert_eq!(
        list(ConfigFile::Dropbear, text),
        [
            "medium OWA-SSH-OUTSIDE 5",
            "high OWA-SSH-ROOT-PASSWORD 4",
            "info OWA-PORT-NOT-LISTED 6"
        ]
    );
}

#[test]
fn ssh_details() {
    let base = ["option PasswordAuth 0", "option Interface lan"];
    for (line, expected) in [
        ("option GatewayPorts on", vec!["low OWA-SSH-GATEWAY-PORTS 4"]),
        ("option Port 22", vec![]),
        ("option Port 2222", vec!["info OWA-PORT-NOT-LISTED 4"]),
        ("option Port 70000", vec!["low OWA-VALUE-UNCLEAR 4"]),
    ] {
        assert_eq!(ssh(&[base[0], base[1], line]), expected, "{line}");
    }
    let text = "config dropbear\noption enable 0\noption Interface lan\n";
    assert_eq!(
        list(ConfigFile::Dropbear, text),
        ["low OWA-SSH-ROOT-PASSWORD 1 off"]
    );
    // The default port counts too.
    let text = "config dropbear\noption PasswordAuth 0\noption Interface lan\n";
    let policy = Policy::new().with_management_ports(&[2222]);
    assert_eq!(
        list_with(ConfigFile::Dropbear, text, &policy),
        ["info OWA-PORT-NOT-LISTED 1"]
    );
}

#[test]
fn web_interface() {
    let text = "config uhttpd main\n\
                list listen_http 0.0.0.0:80\n\
                list listen_http [::]:80\n\
                option cgi_prefix /cgi-bin\n\
                option ubus_prefix /ubus\n";
    assert_eq!(
        list(ConfigFile::Uhttpd, text),
        [
            "low OWA-HTTP-ALL-ADDRESSES 3",
            "medium OWA-HTTP-ONLY 3",
            "low OWA-HTTP-RFC1918-OFF 1",
            "info OWA-HTTP-CGI 4",
            "info OWA-HTTP-UBUS 5",
        ]
    );
    let findings = run_with(ConfigFile::Uhttpd, text, &Policy::new());
    assert_eq!(findings.iter().next().map(|f| f.count), Some(2));

    let text = "config uhttpd main\n\
                list listen_http 192.0.2.1:80\n\
                list listen_https 192.0.2.1:443\n\
                option redirect_https 1\n\
                option rfc1918_filter 1\n\
                option cert /etc/uhttpd.crt\n\
                option key /etc/uhttpd.key\n";
    assert!(list(ConfigFile::Uhttpd, text).is_empty());
    let without_redirect = text.replace("redirect_https 1", "redirect_https 0");
    assert_eq!(
        list(ConfigFile::Uhttpd, &without_redirect),
        ["low OWA-HTTP-NO-REDIRECT 4"]
    );
    let without_key = text.replace("option key /etc/uhttpd.key\n", "");
    assert_eq!(
        list(ConfigFile::Uhttpd, &without_key),
        ["low OWA-HTTP-NO-CERT 1"]
    );
}

#[test]
fn web_listeners() {
    let filter = "option rfc1918_filter 1";
    let http = |listener: &str| {
        let text = format!("config uhttpd main\n{filter}\noption listen_http '{listener}'\n");
        list(ConfigFile::Uhttpd, &text)
    };
    assert!(http("127.0.0.1:80").is_empty());
    assert_eq!(http(""), ["medium OWA-VALUE-EMPTY 3", "low OWA-HTTP-NO-LISTENER 1"]);
    assert_eq!(
        http("router.example:8080"),
        [
            "low OWA-VALUE-UNCLEAR 3",
            "info OWA-PORT-NOT-LISTED 3",
            "medium OWA-HTTP-ONLY 3"
        ]
    );
}

#[test]
fn ubus_options() {
    let text = "config uhttpd main\n\
                option listen_http 127.0.0.1:80\n\
                option rfc1918_filter 1\n\
                option ubus_cors 1\n\
                option no_ubusauth 1\n";
    // Without a prefix there is no ubus.
    assert!(list(ConfigFile::Uhttpd, text).is_empty());
    let text = format!("{text}option ubus_prefix /ubus\n");
    assert_eq!(
        list(ConfigFile::Uhttpd, &text),
        [
            "info OWA-HTTP-UBUS 6",
            "medium OWA-HTTP-UBUS-CORS 4",
            "high OWA-HTTP-UBUS-NO-AUTH 5"
        ]
    );
}

#[test]
fn dns_and_dhcp() {
    let text = "config dnsmasq\n\
                option localservice 0\n\
                config dhcp lan\n\
                option interface lan\n\
                config dhcp wan\n\
                option interface wan\n\
                option ignore 1\n";
    assert_eq!(list(ConfigFile::Dhcp, text), ["low OWA-DNS-NOT-LOCAL 2"]);
    let served = text.replace("option ignore 1", "option ignore 0");
    assert_eq!(
        list(ConfigFile::Dhcp, &served),
        ["low OWA-DNS-NOT-LOCAL 2", "medium OWA-DHCP-OUTSIDE 7"]
    );
    let findings = run_with(ConfigFile::Dhcp, text, &Policy::new());
    assert_eq!(findings.contains(FindingKind::DnsRebindOff), Some(false));
}

#[test]
fn logins() {
    for (password, expected) in [
        ("$p$root", None),
        ("$6$c2FsdA$aGFzaA", None),
        ("", Some("high OWA-LOGIN-EMPTY 3")),
        ("$1$c2FsdA$aGFzaA", Some("medium OWA-LOGIN-WEAK-HASH 3")),
        ("green lamp", Some("medium OWA-LOGIN-PLAIN 3")),
        // Not a hash, although it starts like one.
        ("$green$lamp", Some("medium OWA-LOGIN-PLAIN 3")),
        ("$2b$12$aGFzaA", None),
    ] {
        let text = format!(
            "config login\noption username root\n\
             option password '{password}'\nlist write '*'\n"
        );
        let found: Vec<_> = list(ConfigFile::Rpcd, &text)
            .into_iter()
            .filter(|finding| !finding.contains("VALUE-EMPTY"))
            .collect();
        assert_eq!(found, Vec::from_iter(expected), "{password}");
    }
    let text = "config login\n\
                option username helper\n\
                option password '$p$helper'\n\
                list write '*'\n";
    assert_eq!(
        list(ConfigFile::Rpcd, text),
        ["low OWA-LOGIN-FULL-ACCESS 4"]
    );
    let text = text.replace("'*'", "'**'");
    assert_eq!(
        list(ConfigFile::Rpcd, &text),
        ["low OWA-LOGIN-FULL-ACCESS 4"]
    );
    assert!(list(ConfigFile::Rpcd, &text.replace("'**'", "'luci-*'")).is_empty());
    // rpcd reads lists only.
    assert!(list(ConfigFile::Rpcd, &text.replace("list write", "option write")).is_empty());
}
