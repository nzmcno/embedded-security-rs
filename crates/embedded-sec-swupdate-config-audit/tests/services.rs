//! `swupdate.cfg`: update servers, web server, programs, logs, boot loader.

mod common;

use common::{at, config_after, config_at, in_config, setup, CONFIG};
use embedded_sec_swupdate_config_audit::{Setup, Signatures};

const NEWEST: (u16, u8, u8) = (2026, 12, 1);

/// Findings of a section `suricatta` that has a user, line 11 on.
fn suricatta(lines: &str) -> String {
    config_after(&format!("suricatta = {{ userid = 1000;\n{lines} }};"))
}

/// The same for images that need no signature, without the findings about that.
fn unsigned(lines: &str) -> String {
    let text = at(CONFIG, &[(3, ""), (10, lines)]);
    let found = in_config(&text, setup(Signatures::NotRequired, NEWEST));
    let first = "high SIGNATURES-NOT-REQUIRED 0";
    let rest = found.strip_prefix(first).unwrap();
    rest.trim_start_matches(", ").to_string()
}

#[test]
fn addresses_of_servers() {
    for (url, expected) in [
        ("https://example.com", ""),
        ("http://localhost:8080", ""),
        ("http://example.com", "medium PLAIN-HTTP(url) 11"),
        // The documentation shows addresses without a scheme.
        ("10.0.0.2:8080", "medium PLAIN-HTTP(url) 11"),
        ("ftp://example.com", "medium VALUE-UNKNOWN(url) 11"),
        ("@@URL@@", "medium PLACEHOLDER 11"),
        ("", "low SETTING-EMPTY(url) 11"),
    ] {
        assert_eq!(suricatta(&format!("url = \"{url}\";")), expected, "{url}");
    }
    assert_eq!(
        config_after("gservice = {\nurl = \"http://a\";\nlogurl = \"http://b\"; };"),
        "medium PLAIN-HTTP(url) 11, medium PLAIN-HTTP(logurl) 12"
    );
}

/// Without signatures, the connection is all that protects the image.
#[test]
fn connections_matter_more_without_signatures() {
    let lines = "gservice = { url = \"http://a\";\nnocheckcert = true; };";
    assert_eq!(
        config_after(lines),
        "medium PLAIN-HTTP(url) 10, medium CERT-NOT-CHECKED(nocheckcert) 11"
    );
    assert_eq!(
        unsigned(lines),
        "high PLAIN-HTTP(url) 10, high CERT-NOT-CHECKED(nocheckcert) 11"
    );
    let text = at(CONFIG, &[(10, lines)]);
    let unknown = in_config(&text, setup(Signatures::Unknown, NEWEST));
    assert!(unknown.contains("high PLAIN-HTTP(url) 10"));
    assert_eq!(suricatta("nocheckcert = false;"), "");
}

#[test]
fn tokens_and_passwords() {
    for name in ["targettoken", "tenant_token", "api_key", "sslkeypassword"] {
        assert_eq!(
            suricatta(&format!("{name} = \"abc\";")),
            format!("low SECRET-IN-TEXT({name}) 11")
        );
    }
    assert_eq!(
        suricatta("gatewaytoken = \"abc\";"),
        "medium SHARED-TOKEN(gatewaytoken) 11"
    );
    assert_eq!(
        config_after("download = { userid = 5; authentication = \"a:b\"; };"),
        "low SECRET-IN-TEXT(authentication) 10"
    );
}

#[test]
fn certificates_and_ciphers() {
    assert_eq!(
        suricatta("sslkey = \"/data/key.pem\";"),
        "low CLIENT-CERTIFICATE 11"
    );
    assert_eq!(
        suricatta("sslkey = \"/data/key.pem\";\nsslcert = \"/tmp/cert.pem\";"),
        "high PATH-TEMPORARY(sslcert) 12"
    );
    assert_eq!(
        suricatta("cafile = \"/data/ca.pem\";"),
        "low PATH-UNUSUAL(cafile) 11"
    );
    assert_eq!(
        suricatta("ciphers = \"HIGH:!aNULL\";"),
        "info CIPHERS-SET(ciphers) 11"
    );
    assert_eq!(
        suricatta("ciphers = \"HIGH:RC4-SHA\";"),
        "medium CIPHERS-WEAK(ciphers) 11"
    );
}

/// Line 10 on; the last bracket is added.
fn web(lines: &str) -> String {
    config_after(&format!("webserver = {{\n{lines} }};"))
}

#[test]
fn web_server() {
    assert_eq!(
        web(""),
        "medium WEB-NO-AUTH 10, low WEB-NO-TLS 10, low WEB-NO-TIMEOUT 10, \
         medium RUNS-AS-ROOT 10"
    );
    assert_eq!(
        unsigned("webserver = { };"),
        "high WEB-NO-AUTH 10, medium WEB-NO-TLS 10, low WEB-NO-TIMEOUT 10, \
         medium RUNS-AS-ROOT 10"
    );
    let rest = "userid = 1000; timeout = 60;";
    let users = "global-auth-file = \"/etc/swupdate/users\"; auth-domain = \"device\";";
    assert_eq!(
        web(&format!("{rest} {users}")),
        "low WEB-NO-TLS 10"
    );
    assert_eq!(
        web(&format!("{rest} auth-domain = \"device\";")),
        "medium WEB-AUTH-INCOMPLETE 11, low WEB-NO-TLS 10"
    );
    // The documentation names the options for TLS, not the settings.
    assert_eq!(
        web(&format!("{rest} {users}\nssl = true;\nssl-cert = \"/etc/a.pem\";")),
        "low WEB-TLS-UNCHECKED 12 x2"
    );
    assert_eq!(
        web(&format!(
            "userid = 0; timeout = 0; {users}\nallowed-origin = \"*\";\n\
             document_root = \"/tmp/www\";"
        )),
        "low WEB-NO-TLS 10, medium WEB-ANY-ORIGIN(allowed-origin) 12, low WEB-NO-TIMEOUT 11, \
         medium PATH-TEMPORARY(document-root) 13, medium RUNS-AS-ROOT 10"
    );
    // Older versions do not look at the origin at all.
    let text = format!("webserver = {{ {rest} {users} }};");
    let found = in_config(&text, setup(Signatures::Rsa, (2026, 5, 2)));
    assert!(found.contains("medium WEB-ANY-ORIGIN(allowed-origin) 1"));
    let found = in_config(&text, Setup::new(Signatures::Rsa));
    assert!(found.contains("medium WEB-ANY-ORIGIN(allowed-origin) 1"));
}

#[test]
fn users_of_the_processes() {
    let sections = "suricatta = { };\ndownload = { userid = 0; };\nwebserver_x = { };";
    assert_eq!(
        config_after(sections),
        "medium SECTION-UNKNOWN 12, medium RUNS-AS-ROOT 10 x2"
    );
    assert_eq!(
        config_at(&[(8, "userid = 1000;"), (10, "suricatta = { };")]),
        ""
    );
    assert_eq!(
        config_at(&[(8, "userid = 0;"), (10, "suricatta = { };")]),
        "medium RUNS-AS-ROOT 10"
    );
}

#[test]
fn programs() {
    for (command, expected) in [
        ("/usr/bin/x", ""),
        ("reboot", ""),
        ("/bin/sh /tmp/x.sh", ", high PATH-TEMPORARY(postupdatecmd) 8"),
        ("/data/x", ", low PATH-UNUSUAL(postupdatecmd) 8"),
        ("/usr/../x", ", low PATH-UNCLEAR(postupdatecmd) 8"),
    ] {
        assert_eq!(
            config_at(&[(8, &format!("postupdatecmd = \"{command}\";"))]),
            format!("info COMMAND(postupdatecmd) 8{expected}")
        );
    }
    assert_eq!(
        config_at(&[
            (8, "update-type-required = true;"),
            (10, "update-types = ( { name = \"a\"; preupdatecmd = \"/usr/bin/x\"; } );"),
        ]),
        "info COMMAND(preupdatecmd) 10"
    );
    assert_eq!(
        suricatta("inventory_script = \"/usr/bin/x\";"),
        "info COMMAND(inventory_script) 11"
    );
    assert_eq!(
        config_after("processes = ( { name = \"a\";\nexec = \"/tmp/a -l\"; } );"),
        "info PROCESSES(processes) 10, high PATH-TEMPORARY(processes) 11"
    );
}

#[test]
fn logs_and_boot_loader() {
    assert_eq!(config_at(&[(8, "loglevel = 5;")]), "low TRACE-LOG(loglevel) 8");
    assert_eq!(config_at(&[(8, "loglevel = 4;")]), "");
    assert_eq!(suricatta("loglevel = 6;"), "low TRACE-LOG(loglevel) 11");
    assert_eq!(
        config_at(&[(8, "bootloader = \"none\";")]),
        "medium BOOTLOADER-NONE(bootloader) 8"
    );
    for name in ["uboot", "grub", "ebg", "cboot"] {
        assert_eq!(config_at(&[(8, &format!("bootloader = \"{name}\";"))]), "");
    }
}
