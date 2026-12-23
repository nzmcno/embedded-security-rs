//! `swupdate.cfg`: update servers, web server, programs, logs, boot loader.

mod common;

use common::{at, config_after, config_at, in_config, setup, CMS, CONFIG};
use embedded_sec_swupdate_config_audit::{Setup, Signatures, UpdateServer};

const NEWEST: (u16, u8, u8) = (2026, 12, 1);

/// Findings of a section `suricatta` that has a user, line 11 on.
fn suricatta(lines: &str) -> String {
    config_after(&format!("suricatta = {{ userid = 1000; groupid = 1000;\n{lines} }};"))
}

/// The same with a stated server.
fn served_by(server: UpdateServer, lines: &str) -> String {
    let lines = format!("suricatta = {{ userid = 1000; groupid = 1000;\n{lines} }};");
    let found = in_config(&at(CONFIG, &[(10, &lines)]), CMS.with_server(server));
    let rest = found.strip_prefix("info REVOCATION-LIST-NEEDED 5").unwrap();
    rest.trim_start_matches(", ").to_string()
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
        "medium PLAIN-HTTP(url) 11, medium PLAIN-HTTP(logurl) 12, medium RUNS-AS-ROOT 10"
    );
}

/// Without signatures, the connection is all that protects the image.
#[test]
fn connections_matter_more_without_signatures() {
    let lines = "gservice = { url = \"http://a\";\nnocheckcert = true; };";
    assert_eq!(
        config_after(lines),
        "medium PLAIN-HTTP(url) 10, medium CERT-NOT-CHECKED(nocheckcert) 11, \
         medium RUNS-AS-ROOT 10"
    );
    assert_eq!(
        unsigned(lines),
        "high PLAIN-HTTP(url) 10, high CERT-NOT-CHECKED(nocheckcert) 11, \
         medium RUNS-AS-ROOT 10"
    );
    let text = at(CONFIG, &[(10, lines)]);
    let unknown = in_config(&text, setup(Signatures::Unknown, NEWEST));
    assert!(unknown.contains("high PLAIN-HTTP(url) 10"));
    assert_eq!(suricatta("nocheckcert = false;"), "");
}

/// The switch of servers written in Lua has another name and the other sense.
#[test]
fn certificates_that_servers_in_lua_do_not_check() {
    let off = "medium CERT-NOT-CHECKED(strictssl) 11";
    assert_eq!(suricatta("strictssl = false;"), off);
    assert_eq!(suricatta("strictssl = true;"), "");
    let wfx = "suricatta = { userid = 1; groupid = 1; };\nwfx = { strictssl = false; };";
    assert_eq!(config_after(wfx), off);
    assert_eq!(unsigned(wfx), "high CERT-NOT-CHECKED(strictssl) 11");
    // `nocheckcert` changes nothing there, in either direction.
    let wfx = "suricatta = { userid = 1; groupid = 1; };\nwfx = { nocheckcert = false; };";
    assert_eq!(config_after(wfx), "medium SETTING-NO-EFFECT(nocheckcert) 11");
    for section in ["gservice", "thingsboard", "hawkbit"] {
        let text = format!(
            "suricatta = {{ userid = 1; groupid = 1; }};\n{section} = {{ strictssl = true; }};"
        );
        assert_eq!(config_after(&text), "medium SETTING-NO-EFFECT(strictssl) 11");
    }
}

/// The same line is a danger or does nothing, depending on what reads the group.
#[test]
fn a_stated_server() {
    let both = "nocheckcert = true;\nstrictssl = false;";
    assert_eq!(
        suricatta(both),
        "medium CERT-NOT-CHECKED(nocheckcert) 11, medium CERT-NOT-CHECKED(strictssl) 12"
    );
    assert_eq!(
        served_by(UpdateServer::Hawkbit, both),
        "medium SETTING-NO-EFFECT(strictssl) 12, medium CERT-NOT-CHECKED(nocheckcert) 11"
    );
    assert_eq!(
        served_by(UpdateServer::Lua, both),
        "medium SETTING-NO-EFFECT(nocheckcert) 11, medium CERT-NOT-CHECKED(strictssl) 12"
    );
    // A module may read a name of hawkBit itself, and all have the user in common.
    assert_eq!(
        served_by(UpdateServer::Lua, "tenant = \"a\"; enable = true; server = \"a\";"),
        ""
    );
    assert_eq!(
        served_by(UpdateServer::Hawkbit, "retries = 3; enable = true;"),
        "low SETTING-NO-EFFECT(retries) 11"
    );
    // An own setting of a module looks like a protection with a typing error.
    for server in [UpdateServer::Unknown, UpdateServer::Hawkbit, UpdateServer::Lua] {
        assert_eq!(served_by(server, "strictsl = true;"), "medium NAME-UNKNOWN 11");
    }
}

#[test]
fn tokens_and_passwords() {
    for name in ["tenant_token", "api_key", "sslkeypassword", "auth", "auth_token"] {
        assert_eq!(
            suricatta(&format!("{name} = \"abc\";")),
            format!("low SECRET-IN-TEXT({name}) 11")
        );
    }
    let with_download = "info TOKEN-WITH-DOWNLOAD(usetokentodwl) 11";
    assert_eq!(
        suricatta("targettoken = \"abc\";"),
        format!("low SECRET-IN-TEXT(targettoken) 11, {with_download}")
    );
    assert_eq!(
        suricatta("gatewaytoken = \"abc\"; usetokentodwl = true;"),
        format!("medium SHARED-TOKEN(gatewaytoken) 11, {with_download}")
    );
    assert_eq!(
        suricatta("gatewaytoken = \"abc\"; usetokentodwl = false;"),
        "medium SHARED-TOKEN(gatewaytoken) 11"
    );
    let user = "userid = 5; groupid = 5;";
    assert_eq!(
        config_after(&format!("download = {{ {user} authentication = \"a:b\"; }};")),
        "low SECRET-IN-TEXT(authentication) 10"
    );
    assert_eq!(
        config_after(&format!(
            "download = {{ {user} }};\n\
             delta = {{ targettoken = \"abc\";\ngatewaytoken = \"abc\"; }};"
        )),
        "low SECRET-IN-TEXT(targettoken) 11, medium SHARED-TOKEN(gatewaytoken) 12"
    );
    assert_eq!(
        config_after(&format!(
            "suricatta = {{ {user} }};\nthingsboard = {{ targettoken = \"abc\"; }};"
        )),
        "low SECRET-IN-TEXT(targettoken) 11"
    );
    // A number is ignored, but the secret stands there all the same.
    assert_eq!(
        suricatta("targettoken = 123456;"),
        "low SECRET-IN-TEXT(targettoken) 11, medium VALUE-INVALID(targettoken) 11"
    );
    assert_eq!(suricatta("targettoken = \"\";"), "low SETTING-EMPTY(targettoken) 11");
}

#[test]
fn headers() {
    assert_eq!(
        config_after(
            "custom-http-headers = ( { name = \"a\"; value = \"b\"; },\n\
             { name = \"c\"; value = \"d\"; } );"
        ),
        "low HTTP-HEADERS(custom-http-headers) 10 x2"
    );
    assert_eq!(
        config_after("custom-http-headers = ( { name = \"a\"; valeu = \"b\"; } );"),
        "medium NAME-UNKNOWN 10"
    );
    assert_eq!(
        config_after("custom-http-headers = ( { name = \"a\"; value = true; } );"),
        "medium VALUE-INVALID(value) 10"
    );
    assert_eq!(
        config_after("custom-http-headers = { a = \"b\"; };"),
        "medium SECTION-UNKNOWN 10"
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

#[test]
fn settings_of_update_servers() {
    for (line, expected) in [
        ("confirm = \"ok\";", "medium RESULT-FIXED(confirm) 11"),
        ("confirm = \"failed\";", "medium RESULT-FIXED(confirm) 11"),
        ("confirm = \"no\";", "medium VALUE-UNKNOWN(confirm) 11"),
        ("pstate = 1;", "medium RESULT-FIXED(pstate) 11"),
        ("dry_run = true;", "high DRY-RUN(dry_run) 11"),
        ("dry_run = false;", ""),
        ("debug = true;", "low TRACE-LOG(debug) 11"),
        ("cached_file = \"/tmp/part\";", "medium PATH-TEMPORARY(cached_file) 11"),
        ("cached_file = \"/data/part\";", ""),
        ("iface = \"eth0\"; retry_sleep = 5; usessl = false; yieldtime = 5;", ""),
        ("retries = 3; max_download_speed = 1000; nofollow = true;", ""),
    ] {
        assert_eq!(suricatta(line), expected, "{line}");
    }
    assert_eq!(
        unsigned("suricatta = { userid = 1; groupid = 1; cached_file = \"/tmp/part\"; };"),
        "high PATH-TEMPORARY(cached_file) 10"
    );
    let thingsboard = |lines: &str| {
        config_after(&format!(
            "suricatta = {{ userid = 1; groupid = 1; }};\nthingsboard = {{ {lines} }};"
        ))
    };
    assert_eq!(thingsboard("package = \"firmware\"; connection-timeout = \"5\";"), "");
    assert_eq!(thingsboard("package = \"all\";"), "medium VALUE-UNKNOWN(package) 11");
    assert_eq!(
        thingsboard("connection-timeout = 5;"),
        "low VALUE-INVALID(connection-timeout) 11"
    );
}

/// SWUpdate reads two groups for the same server, `suricatta` first.
#[test]
fn groups_that_overlap() {
    let user = "suricatta = { userid = 1; groupid = 1;";
    for name in ["hawkbit", "wfx"] {
        assert_eq!(
            config_after(&format!(
                "{name} = {{ url = \"https://a\"; id = \"1\"; proxy = \"b\"; }};\n\
                 {user} url = \"https://b\"; id = \"2\"; }};"
            )),
            "low GROUPS-OVERLAP 10 x2",
            "{name}"
        );
        // Other names add up.
        assert_eq!(
            config_after(&format!("{user} url = \"https://b\"; }};\n{name} = {{ id = \"1\"; }};")),
            "",
            "{name}"
        );
    }
    // Each group is judged by itself.
    assert_eq!(
        config_after(&format!(
            "{user} nocheckcert = true; }};\nhawkbit = {{ nocheckcert = false; }};"
        )),
        "medium CERT-NOT-CHECKED(nocheckcert) 10, low GROUPS-OVERLAP 11"
    );
}

/// Names in a place where SWUpdate does not look at them.
#[test]
fn names_without_effect() {
    for (line, expected) in [
        ("webserver = { api = 1; };", "low SETTING-NO-EFFECT(api) 10"),
        ("webserver = { port = \"80\"; };", "medium SETTING-NO-EFFECT(port) 10"),
        ("webserver = { loglevel = 5; };", "low SETTING-NO-EFFECT(loglevel) 10"),
        ("download = { loglevel = 5; };", "low SETTING-NO-EFFECT(loglevel) 10"),
        ("delta = { url = \"http://a\"; };", "low SETTING-NO-EFFECT(url) 10"),
        ("delta = { retries = 5; };", "low SETTING-NO-EFFECT(retries) 10"),
        ("gservice = { retries = 5; };", "low SETTING-NO-EFFECT(retries) 10"),
        ("thingsboard = { retries = 5; };", "low SETTING-NO-EFFECT(retries) 10"),
        ("hawkbit = { enable = true; };", "medium SETTING-NO-EFFECT(enable) 10"),
        ("webserver = { port = { a = 1; }; };", "medium SETTING-NO-EFFECT(port) 10"),
    ] {
        let found = config_after(line);
        assert!(found.starts_with(expected), "{line} {found}");
        assert!(!found.contains("TRACE-LOG") && !found.contains("PLAIN-HTTP"), "{line}");
    }
    assert_eq!(suricatta("loglevel = 6;"), "low SETTING-NO-EFFECT(loglevel) 11");
}

/// SWUpdate keeps only the start of a longer text.
#[test]
fn long_texts() {
    let text = |length: usize| "a".repeat(length);
    let server = |name: &str, length: usize| {
        suricatta(&format!("{name} = \"{}\";", text(length)))
    };
    assert_eq!(server("proxy", 127), "");
    assert_eq!(server("proxy", 128), "medium VALUE-TOO-LONG(proxy) 11");
    // A module written in Lua gets the whole text.
    assert_eq!(server("device_type", 128), "");
    let download = |length: usize| {
        config_after(&format!(
            "download = {{ userid = 1; groupid = 1; url = \"https://{}\"; }};",
            text(length - 8)
        ))
    };
    assert_eq!(download(255), "");
    assert_eq!(download(256), "medium VALUE-TOO-LONG(url) 10");
    let globals = |length: usize| {
        let line = format!("forced-signer-name = \"{}\";", text(length));
        config_at(&[(4, &line)])
    };
    assert_eq!(globals(255), "");
    assert_eq!(globals(256), "medium VALUE-TOO-LONG(forced-signer-name) 4");
}

/// Line 10 on; the last bracket is added.
fn web(lines: &str) -> String {
    config_after(&format!("webserver = {{\n{lines} }};"))
}

/// Line 11 of a web server with little to report.
const WEB: &str = "userid = 1000; groupid = 1000; timeout = 60; document_root = \"/var/www\";";
const USERS: &str = "global-auth-file = \"/etc/swupdate/users\"; auth-domain = \"device\";";

#[test]
fn web_server() {
    let rest = "low WEB-NO-TIMEOUT 10, medium WEB-NO-ROOT(document_root) 10, \
                medium RUNS-AS-ROOT 10";
    assert_eq!(
        web(""),
        format!("medium WEB-NO-AUTH 10, low WEB-NO-TLS 10, {rest}")
    );
    assert_eq!(
        unsigned("webserver = { };"),
        format!("high WEB-NO-AUTH 10, medium WEB-NO-TLS 10, {rest}")
    );
    assert_eq!(
        web(&format!("{WEB} {USERS}")),
        "low WEB-SERVER-KIND 11, low WEB-NO-TLS 10"
    );
    assert_eq!(
        web(&format!(
            "userid = 0; timeout = 0; {USERS}\nallowed-origin = \"*\";\n\
             document_root = \"/tmp/www\";"
        )),
        "low WEB-SERVER-KIND 11, low WEB-NO-TLS 10, medium WEB-ANY-ORIGIN(allowed-origin) 12, \
         low WEB-NO-TIMEOUT 11, medium PATH-TEMPORARY(document_root) 13, medium RUNS-AS-ROOT 10"
    );
    assert_eq!(
        web(&format!(
            "{WEB} {USERS}\nenable_directory_listing = true;\nrun-postupdate = false;"
        )),
        "low WEB-SERVER-KIND 11, low WEB-NO-TLS 10, \
         low WEB-LISTING(enable_directory_listing) 12, low RESTART-OFF(run-postupdate) 13"
    );
    // Older versions do not look at the origin at all.
    let text = format!("webserver = {{ {WEB} {USERS} }};");
    let found = in_config(&text, setup(Signatures::Rsa, (2026, 5, 2)));
    assert!(found.contains("medium WEB-ANY-ORIGIN(allowed-origin) 1"));
    // They have only the web server that knows passwords.
    assert!(!found.contains("WEB-SERVER-KIND"));
    let found = in_config(&text, Setup::new(Signatures::Rsa));
    assert!(found.contains("medium WEB-ANY-ORIGIN(allowed-origin) 1"));
    assert!(found.contains("low WEB-SERVER-KIND 1"));
}

/// Before 2026.12 everybody gets in, since then nobody.
#[test]
fn half_of_the_password_settings() {
    let lines = format!("{WEB} auth-domain = \"device\";");
    assert_eq!(
        web(&lines),
        "medium WEB-AUTH-INCOMPLETE 11, low WEB-SERVER-KIND 11, low WEB-NO-TLS 10"
    );
    let text = format!("webserver = {{ {lines} }};");
    for (setup, severity) in [
        (setup(Signatures::NotRequired, NEWEST), "medium"),
        (setup(Signatures::NotRequired, (2026, 5, 2)), "high"),
        (Setup::new(Signatures::NotRequired), "high"),
        (setup(Signatures::Rsa, (2026, 5, 2)), "medium"),
    ] {
        let expected = format!("{severity} WEB-AUTH-INCOMPLETE 1");
        assert!(in_config(&text, setup).contains(&expected), "{setup:?}");
    }
}

/// Certificates in the file do not turn TLS on, only an option does.
#[test]
fn tls_of_the_web_server() {
    let files = "ssl_certificate = \"/etc/a.pem\"; ssl_certificate_key = \"/etc/a.key\";";
    let with_files = format!("{WEB} {USERS}\n{files}");
    assert_eq!(
        web(&with_files),
        "low WEB-SERVER-KIND 11, low WEB-NO-TLS 12"
    );
    assert_eq!(
        unsigned(&format!("webserver = {{\n{with_files} }};")),
        "low WEB-SERVER-KIND 11, medium WEB-NO-TLS 12"
    );
    // The same for a caller who has seen the option.
    let stated = |lines: &str| {
        let text = at(CONFIG, &[(10, &format!("webserver = {{\n{lines} }};"))]);
        in_config(&text, CMS.with_web_tls())
    };
    let first = "info REVOCATION-LIST-NEEDED 5, low WEB-SERVER-KIND 11";
    assert_eq!(stated(&with_files), first);
    assert_eq!(
        stated(&format!("{WEB} {USERS}")),
        format!("{first}, low WEB-TLS-FILES 10")
    );
    assert_eq!(
        stated(&format!("{WEB} {USERS}\nssl_certificate = \"/etc/a.pem\";")),
        format!("{first}, low WEB-TLS-FILES 12")
    );
    assert_eq!(
        stated(&format!(
            "{WEB} {USERS}\nssl_certificate = \"/etc/a.pem\";\n\
             ssl_certificate_key = \"/tmp/a.key\";"
        )),
        format!("{first}, high PATH-TEMPORARY(ssl_certificate_key) 13")
    );
    // Other names are none.
    assert_eq!(
        web(&format!("{WEB} {USERS}\nssl = true;\nssl-cert = \"/etc/a.pem\";")),
        "medium NAME-UNKNOWN 12, medium NAME-UNKNOWN 13, low WEB-SERVER-KIND 11, \
         low WEB-NO-TLS 10"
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
        "info PROCESSES(processes) 10, high PATH-TEMPORARY(processes) 11, \
         low PROCESS-AS-ROOT(processes) 10"
    );
}

#[test]
fn restarts_and_selections() {
    assert_eq!(config_at(&[(8, "reboot = \"enabled\";")]), "");
    assert_eq!(
        config_at(&[(8, "reboot = \"disabled\";")]),
        "low RESTART-OFF(reboot) 8"
    );
    assert_eq!(
        config_at(&[
            (8, "update-type-required = true;"),
            (10, "update-types = ( { name = \"a\"; reboot = \"disabled\"; } );"),
        ]),
        "low RESTART-OFF(reboot) 10"
    );
    assert_eq!(
        config_at(&[(8, "select = \"stable,copy1\";")]),
        "low SELECTION-FIXED(select) 8"
    );
}

#[test]
fn logs_and_boot_loader() {
    assert_eq!(config_at(&[(8, "loglevel = 3;")]), "");
    // Addresses are logged from 4 on, and can hold a token.
    assert_eq!(config_at(&[(8, "loglevel = 4;")]), "low TRACE-LOG(loglevel) 8");
    // `verbose` replaces the level.
    assert_eq!(
        config_at(&[(8, "loglevel = 1; verbose = true;")]),
        "low TRACE-LOG(verbose) 8"
    );
    assert_eq!(config_at(&[(8, "verbose = false;")]), "");
    assert_eq!(
        config_at(&[(8, "bootloader = \"none\";")]),
        "medium BOOTLOADER-NONE(bootloader) 8"
    );
    for name in ["uboot", "grub", "ebg", "cboot"] {
        assert_eq!(config_at(&[(8, &format!("bootloader = \"{name}\";"))]), "");
    }
}
