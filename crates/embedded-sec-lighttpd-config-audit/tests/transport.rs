//! Sockets, redirects, TLS and Strict-Transport-Security.

mod common;

use common::{check, check_with, list, version, BASE, POLICY};
use embedded_sec_lighttpd_config_audit::Policy;

const PLAIN: &str = "$SERVER[\"socket\"] == \":80\" {\nssl.engine = \"disable\"\n}\n";

#[test]
fn addresses() {
    check("server.bind = \"192.168.1.1\"\n", &[]);
    check("server.bind = \"127.0.0.1\"\n", &[]);
    check(
        "server.bind = \"198.51.100.1\"\n",
        &["low LTD-LISTEN-OUTSIDE 1:1"],
    );
    check(
        "server.bind = \"10.1.1.1\"\n",
        &["medium LTD-ADDRESS-UNKNOWN 1:1"],
    );
    check(
        "server.bind = \"device.example\"\n",
        &["medium LTD-ADDRESS-UNKNOWN 1:1"],
    );
    check("server.bind = \"/run/web.sock\"\n", &[]);
    // Opened by the program that starts lighttpd.
    check(
        "server.bind = \"/dev/stdin\"\n",
        &["medium LTD-ADDRESS-UNKNOWN 1:1"],
    );
    check(
        "server.systemd-socket-activation = 1\n",
        &["low LTD-SOCKET-ACTIVATION 1:1"],
    );
}

#[test]
fn a_block_with_the_same_address_is_one_socket() {
    let text = "$SERVER[\"socket\"] == \"0.0.0.0:443\" {\n}\n";
    assert_eq!(
        list(&[BASE, text], &POLICY),
        ["low LTD-LISTEN-OUTSIDE 1:1", "info LTD-AUTH-NONE -"]
    );
    // Another address, and a port that cannot be read.
    for address in ["[::]:443", ":443x"] {
        let text = format!("$SERVER[\"socket\"] == \"{address}\" {{\n}}\n");
        assert_eq!(
            list(&[BASE, &text], &POLICY),
            [
                "low LTD-LISTEN-OUTSIDE -",
                "low LTD-LISTEN-OUTSIDE 1:1",
                "info LTD-AUTH-NONE -"
            ],
            "{address}"
        );
    }
    // The first block with an address opens the socket, with its own TLS setting.
    let second = |address: &str| {
        format!(
            "{PLAIN}$SERVER[\"socket\"] == \"{address}\" {{\nssl.engine = \"enable\"\n\
             auth.require = (\"\" => (\"method\" => \"basic\", \"realm\" => \"r\", \
             \"require\" => \"valid-user\"))\n}}\nauth.backend = \"htdigest\"\n"
        )
    };
    let conditional = "low LTD-AUTH-CONDITIONAL 1:6";
    let attempts = "info LTD-AUTH-ATTEMPTS 1:6";
    for address in ["0.0.0.0:80", "*:80"] {
        check(
            &second(address),
            &[
                "low LTD-LISTEN-OUTSIDE 1:1",
                "medium LTD-HTTP-PLAIN 1:1",
                conditional,
                "high LTD-BASIC-PLAIN 1:6",
                attempts,
            ],
        );
    }
    check(
        &second("0.0.0.0:8443"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:1",
            "medium LTD-HTTP-PLAIN 1:1",
            "low LTD-LISTEN-OUTSIDE 1:4",
            conditional,
            attempts,
        ],
    );
    // Other options of the second block count.
    check(
        &format!(
            "{PLAIN}$SERVER[\"socket\"] == \"*:80\" {{\nurl.redirect = (\"\" => \"https://a\")\n}}\n"
        ),
        &["low LTD-LISTEN-OUTSIDE 1:1", "info LTD-HTTP-REDIRECT 1:1"],
    );
    // Port 0 means the default.
    let text = "server.port = 0\n$SERVER[\"socket\"] == \"0.0.0.0:443\" {\n}\n";
    assert_eq!(
        list(&[BASE, text], &POLICY),
        ["low LTD-LISTEN-OUTSIDE 1:2", "info LTD-AUTH-NONE -"]
    );
}

#[test]
fn plain_http() {
    let open = ["low LTD-LISTEN-OUTSIDE 1:1", "medium LTD-HTTP-PLAIN 1:1"];
    check(PLAIN, &open);
    check_with(&POLICY.with_firewall(), PLAIN, &["low LTD-HTTP-PLAIN 1:1"]);
    check(
        "$SERVER[\"socket\"] == \"127.0.0.1:80\" {\nssl.engine = \"disable\"\n}\n",
        &[],
    );

    let led = ["low LTD-LISTEN-OUTSIDE 1:1", "info LTD-HTTP-REDIRECT 1:1"];
    for redirect in [
        "$SERVER[\"socket\"] == \":80\" {\nurl.redirect = (\"\" => \"https://a\")\n}\n",
        "$HTTP[\"scheme\"] == \"http\" {\nurl.redirect = (\"^/(.*)\" => \"https://a/$1\")\n}\n",
        "$HTTP[\"scheme\"] == \"https\" {\n} else {\nurl.redirect = (\"\" => \"https://a\")\n}\n",
        "$HTTP[\"scheme\"] == \"http\" {\n$HTTP[\"host\"] =~ \".*\" {\n\
         url.redirect = (\".*\" => \"https://%0$0\")\n}\n}\n",
    ] {
        check(&format!("{PLAIN}{redirect}"), &led);
    }
    for redirect in [
        // Not for every path, not to HTTPS, not for every host.
        "url.redirect = (\"^/a\" => \"https://a\")\n",
        "url.redirect = (\"\" => \"http://a\")\n",
        "$HTTP[\"host\"] == \"a\" {\nurl.redirect = (\"\" => \"https://a\")\n}\n",
        // The last list counts.
        "url.redirect = (\"\" => \"https://a\")\n$HTTP[\"url\"] == \"/x\" {\nurl.redirect = ()\n}\n",
        // For the other socket.
        "$SERVER[\"socket\"] == \":443\" {\nurl.redirect = (\"\" => \"https://a\")\n}\n",
        // Not for the host `a`.
        "$HTTP[\"host\"] == \"a\" {\n} else $SERVER[\"socket\"] == \"*:80\" {\n\
         url.redirect = (\"\" => \"https://a\")\n}\n",
    ] {
        let findings = list(&[BASE, &format!("{PLAIN}{redirect}")], &POLICY);
        assert!(
            findings.iter().any(|finding| finding == open[1]),
            "{redirect}"
        );
    }
}

#[test]
fn a_module_before_the_redirect() {
    let redirect =
        "$HTTP[\"scheme\"] == \"http\" {\nurl.redirect = (\"\" => \"https://a\")\n}\n";
    let text = |modules: &str, service: &str| {
        format!(
            "{PLAIN}{redirect}server.modules := ({modules}, \"mod_setenv\", \"mod_openssl\")\n\
             {service}\n"
        )
    };
    let before = "\"mod_access\", \"mod_auth\", \"mod_status\", \"mod_redirect\"";
    let after = "\"mod_access\", \"mod_redirect\", \"mod_auth\", \"mod_status\"";
    let status = "status.status-url = \"/s\"";
    let outside = "low LTD-LISTEN-OUTSIDE 1:1";
    check(
        &text(before, status),
        &[
            outside,
            "medium LTD-HTTP-PLAIN 1:1",
            "medium LTD-STATUS-OPEN 1:8",
        ],
    );
    check(
        &text(after, status),
        &[
            outside,
            "info LTD-HTTP-REDIRECT 1:1",
            "medium LTD-STATUS-OPEN 1:8",
        ],
    );
    // The module serves nothing.
    check(
        &text(before, "status.status-url = \"\""),
        &[outside, "info LTD-HTTP-REDIRECT 1:1"],
    );
}

#[test]
fn tls_of_a_block() {
    let text = "$SERVER[\"socket\"] == \"[::]:443\" {\n}\n";
    // Before 1.4.65, the value outside of the block did not hold inside.
    check_with(
        &version(60),
        text,
        &["low LTD-LISTEN-OUTSIDE 1:1", "medium LTD-TLS-UNCLEAR 1:1"],
    );
    check(text, &["low LTD-LISTEN-OUTSIDE 1:1"]);
}

/// Audits `ssl.openssl.ssl-conf-cmd` with one command.
#[track_caller]
fn check_command(command: &str, expected: &[&str]) {
    check(
        &format!("ssl.openssl.ssl-conf-cmd = ({command})\n"),
        expected,
    );
}

#[test]
fn protocols() {
    check_command("\"MinProtocol\" => \"TLSv1.2\"", &[]);
    check_command("\"minprotocol\" => \"TLSv1.1\"", &["high LTD-TLS-OLD 1:1"]);
    check_command("\"MinProtocol\" => \"None\"", &["high LTD-TLS-OLD 1:1"]);
    check_command("\"MaxProtocol\" => \"TLSv1.1\"", &["high LTD-TLS-OLD 1:1"]);
    check_command(
        "\"MinProtocol\" => \"1.2\"",
        &["medium LTD-TLS-MINIMUM 1:1"],
    );
    check_command(
        "\"Protocol\" => \"-ALL, TLSv1.2\"",
        &["low LTD-TLS-PROTOCOL-LIST 1:1"],
    );
    check_command(
        "\"Protocol\" => \"ALL, -SSLv3\"",
        &["low LTD-TLS-PROTOCOL-LIST 1:1", "high LTD-TLS-OLD 1:1"],
    );
    check_with(
        &version(60),
        "ssl.use-sslv3 = \"enable\"\n",
        &["high LTD-TLS-OLD 1:1"],
    );
}

#[test]
fn ciphers_and_options() {
    check(
        "ssl.cipher-list = \"HIGH:RC4\"\n",
        &["high LTD-TLS-CIPHERS 1:1"],
    );
    check_command(
        "\"CipherString\" => \"HIGH:3DES\"",
        &["medium LTD-TLS-CIPHERS 1:1"],
    );
    check_command("\"CipherString\" => \"EECDH+AESGCM:!RC4\"", &[]);
    // lighttpd takes ciphers without encryption out of one of the two lists only.
    check(
        "ssl.cipher-list = \"HIGH:eNULL\"\n",
        &["high LTD-TLS-CIPHERS 1:1"],
    );
    check_command("\"CipherString\" => \"HIGH:eNULL\"", &[]);
    check_command(
        "\"Options\" => \"-SessionTicket, +Compression\"",
        &["medium LTD-TLS-OPTIONS 1:1"],
    );
    check_command(
        "\"CipherString\" => \"DEFAULT@SECLEVEL=0\"",
        &["medium LTD-TLS-OPTIONS 1:1"],
    );
}

#[test]
fn commands_of_a_block_replace_the_outer_ones() {
    let outer = "ssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1.3\")\n";
    let block = |operator: &str| {
        format!(
            "{outer}$SERVER[\"socket\"] == \"[::]:443\" {{\n\
             ssl.openssl.ssl-conf-cmd {operator} (\"Curves\" => \"X25519\")\n}}\n"
        )
    };
    let outside = "low LTD-LISTEN-OUTSIDE 1:2";
    let certificate = "medium LTD-TLS-CERT 1:3";
    check(
        &block("="),
        &[outside, certificate, "medium LTD-TLS-REPLACED 1:3"],
    );
    check(&block("+="), &[outside, certificate]);
}

/// A block with TLS settings of its own does not take over the certificate.
#[test]
fn certificate_of_a_block() {
    let block = |statements: &str| {
        format!("$SERVER[\"socket\"] == \"[::]:443\" {{\nssl.engine = \"enable\"\n{statements}}}\n")
    };
    let outside = "low LTD-LISTEN-OUTSIDE 1:1";
    check(&block(""), &[outside]);
    check(
        &block("ssl.verifyclient.activate = 1\n"),
        &[outside, "medium LTD-TLS-CERT 1:3"],
    );
    check(
        &block("ssl.verifyclient.activate = 1\nssl.pemfile = \"/etc/ssl/b.pem\"\n"),
        &[outside],
    );
    // lighttpd ignores this option since 1.4.68.
    let old = block("ssl.use-sslv2 = \"disable\"\n");
    check(&old, &["low LTD-OPTION-REMOVED 1:3", outside]);
    check_with(&version(67), &old, &[outside, "medium LTD-TLS-CERT 1:3"]);
}

#[test]
fn client_certificates() {
    check(
        "ssl.verifyclient.activate = 1\nssl.verifyclient.enforce = 0\n",
        &["medium LTD-CLIENT-CERT-OPTIONAL 1:2"],
    );
    check("ssl.verifyclient.activate = 1\n", &[]);
}

#[test]
fn strict_transport_security() {
    check(
        "setenv.add-response-header := ()\n",
        &["high LTD-HSTS-MISSING 0:8"],
    );
    // A proxy could pass the header on.
    check(
        "setenv.add-response-header := ()\nserver.modules += (\"mod_proxy\")\n\
         proxy.server = (\"/a\" => ((\"host\" => \"127.0.0.1\")))\n",
        &["medium LTD-HSTS-MISSING 0:8"],
    );
    check(
        "setenv.add-response-header := ()\n$HTTP[\"scheme\"] == \"https\" {\n\
         setenv.set-response-header = (\"strict-transport-security\" => \"max-age=63072000\")\n}\n",
        &[],
    );
    check(
        "setenv.add-response-header := (\"Strict-Transport-Security\" => \"max-age=60\")\n",
        &["medium LTD-HSTS-SHORT 1:1"],
    );
    check(
        "setenv.add-response-header := (\"Strict-Transport-Security\" => \"preload\")\n",
        &["high LTD-HSTS-SHORT 1:1"],
    );
    check(
        "$HTTP[\"url\"] =~ \"^/a/\" {\nsetenv.add-response-header = (\"X-A\" => \"1\")\n}\n",
        &["medium LTD-HSTS-LOST 1:2"],
    );
    check(
        "$HTTP[\"url\"] =~ \"^/a/\" {\nsetenv.add-response-header += (\"X-A\" => \"1\")\n}\n",
        &[],
    );
    // In a second block for the address. After an `else`, it is not for the host `a`.
    let second = |start: &str| {
        format!(
            "setenv.add-response-header := ()\n$SERVER[\"socket\"] == \"0.0.0.0:443\" {{\n}}\n\
             {start}$SERVER[\"socket\"] == \"*:443\" {{\nsetenv.add-response-header = \
             (\"Strict-Transport-Security\" => \"max-age=31536000\")\n}}\n"
        )
    };
    let outside = "low LTD-LISTEN-OUTSIDE 1:2";
    check(&second(""), &[outside]);
    check(
        &second("$HTTP[\"host\"] == \"a\" {\n} else "),
        &[outside, "high LTD-HSTS-MISSING 0:8"],
    );
}

#[test]
fn everything_is_unknown_without_a_policy() {
    check_with(
        &Policy::new(&[], &[]).with_version(embedded_sec_lighttpd_config_audit::Version::new(
            1, 4, 85,
        )),
        "server.bind = \"192.168.1.1\"\n",
        &["medium LTD-ADDRESS-UNKNOWN 1:1"],
    );
}
