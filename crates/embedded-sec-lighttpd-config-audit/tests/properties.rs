//! Properties over arbitrary input.

mod common;

use common::{list, BASE, POLICY};
use embedded_sec_lighttpd_config_audit::{audit, File, Policy, Version};
use proptest::prelude::*;

fn check_texts(first: &[u8], second: &[u8]) {
    let files = [File::new("/a/main.conf", first), File::new("/a/b.conf", second)];
    let texts = [first, second];
    let open = Policy::new(&["192.0.2.1"], &["192.168.1.1"]);
    for policy in [
        open,
        open.with_version(Version::new(1, 4, 85)).with_firewall(),
        Policy::new(&[], &[]).with_all_files(),
    ] {
        let all = audit::<512>(&files, &policy);
        for finding in all.iter() {
            assert!(finding.count >= 1);
            for place in [finding.place, finding.related].into_iter().flatten() {
                let lines = texts[place.file]
                    .split(|byte| matches!(byte, b'\n' | b'\r'))
                    .count();
                assert!((1..=lines).contains(&(place.line as usize)));
            }
        }
        let few = audit::<2>(&files, &policy);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let _ = audit::<0>(&files, &policy);
    }
}

/// A statement that is often valid.
fn statement() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "server.modules",
        "server.bind",
        "server.port",
        "server.http-parseopts",
        "server.document-root",
        "ssl.engine",
        "ssl.openssl.ssl-conf-cmd",
        "ssl.cipher-list",
        "ssl.acme-tls-1",
        "ssl.verifyclient.activate",
        "auth.require",
        "auth.backend",
        "auth.backend.ldap.hostname",
        "extforward.forwarder",
        "url.access-deny",
        "url.access-allow",
        "url.redirect",
        "alias.url",
        "cgi.assign",
        "fastcgi.server",
        "webdav.activate",
        "status.status-url",
        "setenv.add-response-header",
        "include",
        "other",
        "other.name",
    ]);
    let operator = prop::sample::select(vec![" = ", " := ", " += ", " "]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "1",
            "\"\"",
            "\"enable\"",
            "\"/\"",
            "\"*.conf\"",
            "()",
            "(\"\")",
            "(\"mod_auth\", \"mod_access\", \"mod_status\", \"mod_cgi\")",
            "(\"/a\" => (\"method\" => \"basic\"), \"\" => ())",
            "(\".a\" => ((\"host\" => \"::1\"), (\"socket\" => \"/tmp/a\")))",
            "(\"MinProtocol\" => \"TLSv1\", \"Protocol\" => \"-ALL\")",
            "(\"Strict-Transport-Security\" => \"max-age=1\")",
            "(\"a\" => \"/\", \n b, (",
            "a + \"b\"",
            "\"RC4:!DES\"",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    let block = prop::sample::select(vec![
        "$HTTP[\"url\"] =~ \"^/a($|/)\" {",
        "$HTTP[\"remoteip\"] != \"192.168.0.0/16\" {",
        "$HTTP[\"scheme\"] == \"http\" {",
        "$SERVER[\"socket\"] == \"[::]:443\" {",
        "$SERVER[\"socket\"] == \":80\" {",
        "$SERVER[\"socket\"] == \"*:80\" {",
        "global {",
        "}",
        "} else {",
        "else if $HTTP[\"host\"] == \"a\" {",
    ])
    .prop_map(String::from);
    prop_oneof![
        8 => (name, operator, value).prop_map(|(name, operator, value)| {
            format!("{name}{operator}{value}")
        }),
        4 => block,
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..400),
        second in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        check_texts(&first, &second);
    }

    #[test]
    fn arbitrary_statements_never_panic(
        first in prop::collection::vec(statement(), 0..40),
        second in prop::collection::vec(statement(), 0..10),
    ) {
        check_texts(first.join("\n").as_bytes(), second.join("\n").as_bytes());
    }

    /// Another realm, path or user changes nothing in the result.
    #[test]
    fn output_does_not_depend_on_names(name in "[a-z][a-z0-9]{0,14}") {
        let result = |name: &str| {
            let text = format!(
                "auth.backend = \"htdigest\"\nauth.require = (\"/{name}\" => (\"method\" => \
                 \"digest\", \"realm\" => \"{name}\", \"require\" => \"user={name}\"))\n"
            );
            list(&[BASE, &text], &POLICY)
        };
        prop_assert_eq!(result(&name), result("a"));
    }

    /// Without `mod_auth` in the list, a password rule never hides a status page.
    #[test]
    fn a_rule_needs_its_module(is_loaded in any::<bool>(), path in "/[a-z]{1,8}") {
        let module = if is_loaded { "\"mod_auth\", " } else { "" };
        let text = format!(
            "server.modules := (\"mod_access\", {module}\"mod_setenv\", \"mod_openssl\", \
             \"mod_status\")\nstatus.status-url = \"{path}\"\nauth.require = (\"{path}\" => \
             (\"method\" => \"digest\", \"realm\" => \"r\", \"require\" => \"valid-user\"))\n"
        );
        let findings = list(&[BASE, &text], &POLICY);
        let is_open = findings.iter().any(|finding| finding == "medium LTD-STATUS-OPEN 1:2");
        prop_assert_eq!(is_open, !is_loaded);
    }
}
