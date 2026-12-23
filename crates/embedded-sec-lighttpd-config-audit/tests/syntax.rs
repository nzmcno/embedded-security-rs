//! Statements, names, values, conditions and included texts.

mod common;

use common::{check, check_with, list, version, BASE, POLICY};
use embedded_sec_lighttpd_config_audit::{audit, File, FindingKind, Policy, Severity};

#[test]
fn statements() {
    check("x = 1\n", &[]);
    check("var.x = 1 y = 2\n", &[]);
    check("server.core-files = 1", &["low LTD-CORE-FILES 1:1"]);
    check(
        "SERVER.Core-Files := \"Enable\"\r\n",
        &["low LTD-CORE-FILES 1:1"],
    );
    check("server.core-files 1\n", &["high LTD-SYNTAX 1:1"]);
    // The statement after a broken list is judged.
    check(
        "x = (\"a\"\n \"b\")\nserver.core-files = 1\n",
        &["high LTD-SYNTAX 1:1", "low LTD-CORE-FILES 1:3"],
    );
    check("# server.core-files = 1\n", &["low LTD-FILE-EMPTY 1:1"]);
}

#[test]
fn characters() {
    check(
        "x = \"a\nserver.core-files = 1\n",
        &["high LTD-QUOTE-OPEN 1:1", "high LTD-SYNTAX 1:1"],
    );
    check(
        "x = 1\n\0server.core-files = 1\n",
        &["high LTD-NUL-BYTE 1:2"],
    );
    // Also in a comment: lighttpd reads nothing after it.
    check(
        "x = 1\n# a\0b\nserver.core-files = 1\n",
        &["high LTD-NUL-BYTE 1:2"],
    );
    check("\u{FEFF}x = 1\n", &["medium LTD-BYTE-ORDER-MARK 1:1"]);
    check(
        "# \u{202E}\n#\u{200B}\nx = 1\n",
        &["medium LTD-MISLEADING-CHAR 1:1"],
    );
}

#[test]
fn unreadable_texts() {
    let findings = audit::<4>(&[], &POLICY);
    assert_eq!(findings.contains(FindingKind::NothingSupplied), Some(true));
    assert_eq!((findings.len(), findings.dropped()), (1, 0));

    let files = [File::new("lighttpd.conf", b"\xFF\xFEx\0=\0")];
    let findings = audit::<16>(&files, &POLICY);
    let first = findings.iter().next().expect("a finding");
    assert_eq!(first.kind, FindingKind::Utf16);
    assert_eq!(first.severity, Severity::High);
}

#[test]
fn blocks() {
    check(
        "$HTTP[\"url\"] == \"/a\" {\n",
        &["high LTD-BLOCK-OPEN 1:1"],
    );
    check("}\n", &["high LTD-BLOCK-OPEN 1:1"]);
    check(
        "$HTTP[\"url\"] = \"/a\" {\n}\nserver.core-files = 1\n",
        &["high LTD-SYNTAX 1:1", "low LTD-CORE-FILES 1:3"],
    );
    // 16 blocks inside each other are followed.
    let nested = |depth: usize| {
        let open = "$HTTP[\"url\"] == \"/a\" {\n".repeat(depth);
        format!("{open}{}", "}\n".repeat(depth))
    };
    check(&nested(16), &[]);
    check(&nested(17), &["high LTD-LIMIT 1:17"]);
    // `global` leaves the condition.
    check(
        "$HTTP[\"url\"] == \"/a\" {\nglobal {\nserver.core-files = 1\n}\n}\n",
        &["low LTD-CORE-FILES 1:3"],
    );
}

#[test]
fn many_conditions_and_settings() {
    let conditions: String = (0..64)
        .map(|index| format!("$HTTP[\"url\"] == \"/{index}\" {{\n}}\n"))
        .collect();
    // 63 fit next to the part outside of them. Two lines for each.
    check(&conditions, &["high LTD-LIMIT 1:127"]);

    // `BASE` has ten settings that are judged.
    let settings = "server.follow-symlink := 0\n".repeat(183);
    check(&settings, &["high LTD-LIMIT 1:183"]);
}

#[test]
fn conditions() {
    check(
        "$HTTP[\"url\"] == x {\n}\n",
        &["medium LTD-CONDITION 1:1"],
    );
    check(
        "$HTTP[\"port\"] == \"1\" {}\n",
        &["medium LTD-CONDITION 1:1"],
    );
    check(
        "$SERVER[\"socket\"] != \":80\" {\n}\n",
        &["medium LTD-SOCKET-CONDITION 1:1"],
    );
    check("else {\n}\n", &["high LTD-SYNTAX 1:1"]);
    check(
        "$HTTP[\"url\"] == \"/a\" {\n}\nelse if $HTTP[\"url\"] =~ \"b\" {\n}\nelse {\n}\n",
        &[],
    );
}

#[test]
fn names() {
    check("server.tga = \"x\"\n", &["medium LTD-OPTION-UNKNOWN 1:1"]);
    // A key of `server.feature-flags`, not an option.
    check(
        "ssl.session-cache = \"disable\"\n",
        &["medium LTD-OPTION-UNKNOWN 1:1"],
    );
    check(
        "evasive.max-conns-per-ip = 5\n",
        &["medium LTD-OPTION-REMOVED 1:1"],
    );
    check("ssl.dh-file = \"x\"\n", &["low LTD-OPTION-REMOVED 1:1"]);
    check(
        "ssl.use-sslv3 = \"disable\"\n",
        &["low LTD-OPTION-REMOVED 1:1"],
    );
    check(
        "server.core-files = 0\nserver.core-files = 0\n",
        &["medium LTD-OPTION-REPEATED 1:2"],
    );
    check("server.tag := \"web\"\n", &[]);
    check(
        "$HTTP[\"url\"] == \"/a\" {\nserver.core-files = 1\n}\n",
        &["medium LTD-OPTION-SCOPE 1:2"],
    );
    check(
        "$HTTP[\"host\"] == \"a\" {\nssl.engine = \"disable\"\n}\n",
        &["medium LTD-OPTION-SCOPE 1:2"],
    );
}

#[test]
fn values() {
    check(
        "server.core-files = \"yes\"\n",
        &["medium LTD-VALUE-MALFORMED 1:1"],
    );
    check(
        "url.access-allow = \"x\"\n",
        &["medium LTD-VALUE-MALFORMED 1:1"],
    );
    check(
        "server.core-files = x\n",
        &["medium LTD-VALUE-VARIABLE 1:1"],
    );
    check(
        "server.document-root = base + \"/www\"\n",
        &["low LTD-VALUE-VARIABLE 1:1"],
    );
}

#[test]
fn versions() {
    // Two defaults were weaker before 1.4.54 and 1.4.56.
    let text = "ssl.privkey = \"/etc/ssl/web.key\"\n";
    check_with(
        &version(50),
        text,
        &[
            "medium LTD-OPTION-VERSION 1:1",
            "medium LTD-TLS-MINIMUM 0:8",
            "medium LTD-URL-NOT-NORMALIZED -",
        ],
    );
    check_with(
        &Policy::new(&[], &[]),
        text,
        &[
            "info LTD-OPTION-VERSION 1:1",
            "medium LTD-TLS-MINIMUM 0:8",
            "medium LTD-URL-NOT-NORMALIZED -",
        ],
    );
    check(text, &[]);
    check_with(
        &version(40),
        "x = 1\n",
        &[
            "medium LTD-TLS-MINIMUM 0:8",
            "low LTD-VERSION-OLD -",
            "medium LTD-URL-NOT-NORMALIZED -",
        ],
    );
    check_with(
        &version(60),
        "$HTTP[\"url\"] =^ \"/a\" {\n}\n",
        &["medium LTD-OPTION-VERSION 1:1"],
    );
}

#[test]
fn included_texts() {
    let text = "include \"other.conf\"\n";
    check(text, &["high LTD-INCLUDE 1:1"]);
    check_with(&POLICY.with_all_files(), text, &["info LTD-INCLUDE 1:1"]);
    let text = "include_shell \"/usr/bin/settings\"\n";
    check(text, &["high LTD-INCLUDE-SHELL 1:1"]);
    check_with(
        &POLICY.with_all_files(),
        text,
        &["low LTD-INCLUDE-SHELL 1:1"],
    );

    // Read where the include stands: inside the condition, the option is ignored.
    let first = "$HTTP[\"url\"] == \"/a\" {\ninclude \"ca*.conf\"\n}\n";
    let findings = list(&[first, "server.core-files = 1\n"], &POLICY);
    assert_eq!(findings.first().map(String::as_str), Some("medium LTD-OPTION-SCOPE 1:1"));

    // The third text is named by nobody.
    let findings = list(&[BASE, "x = 1\n", "server.core-files = 1\n"], &POLICY);
    assert_eq!(
        findings,
        [
            "medium LTD-FILE-NOT-INCLUDED 2:1",
            "low LTD-LISTEN-OUTSIDE -",
            "info LTD-AUTH-NONE -",
            "low LTD-CORE-FILES 2:1",
        ]
    );

    // A text that includes itself ends at the limit.
    check(
        "include \"case.conf\"\n",
        &["high LTD-LIMIT 1:1"],
    );
}

#[test]
fn modules() {
    check(
        "server.modules += (\"mod_evasive\", \"mod_x\")\n",
        &["medium LTD-OPTION-REMOVED 1:1", "low LTD-MODULE-UNKNOWN 1:1"],
    );
    check(
        "cgi.assign = (\".pl\" => \"/usr/bin/perl\")\n",
        &["medium LTD-MODULE-MISSING 1:1"],
    );
    check("expire.url = ()\n", &["low LTD-MODULE-MISSING 1:1"]);
    // lighttpd adds `mod_vhostdb` for its backends.
    check("vhostdb.backend = \"pgsql\"\n", &["low LTD-MODULE-MISSING 1:1"]);
    check(
        "vhostdb.backend = \"pgsql\"\nserver.modules += (\"mod_vhostdb_pgsql\")\n",
        &[],
    );
    // Switched off, so nothing is missing.
    check("webdav.activate = \"disable\"\n", &[]);
    check(
        "server.compat-module-load = \"disable\"\ndir-listing.activate = \"enable\"\n",
        &["low LTD-MODULE-MISSING 1:2"],
    );
    check(
        "server.modules := (\"mod_access\", \"mod_setenv\")\n",
        &["low LTD-TLS-MODULE 0:8"],
    );
    check(
        "server.compat-module-load = \"disable\"\n\
         server.modules := (\"mod_access\", \"mod_setenv\")\n",
        &["high LTD-MODULE-MISSING 0:8", "medium LTD-HTTP-PLAIN -"],
    );
    check(
        "server.modules := (\"mod_openssl\", \"mod_setenv\")\n",
        &["high LTD-MODULE-MISSING 0:7"],
    );
    check(
        "server.modules := (\"mod_openssl\", \"mod_access\")\n",
        &["medium LTD-MODULE-MISSING 0:10", "high LTD-HSTS-MISSING 0:8"],
    );
}
