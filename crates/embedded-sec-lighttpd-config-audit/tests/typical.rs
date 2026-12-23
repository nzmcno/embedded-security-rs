//! Whole configurations.

mod common;

use common::{list, POLICY};

#[test]
fn example() {
    let config = include_str!("../examples/lighttpd.conf");
    assert_eq!(
        list(&[config], &POLICY),
        ["info LTD-HTTP-REDIRECT 0:10", "info LTD-AUTH-ATTEMPTS 0:33"]
    );
}

/// The defaults are open, so an empty text is not a clean one.
#[test]
fn defaults() {
    assert_eq!(
        list(&["# nothing\n"], &POLICY),
        [
            "low LTD-FILE-EMPTY 0:1",
            "low LTD-LISTEN-OUTSIDE -",
            "medium LTD-HTTP-PLAIN -",
            "info LTD-AUTH-NONE -",
            "low LTD-ACCESS-NONE -",
            "info LTD-SYMLINKS -",
            "medium LTD-RUNS-AS-ROOT -",
            "low LTD-VERSION-SHOWN -",
            "low LTD-REQUEST-SIZE -",
        ]
    );
}

#[test]
fn tls_without_anything_else() {
    assert_eq!(
        list(&["ssl.engine = \"enable\"\n"], &POLICY),
        [
            "low LTD-TLS-MODULE 0:1",
            "low LTD-LISTEN-OUTSIDE -",
            "medium LTD-TLS-CERT 0:1",
            "high LTD-HSTS-MISSING 0:1",
            "info LTD-AUTH-NONE -",
            "low LTD-ACCESS-NONE -",
            "info LTD-SYMLINKS -",
            "medium LTD-RUNS-AS-ROOT -",
            "low LTD-VERSION-SHOWN -",
            "low LTD-REQUEST-SIZE -",
        ]
    );
}

/// A password rule without `mod_auth` protects nothing, and the socket for HTTPS does
/// not close the one for HTTP.
#[test]
fn common_mistakes() {
    let config = r#"server.modules = ("mod_status")
$SERVER["socket"] == ":443" { ssl.engine = "enable" }
auth.require = ("" => ("method" => "basic", "realm" => "a", "require" => "valid-user"))
status.status-url = "/server-status"
"#;
    assert_eq!(
        list(&[config], &POLICY),
        [
            "low LTD-TLS-MODULE 0:2",
            "high LTD-MODULE-MISSING 0:3",
            "low LTD-LISTEN-OUTSIDE -",
            "medium LTD-HTTP-PLAIN -",
            "low LTD-LISTEN-OUTSIDE 0:2",
            "medium LTD-TLS-CERT 0:2",
            "high LTD-HSTS-MISSING 0:2",
            "high LTD-BASIC-PLAIN 0:3",
            "info LTD-AUTH-ATTEMPTS 0:3",
            "medium LTD-AUTH-BACKEND 0:3",
            "low LTD-ACCESS-NONE -",
            "medium LTD-STATUS-OPEN 0:4",
            "info LTD-SYMLINKS -",
            "medium LTD-RUNS-AS-ROOT -",
            "low LTD-VERSION-SHOWN -",
            "low LTD-REQUEST-SIZE -",
        ]
    );
}
