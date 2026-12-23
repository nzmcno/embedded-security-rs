//! Password rules, refused paths and forwarded addresses.

mod common;

use common::check;

/// Two lines. The rules follow in line 3.
const BACKEND: &str = "auth.backend = \"htdigest\"\nauth.backend.htdigest.userfile = \"/etc/u\"\n";

/// Line 3 to 5: a socket without TLS.
const PLAIN: &str = "$SERVER[\"socket\"] == \":80\" {\nssl.engine = \"disable\"\n}\n";

/// A rule without a weakness.
fn rule(path: &str) -> String {
    format!(
        "\"{path}\" => (\"method\" => \"digest\", \"realm\" => \"r\", \
         \"require\" => \"valid-user\", \"algorithm\" => \"SHA-256\")"
    )
}

/// Audits a rule for `/a` with these fields.
#[track_caller]
fn check_fields(fields: &str, expected: &[&str]) {
    check(
        &format!("{BACKEND}auth.require = (\"/a\" => ({fields}))\n"),
        expected,
    );
}

#[test]
fn fields() {
    let attempts = "info LTD-AUTH-ATTEMPTS 1:3";
    check(
        &format!("{BACKEND}auth.require = ({})\n", rule("/a")),
        &[attempts],
    );
    check_fields(
        "\"method\" => \"digest\", \"realm\" => \"r\", \"require\" => \"valid-user\"",
        &["low LTD-DIGEST-MD5 1:3", attempts],
    );
    check_fields(
        "\"method\" => \"extern\", \"realm\" => \"r\", \"require\" => \"valid-user\"",
        &["info LTD-AUTH-EXTERN 1:3", attempts],
    );
    check_fields(
        "\"method\" => \"basic\", \"realm\" => \"r\", \"require\" => \"valid-user\"",
        &[attempts],
    );
    let incomplete = ["medium LTD-AUTH-INCOMPLETE 1:3", attempts];
    check_fields("\"method\" => \"basic\", \"realm\" => \"r\"", &incomplete);
    check_fields(
        "\"method\" => \"Basic\", \"realm\" => \"r\", \"require\" => \"valid-user\"",
        &incomplete,
    );
    check_fields(
        "\"method\" => \"basic\", \"realm\" => \"r\", \"require\" => \"u\", \"users\" => \"u\"",
        &incomplete,
    );
    check_fields(
        "\"method\" => \"basic\", \"realm\" => \"r\", \"require\" => \"u\", \"nonce_secret\" => \"s\"",
        &["medium LTD-SECRET-IN-TEXT 1:3", attempts],
    );
}

#[test]
fn passwords_without_tls() {
    let basic = "auth.require = (\"/a\" => \
                 (\"method\" => \"basic\", \"realm\" => \"r\", \"require\" => \"valid-user\"))\n";
    check(
        &format!("{BACKEND}{PLAIN}{basic}"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:3",
            "medium LTD-HTTP-PLAIN 1:3",
            "high LTD-BASIC-PLAIN 1:6",
            "info LTD-AUTH-ATTEMPTS 1:6",
        ],
    );
    let redirect = "$HTTP[\"scheme\"] == \"http\" {\nurl.redirect = (\"\" => \"https://a\")\n}\n";
    check(
        &format!("{BACKEND}{PLAIN}{basic}{redirect}"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:3",
            "info LTD-HTTP-REDIRECT 1:3",
            "info LTD-AUTH-ATTEMPTS 1:6",
        ],
    );
    let modules = "server.modules := (\"mod_access\", \"mod_auth\", \"mod_redirect\", \
                   \"mod_setenv\", \"mod_openssl\")\n";
    check(
        &format!("{BACKEND}{PLAIN}{basic}{redirect}{modules}"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:3",
            "info LTD-HTTP-REDIRECT 1:3",
            "high LTD-BASIC-BEFORE-REDIRECT 1:6",
            "info LTD-AUTH-ATTEMPTS 1:6",
        ],
    );
    check(
        &format!("{BACKEND}{PLAIN}$HTTP[\"scheme\"] == \"https\" {{\n{basic}}}\n"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:3",
            "medium LTD-HTTP-PLAIN 1:3",
            "low LTD-AUTH-CONDITIONAL 1:7",
            "info LTD-AUTH-ATTEMPTS 1:7",
        ],
    );
}

#[test]
fn lists() {
    let attempts = "info LTD-AUTH-ATTEMPTS 1:3";
    let (a, b, below) = (rule("/a"), rule("/b"), rule("/a/b"));
    check(
        &format!("{BACKEND}auth.require = ({a},\n{below})\n"),
        &["medium LTD-AUTH-ORDER 1:4", attempts],
    );
    check(
        &format!("{BACKEND}auth.require = ({below},\n{a})\n"),
        &[attempts],
    );

    let inside = |statement: &str| {
        format!(
            "{BACKEND}auth.require = ({a})\n$HTTP[\"url\"] =~ \"^/p/\" {{\nauth.require {statement}\n}}\n"
        )
    };
    check(&inside("= ()"), &["high LTD-AUTH-REMOVED 1:5", attempts]);
    check(
        &inside(&format!("= ({b})")),
        &[
            "medium LTD-AUTH-REPLACED 1:5",
            "low LTD-AUTH-CONDITIONAL 1:5",
            attempts,
        ],
    );
    check(
        &inside(&format!("+= ({b})")),
        &["low LTD-AUTH-CONDITIONAL 1:5", attempts],
    );

    check(
        &format!("{BACKEND}$HTTP[\"host\"] == \"a\" {{\nauth.require = ({a})\n}}\n"),
        &[
            "low LTD-AUTH-CONDITIONAL 1:4",
            "info LTD-AUTH-ATTEMPTS 1:4",
            "medium LTD-CLIENT-CHOSEN 1:4",
        ],
    );
}

#[test]
fn many_rules() {
    let rules: Vec<String> = (100..165).map(|index| rule(&format!("/{index}"))).collect();
    check(
        &format!("{BACKEND}auth.require = (\n{})\n", rules.join(",\n")),
        // The 65th rule.
        &["high LTD-LIMIT 1:68", "info LTD-AUTH-ATTEMPTS 1:4"],
    );
}

#[test]
fn backends() {
    let rules = format!("auth.require = ({})\n", rule("/a"));
    check(
        &rules,
        &["info LTD-AUTH-ATTEMPTS 1:1", "medium LTD-AUTH-BACKEND 1:1"],
    );
    check(
        &format!("auth.backend = \"plain\"\n{rules}"),
        &["info LTD-AUTH-ATTEMPTS 1:2", "medium LTD-PASSWORDS-PLAIN 1:1"],
    );
    let ldap = |host: &str, starttls: &str| {
        format!(
            "auth.backend = \"ldap\"\n{rules}auth.backend.ldap.hostname = \"{host}\"\n\
             auth.backend.ldap.starttls = \"{starttls}\"\n"
        )
    };
    let attempts = "info LTD-AUTH-ATTEMPTS 1:2";
    check(
        &ldap("ldap.example.org", "disable"),
        &[attempts, "medium LTD-LDAP-PLAIN 1:3"],
    );
    check(&ldap("ldap.example.org", "enable"), &[attempts]);
    check(&ldap("ldaps://ldap.example.org", "disable"), &[attempts]);
    check(&ldap("127.0.0.1", "disable"), &[attempts]);
    check(
        &format!(
            "{}auth.backend.ldap.allow-empty-pw = \"enable\"\nauth.backend.ldap.bind-pw = \"x\"\n",
            ldap("localhost", "disable")
        ),
        &[
            attempts,
            "high LTD-LDAP-EMPTY-PASSWORD 1:5",
            "medium LTD-SECRET-IN-TEXT 1:6",
        ],
    );
}

#[test]
fn refused_paths() {
    let inside = |statement: &str| {
        format!("$HTTP[\"url\"] =~ \"^/a/\" {{\nurl.access-deny {statement}\n}}\n")
    };
    check(
        &inside("= (\".bak\")"),
        &["medium LTD-ACCESS-REPLACED 1:2"],
    );
    check(&inside("+= (\".bak\")"), &[]);
    // Everything is refused.
    check(&inside("= (\"\")"), &[]);
    check("url.access-deny := ()\n", &["low LTD-ACCESS-NONE -"]);
    // At the place of the list that is ignored.
    check(
        "url.access-allow = (\".html\")\n",
        &["medium LTD-ACCESS-ALLOW 0:7"],
    );
}

#[test]
fn forwarded_addresses() {
    let trust = |entry: &str| {
        format!("server.modules += (\"mod_extforward\")\nextforward.forwarder = ({entry})\n")
    };
    check(
        &trust("\"all\" => \"trust\""),
        &["medium LTD-FORWARD-ALL 1:2"],
    );
    check(
        &trust("\"0.0.0.0/0\" => \"trust\""),
        &["medium LTD-FORWARD-ALL 1:2"],
    );
    check(&trust("\"192.168.1.5\" => \"trust\""), &[]);
    check(&trust("\"all\" => \"untrusted\""), &[]);
    // Conditions compare the address that the client chose.
    check(
        &format!(
            "{}$HTTP[\"remoteip\"] == \"192.168.1.0/24\" {{\n}}\n",
            trust("\"all\" => \"trust\"")
        ),
        &["high LTD-FORWARD-ALL 1:2"],
    );
}

/// `mod_extforward` takes the scheme from the client, too.
#[test]
fn forwarded_schemes() {
    // Two lines.
    let trust = |entry: &str| {
        format!(
            "server.modules += (\"mod_extforward\")\n\
             extforward.forwarder = (\"{entry}\" => \"trust\")\n"
        )
    };
    let forward = "medium LTD-FORWARD-ALL 1:2";

    let redirect = "$HTTP[\"scheme\"] == \"http\" {\nurl.redirect = (\"\" => \"https://a\")\n}\n";
    let outside = "low LTD-LISTEN-OUTSIDE 1:3";
    check(
        &format!("{}{PLAIN}{redirect}", trust("192.168.1.5")),
        &[outside, "info LTD-HTTP-REDIRECT 1:3"],
    );
    check(
        &format!("{}{PLAIN}{redirect}", trust("all")),
        &[outside, "medium LTD-HTTP-PLAIN 1:3", forward],
    );

    // Whoever says that the scheme is `http` is not asked for a password.
    let rules = format!(
        "{BACKEND}$HTTP[\"scheme\"] == \"https\" {{\nauth.require = ({})\n}}\n",
        rule("")
    );
    let conditional = "low LTD-AUTH-CONDITIONAL 1:6";
    let attempts = "info LTD-AUTH-ATTEMPTS 1:6";
    check(
        &format!("{}{rules}", trust("192.168.1.5")),
        &[conditional, attempts],
    );
    check(
        &format!("{}{rules}", trust("all")),
        &[forward, conditional, attempts, "medium LTD-CLIENT-CHOSEN 1:6"],
    );

    let headers = "setenv.add-response-header := ()\n$HTTP[\"scheme\"] == \"https\" {\n\
                   setenv.set-response-header = \
                   (\"Strict-Transport-Security\" => \"max-age=31536000\")\n}\n";
    check(&format!("{}{headers}", trust("192.168.1.5")), &[]);
    check(
        &format!("{}{headers}", trust("all")),
        &["high LTD-HSTS-MISSING 0:8", forward],
    );
    let lost = "$HTTP[\"scheme\"] == \"http\" {\n\
                setenv.add-response-header = (\"X-A\" => \"1\")\n}\n";
    check(&format!("{}{lost}", trust("192.168.1.5")), &[]);
    check(
        &format!("{}{lost}", trust("all")),
        &["medium LTD-HSTS-LOST 1:4", forward],
    );
}
