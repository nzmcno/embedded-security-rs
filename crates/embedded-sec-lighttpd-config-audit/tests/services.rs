//! What is served, and the server itself.

mod common;

use common::{check, check_with, version, POLICY};

const STATUS: &str = "server.modules += (\"mod_status\")\nstatus.status-url = \"/s\"\n";

/// In two lines: a rule for `/s` without a weakness.
const RULE: &str = "auth.backend = \"htdigest\"\nauth.require = (\"/s\" => (\"method\" => \"digest\", \
                    \"realm\" => \"r\", \"require\" => \"valid-user\", \"algorithm\" => \"SHA-256\"))\n";

#[test]
fn status_pages() {
    let open = ["medium LTD-STATUS-OPEN 1:2"];
    check(STATUS, &open);
    check_with(&POLICY.with_firewall(), STATUS, &["low LTD-STATUS-OPEN 1:2"]);
    check(
        &format!("{STATUS}{RULE}"),
        &["info LTD-AUTH-ATTEMPTS 1:4"],
    );
    // The rule is for another path.
    check(
        &format!("{STATUS}{}", RULE.replace("\"/s\"", "\"/status\"")),
        &["info LTD-AUTH-ATTEMPTS 1:4", open[0]],
    );
    // Modules answer in the order of the list.
    let modules = "server.modules := (\"mod_openssl\", \"mod_setenv\", \"mod_status\", \
                   \"mod_auth\", \"mod_access\")\n";
    check(
        &format!("{STATUS}{RULE}{modules}"),
        &[
            "high LTD-MODULE-ORDER 1:2",
            "info LTD-AUTH-ATTEMPTS 1:4",
            open[0],
        ],
    );
}

#[test]
fn limits_to_addresses() {
    let within = |condition: &str| {
        format!(
            "server.modules += (\"mod_status\")\n{condition} {{\nstatus.status-url = \"/s\"\n}}\n"
        )
    };
    check(&within("$HTTP[\"remoteip\"] == \"192.168.0.0/16\""), &[]);
    check(&within("$HTTP[\"remote-ip\"] == \"[fd00::]/8\""), &[]);
    let open = ["medium LTD-STATUS-OPEN 1:3"];
    check(&within("$HTTP[\"remoteip\"] == \"0.0.0.0/0\""), &open);
    check(&within("$HTTP[\"remoteip\"] != \"192.168.0.0/16\""), &open);
    check(&within("$HTTP[\"host\"] == \"localhost\""), &open);

    let refused = "$HTTP[\"remoteip\"] != \"127.0.0.1\" {\nurl.access-deny = (\"\")\n}\n";
    check(&format!("{STATUS}{refused}"), &[]);
    check(
        &format!("{STATUS}$HTTP[\"url\"] =~ \"^/s($|/)\" {{\n{refused}}}\n"),
        &[],
    );
    let open = ["medium LTD-STATUS-OPEN 1:2"];
    check(
        &format!("{STATUS}$HTTP[\"url\"] =~ \"^/other\" {{\n{refused}}}\n"),
        &open,
    );
    // A later list replaces the one that refuses.
    let later = "$HTTP[\"url\"] =~ \"^/\" {\nurl.access-deny = (\"~\", \".inc\")\n}\n";
    check(&format!("{STATUS}{refused}{later}"), &open);
    // With a list of what is allowed, the other list is not used.
    let allowed = "$HTTP[\"url\"] =~ \"^/s\" {\nurl.access-allow = (\"s\")\n}\n";
    check(
        &format!("{STATUS}{allowed}{refused}"),
        &["medium LTD-ACCESS-ALLOW 1:4", open[0]],
    );
    // Clients can choose their address.
    let forwarder = "server.modules += (\"mod_extforward\")\n\
                     extforward.forwarder = (\"all\" => \"trust\")\n";
    check(
        &format!("{STATUS}{refused}{forwarder}"),
        &["high LTD-FORWARD-ALL 1:7", open[0]],
    );
}

/// lighttpd makes one block of both conditions, which is not used for the host `a`.
#[test]
fn a_condition_that_also_follows_an_else() {
    let condition = "$HTTP[\"url\"] =^ \"/s\" {\n";
    let protected = format!("{STATUS}{condition}{RULE}}}\n");
    check(
        &protected,
        &["low LTD-AUTH-CONDITIONAL 1:5", "info LTD-AUTH-ATTEMPTS 1:5"],
    );
    check(
        &format!(
            "{STATUS}$HTTP[\"host\"] == \"a\" {{\n}} else {condition}}}\n{condition}{RULE}}}\n"
        ),
        &[
            "low LTD-AUTH-CONDITIONAL 1:8",
            "info LTD-AUTH-ATTEMPTS 1:8",
            "medium LTD-STATUS-OPEN 1:2",
        ],
    );
}

#[test]
fn client_certificates_protect() {
    let certificates = "ssl.verifyclient.activate = 1\n";
    check(&format!("{STATUS}{certificates}"), &[]);
    let plain = "$SERVER[\"socket\"] == \":80\" {\nssl.engine = \"disable\"\n}\n";
    check(
        &format!("{STATUS}{certificates}{plain}"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:4",
            "medium LTD-HTTP-PLAIN 1:4",
            "medium LTD-STATUS-OPEN 1:2",
        ],
    );
}

#[test]
fn webdav() {
    let share = |more: &str| {
        format!(
            "server.modules += (\"mod_webdav\", \"mod_cgi\")\n\
             $HTTP[\"url\"] =~ \"^/dav($|/)\" {{\nwebdav.activate = \"enable\"\n{more}}}\n"
        )
    };
    check(&share(""), &["high LTD-WEBDAV-WRITE 1:3"]);
    check(
        &share("webdav.is-readonly = \"enable\"\n"),
        &["low LTD-WEBDAV-READ 1:3"],
    );
    check(
        &share("cgi.assign = (\".pl\" => \"/usr/bin/perl\")\n"),
        &[
            "high LTD-WEBDAV-WRITE 1:3",
            "high LTD-UPLOAD-RUNS 1:3",
            "info LTD-CGI 1:4",
        ],
    );
    // The list outside holds inside, too.
    check(
        &format!("{}cgi.assign = (\".pl\" => \"/usr/bin/perl\")\n", share("")),
        &[
            "high LTD-WEBDAV-WRITE 1:3",
            "high LTD-UPLOAD-RUNS 1:3",
            "info LTD-CGI 1:5",
        ],
    );
    check(
        &format!("{}{}", share(""), RULE.replace("\"/s\"", "\"/dav\"")),
        &["info LTD-AUTH-ATTEMPTS 1:6", "low LTD-WEBDAV-WRITE 1:3"],
    );
}

#[test]
fn directories() {
    check(
        "dir-listing.activate = \"enable\"\n",
        &["medium LTD-DIR-LISTING 1:1"],
    );
    check(
        "$HTTP[\"url\"] =~ \"^/pub/\" {\nserver.dir-listing = \"enable\"\n}\n",
        &["low LTD-DIR-LISTING 1:2"],
    );
    check(
        "server.document-root = \"/\"\n",
        &["high LTD-ROOT-BROAD 1:1", "high LTD-SECRET-SERVED 0:9"],
    );
    check(
        "server.document-root = \"/tmp/www\"\n",
        &["medium LTD-ROOT-WRITABLE 1:1"],
    );
    check(
        "server.document-root = \"/srv/www\"\nserver.errorlog = \"/srv/www/log\"\n",
        &["medium LTD-SECRET-SERVED 1:2"],
    );
    check(
        "server.follow-symlink := \"enable\"\n",
        &["info LTD-SYMLINKS 1:1"],
    );

    let alias = "server.modules += (\"mod_alias\")\nalias.url = (\"/doc\" => \"/srv/doc/\")\n";
    check(alias, &[]);
    check_with(
        &version(49),
        alias,
        &[
            "medium LTD-TLS-MINIMUM 0:8",
            "high LTD-ALIAS-SLASH 1:2",
            "medium LTD-URL-NOT-NORMALIZED -",
        ],
    );

    let homes = |path: &str| {
        format!("server.modules += (\"mod_userdir\")\nuserdir.path = \"{path}\"\n")
    };
    check(&homes("public_html"), &["medium LTD-USERDIR 1:2"]);
    check(&homes(""), &["high LTD-USERDIR 1:2"]);
    check(
        &format!("{}userdir.active = \"disable\"\n", homes("")),
        &[],
    );
}

#[test]
fn programs() {
    let cgi = |entry: &str| {
        format!("server.modules += (\"mod_cgi\")\ncgi.assign = ({entry})\n")
    };
    check(
        &cgi("\".pl\" => \"/usr/bin/perl\""),
        &["info LTD-CGI 1:2"],
    );
    check(&cgi("\"\" => \"\""), &["high LTD-CGI-ALL 1:2"]);
    check(
        &cgi("\".pl\" => \"/tmp/perl\""),
        &["high LTD-PROGRAM-REPLACEABLE 1:2", "info LTD-CGI 1:2"],
    );
    check(
        "server.modules += (\"mod_cgi\")\n$HTTP[\"url\"] =~ \"^/cgi-bin/\" {\n\
         cgi.assign = (\"\" => \"\")\n}\n",
        &["low LTD-CGI-ALL 1:3"],
    );
    let sendfile = "server.modules += (\"mod_cgi\")\ncgi.x-sendfile = \"enable\"\n";
    check(sendfile, &["low LTD-SENDFILE 1:2"]);
    check(
        &format!("{sendfile}cgi.x-sendfile-docroot = (\"/srv\")\n"),
        &[],
    );

    let ssi = "server.modules += (\"mod_ssi\")\nssi.extension = (\".shtml\")\n";
    check(ssi, &["low LTD-SSI-EXEC 1:2"]);
    check(&format!("{ssi}ssi.exec = \"disable\"\n"), &[]);
}

/// Audits a FastCGI backend with these fields.
#[track_caller]
fn check_backend(fields: &str, expected: &[&str]) {
    for list in [format!("(({fields}))"), format!("({fields})")] {
        check(
            &format!("server.modules += (\"mod_fastcgi\")\nfastcgi.server = (\".php\" => {list})\n"),
            expected,
        );
    }
}

#[test]
fn backends() {
    check_backend("\"host\" => \"127.0.0.1\", \"port\" => 9000", &[]);
    check_backend("\"socket\" => \"/run/php.sock\"", &[]);
    check_backend(
        "\"socket\" => \"/tmp/php.sock\"",
        &["medium LTD-BACKEND-SOCKET 1:2"],
    );
    check_backend(
        "\"host\" => \"10.0.0.9\", \"port\" => 9000",
        &["medium LTD-BACKEND-REMOTE 1:2"],
    );
    check_backend(
        "\"host\" => \"0.0.0.0\", \"port\" => 9000, \"bin-path\" => \"/usr/bin/php-cgi\"",
        &["high LTD-BACKEND-OPEN 1:2"],
    );
    check_backend(
        "\"port\" => 9000, \"bin-path\" => \"/tmp/php-cgi -c /etc/php.ini\"",
        &["high LTD-PROGRAM-REPLACEABLE 1:2"],
    );
    check_backend(
        "\"host\" => \"127.0.0.1\", \"check-local\" => \"disable\"",
        &["medium LTD-CHECK-LOCAL 1:2"],
    );
    check_backend(
        "\"host\" => \"127.0.0.1\", \"x-sendfile\" => \"enable\"",
        &["low LTD-SENDFILE 1:2"],
    );
}

#[test]
fn the_server_itself() {
    check(
        "server.username := \"root\"\n",
        &["medium LTD-RUNS-AS-ROOT 1:1"],
    );
    check(
        "server.tag := \"lighttpd/1.4\"\n",
        &["low LTD-VERSION-SHOWN 1:1"],
    );
    check(
        "server.max-request-size := 0\n",
        &["low LTD-REQUEST-SIZE 1:1"],
    );
    check(
        "server.http-parseopts = (\"header-strict\" => \"disable\",\n\"url-normalize\" => \"disable\")\n",
        &[
            "medium LTD-PARSING-RELAXED 1:1",
            "medium LTD-URL-NOT-NORMALIZED 1:2",
        ],
    );
    check(
        "server.http-parseopts = (\"url-normalize\")\n",
        &["medium LTD-VALUE-MALFORMED 1:1"],
    );
    check(
        "server.http-parseopt-host-strict = \"disable\"\n",
        &["medium LTD-PARSING-RELAXED 1:1"],
    );
    check(
        "debug.log-request-header = 1\ndebug.log-request-handling = 1\n",
        &["medium LTD-DEBUG-LOG 1:1", "low LTD-DEBUG-LOG 1:2"],
    );
}
