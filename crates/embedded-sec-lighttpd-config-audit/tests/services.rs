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
    // An empty list in the refusing condition replaces the one from before.
    let empties = refused.replace("{\n", "{\nurl.access-allow = ()\n");
    check(
        &format!("{STATUS}{allowed}{empties}"),
        &["medium LTD-ACCESS-ALLOW 1:4"],
    );
    // It cannot be read, so it may have entries.
    let unknown = refused.replace("{\n", "{\nurl.access-allow = x\n");
    check(
        &format!("{STATUS}{unknown}"),
        &["medium LTD-VALUE-VARIABLE 1:4", open[0]],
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
    // The end of a file name, although it begins with `/`. The other one is no file.
    check(
        &share("cgi.assign = (\"/run.cgi\" => \"\")\n"),
        &[
            "high LTD-WEBDAV-WRITE 1:3",
            "high LTD-UPLOAD-RUNS 1:3",
            "info LTD-CGI 1:4",
        ],
    );
    check(
        &share("cgi.assign = (\"/cgi-bin/\" => \"\")\n"),
        &["high LTD-WEBDAV-WRITE 1:3", "info LTD-CGI 1:4"],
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

/// Audits a WebDAV share, which stands in the lines 2 to 4 with this condition, and a
/// condition for programs in line 5. `severity` is the one of `LTD-UPLOAD-RUNS`.
#[track_caller]
fn check_programs(share: &str, programs: &str, severity: Option<&str>) {
    let text = format!(
        "server.modules += (\"mod_webdav\", \"mod_cgi\")\n\
         {share} {{\nwebdav.activate = \"enable\"\n}}\n\
         {programs} {{\ncgi.assign = (\".pl\" => \"/usr/bin/perl\")\n}}\n"
    );
    let upload = severity.map(|severity| format!("{severity} LTD-UPLOAD-RUNS 1:3"));
    let mut expected = vec!["high LTD-WEBDAV-WRITE 1:3"];
    expected.extend(upload.as_deref());
    expected.push("info LTD-CGI 1:6");
    check(&text, &expected);
}

#[test]
fn programs_in_other_conditions() {
    let dav = "$HTTP[\"url\"] =~ \"^/dav($|/)\"";
    // Surely for the whole share.
    check_programs(dav, "$HTTP[\"url\"] =~ \"^/\"", Some("high"));
    check_programs(dav, "$HTTP[\"host\"] =~ \".*\"", Some("high"));
    // Perhaps.
    for programs in [
        "$HTTP[\"url\"] =~ \"\\.pl$\"",
        "$HTTP[\"url\"] =~ \"^/dav/bin/\"",
        "$HTTP[\"host\"] == \"a\"",
        "$HTTP[\"scheme\"] == \"https\"",
        "$HTTP[\"remoteip\"] == \"192.168.1.0/24\"",
    ] {
        check_programs(dav, programs, Some("medium"));
    }
    // Another path.
    check_programs(dav, "$HTTP[\"url\"] =~ \"^/cgi-bin/\"", None);
    check_programs(dav, "else", None);
    check_programs("$HTTP[\"url\"] =~ \"^/dav/\"", "else", None);
    // Another host name can serve the same directory.
    let host = "$HTTP[\"host\"] == \"a\"";
    for programs in ["$HTTP[\"host\"] == \"b\"", "else", "$HTTP[\"host\"] == \"a:8080\""] {
        check_programs(host, programs, Some("medium"));
    }
    // The file can be run with another method than the one that wrote it.
    let put = "$HTTP[\"request-method\"] == \"PUT\"";
    check_programs(put, "else", Some("medium"));
}

/// A share for the host `a` in `/srv/a`, and programs for another host.
#[test]
fn a_share_with_a_directory_of_its_own() {
    let root = "server.document-root = \"/srv/b\"\n";
    let alias = "server.modules += (\"mod_alias\")\nalias.url = (\"/x\" => \"/srv/x\")\n";
    let path = "$HTTP[\"url\"] =~ \"^/x/\" {\nserver.document-root = \"/srv/x\"\n}\n";
    let write = "high LTD-WEBDAV-WRITE 1:4";
    let runs = "medium LTD-UPLOAD-RUNS 1:4";
    let cgi = "info LTD-CGI 1:7";
    for (programs, more, is_apart) in [
        ("$HTTP[\"host\"] == \"b\"", root.to_string(), true),
        ("else", root.to_string(), true),
        // The same host.
        ("$HTTP[\"host\"] == \"a:8080\"", root.to_string(), false),
        // One directory is a part of the other.
        ("else", root.replace("/srv/b", "/srv/"), false),
        ("else", root.replace("/srv/b", "/srv/a/b"), false),
        // Both hosts can get files from somewhere else.
        ("else", format!("{root}{alias}"), false),
        ("else", format!("{root}{path}"), false),
    ] {
        let text = format!(
            "server.modules += (\"mod_webdav\", \"mod_cgi\")\n\
             $HTTP[\"host\"] == \"a\" {{\nserver.document-root = \"/srv/a\"\n\
             webdav.activate = \"enable\"\n}}\n\
             {programs} {{\ncgi.assign = (\".pl\" => \"/usr/bin/perl\")\n}}\n{more}"
        );
        if is_apart {
            check(&text, &[write, cgi]);
        } else {
            check(&text, &[write, runs, cgi]);
        }
    }
}

#[test]
fn programs_on_other_sockets() {
    let text = |socket: &str| {
        format!(
            "server.modules += (\"mod_webdav\", \"mod_cgi\")\n\
             $SERVER[\"socket\"] == \"[::]:443\" {{\nwebdav.activate = \"enable\"\n}}\n\
             $SERVER[\"socket\"] == \"{socket}\" {{\n\
             cgi.assign = (\".pl\" => \"/usr/bin/perl\")\n}}\n"
        )
    };
    // Both sockets can serve the same directory.
    let other = text("198.51.100.1:443");
    check(
        &other,
        &[
            "low LTD-LISTEN-OUTSIDE 1:2",
            "low LTD-LISTEN-OUTSIDE 1:5",
            "high LTD-WEBDAV-WRITE 1:3",
            "medium LTD-UPLOAD-RUNS 1:3",
            "info LTD-CGI 1:6",
        ],
    );
    let own = other.replace("webdav.", "server.document-root = \"/srv/a\"\nwebdav.");
    check(
        &format!("{own}server.document-root = \"/srv/b\"\n"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:2",
            "low LTD-LISTEN-OUTSIDE 1:6",
            "high LTD-WEBDAV-WRITE 1:4",
            "info LTD-CGI 1:7",
        ],
    );
    // The same address, written in another way.
    check(
        &text("[]:443"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:2",
            "high LTD-WEBDAV-WRITE 1:3",
            "high LTD-UPLOAD-RUNS 1:3",
            "info LTD-CGI 1:6",
        ],
    );
    // Nobody knows which address a name stands for.
    check(
        &text("device.example:443"),
        &[
            "low LTD-LISTEN-OUTSIDE 1:2",
            "medium LTD-ADDRESS-UNKNOWN 1:5",
            "high LTD-WEBDAV-WRITE 1:3",
            "medium LTD-UPLOAD-RUNS 1:3",
            "info LTD-CGI 1:6",
        ],
    );
}

/// The conditions of two blocks for one address are met together.
#[test]
fn a_rule_in_a_second_block_for_the_address() {
    let text = |socket: &str| {
        format!(
            "server.modules += (\"mod_status\")\n\
             $SERVER[\"socket\"] == \"[::]:443\" {{\nstatus.status-url = \"/s\"\n}}\n\
             $SERVER[\"socket\"] == \"{socket}\" {{\n{RULE}}}\n"
        )
    };
    let first = "low LTD-LISTEN-OUTSIDE 1:2";
    let conditional = "low LTD-AUTH-CONDITIONAL 1:7";
    let attempts = "info LTD-AUTH-ATTEMPTS 1:7";
    check(&text("[]:443"), &[first, conditional, attempts]);
    check(
        &text("[::]:8443"),
        &[
            first,
            "low LTD-LISTEN-OUTSIDE 1:5",
            conditional,
            attempts,
            "medium LTD-STATUS-OPEN 1:3",
        ],
    );
    // After an `else`, the second block is not used for the host `b`.
    let second = "$SERVER[\"socket\"] == \"[]:443\"";
    let chained = format!("$HTTP[\"host\"] == \"b\" {{\n}} else {second}");
    check(
        &text("[]:443").replace(second, &chained),
        &[
            first,
            "low LTD-AUTH-CONDITIONAL 1:8",
            "info LTD-AUTH-ATTEMPTS 1:8",
            "medium LTD-STATUS-OPEN 1:3",
        ],
    );
}

/// The file can be run with a request that does not meet the condition with the empty
/// list.
#[test]
fn programs_that_are_switched_off_for_some_requests() {
    let text = |condition: &str, root: &str| {
        format!(
            "server.modules += (\"mod_webdav\", \"mod_cgi\")\n\
             cgi.assign = (\".pl\" => \"/usr/bin/perl\")\n\
             {condition} {{\nwebdav.activate = \"enable\"\ncgi.assign = ()\n{root}}}\n"
        )
    };
    let cgi = "info LTD-CGI 1:2";
    let host = "$HTTP[\"host\"] == \"a\"";
    check(
        &text(host, ""),
        &["high LTD-WEBDAV-WRITE 1:4", "medium LTD-UPLOAD-RUNS 1:4", cgi],
    );
    // Others do not get these files.
    check(
        &text(host, "server.document-root = \"/srv/a\"\n"),
        &["high LTD-WEBDAV-WRITE 1:4", cgi],
    );
    check(
        &text("$HTTP[\"host\"] == \"b\" {\n} else $HTTP[\"url\"] =~ \"^/dav\"", ""),
        &["high LTD-WEBDAV-WRITE 1:5", "medium LTD-UPLOAD-RUNS 1:5", cgi],
    );
}

#[test]
fn programs_that_are_switched_off() {
    let text = |condition: &str, list: &str| {
        format!(
            "server.modules += (\"mod_webdav\", \"mod_cgi\")\n\
             $HTTP[\"url\"] =~ \"^/dav/\" {{\nwebdav.activate = \"enable\"\n}}\n\
             cgi.assign = (\".pl\" => \"/usr/bin/perl\")\n\
             {condition} {{\ncgi.assign = {list}\n}}\n"
        )
    };
    let write = "high LTD-WEBDAV-WRITE 1:3";
    let cgi = "info LTD-CGI 1:5";
    let dav = "$HTTP[\"url\"] =~ \"^/dav\"";
    check(&text(dav, "()"), &[write, cgi]);
    // Only for a part of the share.
    check(
        &text("$HTTP[\"url\"] =~ \"^/dav/a/\"", "()"),
        &[write, "high LTD-UPLOAD-RUNS 1:3", cgi],
    );
    // The list is not known.
    check(
        &text(dav, "x"),
        &[
            "medium LTD-VALUE-VARIABLE 1:7",
            write,
            "medium LTD-UPLOAD-RUNS 1:3",
            cgi,
        ],
    );
}

#[test]
fn directory_lists_in_conditions() {
    for (condition, severity) in [
        ("$HTTP[\"url\"] =~ \"^/\"", "medium"),
        ("$HTTP[\"url\"] =~ \"^/(.*)$\"", "medium"),
        ("$HTTP[\"host\"] =~ \".*\"", "medium"),
        ("$HTTP[\"scheme\"] == \"https\"", "medium"),
        ("$HTTP[\"host\"] == \"a\"", "low"),
        ("$HTTP[\"url\"] == \"/\"", "low"),
    ] {
        let expected = format!("{severity} LTD-DIR-LISTING 1:2");
        check(
            &format!("{condition} {{\ndir-listing.activate = \"enable\"\n}}\n"),
            &[expected.as_str()],
        );
    }
    let socket = "$SERVER[\"socket\"] == \"[::]:443\" {\ndir-listing.activate = \"enable\"\n}\n";
    check(
        socket,
        &["low LTD-LISTEN-OUTSIDE 1:1", "medium LTD-DIR-LISTING 1:2"],
    );
    check_with(&POLICY.with_firewall(), socket, &["low LTD-DIR-LISTING 1:2"]);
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
