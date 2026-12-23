//! `apt.conf` and the files in `apt.conf.d`.

mod common;

use common::{check_apt_conf, check_files, ALL, GOOD_LIST};
use embedded_sec_package_source_audit::{ConfigFile, Format};

#[test]
fn switches() {
    for (text, expected) in [
        (
            "APT::Get::AllowUnauthenticated \"true\";",
            "0:1 high UNAUTHENTICATED",
        ),
        (
            "apt { get { allowunauthenticated \"YES\"; }; };",
            "0:1 high UNAUTHENTICATED",
        ),
        ("APT::Get::Force-Yes \"1\";", "0:1 high UNAUTHENTICATED"),
        (
            "Aptitude::CmdLine::Ignore-Trust-Violations \"true\";",
            "0:1 high UNAUTHENTICATED",
        ),
        (
            "DSelect::Options \"-f --allow-unauthenticated\";",
            "0:1 high UNAUTHENTICATED",
        ),
        ("DSelect::Options \"-f\";", ""),
        ("APT::Get::AllowUnauthenticated \"false\";", ""),
        (
            "APT::Get::AllowUnauthenticated \"maybe\";",
            "0:1 medium VALUE-UNCLEAR",
        ),
        (
            "Acquire::AllowInsecureRepositories \"true\";",
            "0:1 medium INSECURE-ALLOWED",
        ),
        (
            "Acquire::AllowWeakRepositories \"true\";",
            "0:1 medium WEAK-ALLOWED",
        ),
        (
            "Acquire::AllowDowngradeToInsecureRepositories \"true\";",
            "0:1 medium DOWNGRADE-ALLOWED",
        ),
        ("Acquire::Check-Valid-Until \"false\";", "0:1 low EXPIRY"),
        ("Acquire::Check-Date \"0\";", "0:1 low EXPIRY"),
        (
            "Acquire::Check-Date:: \"0\";",
            "0:1 medium VALUE-UNCLEAR",
        ),
        ("Acquire::https::Verify-Peer \"false\";", "0:1 low CERTIFICATE"),
        ("Acquire::https::Verify-Host \"no\";", "0:1 low CERTIFICATE"),
        ("Acquire::https::Verify-Peer \"true\";", ""),
        (
            "Acquire::https::example.org::Verify-Peer \"false\";",
            "0:1 low CERTIFICATE",
        ),
        (
            "APT::Authentication::TrustCDROM \"true\";",
            "0:1 low DISC-TRUSTED",
        ),
        (
            "Acquire::AllowReleaseInfoChange \"true\";",
            "0:1 low RELEASE-CHANGE",
        ),
        (
            "Acquire::AllowReleaseInfoChange::Suite \"true\";",
            "0:1 low RELEASE-CHANGE",
        ),
        (
            "APT::Get::AllowUnauthenticatd \"true\";",
            "0:1 low OPTION-MISSPELT",
        ),
        (
            "Acquire::AllowUnauthenticated \"true\";",
            "0:1 low OPTION-MISSPELT",
        ),
    ] {
        assert_eq!(check_apt_conf(text).join(", "), expected, "{text}");
    }
}

#[test]
fn switches_together() {
    // Nothing asks any more.
    assert_eq!(
        check_apt_conf(
            "Acquire::AllowInsecureRepositories \"true\";\n\
             APT::Get::AllowUnauthenticated \"true\";\n\
             Acquire::https::Verify-Peer \"false\";"
        ),
        [
            "0:2 high UNAUTHENTICATED",
            "0:1 high INSECURE-ALLOWED",
            "0:3 high CERTIFICATE",
        ]
    );
}

/// A file of `apt.conf`, and a source that is not the usual good one.
fn check_with(conf: &str, source: &str) -> Vec<String> {
    let files = [
        ConfigFile::new(Format::AptConf, "", conf.as_bytes()),
        ConfigFile::new(Format::AptList, "", source.as_bytes()),
    ];
    check_files(&files, ALL)
}

#[test]
fn sources_decide_how_serious_it_is() {
    assert_eq!(
        check_with(
            "APT::Get::AllowUnauthenticated \"true\";",
            "deb [signed-by=/k.gpg] file:/srv/a ./"
        ),
        ["1:1 info LOCAL-SOURCE", "0:1 low UNAUTHENTICATED"]
    );
    assert_eq!(
        check_with(
            "Acquire::https::Verify-Peer \"false\";",
            "deb [trusted=yes] https://example.org/a ./"
        ),
        ["1:1 high SOURCE-TRUSTED", "0:1 high CERTIFICATE"]
    );
    assert_eq!(
        check_with(
            "APT::Get::AllowUnauthenticated \"true\";",
            "deb [signed-by=/k.gpg allow-insecure=yes] https://example.org/a ./"
        ),
        ["1:1 high INSECURE-ALLOWED", "0:1 high UNAUTHENTICATED"]
    );
}

#[test]
fn a_disc_that_is_trusted() {
    assert_eq!(
        check_with(
            "APT::Authentication::TrustCDROM \"true\";",
            "deb [signed-by=/k.gpg] cdrom:[Disc 1]/ s m"
        ),
        ["1:1 info LOCAL-SOURCE", "0:1 medium DISC-TRUSTED"]
    );
}

#[test]
fn for_one_program_or_host() {
    let insecure = "Binary::apt::Acquire::AllowInsecureRepositories \"true\";";
    let host = "Acquire::https::example.org::Verify-Peer \"false\";";
    let program = "Binary::apt::Acquire::https::Verify-Peer \"false\";";
    let unasked = "\nAPT::Get::AllowUnauthenticated \"true\";";
    assert_eq!(check_apt_conf(insecure), ["0:1 medium INSECURE-ALLOWED"]);
    assert_eq!(check_apt_conf(program), ["0:1 low CERTIFICATE"]);
    assert_eq!(
        check_apt_conf("Binary::apt::Acquire::Check-Date \"maybe\";"),
        ["0:1 medium VALUE-UNCLEAR"]
    );
    // As serious as the same setting for all of them.
    assert_eq!(
        check_apt_conf(&format!("{insecure}{unasked}")),
        ["0:1 high INSECURE-ALLOWED", "0:2 high UNAUTHENTICATED"]
    );
    assert_eq!(
        check_apt_conf(&format!("{program}{unasked}")),
        ["0:1 high CERTIFICATE", "0:2 high UNAUTHENTICATED"]
    );
    assert_eq!(
        check_with(host, "deb [trusted=yes] https://example.org/a ./"),
        ["1:1 high SOURCE-TRUSTED", "0:1 high CERTIFICATE"]
    );
    assert_eq!(
        check_with(
            "Binary::apt::APT::Get::AllowUnauthenticated \"true\";",
            "deb [signed-by=/k.gpg] file:/srv/a ./"
        ),
        ["1:1 info LOCAL-SOURCE", "0:1 low UNAUTHENTICATED"]
    );
}

#[test]
fn later_values() {
    let weak = "APT::Get::AllowUnauthenticated \"true\";\n";
    let safe = "APT::Get::AllowUnauthenticated \"false\";\n";
    assert_eq!(
        check_apt_conf(&format!("{weak}{safe}")),
        ["0:1 info SETTING-REPLACED -> 0:2"]
    );
    assert_eq!(
        check_apt_conf(&format!("{safe}{weak}")),
        ["0:2 high UNAUTHENTICATED"]
    );
    assert_eq!(
        check_apt_conf(&format!("{weak}{weak}")),
        ["0:2 high UNAUTHENTICATED"]
    );
    for clear in ["#clear APT::Get;", "#clear apt;", "#clear Own;"] {
        let expected = if clear.contains("Own") {
            ["0:1 high UNAUTHENTICATED"]
        } else {
            ["0:1 info SETTING-REPLACED -> 0:2"]
        };
        assert_eq!(check_apt_conf(&format!("{weak}{clear}")), expected, "{clear}");
    }
    // The setting for one program counts for it, whatever the others are.
    assert_eq!(
        check_apt_conf(&format!("Binary::apt::{weak}{safe}")),
        ["0:1 high UNAUTHENTICATED"]
    );
}

#[test]
fn files_in_the_order_of_apt() {
    let weak = b"APT::Get::AllowUnauthenticated \"true\";";
    let safe = b"APT::Get::AllowUnauthenticated \"false\";";
    let list = ConfigFile::new(Format::AptList, "", GOOD_LIST.as_bytes());
    let conf = |name, text| ConfigFile::new(Format::AptConf, name, text);
    assert_eq!(
        check_files(
            &[
                conf("/etc/apt/apt.conf.d/90own", &weak[..]),
                conf("/etc/apt/apt.conf.d/10own", &safe[..]),
                list,
            ],
            ALL
        ),
        ["0:1 high UNAUTHENTICATED"]
    );
    // The main file is read last.
    assert_eq!(
        check_files(
            &[
                conf("/etc/apt/apt.conf", &safe[..]),
                conf("/etc/apt/apt.conf.d/90own", &weak[..]),
                list,
            ],
            ALL
        ),
        ["1:1 info SETTING-REPLACED -> 0:1"]
    );
}

#[test]
fn hooks() {
    for (text, expected) in [
        (
            "DPkg::Pre-Install-Pkgs {\"/usr/sbin/own --apt || true\";};",
            "0:1 info HOOK",
        ),
        ("DPkg::Post-Invoke:: \"/tmp/own\";", "0:1 high WRITABLE-PLACE"),
        (
            "APT::Update::Pre-Invoke { \"sh /home/own/a.sh\"; };",
            "0:1 medium USER-PLACE",
        ),
        ("APT::Update::Post-Invoke-Success \"own\";", "0:1 info HOOK"),
        ("Acquire::http::Proxy-Auto-Detect \"/usr/bin/own\";", "0:1 info HOOK"),
        ("Acquire::http::ProxyAutoDetect \"\";", ""),
        ("DPkg::Path \"/usr/bin:/tmp/bin\";", "0:1 high WRITABLE-PLACE"),
        (
            "DPkg::Options { \"--force-confold\"; \"--force-bad-verify\"; \
             \"--force-overwrite,all\"; \"--no-debsig\"; };",
            "0:1 low PACKAGE-SIGNATURE, 0:1 low FORCE, 0:1 medium FORCE, \
             0:1 info PACKAGE-SIGNATURE",
        ),
    ] {
        assert_eq!(check_apt_conf(text).join(", "), expected, "{text}");
    }
}

#[test]
fn other_options() {
    for (text, expected) in [
        ("Acquire::ForceHash \"sha256\";", ""),
        ("Acquire::ForceHash \"md5sum\";", "0:1 medium WEAK-HASH"),
        ("APT::Hashes::SHA1::Untrusted \"no\";", "0:1 medium WEAK-HASH"),
        ("APT::Hashes::SHA1::Untrusted \"yes\";", ""),
        (
            "Acquire::gpgv::Options:: \"--own\";",
            "0:1 medium VERIFIER-CHANGED",
        ),
        ("Dir::Bin::gpg \"/opt/gpg\";", "0:1 medium VERIFIER-CHANGED"),
        (
            "APT::Key::gpgvcommand \"/tmp/gpgv\";",
            "0:1 medium VERIFIER-CHANGED, 0:1 high WRITABLE-PLACE",
        ),
        (
            "Dir::Etc::sourceparts \"/tmp/parts\";",
            "0:1 low PLACES-CHANGED, 0:1 high WRITABLE-PLACE",
        ),
        ("Dir \"/\";", ""),
        ("Dir \"/srv\";", "0:1 low PLACES-CHANGED"),
        ("RootDir \"/\";", ""),
        (
            "RootDir \"/tmp/own\";",
            "0:1 low PLACES-CHANGED, 0:1 high WRITABLE-PLACE",
        ),
        ("Dir::Bin::Methods \"/opt/own\";", "0:1 medium VERIFIER-CHANGED"),
        (
            "APT::Key::Assert-Pubkey-Algo \">=rsa1024\";",
            "0:1 low VERIFIER-CHANGED",
        ),
        (
            "Acquire::https::example.org::SSLKey \"/home/own/a.pem\";",
            "0:1 low USER-PLACE",
        ),
        ("Dir::Cache \"/tmp/cache\";", "0:1 medium WRITABLE-PLACE"),
        ("Dir::Cache::pkgcache \"\";", ""),
        (
            "Acquire::https::CAInfo \"/tmp/ca.pem\";",
            "0:1 medium WRITABLE-PLACE",
        ),
        ("Acquire::http::Proxy \"DIRECT\";", ""),
        (
            "Acquire::http::Proxy \"http://own:word@example.org:3128\";",
            "0:1 medium CREDENTIALS",
        ),
        (
            "Acquire::http::Proxy::example.org \"http://own:word@example.org\";",
            "0:1 medium CREDENTIALS",
        ),
        ("APT::Sandbox::User \"root\";", "0:1 low DOWNLOAD-AS-ROOT"),
        (
            "Unattended-Upgrade::Origins-Pattern { \"origin=*\"; };",
            "0:1 low ANY-ORIGIN",
        ),
        (
            "Unattended-Upgrade::Allowed-Origins { \"Example:stable\"; };",
            "",
        ),
        ("APT::Periodic::Unattended-Upgrade \"1\";", ""),
        ("Own::Option \"a\";", ""),
        ("#include \"/etc/own\";", "0:1 medium INCLUDE"),
        ("APT::Own \"a\"", "0:1 medium LINE-BROKEN"),
        (
            "A::A::A::A::A::A::A::A::A::A::A::A::A::A::A::A::A \"b\";",
            "0:1 high LIMIT",
        ),
    ] {
        assert_eq!(check_apt_conf(text).join(", "), expected, "{text}");
    }
}
