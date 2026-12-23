//! Typical files of the README. All are synthetic.

mod common;

use common::check_files;
use embedded_sec_package_source_audit::{ConfigFile, Coverage, Format, OpkgVariant, Setup};

fn check(variant: OpkgVariant, files: &[(Format, &str, &str)]) -> Vec<String> {
    let files: Vec<_> = files
        .iter()
        .map(|(format, name, text)| ConfigFile::new(*format, name, text.as_bytes()))
        .collect();
    check_files(&files, Setup::new(Coverage::AllFiles, variant))
}

const DEBIAN_LIST: &str = "\
# Packages of the distribution
deb http://deb.example.org/debian stable main contrib
deb-src http://deb.example.org/debian stable main contrib

deb http://security.example.org/debian-security stable-security main
";

const DEBIAN_SOURCES: &str = "\
Types: deb
URIs: http://deb.example.org/debian
Suites: stable stable-updates
Components: main
Signed-By: /usr/share/keyrings/example-archive-keyring.gpg

Types: deb
URIs: http://security.example.org/debian-security
Suites: stable-security
Components: main
Signed-By: /usr/share/keyrings/example-archive-keyring.gpg
";

const DEBIAN_HOOK: &str = "\
// Asks questions before packages are unpacked.
DPkg::Pre-Install-Pkgs {\"/usr/sbin/dpkg-preconfigure --apt || true\";};
";

const DEBIAN_UPGRADES: &str = "\
/* Which packages are updated
   without a question. */
Unattended-Upgrade::Origins-Pattern {
        // The variable stands for the release.
        \"origin=Example,codename=${distro_codename},label=Example-Security\";
};
Unattended-Upgrade::Package-Blacklist {
};
#Unattended-Upgrade::Mail \"\";
APT
{
  Periodic { Update-Package-Lists \"1\"; Unattended-Upgrade \"1\"; };
};
";

#[test]
fn debian() {
    assert_eq!(
        check(
            OpkgVariant::Unknown,
            &[
                (Format::AptList, "/etc/apt/sources.list", DEBIAN_LIST),
                (Format::AptConf, "/etc/apt/apt.conf.d/70hook", DEBIAN_HOOK),
                (Format::AptConf, "/etc/apt/apt.conf.d/50upgrades", DEBIAN_UPGRADES),
            ]
        ),
        [
            "1:2 info HOOK",
            "0:2 low PLAIN-TRANSPORT",
            "0:2 info SHARED-KEYRING",
        ]
    );
    let sources = (
        Format::AptSources,
        "/etc/apt/sources.list.d/example.sources",
        DEBIAN_SOURCES,
    );
    assert_eq!(
        check(OpkgVariant::Unknown, &[sources]),
        ["0:2 low PLAIN-TRANSPORT"]
    );
}

const OPENWRT_OPKG: &str = "\
dest root /
dest ram /tmp
lists_dir ext /var/opkg-lists
option overlay_root /overlay
option check_signature
";

const OPENWRT_FEEDS: &str = "\
src/gz own_core https://downloads.example.org/releases/24.10/targets/own/packages
src/gz own_base https://downloads.example.org/releases/24.10/packages/own/base
";

const OPENWRT_APK: &str = "\
https://downloads.example.org/releases/25.12/targets/own/packages/packages.adb
https://downloads.example.org/releases/25.12/packages/own/base/packages.adb
";

#[test]
fn openwrt() {
    assert_eq!(
        check(
            OpkgVariant::OpenWrt,
            &[
                (Format::OpkgConf, "/etc/opkg.conf", OPENWRT_OPKG),
                (Format::OpkgConf, "/etc/opkg/distfeeds.conf", OPENWRT_FEEDS),
            ]
        ),
        ["0:2 low WRITABLE-PLACE"]
    );
    let name = "/etc/apk/repositories.d/distfeeds.list";
    assert!(check(
        OpkgVariant::Unknown,
        &[(Format::ApkRepositories, name, OPENWRT_APK)]
    )
    .is_empty());
}

const YOCTO: &str = "\
option check_signature 1
option signature_type gpg-asc
option lists_dir /var/lib/opkg/lists
src/gz all http://feeds.example.org/ipk/all
src/gz own http://feeds.example.org/ipk/own
arch all 1
arch own 16
";

#[test]
fn yocto() {
    assert_eq!(
        check(
            OpkgVariant::Yocto,
            &[(Format::OpkgConf, "/etc/opkg/opkg.conf", YOCTO)]
        ),
        ["0:4 low PLAIN-TRANSPORT"]
    );
}

const ALPINE: &str = "\
#/media/cdrom/apks
http://mirror.example.org/alpine/v3.22/main
http://mirror.example.org/alpine/v3.22/community
#http://mirror.example.org/alpine/edge/testing
";

#[test]
fn alpine() {
    assert_eq!(
        check(
            OpkgVariant::Unknown,
            &[(Format::ApkRepositories, "/etc/apk/repositories", ALPINE)]
        ),
        ["0:2 low PLAIN-TRANSPORT"]
    );
}

/// Made to work quickly with a server that has no key.
const QUICK_LIST: &str = "\
deb [trusted=yes] http://packages.example.org/own ./
deb [signedby=/usr/share/keyrings/own.gpg] https://packages.example.org/tools stable main
";

const QUICK_CONF: &str = "\
Acquire::AllowInsecureRepositories \"true\";
Acquire::https::Verify-Peer \"false\";
APT::Get::AllowUnauthenticated \"true\";
";

#[test]
fn quick() {
    assert_eq!(
        check(
            OpkgVariant::Unknown,
            &[
                (Format::AptList, "/etc/apt/sources.list.d/own.list", QUICK_LIST),
                (Format::AptConf, "/etc/apt/apt.conf.d/99own", QUICK_CONF),
            ]
        ),
        [
            "0:1 low PLAIN-TRANSPORT",
            "0:1 high SOURCE-TRUSTED",
            "0:2 medium OPTION-MISSPELT",
            "0:2 info SHARED-KEYRING",
            "1:3 high UNAUTHENTICATED",
            "1:1 high INSECURE-ALLOWED",
            "1:2 high CERTIFICATE",
        ]
    );
}
