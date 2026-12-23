//! opkg of OpenWrt and of the Yocto Project.

mod common;

use common::check_opkg;
use embedded_sec_package_source_audit::Coverage::{AllFiles, Partial};
use embedded_sec_package_source_audit::OpkgVariant::{OpenWrt, Unknown, Yocto};

const SOURCE: &str = "src/gz own https://example.org/packages\n";

#[test]
fn the_check_is_off_by_default() {
    assert_eq!(
        check_opkg(OpenWrt, AllFiles, SOURCE),
        ["all high NO-SIGNATURE-CHECK"]
    );
    assert_eq!(
        check_opkg(OpenWrt, Partial, SOURCE),
        ["all info NOT-ALL-FILES", "all medium SIGNATURE-NOT-SEEN"]
    );
    // How serious it is depends on the source.
    assert_eq!(
        check_opkg(Yocto, AllFiles, "src own file:///srv/packages\n"),
        ["0:1 info LOCAL-SOURCE", "all low NO-SIGNATURE-CHECK"]
    );
    assert_eq!(
        check_opkg(Yocto, AllFiles, "src own file:///media/usb\n"),
        ["0:1 info LOCAL-SOURCE", "all medium NO-SIGNATURE-CHECK"]
    );
}

#[test]
fn plain_http_with_signatures() {
    let text = "option check_signature\n\
                src/gz a http://example.org/a\n\
                src/gz b http://example.org/b\n";
    assert_eq!(
        check_opkg(OpenWrt, AllFiles, text),
        ["0:2 low PLAIN-TRANSPORT"]
    );
}

#[test]
fn values_of_the_switch() {
    let off = "all high NO-SIGNATURE-CHECK";
    for (variant, line, expected) in [
        (OpenWrt, "option check_signature", &[][..]),
        (OpenWrt, "option check_signature 1", &[]),
        (OpenWrt, "option check_signature 0", &["0:1 low SWITCH-VALUE"]),
        (Yocto, "option check_signature 1", &[]),
        (Yocto, "option check_signature 0", &["0:1 high NO-SIGNATURE-CHECK"]),
        (Yocto, "option check_signature", &["0:1 medium VALUE-UNCLEAR"]),
        (Yocto, "option check_signature yes", &["0:1 high VALUE-UNCLEAR"]),
        (Unknown, "option check_signature 1", &[]),
        (Unknown, "option check_signature '1'", &[]),
        (Unknown, "option check_signature 0", &["0:1 high NO-SIGNATURE-CHECK"]),
        (Unknown, "option check_signature", &["0:1 medium VALUE-UNCLEAR"]),
        (Unknown, "# option check_signature 1", &[off]),
        (Unknown, "option check-signature 1", &["0:1 medium OPTION-MISSPELT", off]),
        (Unknown, "check_signature 1", &["0:1 medium OPTION-MISSPELT", off]),
    ] {
        let found = check_opkg(variant, AllFiles, &format!("{line}\n{SOURCE}"));
        assert_eq!(found, expected, "{variant:?} {line}");
    }
}

#[test]
fn both_values() {
    let text = format!("option check_signature 1\noption check_signature 0\n{SOURCE}");
    assert_eq!(
        check_opkg(Yocto, AllFiles, &text),
        ["0:2 high NO-SIGNATURE-CHECK -> 0:1"]
    );
}

#[test]
fn only_packages_are_checked() {
    let text = format!("option check_pkg_signature 1\n{SOURCE}");
    assert_eq!(
        check_opkg(Yocto, AllFiles, &text),
        ["all medium LIST-NOT-CHECKED"]
    );
    assert_eq!(
        check_opkg(Yocto, Partial, &text),
        ["all info NOT-ALL-FILES", "all low LIST-NOT-CHECKED"]
    );
    // The opkg of OpenWrt does not have this option.
    for variant in [OpenWrt, Unknown] {
        assert_eq!(
            check_opkg(variant, AllFiles, &text),
            ["0:1 low OPTION-UNKNOWN", "all high NO-SIGNATURE-CHECK"]
        );
    }
}

#[test]
fn sources_without_a_check() {
    let trusted = "0:2 high SOURCE-TRUSTED";
    for (source, expected) in [
        ("src/gz a https://example.org/a [trusted=yes]", &[trusted][..]),
        ("src/gz a https://example.org/a [trusted=Yes]", &[trusted]),
        ("src/gz a https://example.org/a [ trusted=yes ]", &[trusted]),
        ("src/gz a https://example.org/a [trusted=\"yes\"]", &[trusted]),
        ("src/gz/trusted a https://example.org/a", &[trusted]),
        ("src/gz a https://example.org/a [trusted=no]", &[]),
        (
            "src/gz a https://example.org/a [trusted=maybe]",
            &["0:2 medium VALUE-UNCLEAR"],
        ),
        (
            "src/gz a https://example.org/a [Trusted=yes]",
            &["0:2 medium OPTION-MISSPELT"],
        ),
        (
            "src/gz a https://example.org/a [own=1]",
            &["0:2 low OPTION-UNKNOWN"],
        ),
        (
            "src/gz a file:///srv/a [trusted=yes]",
            &["0:2 low SOURCE-TRUSTED", "0:2 info LOCAL-SOURCE"],
        ),
    ] {
        let text = format!("option check_signature 1\n{source}\n");
        assert_eq!(check_opkg(Yocto, AllFiles, &text), expected, "{source}");
    }
    // One cause: the check is off for all sources.
    assert_eq!(
        check_opkg(Yocto, AllFiles, "src/gz a https://example.org/a [trusted=yes]"),
        ["0:1 low SOURCE-TRUSTED", "all high NO-SIGNATURE-CHECK"]
    );
    // It is not known whether the check is off.
    assert_eq!(
        check_opkg(Yocto, Partial, "src/gz a https://example.org/a [trusted=yes]"),
        [
            "all info NOT-ALL-FILES",
            "0:1 high SOURCE-TRUSTED",
            "all medium SIGNATURE-NOT-SEEN",
        ]
    );
    // The packages are still checked one by one.
    assert_eq!(
        check_opkg(
            Yocto,
            AllFiles,
            "option check_signature 1\noption check_pkg_signature 1\n\
             src/gz a https://example.org/a [trusted=yes]"
        ),
        ["0:3 medium SOURCE-TRUSTED"]
    );
}

#[test]
fn the_same_source_twice() {
    let text = "option check_signature 1\n\
                src/gz a http://example.org/a [trusted=yes]\n\
                src/gz b https://example.org/a/\n";
    assert_eq!(
        check_opkg(Yocto, AllFiles, text),
        [
            "0:2 high SOURCE-TRUSTED",
            "0:2 low PLAIN-TRANSPORT",
            "0:3 medium CONTRADICTION -> 0:2",
        ]
    );
}

#[test]
fn certificates() {
    let check = |variant, text: &str| check_opkg(variant, AllFiles, &format!("{text}\n{SOURCE}"));
    assert_eq!(
        check(Yocto, "option check_signature 1\noption ssl_dont_verify_peer 1"),
        ["0:2 low CERTIFICATE"]
    );
    assert!(check(Yocto, "option check_signature 1\noption ssl_dont_verify_peer 0").is_empty());
    assert_eq!(
        check(Yocto, "option ssl_dont_verify_peer 1"),
        ["0:1 high CERTIFICATE", "all high NO-SIGNATURE-CHECK"]
    );
    assert_eq!(
        check(OpenWrt, "option check_signature\noption no_check_certificate"),
        ["0:2 low CERTIFICATE"]
    );
    assert_eq!(
        check(OpenWrt, "option check_signature\noption no_check_certificate 0"),
        ["0:2 medium SWITCH-VALUE", "0:2 low CERTIFICATE"]
    );
    assert_eq!(
        check(
            Yocto,
            "option check_signature 1\noption ssl_dont_verify_peer 1\n\
             src a https://example.org/a [trusted=yes]"
        ),
        ["0:3 high SOURCE-TRUSTED", "0:2 high CERTIFICATE"]
    );
}

#[test]
fn zero_does_not_switch_off_in_openwrt() {
    for variant in [OpenWrt, Unknown] {
        for (lines, expected) in [
            (
                "option force_checksum 0",
                "0:2 medium SWITCH-VALUE, 0:2 high CHECKSUM-IGNORED",
            ),
            (
                "option force_signature 0",
                "0:2 medium SWITCH-VALUE, 0:2 high INSECURE-ALLOWED",
            ),
            ("option force_signature", "0:2 high INSECURE-ALLOWED"),
            ("option force_space 0", "0:2 info SWITCH-VALUE, 0:2 info FORCE"),
            // A signed list does not help if wrong checksums are accepted.
            (
                "option force_checksum\noption no_check_certificate",
                "0:2 high CHECKSUM-IGNORED, 0:3 high CERTIFICATE",
            ),
        ] {
            let text = format!("option check_signature 1\n{lines}\n{SOURCE}");
            let found = check_opkg(variant, AllFiles, &text).join(", ");
            assert_eq!(found, expected, "{variant:?} {lines}");
        }
    }
}

#[test]
fn other_options() {
    for (line, expected) in [
        ("option signature_type gpg-asc", ""),
        ("option signature_type openssl", "0:2 medium SIGNATURE-TYPE"),
        ("option signature_type usign", "0:2 medium VALUE-UNCLEAR"),
        ("option gpg_trust_level TrustOnly", ""),
        ("option gpg_trust_level TrustAny", "0:2 low ANY-TRUST-LEVEL"),
        ("option gpg_trust_level own", "0:2 medium VALUE-UNCLEAR"),
        ("option force_checksum 1", "0:2 high CHECKSUM-IGNORED"),
        ("option force-checksum", "0:2 high CHECKSUM-IGNORED"),
        ("option force_checksum 0", ""),
        // Quotation marks around a name do not hide it, and do not make it a protection.
        ("option 'force_checksum' 1", "0:2 high CHECKSUM-IGNORED"),
        ("option \"check_signature\" 1", "0:2 medium OPTION-MISSPELT"),
        // These belong to the opkg of OpenWrt.
        ("option force_signature 1", "0:2 low OPTION-UNKNOWN"),
        ("option no_check_certificate 1", "0:2 low OPTION-UNKNOWN"),
        ("option http_timeout 30", ""),
        (
            "option own_verifier /tmp/own",
            "0:2 medium VERIFIER-CHANGED, 0:2 high WRITABLE-PLACE",
        ),
        ("option force_overwrite 1", "0:2 low FORCE"),
        ("option force_space 1", "0:2 info FORCE"),
        ("option gpg_dir /etc/opkg/gpg", ""),
        ("option gpg_dir /tmp/gpg", "0:2 high WRITABLE-PLACE"),
        ("option gpg_dir /home/own/gpg", "0:2 medium USER-PLACE"),
        ("option ssl_ca_file /tmp/ca.pem", "0:2 medium WRITABLE-PLACE"),
        ("option lists_dir /tmp/lists", "0:2 low WRITABLE-PLACE"),
        ("lists_dir ext /var/tmp/lists", "0:2 low WRITABLE-PLACE"),
        ("dest usb /mnt/usb", "0:2 info USER-PLACE"),
        ("dest root /", ""),
        ("arch all 1", ""),
        ("option http_proxy http://example.org:3128/", ""),
        (
            "option http_proxy http://own:word@example.org:3128/",
            "0:2 medium CREDENTIALS",
        ),
        ("option http_auth own:word", "0:2 medium CREDENTIALS"),
        ("option proxy_passwd", ""),
        ("option autoremove 1", ""),
        ("option own 1", "0:2 low OPTION-UNKNOWN"),
        ("option chek_signature 1", "0:2 medium OPTION-MISSPELT"),
        ("option", "0:2 medium LINE-BROKEN"),
        ("nonsense", "0:2 medium LINE-BROKEN"),
        ("src/gz a", "0:2 medium LINE-BROKEN"),
        ("src/gz a example.org/a", "0:2 medium LINE-BROKEN"),
        ("src/gz a own://example.org/a", "0:2 medium VALUE-UNCLEAR"),
    ] {
        let text = format!("option check_signature 1\n{line}\n{SOURCE}");
        let found = check_opkg(Yocto, AllFiles, &text).join(", ");
        assert_eq!(found, expected, "{line}");
    }
    assert_eq!(
        check_opkg(
            OpenWrt,
            AllFiles,
            &format!("option check_signature\noption signature_type usign\n{SOURCE}")
        ),
        [""; 0]
    );
}

#[test]
fn no_source() {
    assert_eq!(
        check_opkg(Yocto, AllFiles, "option check_signature 1\n"),
        ["all low NO-SOURCE"]
    );
    assert_eq!(
        check_opkg(Yocto, AllFiles, ""),
        ["all low NO-SIGNATURE-CHECK", "all low NO-SOURCE"]
    );
}
