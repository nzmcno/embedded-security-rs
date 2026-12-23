//! Nothing of the input may appear in the output.

use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, Findings, Format, OpkgVariant, Setup,
};

/// Values that a file can hold. No part of 8 characters may be repeated.
const VALUES: [&str; 4] = [
    "Zq7Xw9Kv2Lm4",
    "861FAE703ED681F0C50B34155B6434FB861FAE70",
    "/srv/qxz-7731/keys",
    "Qxz lounge 7731",
];

/// `@` stands for the value.
const TEXTS: [(Format, &str); 6] = [
    (
        Format::OpkgConf,
        "option http_auth own:@\noption proxy_passwd @\noption @ 1\n@ x\n\
         option gpg_dir /tmp/@\nsrc/gz @ http://own:@@example.org/@ [@=@]\n",
    ),
    (
        Format::AptList,
        "deb [signed-by=@ @=1 trusted=@] https://own:@@example.org/@ @ @\n\
         deb [trusted=yes https://@:@@example.org\n@\n",
    ),
    (
        Format::AptSources,
        "Types: deb\nURIs: https://own:@@example.org/@ @\nSuites: @\nSigned-By: @\n\
         @: @\n @\n@\n\nEnabled: no\nURIs: http://@@example.org\n",
    ),
    (
        Format::AptConf,
        "Acquire::http::Proxy \"http://own:@@example.org\";\n@::@ \"@\";\n\
         DPkg::Post-Invoke {\"/tmp/@ @\"; @};\nAPT::Get::AllowUnauthenticated \"@\";\n\
         #clear @;\n#include \"@\";\n\"@\n",
    ),
    (
        Format::ApkRepositories,
        "https://own:@@example.org/@\n@@ http://example.org/@\nset @=@\n@\nndx @ @\n",
    ),
    (
        Format::ApkConfig,
        "allow-untrusted=@\nkeys-dir /tmp/@\nrepository http://own:@@example.org\n@ @\n",
    ),
];

#[test]
fn intact_and_truncated_texts() {
    for (format, template) in TEXTS {
        for value in VALUES {
            let text = template.replace('@', value);
            // Without the `@` in front of the host the address is damaged. The second
            // text has it.
            let whole = template
                .replace("@@example", &format!("{value}\u{1}example"))
                .replace('@', value)
                .replace('\u{1}', "@");
            for text in [&text, &whole] {
                for end in 0..=text.len() {
                    let part = text.as_bytes().get(..end).unwrap();
                    check(format, value, part);
                }
                for start in 0..text.len() {
                    let part = text.as_bytes().get(start..).unwrap();
                    check(format, value, part);
                }
                // The value alone in lines, without quotation marks, brackets and colons.
                let torn = text.replace(['"', '[', ':', '{'], "\n");
                check(format, value, torn.as_bytes());
            }
        }
    }
}

/// Audits a text with the value in the name of the file as well.
fn check(format: Format, value: &str, text: &[u8]) {
    let file = ConfigFile::new(format, value, text);
    let unnamed = ConfigFile::new(format, "", text);
    let mut output = format!("{file:?}");
    for (coverage, variant) in [
        (Coverage::Partial, OpkgVariant::OpenWrt),
        (Coverage::AllFiles, OpkgVariant::Yocto),
    ] {
        let findings: Findings<32> = audit(&[unnamed, file], Setup::new(coverage, variant));
        output += &format!("{findings:?}");
        for finding in findings.iter() {
            output += &format!("{finding}\n");
        }
    }
    for part in value.as_bytes().windows(8) {
        let part = core::str::from_utf8(part).unwrap();
        assert!(!output.contains(part), "{format:?}");
    }
}
