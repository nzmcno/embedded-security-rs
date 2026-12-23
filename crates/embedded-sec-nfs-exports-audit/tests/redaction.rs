//! No output contains a path, a client, a value, a comment or the name of a file.

use embedded_sec_nfs_exports_audit::{audit_files, Findings, Setup, SourceFile, Version};
use std::collections::BTreeSet;

const EXPORTS: &str = r#"# hidden-remark-1
/srv/hidden-share -rw,hidden-standard 10.73.91.46(rw,no_root_squash) hidden-host.example (ro)
"/etc/hidden share" *.hidden-domain.example(rw,sec=hidden-flavour) @hidden-group(async)
/srv/hidden-share/below 10.73.91.0/24(anonuid=73914628,mp=/hidden-mount) \
  hidden-node*(refer=/hidden-path@hidden-server,xprtsec=hidden-tls) # hidden-remark-2
/srv/hidden-share 10.73.91.46(ro,hidden-option=hidden-value) hidden-loose,words gss/hidden-gss
/srv/../hidden-other 10.73.91.46/255.255.255.0(fsid=73914628)
"#;

const CONF: &str = r#"hidden-before = hidden-early
[nfsd] ; hidden-remark-3
host = hidden-listen.example
udp = hidden-boolean
fh-key-file = "/hidden-key/file"
hidden-name = hidden-text
[hidden-segment]
include = /hidden-more/file
[exports]
rootdir = /hidden-base
"#;

/// Every run of 8 characters of the values that must not appear. No run may be a part of
/// a code, a message or a name of this crate.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "hidden-remark-1",
        "/srv/hidden-share/below",
        "hidden-standard",
        "10.73.91.46",
        "10.73.91.0/24",
        "hidden-host.example",
        "/etc/hidden share",
        "*.hidden-domain.example",
        "hidden-flavour",
        "@hidden-group",
        "73914628",
        "/hidden-mount",
        "hidden-node*",
        "/hidden-path@hidden-server",
        "hidden-tls",
        "hidden-remark-2",
        "hidden-option=hidden-value",
        "hidden-loose,words",
        "gss/hidden-gss",
        "/srv/../hidden-other",
        "hidden-before",
        "hidden-early",
        "hidden-remark-3",
        "hidden-listen.example",
        "hidden-boolean",
        "/hidden-key/file",
        "hidden-name",
        "hidden-text",
        "hidden-segment",
        "/hidden-more/file",
        "/hidden-base",
        "/etc/exports.d/hidden-file.exports",
        "/srv/hidden-root",
    ] {
        // All values are ASCII and in lower case, like the output that is searched.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(exports: &[u8], conf: &[u8]) -> String {
    let files = [
        SourceFile::exports("/etc/exports.d/hidden-file.exports", exports),
        SourceFile::exports("/etc/exports.d/hidden-file.exports~", b""),
        SourceFile::nfs_conf("/etc/hidden-file.conf", conf),
    ];
    let setup = Setup::new()
        .with_version(Version::new(2, 8, 3))
        .with_file_system_roots(&["/srv/hidden-root"]);
    let findings: Findings<128> = audit_files(&files, &setup);
    let mut output = format!("{files:?}\n{setup:?}\n{findings:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output.to_ascii_lowercase()
}

/// Many texts print the same, so each distinct output is searched once.
fn assert_nothing_leaks(outputs: impl Iterator<Item = String>) {
    let outputs: BTreeSet<String> = outputs.collect();
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run.as_str()), "{run:?} in {output:?}");
        }
    }
}

/// The text with one byte replaced, for every place and several bytes.
fn damaged(text: &'static str) -> impl Iterator<Item = Vec<u8>> {
    (0..text.len()).flat_map(move |index| {
        [b'\n', b' ', b'"', b'(', b')', b'\\', b'#', b'=', 0xFF].map(|byte| {
            let mut damaged = text.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        })
    })
}

#[test]
fn intact_and_truncated() {
    assert_nothing_leaks(
        (0..=EXPORTS.len()).map(|end| output(&EXPORTS.as_bytes()[..end], CONF.as_bytes())),
    );
    assert_nothing_leaks(
        (0..=CONF.len()).map(|end| output(EXPORTS.as_bytes(), &CONF.as_bytes()[..end])),
    );
}

#[test]
fn damaged_texts() {
    assert_nothing_leaks(damaged(EXPORTS).map(|text| output(&text, CONF.as_bytes())));
    assert_nothing_leaks(damaged(CONF).map(|text| output(EXPORTS.as_bytes(), &text)));
}

#[test]
fn texts_in_the_other_format() {
    assert_nothing_leaks([output(CONF.as_bytes(), EXPORTS.as_bytes())].into_iter());
}
