//! Writes synthetic device trees for the tests. All keys and seeds are filler bytes.
#![allow(dead_code)] // not every test file uses every helper

use embedded_sec_device_tree_audit::{
    audit, Context, FindingKind, Purpose, Report, Severity, MAX_FINDINGS,
};

pub const MINUS_ONE: u32 = 0xffff_ffff;
pub const MINUS_TWO: u32 = 0xffff_fffe;

/// A node to be written.
#[derive(Clone)]
pub struct N {
    pub name: String,
    pub props: Vec<(String, Vec<u8>)>,
    pub children: Vec<N>,
    /// Properties written after the subnodes, where they do not belong.
    pub late: Vec<(String, Vec<u8>)>,
}

/// The entries, each with a NUL.
pub fn strings(entries: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in entries {
        bytes.extend_from_slice(entry.as_bytes());
        bytes.push(0);
    }
    bytes
}

/// Big-endian cells.
pub fn cells(values: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in values {
        push(&mut bytes, *value);
    }
    bytes
}

impl N {
    pub fn new(name: &str) -> Self {
        Self { name: name.into(), props: Vec::new(), children: Vec::new(), late: Vec::new() }
    }

    pub fn prop(mut self, name: &str, value: &[u8]) -> Self {
        self.props.push((name.into(), value.to_vec()));
        self
    }

    pub fn text(self, name: &str, value: &str) -> Self {
        self.prop(name, &strings(&[value]))
    }

    pub fn cells(self, name: &str, values: &[u32]) -> Self {
        self.prop(name, &cells(values))
    }

    pub fn child(mut self, child: N) -> Self {
        self.children.push(child);
        self
    }

    /// The node at a path such as `signature/key-dev`.
    pub fn at(&mut self, path: &str) -> &mut N {
        let mut node = self;
        for part in path.split('/') {
            node = node
                .children
                .iter_mut()
                .find(|child| child.name == part)
                .expect("the test names an existing node");
        }
        node
    }

    /// Replaces the first property of this name, or adds one.
    pub fn set(&mut self, name: &str, value: &[u8]) {
        match self.props.iter_mut().find(|(known, _)| known == name) {
            Some((_, old)) => *old = value.to_vec(),
            None => self.props.push((name.into(), value.to_vec())),
        }
    }

    pub fn set_text(&mut self, name: &str, value: &str) {
        self.set(name, &strings(&[value]));
    }

    pub fn set_cell(&mut self, name: &str, value: u32) {
        self.set(name, &value.to_be_bytes());
    }

    pub fn remove(&mut self, name: &str) {
        self.props.retain(|(known, _)| known != name);
    }

    /// The flattened tree, version 17.
    pub fn dtb(&self) -> Vec<u8> {
        self.dtb_with_tail(&[])
    }

    /// The flattened tree with words after the end token.
    pub fn dtb_with_tail(&self, tail: &[u32]) -> Vec<u8> {
        let mut names = Vec::new();
        self.collect_names(&mut names);
        let mut structure = Vec::new();
        self.write(&mut structure, &names);
        push(&mut structure, 9);
        for word in tail {
            push(&mut structure, *word);
        }
        assemble(&structure, &names)
    }

    fn collect_names(&self, names: &mut Vec<u8>) {
        for (name, _) in &self.props {
            intern(names, name);
        }
        for child in &self.children {
            child.collect_names(names);
        }
        for (name, _) in &self.late {
            intern(names, name);
        }
    }

    fn write(&self, structure: &mut Vec<u8>, names: &[u8]) {
        push(structure, 1);
        structure.extend_from_slice(&strings(&[&self.name]));
        pad(structure);
        for (name, value) in &self.props {
            property(structure, names, name, value);
        }
        for child in &self.children {
            child.write(structure, names);
        }
        for (name, value) in &self.late {
            property(structure, names, name, value);
        }
        push(structure, 2);
    }
}

pub fn push(bytes: &mut Vec<u8>, word: u32) {
    bytes.extend_from_slice(&word.to_be_bytes());
}

pub fn pad(bytes: &mut Vec<u8>) {
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
}

fn position(names: &[u8], wanted: &str) -> Option<usize> {
    let mut offset = 0;
    for name in names.split(|byte| *byte == 0) {
        if name == wanted.as_bytes() {
            return Some(offset);
        }
        offset += name.len() + 1;
    }
    None
}

fn intern(names: &mut Vec<u8>, name: &str) {
    if position(names, name).is_none() {
        names.extend_from_slice(&strings(&[name]));
    }
}

fn property(structure: &mut Vec<u8>, names: &[u8], name: &str, value: &[u8]) {
    push(structure, 3);
    push(structure, u32::try_from(value.len()).unwrap());
    push(structure, u32::try_from(position(names, name).unwrap()).unwrap());
    structure.extend_from_slice(value);
    pad(structure);
}

/// Header, structure block, strings block.
pub fn assemble(structure: &[u8], names: &[u8]) -> Vec<u8> {
    let size = |len: usize| u32::try_from(len).unwrap();
    let strings_offset = size(40 + structure.len());
    let mut bytes = cells(&[
        0xd00d_feed,
        strings_offset + size(names.len()),
        40,
        strings_offset,
        40,
        17,
        16,
        0,
        size(names.len()),
        size(structure.len()),
    ]);
    bytes.extend_from_slice(structure);
    bytes.extend_from_slice(names);
    bytes
}

/// Reads word `index` of the header.
pub fn header_word(dtb: &[u8], index: usize) -> u32 {
    u32::from_be_bytes(dtb[index * 4..index * 4 + 4].try_into().unwrap())
}

/// Changes word `index` of the header.
pub fn set_header_word(dtb: &mut [u8], index: usize, value: u32) {
    dtb[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
}

/// A complete RSA key without `required`.
pub fn key(name: &str) -> N {
    N::new(name)
        .text("algo", "sha256,rsa2048")
        .text("key-name-hint", "dev")
        .cells("rsa,num-bits", &[2048])
        .prop("rsa,modulus", &[0x33; 256])
        .prop("rsa,exponent", &[0, 0, 0, 0, 0, 1, 0, 1])
        .prop("rsa,r-squared", &[0x44; 256])
        .prop("rsa,n0-inverse", &[0x55; 4])
}

/// One key that is required for configurations, no autoboot interruption, no stored environment.
pub fn good_control() -> N {
    N::new("")
        .child(N::new("signature").child(key("key-dev").text("required", "conf")))
        .child(
            N::new("config")
                .cells("bootdelay", &[MINUS_TWO])
                .cells("load-environment", &[0]),
        )
}

/// A tree for Linux with a verified root file system and nothing that stands out.
pub fn good_linux() -> N {
    N::new("")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .text("compatible", "vendor,board")
        .child(N::new("chosen").text("bootargs", "root=/dev/dm-0 ro roothash=00ff console=null"))
        .child(
            N::new("reserved-memory")
                .cells("#address-cells", &[1])
                .cells("#size-cells", &[1])
                .prop("ranges", &[])
                .child(N::new("secure@1000").cells("reg", &[0x1000, 0x1000]))
                .child(N::new("shared@2000").cells("reg", &[0x2000, 0x1000])),
        )
        .child(
            N::new("soc")
                .child(N::new("i2c@0").text("compatible", "vendor,i2c"))
                .child(
                    N::new("serial@1")
                        .text("compatible", "vendor,uart")
                        .text("status", "disabled"),
                ),
        )
}

/// Code and severity of every finding, in the order of the codes.
pub fn found(report: &Report<'_>) -> Vec<(&'static str, Severity)> {
    let mut all: Vec<_> =
        report.findings().map(|finding| (finding.kind.code(), finding.severity)).collect();
    all.sort_unstable();
    all
}

/// Codes of every finding without context.
pub fn codes(tree: &N, purpose: Purpose) -> Vec<&'static str> {
    let dtb = tree.dtb();
    let report = audit(&dtb, purpose, &Context::new()).unwrap();
    exercise(&report);
    found(&report).into_iter().map(|(code, _)| code).collect()
}

/// Severity, count, subject and place of a finding.
pub fn detail(
    report: &Report<'_>,
    kind: FindingKind,
) -> (Severity, u32, Option<&'static str>, String) {
    let finding = report.finding(kind).expect("the finding exists");
    (finding.severity, finding.count, finding.subject, finding.first.to_string())
}

/// Calls every accessor and checks what must hold for any input.
pub fn exercise(report: &Report<'_>) {
    assert!(report.findings().count() <= MAX_FINDINGS);
    for finding in report.findings() {
        assert!(finding.count > 0);
        assert!(finding.to_string().is_ascii());
        assert!(!finding.to_string().contains('\n'));
        assert!(Some(finding.severity) <= report.highest_severity());
        assert!(report.finding(finding.kind).is_some());
    }
    for key in report.keys() {
        let _ = (key.name().to_string(), key.required(), key.algorithm(), key.rsa_bits());
        assert!(key.node().properties().count() < usize::MAX);
    }
    assert!(!format!("{report:?}").is_empty());
}
