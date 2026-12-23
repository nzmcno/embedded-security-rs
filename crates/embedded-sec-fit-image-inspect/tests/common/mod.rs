//! Writes synthetic device trees for the tests. All keys, hashes and signatures are filler bytes.
#![allow(dead_code)] // not every test file uses every helper

use embedded_sec_fit_image_inspect::{Report, MAX_FINDINGS};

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

    pub fn child(mut self, child: N) -> Self {
        self.children.push(child);
        self
    }

    /// The node at a path such as `images/kernel`.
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

    pub fn remove_child(&mut self, name: &str) {
        self.children.retain(|child| child.name != name);
    }

    /// The flattened tree. An empty `hashed-strings` becomes the whole strings block.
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
    let mut whole_block = Vec::new();
    push(&mut whole_block, 0);
    push(&mut whole_block, u32::try_from(names.len()).unwrap());
    let value = if name == "hashed-strings" && value.is_empty() { &whole_block[..] } else { value };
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
    let header = [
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
    ];
    let mut bytes = Vec::new();
    for word in header {
        push(&mut bytes, word);
    }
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

pub fn image(name: &str, kind: &str) -> N {
    N::new(name)
        .prop("data", &[0xAA; 16])
        .text("type", kind)
        .text("arch", "arm64")
        .text("compression", "none")
        .child(N::new("hash-1").text("algo", "sha256").prop("value", &[0x11; 32]))
}

pub fn signature() -> N {
    N::new("signature-1")
        .text("algo", "sha256,rsa2048")
        .text("key-name-hint", "dev")
        .prop("value", &[0x22; 256])
}

pub const SIGNED_NODES: [&str; 6] = [
    "/",
    "/configurations/conf-1",
    "/images/kernel",
    "/images/kernel/hash-1",
    "/images/fdt-1",
    "/images/fdt-1/hash-1",
];

/// Kernel and device tree, one completely signed configuration.
pub fn good_fit() -> N {
    N::new("")
        .prop("timestamp", &[0, 0, 0, 1])
        .text("description", "synthetic")
        .child(
            N::new("images")
                .child(image("kernel", "kernel").text("os", "linux"))
                .child(image("fdt-1", "flat_dt")),
        )
        .child(
            N::new("configurations").text("default", "conf-1").child(
                N::new("conf-1")
                    .text("description", "board")
                    .text("kernel", "kernel")
                    .text("fdt", "fdt-1")
                    .child(
                        signature()
                            .prop("hashed-nodes", &strings(&SIGNED_NODES))
                            .prop("hashed-strings", &[]),
                    ),
            ),
        )
}

/// One RSA key that is required for configurations.
pub fn good_control() -> N {
    N::new("").child(
        N::new("signature").child(
            N::new("key-dev")
                .text("required", "conf")
                .text("algo", "sha256,rsa2048")
                .text("key-name-hint", "dev")
                .prop("rsa,num-bits", &2048u32.to_be_bytes())
                .prop("rsa,modulus", &[0x33; 256])
                .prop("rsa,exponent", &[0, 0, 0, 0, 0, 1, 0, 1])
                .prop("rsa,r-squared", &[0x44; 256])
                .prop("rsa,n0-inverse", &[0x55; 4]),
        ),
    )
}

/// Calls every accessor and checks what must hold for any input.
pub fn exercise(report: &Report<'_>) {
    let summary = report.summary();
    let mut previous = None;
    for finding in report.findings() {
        assert!(finding.count > 0);
        assert!(previous < Some(finding.kind), "in the order of the codes");
        previous = Some(finding.kind);
        assert!(finding.to_string().is_ascii());
    }
    assert!(report.findings().count() <= MAX_FINDINGS);
    assert!(summary.images_with_signature <= summary.images);
    assert!(summary.configurations_with_signature <= summary.configurations);

    let fit = report.fit();
    assert_eq!(fit.images().count(), summary.images as usize);
    assert_eq!(fit.configurations().count(), summary.configurations as usize);
    for image in fit.images() {
        let data = fit.image_data(&image);
        assert_eq!(data.inside_input.is_some(), data.len.is_some());
        let _ = (image.image_type(), image.arch(), image.os(), image.compression());
        for hash in image.hashes() {
            let _ = (hash.algorithm(), hash.value(), hash.is_ignored());
        }
    }
    for configuration in fit.configurations() {
        let _ = (configuration.description(), configuration.compatible());
        let _ = configuration.references().count();
        for signature in configuration.signatures() {
            let _ = (signature.key_name_hint(), signature.hashed_strings());
            let _ = signature.lists_node(&[configuration.name()]);
        }
    }
    if let Some(control) = report.control() {
        for key in control.keys() {
            let _ = (key.required(), key.is_complete(), key.key_name_hint());
        }
    }
}
