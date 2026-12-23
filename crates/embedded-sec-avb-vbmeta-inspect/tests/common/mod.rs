//! Builds synthetic vbmeta structures. The keys, salts, digests and signatures are invented; only
//! the stored hash is real, so that the feature `sha2` finds no mismatch.
#![allow(dead_code)] // Each test file uses a part of it.

use embedded_sec_avb_vbmeta_inspect::{
    assess, parse_vbmeta, CheckedBy, ExpectedPartition, Finding, ImageRole, Policy, Report,
};
use sha2::{Digest, Sha256, Sha512};

/// Partitions that the clean structure covers.
pub const EXPECTED: [ExpectedPartition<'static>; 2] = [
    ExpectedPartition::new("boot", CheckedBy::Bootloader),
    ExpectedPartition::new("system", CheckedBy::OperatingSystem),
];

/// Findings that every signed structure gives, with or without the feature `sha2`. `codes` leaves
/// them out; `the_clean_structure` checks them.
const ALWAYS: [Finding; 3] =
    [Finding::SignatureNotVerified, Finding::HashNotChecked, Finding::TestKeyNotChecked];

/// Invented RSA key with 2048 bits in the AVB format. The modulus ends with 1, so n0inv is -1.
pub fn rsa_key() -> Vec<u8> {
    let mut key = vec![0, 0, 0x08, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
    key.extend([0xC5; 252]);
    key.extend([0, 0, 0, 1]);
    key.extend([0x11; 256]);
    key
}

/// Invented ML-DSA-65 key in the AVB format.
pub fn ml_dsa_key() -> Vec<u8> {
    let mut key = vec![0, 0, 0x07, 0xA0];
    key.extend([0x22; 1952]);
    key
}

pub struct Spec {
    pub minor: u32,
    pub algorithm: u32,
    /// `None`: computed from header and auxiliary block.
    pub hash: Option<Vec<u8>>,
    pub signature: Vec<u8>,
    pub key: Vec<u8>,
    pub metadata: Vec<u8>,
    pub descriptors: Vec<Vec<u8>>,
    pub rollback_index: u64,
    pub flags: u32,
    pub location: u32,
    pub release: [u8; 48],
    /// Value of one reserved byte in the header, at offset 200.
    pub reserved: u8,
    /// Value of the unused bytes at the end of both blocks.
    pub slack: u8,
    /// Blocks are filled up to a multiple of this.
    pub block: usize,
}

impl Spec {
    /// Signed with SHA256_RSA2048, covers `boot` and `system`, rollback index 5.
    pub fn clean() -> Self {
        let mut release = [0; 48];
        release[..13].copy_from_slice(b"avbtool 1.3.0");
        Self {
            minor: 0,
            algorithm: 1,
            hash: None,
            signature: vec![0x5A; 256],
            key: rsa_key(),
            metadata: Vec::new(),
            descriptors: vec![Hash::boot().build(), Hashtree::system().build()],
            rollback_index: 5,
            flags: 0,
            location: 0,
            release,
            reserved: 0,
            slack: 0,
            block: 64,
        }
    }

    /// Algorithm NONE.
    pub fn unsigned() -> Self {
        Self { algorithm: 0, signature: Vec::new(), key: Vec::new(), ..Self::clean() }
    }

    pub fn build(&self) -> Vec<u8> {
        let descriptors = self.descriptors.concat();
        let mut aux = [&descriptors[..], &self.key, &self.metadata].concat();
        aux.resize(aux.len().next_multiple_of(self.block), self.slack);

        let hash_len = self.hash.as_ref().map_or(
            match self.algorithm {
                1..=3 => 32,
                4..=6 => 64,
                _ => 0,
            },
            Vec::len,
        );
        let auth_len = (hash_len + self.signature.len()).next_multiple_of(self.block);

        let mut header = vec![0; 256];
        header[..4].copy_from_slice(b"AVB0");
        put32(&mut header, 4, 1);
        put32(&mut header, 8, self.minor);
        put64(&mut header, 12, auth_len);
        put64(&mut header, 20, aux.len());
        put32(&mut header, 28, self.algorithm);
        put64(&mut header, 40, hash_len);
        put64(&mut header, 48, hash_len);
        put64(&mut header, 56, self.signature.len());
        put64(&mut header, 64, descriptors.len());
        put64(&mut header, 72, self.key.len());
        put64(&mut header, 80, descriptors.len() + self.key.len());
        put64(&mut header, 88, self.metadata.len());
        put64(&mut header, 104, descriptors.len());
        header[112..120].copy_from_slice(&self.rollback_index.to_be_bytes());
        put32(&mut header, 120, self.flags);
        put32(&mut header, 124, self.location);
        header[128..176].copy_from_slice(&self.release);
        header[200] = self.reserved;

        let mut auth = self.hash.clone().unwrap_or_else(|| {
            let signed = [&header[..], &aux].concat();
            match hash_len {
                32 => Sha256::digest(signed).to_vec(),
                64 => Sha512::digest(signed).to_vec(),
                _ => Vec::new(),
            }
        });
        auth.extend(&self.signature);
        auth.resize(auth_len, self.slack);
        [header, auth, aux].concat()
    }
}

pub fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

pub fn put64(data: &mut [u8], at: usize, value: usize) {
    data[at..at + 8].copy_from_slice(&(value as u64).to_be_bytes());
}

fn len32(data: &[u8]) -> [u8; 4] {
    (data.len() as u32).to_be_bytes()
}

fn name32(name: &str) -> [u8; 32] {
    let mut field = [0; 32];
    field[..name.len()].copy_from_slice(name.as_bytes());
    field
}

/// Adds tag and length to the contents and fills up to a multiple of 8.
pub fn descriptor(tag: u64, contents: &[&[u8]]) -> Vec<u8> {
    let mut contents = contents.concat();
    contents.resize(contents.len().next_multiple_of(8), 0);
    let mut bytes = tag.to_be_bytes().to_vec();
    bytes.extend((contents.len() as u64).to_be_bytes());
    bytes.extend(contents);
    bytes
}

pub struct Hash {
    pub name: Vec<u8>,
    pub image_size: u64,
    pub algorithm: &'static str,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
    pub flags: u32,
}

impl Hash {
    /// 200 bytes when built.
    pub fn boot() -> Self {
        Self::named("boot")
    }

    pub fn named(name: &str) -> Self {
        Self {
            name: name.into(),
            image_size: 4096,
            algorithm: "sha256",
            salt: vec![0x51; 32],
            digest: vec![0x52; 32],
            flags: 0,
        }
    }

    pub fn build(&self) -> Vec<u8> {
        descriptor(
            2,
            &[
                &self.image_size.to_be_bytes(),
                &name32(self.algorithm),
                &len32(&self.name),
                &len32(&self.salt),
                &len32(&self.digest),
                &self.flags.to_be_bytes(),
                &[0; 60],
                &self.name,
                &self.salt,
                &self.digest,
            ],
        )
    }
}

pub struct Hashtree {
    pub name: Vec<u8>,
    pub version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block: u32,
    pub hash_block: u32,
    pub algorithm: &'static str,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
    pub flags: u32,
}

impl Hashtree {
    /// 1 MiB with a tree behind it. 256 bytes when built.
    pub fn system() -> Self {
        Self {
            name: b"system".to_vec(),
            version: 1,
            image_size: 0x10_0000,
            tree_offset: 0x10_0000,
            tree_size: 0x3000,
            data_block: 4096,
            hash_block: 4096,
            algorithm: "sha256",
            salt: vec![0x61; 32],
            digest: vec![0x62; 32],
            flags: 0,
        }
    }

    pub fn build(&self) -> Vec<u8> {
        descriptor(
            1,
            &[
                &self.version.to_be_bytes(),
                &self.image_size.to_be_bytes(),
                &self.tree_offset.to_be_bytes(),
                &self.tree_size.to_be_bytes(),
                &self.data_block.to_be_bytes(),
                &self.hash_block.to_be_bytes(),
                &[0; 20], // Forward error correction: roots, offset, size.
                &name32(self.algorithm),
                &len32(&self.name),
                &len32(&self.salt),
                &len32(&self.digest),
                &self.flags.to_be_bytes(),
                &[0; 60],
                &self.name,
                &self.salt,
                &self.digest,
            ],
        )
    }
}

pub fn chain(name: &str, location: u32, flags: u32, key: &[u8]) -> Vec<u8> {
    descriptor(
        4,
        &[
            &location.to_be_bytes(),
            &len32(name.as_bytes()),
            &len32(key),
            &flags.to_be_bytes(),
            &[0; 60],
            name.as_bytes(),
            key,
        ],
    )
}

pub fn cmdline(flags: u32, text: &[u8]) -> Vec<u8> {
    descriptor(3, &[&flags.to_be_bytes(), &len32(text), text])
}

pub fn property(key: &[u8], value: &[u8]) -> Vec<u8> {
    descriptor(
        0,
        &[
            &(key.len() as u64).to_be_bytes(),
            &(value.len() as u64).to_be_bytes(),
            key,
            &[0],
            value,
            &[0],
        ],
    )
}

/// Puts the structure into a partition with an image of 4096 bytes and a footer.
pub fn partition(vbmeta: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x77; 4096];
    bytes.extend(vbmeta);
    bytes.resize(16 * 1024, 0);
    let mut footer = vec![0; 64];
    footer[..4].copy_from_slice(b"AVBf");
    put32(&mut footer, 4, 1);
    put64(&mut footer, 12, 4096);
    put64(&mut footer, 20, 4096);
    put64(&mut footer, 28, vbmeta.len());
    bytes.extend(footer);
    bytes
}

pub fn report(input: &[u8], policy: &Policy<'_>) -> Report {
    assess(&parse_vbmeta(input).unwrap(), policy)
}

/// All codes but those of `ALWAYS`.
pub fn codes(report: &Report) -> Vec<&'static str> {
    report
        .iter()
        .filter(|entry| !ALWAYS.contains(&entry.finding()))
        .map(|entry| entry.code())
        .collect()
}

/// Judges with everything stated that the clean structure fulfils.
pub fn judge_as(role: ImageRole, spec: &Spec) -> Report {
    let key = rsa_key();
    let policy = Policy::new(role)
        .with_minimum_rollback_index(5)
        .with_expected_key(&key)
        .with_expected_partitions(&EXPECTED);
    report(&spec.build(), &policy)
}

/// Changes the clean structure and compares the complete list of codes as a top-level vbmeta.
#[track_caller]
pub fn check(change: impl FnOnce(&mut Spec), expected: &[&str]) {
    check_as(ImageRole::TopLevel, change, expected);
}

#[track_caller]
pub fn check_as(role: ImageRole, change: impl FnOnce(&mut Spec), expected: &[&str]) {
    let mut spec = Spec::clean();
    change(&mut spec);
    assert_eq!(codes(&judge_as(role, &spec)), expected);
}
