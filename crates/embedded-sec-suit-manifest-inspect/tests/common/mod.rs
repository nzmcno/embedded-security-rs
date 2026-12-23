//! Builders for synthetic SUIT envelopes. All identifiers, digests and
//! signatures are filler values; nothing is taken from a real product.
#![allow(dead_code)] // Every test file uses another part.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

pub fn head(major: u8, value: u64) -> Vec<u8> {
    let first = major << 5;
    let bytes = value.to_be_bytes();
    match value {
        0..=23 => vec![first | bytes[7]],
        24..=0xFF => vec![first | 24, bytes[7]],
        0x100..=0xFFFF => [&[first | 25][..], &bytes[6..]].concat(),
        0x1_0000..=0xFFFF_FFFF => [&[first | 26][..], &bytes[4..]].concat(),
        _ => [&[first | 27][..], &bytes[..]].concat(),
    }
}

pub fn int(value: i64) -> Vec<u8> {
    match u64::try_from(value) {
        Ok(value) => head(0, value),
        Err(_) => head(1, value.unsigned_abs() - 1),
    }
}

pub fn bytes(content: &[u8]) -> Vec<u8> {
    [head(2, content.len() as u64), content.to_vec()].concat()
}

pub fn text(content: &str) -> Vec<u8> {
    [head(3, content.len() as u64), content.as_bytes().to_vec()].concat()
}

pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

/// Entries in the given order.
pub fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, entries.len() as u64);
    for (key, value) in entries {
        out.extend(key);
        out.extend(value);
    }
    out
}

pub fn tag(number: u64, item: &[u8]) -> Vec<u8> {
    [head(6, number), item.to_vec()].concat()
}

pub fn nil() -> Vec<u8> {
    vec![0xF6]
}

pub fn boolean(value: bool) -> Vec<u8> {
    vec![if value { 0xF5 } else { 0xF4 }]
}

/// Command codes and their arguments, not yet wrapped in a byte string.
pub fn sequence(commands: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let items: Vec<_> = commands.iter().flat_map(|(code, arg)| [int(*code), arg.clone()]).collect();
    array(&items)
}

/// The map of a parameter directive.
pub fn parameters(entries: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let entries: Vec<_> = entries.iter().map(|(code, value)| (int(*code), value.clone())).collect();
    map(&entries)
}

/// `[-16, SHA-256]` over a byte string with its header.
pub fn digest_of(encoded: &[u8]) -> Vec<u8> {
    array(&[int(-16), bytes(&Sha256::digest(encoded))])
}

/// An image digest parameter with filler bytes.
pub fn image_digest() -> Vec<u8> {
    bytes(&array(&[int(-16), bytes(&[0x33; 32])]))
}

/// A COSE_Sign1 with the given protected and unprotected headers and payload,
/// and 64 bytes as the signature.
pub fn sign1(
    protected: &[(Vec<u8>, Vec<u8>)],
    unprotected: &[(Vec<u8>, Vec<u8>)],
    payload: Vec<u8>,
) -> Vec<u8> {
    sign1_of(protected, unprotected, payload, 64)
}

/// The same with another length of the signature.
pub fn sign1_of(
    protected: &[(Vec<u8>, Vec<u8>)],
    unprotected: &[(Vec<u8>, Vec<u8>)],
    payload: Vec<u8>,
    signature_len: usize,
) -> Vec<u8> {
    let protected = if protected.is_empty() { Vec::new() } else { map(protected) };
    let items = [bytes(&protected), map(unprotected), payload, bytes(&vec![0x44; signature_len])];
    tag(18, &array(&items))
}

pub fn kid() -> (Vec<u8>, Vec<u8>) {
    (int(4), bytes(b"k"))
}

pub fn alg(code: i64) -> (Vec<u8>, Vec<u8>) {
    (int(1), int(code))
}

/// A COSE_Sign1 with `alg` protected and a key identifier.
pub fn signed_with(code: i64) -> Vec<u8> {
    signed_of(code, 64)
}

/// The same with another length of the signature.
pub fn signed_of(code: i64, signature_len: usize) -> Vec<u8> {
    sign1_of(&[alg(code)], &[kid()], nil(), signature_len)
}

#[derive(Clone)]
pub struct Spec {
    pub sequence_number: Option<u64>,
    /// Entries of the common part.
    pub common: BTreeMap<u64, Vec<u8>>,
    /// Manifest entries other than 1, 2 and 3.
    pub manifest: BTreeMap<u64, Vec<u8>>,
    /// Digest in the wrapper instead of the right one.
    pub digest: Option<Vec<u8>>,
    pub blocks: Vec<Vec<u8>>,
    /// Envelope entries after the manifest, keys and values encoded.
    pub members: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Spec {
    /// One component; identity checks, digest and size in the shared sequence;
    /// fetch and check in install; check in validate; one signature; one
    /// integrated payload. Gives [`HAND_WRITTEN`].
    pub fn clean() -> Self {
        let mut spec = Self {
            sequence_number: Some(7),
            common: BTreeMap::new(),
            manifest: BTreeMap::new(),
            digest: None,
            blocks: vec![signed_with(-9)],
            members: vec![(text("#fw"), bytes(&[0xDE, 0xAD, 0xBE, 0xEF]))],
        };
        spec.components(1);
        spec.shared(&[
            (
                20,
                parameters(&[
                    (1, bytes(&[0x11; 16])),
                    (2, bytes(&[0x22; 16])),
                    (3, image_digest()),
                    (14, int(256)),
                ]),
            ),
            (1, int(15)),
            (2, int(15)),
        ]);
        spec.commands(7, &[(3, int(15))]);
        spec.commands(20, &Self::fetch_and_check());
        spec
    }

    pub fn fetch_and_check() -> [(i64, Vec<u8>); 3] {
        let [uri, fetch] = Self::fetch();
        [uri, fetch, (3, int(15))]
    }

    pub fn fetch() -> [(i64, Vec<u8>); 2] {
        [(20, parameters(&[(21, text("#fw"))])), (21, int(2))]
    }

    /// Components `[h'00']`, `[h'01']`, ...
    pub fn components(&mut self, count: u8) {
        let list: Vec<_> = (0..count).map(|i| array(&[bytes(&[i])])).collect();
        self.common.insert(2, array(&list));
    }

    pub fn shared(&mut self, commands: &[(i64, Vec<u8>)]) {
        self.common.insert(4, bytes(&sequence(commands)));
    }

    pub fn commands(&mut self, key: u64, commands: &[(i64, Vec<u8>)]) {
        self.manifest.insert(key, bytes(&sequence(commands)));
    }

    /// Replaces a manifest entry by its digest; returns the byte string.
    pub fn sever(&mut self, key: u64) -> Vec<u8> {
        let member = self.manifest[&key].clone();
        self.manifest.insert(key, digest_of(&member));
        member
    }

    /// The manifest as a byte string with its header.
    pub fn manifest_bytes(&self) -> Vec<u8> {
        let common: Vec<_> =
            self.common.iter().map(|(key, value)| (head(0, *key), value.clone())).collect();
        let mut entries = vec![(int(1), int(1))];
        if let Some(number) = self.sequence_number {
            entries.push((int(2), head(0, number)));
        }
        entries.push((int(3), bytes(&map(&common))));
        entries.extend(self.manifest.iter().map(|(key, value)| (head(0, *key), value.clone())));
        bytes(&map(&entries))
    }

    /// The authentication wrapper as a byte string.
    pub fn wrapper_bytes(&self) -> Vec<u8> {
        let digest = self.digest.clone().unwrap_or_else(|| digest_of(&self.manifest_bytes()));
        let mut items = vec![bytes(&digest)];
        items.extend(self.blocks.iter().map(|block| bytes(block)));
        bytes(&array(&items))
    }

    pub fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut entries =
            vec![(int(2), self.wrapper_bytes()), (int(3), self.manifest_bytes())];
        entries.extend(self.members.iter().cloned());
        entries
    }

    pub fn build(&self) -> Vec<u8> {
        envelope(&self.entries())
    }
}

pub fn envelope(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    tag(107, &map(entries))
}

/// [`Spec::clean`] written by hand, 258 bytes. The digest was computed with
/// `shasum -a 256` over the manifest byte string with its header (124 bytes),
/// not with this crate.
#[rustfmt::skip]
pub const HAND_WRITTEN: [u8; 258] = [
    0xD8, 0x6B,                         // tag 107
    0xA3,                               // map of 3
    0x02, 0x58, 0x76,                   // 2: authentication wrapper, 118 bytes
    0x82,                               //   array of 2
    0x58, 0x24,                         //   digest, 36 bytes
    0x82, 0x2F, 0x58, 0x20,             //     [-16 (SHA-256), 32 bytes]
    0x82, 0x1A, 0x09, 0xCB, 0x0C, 0x70, 0x47, 0x7C, 0x3D, 0x28, 0x49, 0x0D, 0xE6, 0xEC, 0x65, 0x70,
    0x97, 0xD1, 0x8D, 0x88, 0xA2, 0xDA, 0x40, 0x16, 0xF1, 0x55, 0xB7, 0xC3, 0x54, 0x5F, 0x5D, 0x6A,
    0x58, 0x4D,                         //   block, 77 bytes
    0xD2, 0x84,                         //     tag 18 (COSE_Sign1), array of 4
    0x43, 0xA1, 0x01, 0x28,             //     protected: {1 (alg): -9 (ESP256)}
    0xA1, 0x04, 0x41, 0x6B,             //     unprotected: {4 (kid): 'k'}
    0xF6,                               //     payload: nil
    0x58, 0x40,                         //     signature, 64 bytes of filler
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
    0x03, 0x58, 0x7A,                   // 3: manifest, 122 bytes
    0xA5,                               //   map of 5
    0x01, 0x01,                         //   1: version 1
    0x02, 0x07,                         //   2: sequence number 7
    0x03, 0x58, 0x5F,                   //   3: common, 95 bytes
    0xA2,                               //     map of 2
    0x02, 0x81, 0x81, 0x41, 0x00,       //     2: components [[h'00']]
    0x04, 0x58, 0x56,                   //     4: shared sequence, 86 bytes
    0x86,                               //       array of 6
    0x14, 0xA4,                         //       override-parameters, map of 4
    0x01, 0x50,                         //         1: vendor identifier
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x02, 0x50,                         //         2: class identifier
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x03, 0x58, 0x24,                   //         3: image digest
    0x82, 0x2F, 0x58, 0x20,             //           [-16, 32 bytes]
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x0E, 0x19, 0x01, 0x00,             //         14: image size 256
    0x01, 0x0F,                         //       condition vendor identifier
    0x02, 0x0F,                         //       condition class identifier
    0x07, 0x43, 0x82, 0x03, 0x0F,       //   7: validate [image-match, 15]
    0x14, 0x4C,                         //   20: install, 12 bytes
    0x86,                               //     array of 6
    0x14, 0xA1, 0x15, 0x63, 0x23, 0x66, 0x77, // override-parameters {21 (uri): "#fw"}
    0x15, 0x02,                         //     fetch
    0x03, 0x0F,                         //     condition image-match
    0x63, 0x23, 0x66, 0x77,             // "#fw": integrated payload
    0x44, 0xDE, 0xAD, 0xBE, 0xEF,
];
