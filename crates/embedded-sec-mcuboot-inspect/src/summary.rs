//! What the TLV records say as a whole.

use crate::finding::{Finding, FindingList};
use crate::header::Flags;
use crate::tlv::{EncryptionKind, HashKind, SignatureKind, Tlv, TlvArea, TlvKind, TlvValue};
use crate::walk::Tlvs;

/// Whether an image carries a signature. Says nothing about its validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Signing {
    /// No image, its records could not be read completely, or no signature record can be right:
    /// each lies in the area it would have to cover, crosses its border, or has a wrong length.
    /// Treat the image as not signed.
    Undetermined,
    /// Neither signature nor hash.
    Unsigned,
    /// Only a hash, which anyone can compute.
    HashOnly,
    /// There is a signature record with a possible place and length. **It was not verified.** Its
    /// contents may be random.
    SignaturePresent,
}

/// Summary of the TLV records.
///
/// "First" follows the order of the bootloader: protected area, then unprotected area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TlvSummary {
    /// `false` if the walk stopped at a malformed record. The other fields then cover only the
    /// records before it.
    pub complete: bool,
    /// Number of records.
    pub count: u32,
    /// Number of records in the protected area.
    pub protected_count: u32,
    /// Type of the first signature.
    pub signature: Option<SignatureKind>,
    /// Number of signatures.
    pub signature_count: u32,
    /// Type of the first hash.
    pub hash: Option<HashKind>,
    /// Number of hashes.
    pub hash_count: u32,
    /// Type of the first wrapped image encryption key.
    pub encryption: Option<EncryptionKind>,
    /// Number of wrapped image encryption keys.
    pub encryption_count: u32,
    /// Value of the first security counter in the protected area, the one MCUboot stores. `None` if
    /// there is none or if that record has a wrong length.
    pub security_counter: Option<u32>,
    /// Number of dependencies in the protected area. [`crate::tlvs()`] lists them.
    pub dependency_count: u32,
}

/// Number of records and one property of the first one.
#[derive(Clone, Copy)]
struct Tally<T> {
    count: u32,
    first: Option<T>,
}

impl<T: Copy> Tally<T> {
    const fn new() -> Self {
        Self {
            count: 0,
            first: None,
        }
    }

    fn add(&mut self, value: T) {
        self.count = self.count.saturating_add(1);
        if self.first.is_none() {
            self.first = Some(value);
        }
    }

    const fn any(&self) -> bool {
        self.count != 0
    }
}

/// Everything collected in one walk over the records.
pub(crate) struct Facts {
    flags: Flags,
    error_offset: Option<u32>,
    records: u32,
    protected: u32,
    crossing: Tally<u32>,
    wrong_length: Tally<u32>,
    not_allowed: Tally<u16>,
    unknown: Tally<u16>,
    vendor: Tally<u16>,
    /// Hashes and signatures in the protected area, which both of them cover.
    self_covering: Tally<u32>,
    signatures: Tally<SignatureKind>,
    /// At least one signature has a possible place and length.
    usable_signature: bool,
    rsa2048: bool,
    ecdsa224: bool,
    /// For each signature type: a key record was seen since the last signature of that type.
    key_ready: [bool; SignatureKind::COUNT],
    signatures_without_key: u32,
    hashes: Tally<HashKind>,
    /// Contents of the first marker, `None` inside for a wrong length.
    pure_marker: Tally<Option<u8>>,
    encryption: Tally<EncryptionKind>,
    counters: u32,
    /// Counters in the protected area; the value is `None` for a wrong length.
    protected_counters: Tally<Option<u32>>,
    dependencies: u32,
    protected_dependencies: u32,
    decompressed_size: bool,
    decompressed_hash: bool,
    compression_records: bool,
}

impl Facts {
    pub(crate) fn collect(mut tlvs: Tlvs<'_>, flags: Flags) -> Self {
        let mut facts = Self {
            flags,
            error_offset: None,
            records: 0,
            protected: 0,
            crossing: Tally::new(),
            wrong_length: Tally::new(),
            not_allowed: Tally::new(),
            unknown: Tally::new(),
            vendor: Tally::new(),
            self_covering: Tally::new(),
            signatures: Tally::new(),
            usable_signature: false,
            rsa2048: false,
            ecdsa224: false,
            key_ready: [false; SignatureKind::COUNT],
            signatures_without_key: 0,
            hashes: Tally::new(),
            pure_marker: Tally::new(),
            encryption: Tally::new(),
            counters: 0,
            protected_counters: Tally::new(),
            dependencies: 0,
            protected_dependencies: 0,
            decompressed_size: false,
            decompressed_hash: false,
            compression_records: false,
        };
        for tlv in tlvs.by_ref() {
            facts.add(&tlv);
        }
        facts.error_offset = tlvs.error_offset();
        facts
    }

    // Counts stay below 32766, see `docs/design.md`, so plain additions cannot overflow.
    fn add(&mut self, tlv: &Tlv) {
        let in_protected_area = tlv.area == TlvArea::Protected;
        // MCUboot does not accept a record that crosses the border as a protected one.
        let protected = in_protected_area && !tlv.crosses_areas;

        self.records += 1;
        self.protected += u32::from(in_protected_area);
        if tlv.crosses_areas {
            self.crossing.add(tlv.offset);
        }
        let length_fits = tlv.kind.length_fits(tlv.len, self.flags);
        if !length_fits {
            self.wrong_length.add(tlv.offset);
        }
        if in_protected_area && matches!(tlv.kind, TlvKind::Hash(_) | TlvKind::Signature(_)) {
            self.self_covering.add(tlv.offset);
        }
        if !in_protected_area && !tlv.kind.is_on_allow_list() {
            self.not_allowed.add(tlv.kind.to_raw());
        }

        match tlv.kind {
            TlvKind::KeyHash | TlvKind::PublicKey => {
                self.key_ready = [true; SignatureKind::COUNT];
            }
            TlvKind::Hash(kind) => self.hashes.add(kind),
            TlvKind::Signature(kind) => {
                self.add_signature(kind);
                self.usable_signature |= !in_protected_area && !tlv.crosses_areas && length_fits;
            }
            TlvKind::PureMarker => self.pure_marker.add(match tlv.value {
                TlvValue::PureMarker(value) => Some(value),
                _ => None,
            }),
            TlvKind::Encryption(kind) => self.encryption.add(kind),
            TlvKind::Dependency => {
                self.dependencies += 1;
                self.protected_dependencies += u32::from(protected);
            }
            TlvKind::SecurityCounter => {
                self.counters += 1;
                if protected {
                    self.protected_counters.add(match tlv.value {
                        TlvValue::SecurityCounter(value) => Some(value),
                        _ => None,
                    });
                }
            }
            TlvKind::DecompressedSize => {
                self.compression_records = true;
                self.decompressed_size = true;
            }
            TlvKind::DecompressedHash => {
                self.compression_records = true;
                self.decompressed_hash = true;
            }
            TlvKind::DecompressedSignature | TlvKind::DecryptedSize => {
                self.compression_records = true;
            }
            TlvKind::BootRecord | TlvKind::VendorId | TlvKind::ClassId => {}
            TlvKind::Vendor(raw) => self.vendor.add(raw),
            TlvKind::Unknown(raw) => self.unknown.add(raw),
        }
    }

    fn add_signature(&mut self, kind: SignatureKind) {
        self.signatures.add(kind);
        self.rsa2048 |= kind == SignatureKind::Rsa2048;
        self.ecdsa224 |= kind == SignatureKind::Ecdsa224;
        // MCUboot forgets the key after each signature of its own type and skips other types.
        if let Some(ready) = self.key_ready.get_mut(kind.index()) {
            if !*ready {
                self.signatures_without_key += 1;
            }
            *ready = false;
        }
    }

    const fn complete(&self) -> bool {
        self.error_offset.is_none()
    }

    pub(crate) const fn signing(&self) -> Signing {
        if !self.complete() {
            Signing::Undetermined
        } else if self.usable_signature {
            Signing::SignaturePresent
        } else if self.signatures.any() {
            Signing::Undetermined
        } else if self.hashes.any() {
            Signing::HashOnly
        } else {
            Signing::Unsigned
        }
    }

    pub(crate) fn summary(&self) -> TlvSummary {
        TlvSummary {
            complete: self.complete(),
            count: self.records,
            protected_count: self.protected,
            signature: self.signatures.first,
            signature_count: self.signatures.count,
            hash: self.hashes.first,
            hash_count: self.hashes.count,
            encryption: self.encryption.first,
            encryption_count: self.encryption.count,
            security_counter: self.protected_counters.first.flatten(),
            dependency_count: self.protected_dependencies,
        }
    }

    pub(crate) fn report(&self, findings: &mut FindingList) {
        self.report_records(findings);
        self.report_signature(findings);
        self.report_counter_and_dependencies(findings);
        self.report_encryption_and_compression(findings);
    }

    fn report_records(&self, findings: &mut FindingList) {
        if let Some(offset) = self.error_offset {
            findings.push(Finding::TlvMalformed { offset });
        }
        if let Some(offset) = self.crossing.first {
            findings.push(Finding::TlvCrossesAreas { offset });
        }
        if let Some(offset) = self.self_covering.first {
            findings.push(Finding::RecordCoversItself {
                count: self.self_covering.count,
                offset,
            });
        }
        if let Some(offset) = self.wrong_length.first {
            findings.push(Finding::TlvLengthUnexpected {
                count: self.wrong_length.count,
                offset,
            });
        }
        if let Some(first) = self.not_allowed.first {
            findings.push(Finding::TlvNotOnAllowList {
                count: self.not_allowed.count,
                first,
            });
        }
        if let Some(first) = self.unknown.first {
            findings.push(Finding::UnknownTlvs {
                count: self.unknown.count,
                first,
            });
        }
        findings.push_if(
            self.vendor.any(),
            Finding::VendorTlvs {
                count: self.vendor.count,
            },
        );
    }

    fn report_signature(&self, findings: &mut FindingList) {
        match self.signing() {
            Signing::Undetermined => findings.push(Finding::SignatureUndetermined),
            Signing::Unsigned => findings.push(Finding::Unsigned),
            Signing::HashOnly => findings.push(Finding::HashOnly),
            Signing::SignaturePresent => {}
        }
        let pure = self.pure_marker.first == Some(Some(1));
        let signed = self.signatures.any();
        findings.push_if(
            self.complete() && signed && !self.hashes.any() && !pure,
            Finding::HashMissing,
        );
        findings.push_if(
            self.signatures_without_key != 0,
            Finding::KeyIdMissing {
                count: self.signatures_without_key,
            },
        );
        findings.push_if(self.pure_marker.any() && !pure, Finding::PureMarkerInvalid);
        findings.push_if(pure && signed, Finding::PureSignature);
        findings.push_if(self.ecdsa224, Finding::ObsoleteSignatureType);
        findings.push_if(self.rsa2048, Finding::Rsa2048Signature);
        findings.push_if(
            self.signatures.count > 1,
            Finding::MultipleSignatures {
                count: self.signatures.count,
            },
        );
        findings.push_if(
            self.hashes.count > 1,
            Finding::MultipleHashes {
                count: self.hashes.count,
            },
        );
    }

    fn report_counter_and_dependencies(&self, findings: &mut FindingList) {
        findings.push_if(
            self.complete() && self.counters == 0,
            Finding::SecurityCounterMissing,
        );
        findings.push_if(
            self.counters > self.protected_counters.count,
            Finding::SecurityCounterUnprotected,
        );
        findings.push_if(
            self.protected_counters.first == Some(Some(0)),
            Finding::SecurityCounterZero,
        );
        findings.push_if(
            self.counters > 1,
            Finding::SecurityCounterDuplicate {
                count: self.counters,
            },
        );
        let unprotected = self.dependencies - self.protected_dependencies;
        findings.push_if(
            unprotected != 0,
            Finding::DependencyUnprotected { count: unprotected },
        );
    }

    fn report_encryption_and_compression(&self, findings: &mut FindingList) {
        let encrypted = self.flags.says_encrypted();
        let has_key = self.encryption.any();
        findings.push_if(
            self.complete() && encrypted && !has_key,
            Finding::EncryptedWithoutKey,
        );
        findings.push_if(!encrypted && has_key, Finding::KeyWithoutEncryptedFlag);
        findings.push_if(
            self.encryption.count > 1,
            Finding::MultipleEncryptionKeys {
                count: self.encryption.count,
            },
        );
        let inconsistent = if self.flags.says_compressed() {
            self.complete() && !(self.decompressed_size && self.decompressed_hash)
        } else {
            self.compression_records
        };
        findings.push_if(inconsistent, Finding::CompressionInconsistent);
    }
}
