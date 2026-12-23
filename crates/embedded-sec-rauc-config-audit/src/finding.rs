//! Results of an audit.

use core::fmt;

use crate::key::Key;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or a limit of this audit.
    Info,
    /// Unusual or a little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or unknown.
    Medium,
    /// Signature checks can be bypassed, RAUC refuses the file or every bundle, an
    /// update can damage the running system, or the input was not evaluated.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text is UTF-16. Nothing was evaluated.
    Utf16,
    /// The text starts with a UTF-8 byte order mark. RAUC refuses the file.
    ByteOrderMark,
    /// The line has a control character, a Unicode line separator or a text
    /// direction character, and may look different from what RAUC reads.
    MisleadingCharacter,
    /// Not a line of a key file, or a key before the first group. RAUC refuses the
    /// file.
    SyntaxError,
    /// A PKCS#11 URI with a PIN stands in the text, perhaps in a comment.
    PinInText,
    /// A URL with a user name and a password stands in the text, perhaps in a
    /// comment.
    PasswordInUrl,
    /// RAUC 1.15.2 does not know the group and refuses the file. Not evaluated.
    GroupUnknown,
    /// The group name has too few or too many parts. RAUC refuses the file. Not
    /// evaluated.
    GroupNameInvalid,
    /// The stated version does not know the group and refuses the file.
    GroupTooNew,
    /// The group appears twice. RAUC joins the contents.
    GroupRepeated,
    /// More groups than this crate keeps. The rest was not evaluated.
    TooManyGroups,
    /// RAUC 1.15.2 does not know the key and refuses the file. Not evaluated.
    KeyUnknown,
    /// The key has a language in brackets. RAUC ignores it or refuses the file.
    KeyLocalized,
    /// The stated version does not know the key and refuses the file.
    KeyTooNew(Key),
    /// The key appears twice, perhaps with the same value. RAUC refuses the file. In
    /// a slot, versions before 1.5 take the last value. Here the last one is judged.
    KeyRepeated(Key),
    /// The value is empty and counts like a missing key.
    KeyEmpty(Key),
    /// RAUC needs the key and refuses the file without it.
    KeyMissing(Key),
    /// RAUC refuses the key together with the chosen boot loader, slot type or
    /// format.
    KeyNotAllowed(Key),
    /// RAUC does not accept the value. It is not judged any further.
    ValueInvalid(Key),
    /// The stated version is not one that this crate knows.
    VersionUnchecked,

    /// No certificates are named, so no bundle can be verified.
    KeyringMissing,
    /// Every certificate in a directory is trusted.
    KeyringDirectory,
    /// Every certificate below the trusted ones can sign bundles.
    SignersNotLimited,
    /// `check-purpose` accepts certificates that are not meant for signing, or any.
    PurposeUnsuitable,
    /// Neither OpenSSL nor RAUC knows the purpose, so every bundle is rejected.
    PurposeUnknown,
    /// `allowed-signer-cns` has no entries, so every bundle is rejected.
    SignerListEmpty,
    /// An entry of `allowed-signer-cns` is empty, has white space at an edge or a
    /// `*`. Names are compared exactly.
    SignerEntryUnusual,
    /// A revoked signing certificate is still accepted.
    RevocationNotChecked,
    /// Revocation is checked. Without current lists, every bundle is rejected.
    RevocationListNeeded,
    /// Certificates are checked for the time that the signature claims, so expired
    /// ones are accepted.
    SigningTimeUsed,
    /// Each intermediate certificate in the keyring is trusted by itself.
    PartialChain,
    /// Bundles with an older version are accepted.
    OlderBundles,

    /// Bundles in the format `plain` are accepted. Their signature check could be
    /// bypassed before 1.5 and again before 1.15.2.
    PlainAllowed,
    /// The text names the private key for encrypted bundles.
    DecryptionKeyNamed,
    /// Only encrypted bundles are accepted, but no key is named.
    DecryptionKeyMissing,
    /// Bundles can be installed directly from HTTP or HTTPS servers. Only the
    /// signature of the bundle protects against a false server if HTTP is used.
    Streaming,

    /// The boot loader is `noop`: RAUC does not switch slots.
    BootloaderNoop,
    /// The boot loader is `custom`: fallback depends on a program of the owner.
    BootloaderCustom,
    /// `BootNext` is not used, so fallback depends on the firmware.
    BootNextOff,
    /// A new system is not started until it is activated.
    ActivationManual,
    /// After a slot is marked good, the others are no longer used as fallback.
    LateFallbackPrevented,
    /// More than one of the three variant keys is set. RAUC refuses the file.
    VariantConflict,
    /// The state of a slot is stored in the slot, and that of the system nowhere.
    StatusPerSlot,
    /// `data-directory` together with `statusfile=per-slot`. RAUC refuses the file.
    StatusConflict,

    /// There is no slot, so there is nothing that an image can be written to.
    NoSlots,
    /// Two slots have the same boot name. RAUC refuses the file.
    BootnameRepeated,
    /// The parent does not exist. RAUC refuses the file.
    ParentMissing,
    /// The slot is above itself in the tree of parents. RAUC refuses the file.
    ParentLoop,
    /// A slot with a parent has a boot name. RAUC refuses the file.
    ChildWithBootname,
    /// No slot has a boot name, so RAUC cannot tell the boot loader what to start.
    NoBootname,
    /// Only one slot has a boot name. After a failed update there is no other one
    /// to start.
    OneBootSlot,
    /// No other slot of this class has a boot name, so fallback means a slot of
    /// another class. The class may still have slots that are never started.
    OneSlotInClass,
    /// A slot without a boot name is alone in its class. An image for it overwrites
    /// the only copy.
    WrittenInPlace,
    /// Slots of a class have a child of this class, but not all of them. The update
    /// then depends on the slot that is running.
    ChildMissing,
    /// Two slots of one class have the same parent. Only one of them is updated.
    ChildAmbiguous,
    /// Two slots have the same device. An update can overwrite the running system.
    DeviceRepeated,
    /// The slot may be written while it is mounted.
    MountedWriteAllowed,
    /// A slot is not written again if its stored hash matches, so changes in it
    /// survive.
    SameImageSkipped,

    /// RAUC starts this program with its own rights, usually those of root.
    HandlerRuns(Key),
    /// A bundle at a fixed place is installed when the service starts.
    Autoinstall,
    /// The process that talks to the server runs as root.
    SandboxRoot,
    /// Only one of `tls-cert` and `tls-key` is set.
    ClientCertificateIncomplete,
    /// Every server that a bundle is loaded from learns the identity of the device.
    HeadersIdentify,
    /// Artifacts are shared by all slots, so fallback does not cover them.
    ArtifactsShared,
    /// An artifact repository has the name of a slot class.
    ArtifactsNameTaken,
    /// The path is in a directory that every user can write to.
    PathTemporary(Key),
    /// The path is outside of the usual system directories.
    PathUnusual(Key),
    /// The path contains `..` and was not judged.
    PathUnclear(Key),

    /// The bundle has the format `plain`, or none, which means the same.
    PlainBundle,
    /// The text contains the key of the encrypted payload.
    CryptKeyInText,
    /// A program from the bundle replaces the installation by RAUC.
    BundleHandler,
    /// A program from the bundle decides instead of the check of `compatible`.
    InstallCheckHook,
    /// Programs from the bundle run before, after or instead of writing a slot.
    SlotHooks,
    /// The bundle has no version. A device cannot tell that it is old.
    BundleVersionMissing,
    /// The version does not follow the scheme that `min-bundle-version` needs.
    BundleVersionInvalid,
    /// An artifact or a converted image in a `plain` bundle. RAUC refuses it.
    ImageNeedsVerity,
}

impl FindingKind {
    /// Stable code, for example `RAUC-PLAIN-ALLOWED`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.parts().0
    }

    /// The key, for kinds that name one.
    #[must_use]
    pub const fn key(&self) -> Option<Key> {
        self.parts().1
    }

    #[allow(clippy::too_many_lines)] // One entry for each kind.
    const fn parts(&self) -> (&'static str, Option<Key>, &'static str) {
        match *self {
            Self::Utf16 => ("RAUC-UTF16", None, "text is UTF-16, not evaluated"),
            Self::ByteOrderMark => (
                "RAUC-BYTE-ORDER-MARK",
                None,
                "text starts with a byte order mark, which RAUC refuses",
            ),
            Self::MisleadingCharacter => (
                "RAUC-MISLEADING-CHAR",
                None,
                "misleading control or text direction character",
            ),
            Self::SyntaxError => (
                "RAUC-SYNTAX",
                None,
                "not a group, a key in a group or a comment, RAUC refuses the file",
            ),
            Self::PinInText => ("RAUC-PIN-IN-TEXT", None, "PKCS#11 PIN stands in the text"),
            Self::PasswordInUrl => (
                "RAUC-PASSWORD-IN-URL",
                None,
                "URL with a password stands in the text",
            ),
            Self::GroupUnknown => (
                "RAUC-GROUP-UNKNOWN",
                None,
                "group is not known to RAUC, not evaluated",
            ),
            Self::GroupNameInvalid => (
                "RAUC-GROUP-NAME",
                None,
                "group name has the wrong number of parts, not evaluated",
            ),
            Self::GroupTooNew => (
                "RAUC-GROUP-TOO-NEW",
                None,
                "the stated version does not know this group",
            ),
            Self::GroupRepeated => (
                "RAUC-GROUP-REPEATED",
                None,
                "group appears again, RAUC joins the contents",
            ),
            Self::TooManyGroups => (
                "RAUC-TOO-MANY-GROUPS",
                None,
                "too many groups, this one and later ones are not evaluated",
            ),
            Self::KeyUnknown => (
                "RAUC-KEY-UNKNOWN",
                None,
                "key is not known to RAUC in this group, not evaluated",
            ),
            Self::KeyLocalized => (
                "RAUC-KEY-LOCALIZED",
                None,
                "key with a language, RAUC ignores it or refuses the file",
            ),
            Self::KeyTooNew(key) => (
                "RAUC-KEY-TOO-NEW",
                Some(key),
                "the stated version does not know this key",
            ),
            Self::KeyRepeated(key) => (
                "RAUC-KEY-REPEATED",
                Some(key),
                "appears again, RAUC refuses the file or takes the last value",
            ),
            Self::KeyEmpty(key) => (
                "RAUC-KEY-EMPTY",
                Some(key),
                "empty value counts like a missing key",
            ),
            Self::KeyMissing(key) => (
                "RAUC-KEY-MISSING",
                Some(key),
                "missing, RAUC refuses the file",
            ),
            Self::KeyNotAllowed(key) => (
                "RAUC-KEY-NOT-ALLOWED",
                Some(key),
                "does not fit the other settings, RAUC refuses the file",
            ),
            Self::ValueInvalid(key) => (
                "RAUC-VALUE-INVALID",
                Some(key),
                "value is not valid, not judged further",
            ),
            Self::VersionUnchecked => (
                "RAUC-VERSION-UNCHECKED",
                None,
                "the stated version is not between 1.0.0 and 1.15.2",
            ),
            Self::KeyringMissing => (
                "RAUC-KEYRING-MISSING",
                None,
                "no trusted certificates are named, no bundle can be verified",
            ),
            Self::KeyringDirectory => (
                "RAUC-KEYRING-DIRECTORY",
                None,
                "every certificate in the directory is trusted",
            ),
            Self::SignersNotLimited => (
                "RAUC-SIGNERS-NOT-LIMITED",
                None,
                "every certificate below the trusted ones can sign bundles",
            ),
            Self::PurposeUnsuitable => (
                "RAUC-PURPOSE-UNSUITABLE",
                None,
                "check-purpose accepts certificates that are not meant for signing",
            ),
            Self::PurposeUnknown => (
                "RAUC-PURPOSE-UNKNOWN",
                None,
                "check-purpose is not a known purpose, every bundle is rejected",
            ),
            Self::SignerListEmpty => (
                "RAUC-SIGNER-LIST-EMPTY",
                None,
                "allowed-signer-cns has no names, every bundle is rejected",
            ),
            Self::SignerEntryUnusual => (
                "RAUC-SIGNER-ENTRY",
                None,
                "allowed-signer-cns has a name that is empty, has outer spaces or a wildcard",
            ),
            Self::RevocationNotChecked => (
                "RAUC-NO-REVOCATION-CHECK",
                None,
                "revoked signing certificates are still accepted",
            ),
            Self::RevocationListNeeded => (
                "RAUC-REVOCATION-LIST-NEEDED",
                None,
                "every bundle is rejected when a valid revocation list is missing",
            ),
            Self::SigningTimeUsed => (
                "RAUC-SIGNING-TIME",
                None,
                "expired certificates are accepted, the signature states the time",
            ),
            Self::PartialChain => (
                "RAUC-PARTIAL-CHAIN",
                None,
                "intermediate certificates in the keyring are trusted by themselves",
            ),
            Self::OlderBundles => (
                "RAUC-OLDER-BUNDLES",
                None,
                "bundles of any older version are accepted",
            ),
            Self::PlainAllowed => (
                "RAUC-PLAIN-ALLOWED",
                None,
                "plain bundles are accepted, use verity or crypt",
            ),
            Self::DecryptionKeyNamed => (
                "RAUC-DECRYPTION-KEY",
                None,
                "names the private key that opens encrypted bundles",
            ),
            Self::DecryptionKeyMissing => (
                "RAUC-DECRYPTION-KEY-MISSING",
                None,
                "only encrypted bundles are accepted, but no key is named",
            ),
            Self::Streaming => (
                "RAUC-STREAMING",
                None,
                "bundles can be streamed, also over HTTP without TLS",
            ),
            Self::BootloaderNoop => (
                "RAUC-BOOTLOADER-NOOP",
                None,
                "RAUC does not switch slots, so it gives no fallback",
            ),
            Self::BootloaderCustom => (
                "RAUC-BOOTLOADER-CUSTOM",
                None,
                "fallback depends on a program that is not judged here",
            ),
            Self::BootNextOff => (
                "RAUC-BOOTNEXT-OFF",
                None,
                "fallback depends on the UEFI firmware",
            ),
            Self::ActivationManual => (
                "RAUC-ACTIVATION-MANUAL",
                None,
                "a new system starts only after it is activated",
            ),
            Self::LateFallbackPrevented => (
                "RAUC-NO-LATE-FALLBACK",
                None,
                "no fallback to other slots after one is marked good",
            ),
            Self::VariantConflict => (
                "RAUC-VARIANT-CONFLICT",
                None,
                "more than one variant key is set, RAUC refuses the file",
            ),
            Self::StatusPerSlot => (
                "RAUC-STATUS-PER-SLOT",
                None,
                "no central status, set data-directory",
            ),
            Self::StatusConflict => (
                "RAUC-STATUS-CONFLICT",
                None,
                "statusfile=per-slot does not fit data-directory, RAUC refuses the file",
            ),
            Self::NoSlots => ("RAUC-NO-SLOTS", None, "no slots"),
            Self::BootnameRepeated => (
                "RAUC-BOOTNAME-REPEATED",
                None,
                "two slots have this boot name, RAUC refuses the file",
            ),
            Self::ParentMissing => (
                "RAUC-PARENT-MISSING",
                None,
                "parent slot does not exist, RAUC refuses the file",
            ),
            Self::ParentLoop => (
                "RAUC-PARENT-LOOP",
                None,
                "parents form a loop, RAUC refuses the file",
            ),
            Self::ChildWithBootname => (
                "RAUC-CHILD-BOOTNAME",
                None,
                "slot has a parent and a boot name, RAUC refuses the file",
            ),
            Self::NoBootname => ("RAUC-NO-BOOTNAME", None, "no slot has a boot name"),
            Self::OneBootSlot => (
                "RAUC-ONE-BOOT-SLOT",
                None,
                "only this slot can be started, no way back after a failed update",
            ),
            Self::OneSlotInClass => (
                "RAUC-ONE-SLOT-IN-CLASS",
                None,
                "no other slot of its class can be started, fallback is another class",
            ),
            Self::WrittenInPlace => (
                "RAUC-WRITTEN-IN-PLACE",
                None,
                "only slot of its class, an image overwrites the only copy",
            ),
            Self::ChildMissing => (
                "RAUC-CHILD-MISSING",
                None,
                "another parent of the same class has no such child slot",
            ),
            Self::ChildAmbiguous => (
                "RAUC-CHILD-AMBIGUOUS",
                None,
                "another slot has the same class and parent, only one is updated",
            ),
            Self::DeviceRepeated => (
                "RAUC-DEVICE-REPEATED",
                None,
                "another slot has the same device",
            ),
            Self::MountedWriteAllowed => (
                "RAUC-MOUNTED-WRITE",
                None,
                "slot may be written while it is mounted",
            ),
            Self::SameImageSkipped => (
                "RAUC-SAME-IMAGE-SKIPPED",
                None,
                "changes in the slot survive an update with the same image",
            ),
            Self::HandlerRuns(key) => (
                "RAUC-HANDLER",
                Some(key),
                "runs with the rights of RAUC, usually as root",
            ),
            Self::Autoinstall => (
                "RAUC-AUTOINSTALL",
                None,
                "a bundle at this place is installed when the service starts",
            ),
            Self::SandboxRoot => (
                "RAUC-SANDBOX-ROOT",
                None,
                "the process that talks to the server runs as root",
            ),
            Self::ClientCertificateIncomplete => (
                "RAUC-CLIENT-CERTIFICATE",
                None,
                "only one of tls-cert and tls-key is set",
            ),
            Self::HeadersIdentify => (
                "RAUC-HEADERS-IDENTIFY",
                None,
                "servers learn the identity of the device",
            ),
            Self::ArtifactsShared => (
                "RAUC-ARTIFACTS-SHARED",
                None,
                "artifacts belong to all slots, fallback does not cover them",
            ),
            Self::ArtifactsNameTaken => (
                "RAUC-ARTIFACTS-NAME",
                None,
                "a slot class has the same name",
            ),
            Self::PathTemporary(key) => (
                "RAUC-PATH-TEMPORARY",
                Some(key),
                "in a directory that every user can write to",
            ),
            Self::PathUnusual(key) => (
                "RAUC-PATH-UNUSUAL",
                Some(key),
                "outside of the usual system directories, check who can write there",
            ),
            Self::PathUnclear(key) => (
                "RAUC-PATH-UNCLEAR",
                Some(key),
                "path with .. was not judged",
            ),
            Self::PlainBundle => (
                "RAUC-PLAIN-BUNDLE",
                None,
                "the bundle has the format plain, use verity or crypt",
            ),
            Self::CryptKeyInText => (
                "RAUC-CRYPT-KEY-IN-TEXT",
                None,
                "key of the encrypted payload stands in the text",
            ),
            Self::BundleHandler => (
                "RAUC-BUNDLE-HANDLER",
                None,
                "a program from the bundle replaces the installation by RAUC",
            ),
            Self::InstallCheckHook => (
                "RAUC-INSTALL-CHECK-HOOK",
                None,
                "a program from the bundle replaces the check of compatible",
            ),
            Self::SlotHooks => (
                "RAUC-SLOT-HOOKS",
                None,
                "programs from the bundle take part in writing a slot",
            ),
            Self::BundleVersionMissing => (
                "RAUC-BUNDLE-VERSION-MISSING",
                None,
                "no version, min-bundle-version rejects the bundle",
            ),
            Self::BundleVersionInvalid => (
                "RAUC-BUNDLE-VERSION-INVALID",
                None,
                "not a semantic version, min-bundle-version rejects the bundle",
            ),
            Self::ImageNeedsVerity => (
                "RAUC-IMAGE-NEEDS-VERITY",
                None,
                "not possible in a plain bundle, RAUC refuses it",
            ),
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (_, key, message) = self.parts();
        if let Some(key) = key {
            write!(f, "{key}: ")?;
        }
        f.write_str(message)
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Line of the text, counted from 1. The first one if there are several.
    /// `None` if the finding rests on something that is missing.
    pub line: Option<u32>,
    /// Another line involved, for example the first of two equal keys.
    pub related: Option<u32>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    /// Line 0 stands for "none".
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: u32) -> Self {
        Self {
            severity,
            kind,
            line: non_zero(line),
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn related_to(mut self, line: u32) -> Self {
        self.related = non_zero(line);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

const fn non_zero(line: u32) -> Option<u32> {
    if line == 0 {
        None
    } else {
        Some(line)
    }
}

impl fmt::Display for Finding {
    /// For example `[high] RAUC-KEY-REPEATED: line 7: [keyring] path: appears again,
    /// RAUC refuses the file or takes the last value (see line 3)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about single
/// lines come first, in reading order, then invalid values, then those that need
/// the whole text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored. Look at
    /// [`dropped`](Self::dropped) as well.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was found, stored or dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        let repeated = FindingKind::KeyRepeated(Key::KeyringPath);
        assert_eq!(repeated.key(), Some(Key::KeyringPath));
        assert_eq!(
            Finding::new(Severity::High, repeated, 7)
                .related_to(3)
                .to_string(),
            "[high] RAUC-KEY-REPEATED: line 7: [keyring] path: \
             appears again, RAUC refuses the file or takes the last value (see line 3)"
        );
        assert_eq!(
            Finding::new(Severity::Info, FindingKind::SlotHooks, 4)
                .counted(2)
                .to_string(),
            "[info] RAUC-SLOT-HOOKS: line 4: \
             programs from the bundle take part in writing a slot (2 places)"
        );
        assert_eq!(
            Finding::new(Severity::Low, FindingKind::NoSlots, 0).to_string(),
            "[low] RAUC-NO-SLOTS: no slots"
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(Finding::new(Severity::High, FindingKind::Utf16, 0));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(Finding::new(Severity::Info, FindingKind::Streaming, 0));
        one.push(Finding::new(Severity::Low, FindingKind::NoSlots, 0));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::Streaming));
        assert!(!one.contains(FindingKind::NoSlots));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
