//! The checks.

use crate::password::{Cost, HashInfo, PasswordState, Support};
use crate::record::{lines, records, Line, Number, Record};
use crate::{
    AccountFile, AccountFiles, FileInput, FileOrigin, Finding, FindingKind, Report, Severity,
    MAX_FILE_LEN, MAX_LINES,
};

/// musl 1.2.6, `LINE_LIM` in src/passwd/getspnam.c is 256: 255 bytes with the
/// newline.
const MAX_SHADOW_LINE_LEN: usize = 254;

/// This crate's own limit. Programs that call `getpwnam_r` supply a buffer of a
/// size they choose.
const MAX_OTHER_LINE_LEN: usize = 1024;

/// Members can become root or read what only root should. From the Debian page on
/// system groups (`sudo`, `disk`, `kmem`, `shadow`, `staff`) and the Docker and
/// LXD documentation; `wheel` and `admin` by convention.
const PRIVILEGED_GROUPS: [&[u8]; 10] = [
    b"root", b"wheel", b"sudo", b"admin", b"disk", b"kmem", b"shadow", b"staff", b"docker", b"lxd",
];

/// Debian policy 9.2.2: "must not be used". The same numbers apply to groups.
const RESERVED_IDS: [u32; 3] = [65_535, 4_294_967_294, 4_294_967_295];

/// Audits the files and stores up to `N` findings.
///
/// An empty report means that none of the checks found anything. It does not mean
/// that the accounts are safe.
#[must_use]
pub fn audit_account_files<const N: usize>(
    files: &AccountFiles<'_>,
    origin: FileOrigin,
) -> Report<N> {
    let mut report = Report::new();
    visit_findings(files, origin, |finding| report.push(finding));
    report
}

/// Audits the files and passes every finding to `sink`, without a limit on their
/// number.
pub fn visit_findings(
    files: &AccountFiles<'_>,
    origin: FileOrigin,
    sink: impl FnMut(Finding),
) {
    let mut auditor = Auditor {
        passwd: None,
        shadow: None,
        group: None,
        origin,
        sink,
    };
    auditor.passwd = auditor.open(AccountFile::Passwd, files.passwd);
    auditor.shadow = auditor.open(AccountFile::Shadow, files.shadow);
    auditor.group = auditor.open(AccountFile::Group, files.group);

    for (file, input, content) in [
        (AccountFile::Passwd, files.passwd, auditor.passwd),
        (AccountFile::Shadow, files.shadow, auditor.shadow),
        (AccountFile::Group, files.group, auditor.group),
    ] {
        if let (FileInput::Supplied(_), Some(bytes)) = (input, content) {
            auditor.check_file(file, bytes);
        }
    }
}

/// Which findings of a file have been reported and are not repeated.
#[derive(Default)]
struct Reported {
    carriage_return: bool,
    comment: bool,
    blank: bool,
}

struct Auditor<'a, F> {
    /// Content of the files. Empty if the image does not have the file, `None`
    /// if nothing can be said about it.
    passwd: Option<&'a [u8]>,
    shadow: Option<&'a [u8]>,
    group: Option<&'a [u8]>,
    origin: FileOrigin,
    sink: F,
}

impl<'a, F: FnMut(Finding)> Auditor<'a, F> {
    fn report(
        &mut self,
        severity: Severity,
        kind: FindingKind,
        file: AccountFile,
        line: Option<u32>,
    ) {
        (self.sink)(Finding {
            severity,
            kind,
            file,
            line,
        });
    }

    fn open(&mut self, file: AccountFile, input: FileInput<'a>) -> Option<&'a [u8]> {
        match input {
            FileInput::Supplied(bytes) => {
                if bytes.len() <= MAX_FILE_LEN && lines(bytes).nth(MAX_LINES).is_none() {
                    return Some(bytes);
                }
                self.report(Severity::High, FindingKind::TooLarge, file, None);
                None
            }
            FileInput::Absent => {
                let severity = match file {
                    AccountFile::Passwd => Severity::Medium,
                    AccountFile::Shadow | AccountFile::Group => Severity::Info,
                };
                self.report(severity, FindingKind::Absent, file, None);
                Some(&[])
            }
            FileInput::NotSupplied => {
                let severity = match file {
                    AccountFile::Passwd => Severity::High,
                    AccountFile::Shadow => Severity::Medium,
                    AccountFile::Group => Severity::Low,
                };
                self.report(severity, FindingKind::NotSupplied, file, None);
                None
            }
        }
    }

    fn check_file(&mut self, file: AccountFile, bytes: &'a [u8]) {
        let mut reported = Reported::default();
        let mut has_records = false;
        for line in lines(bytes) {
            self.check_line(file, &line, &mut reported);
            let Some(record) = Record::parse(file, &line) else {
                continue;
            };
            has_records = true;
            self.check_record(file, bytes, &record);
            match file {
                AccountFile::Passwd => self.check_account(&record),
                AccountFile::Shadow => self.check_shadow_entry(&record),
                AccountFile::Group => self.check_group(&record),
            }
        }
        if !has_records {
            let severity = match file {
                AccountFile::Passwd => Severity::Medium,
                AccountFile::Shadow | AccountFile::Group => Severity::Low,
            };
            self.report(severity, FindingKind::NoRecords, file, None);
        }
    }

    /// Checks of the text of a line, entry or not.
    fn check_line(&mut self, file: AccountFile, line: &Line<'_>, reported: &mut Reported) {
        let number = Some(line.number);
        if line.has_nul {
            self.report(Severity::High, FindingKind::NulByte, file, number);
        }
        if line.has_carriage_return && !reported.carriage_return {
            reported.carriage_return = true;
            self.report(Severity::Medium, FindingKind::CarriageReturn, file, number);
        }
        if !line.terminated {
            self.report(Severity::Medium, FindingKind::NoFinalNewline, file, number);
        }
        let (limit, severity) = match file {
            AccountFile::Shadow => (MAX_SHADOW_LINE_LEN, Severity::Medium),
            AccountFile::Passwd | AccountFile::Group => (MAX_OTHER_LINE_LEN, Severity::Low),
        };
        if line.raw_len > limit {
            self.report(severity, FindingKind::LongLine, file, number);
        }

        if line.text.is_empty() {
            if !reported.blank {
                reported.blank = true;
                self.report(Severity::Info, FindingKind::BlankLine, file, number);
            }
        } else if line.text.first() == Some(&b'#') {
            if Record::parse(file, line).is_some() {
                self.report(Severity::Medium, FindingKind::CommentedRecord, file, number);
            } else if !reported.comment {
                reported.comment = true;
                self.report(Severity::Info, FindingKind::Comment, file, number);
            }
        }
    }

    /// Checks that apply to the entries of all three files.
    fn check_record(&mut self, file: AccountFile, bytes: &[u8], record: &Record<'_>) {
        let line = Some(record.line);
        let expected = match file {
            AccountFile::Passwd => 7,
            AccountFile::Shadow => 9,
            AccountFile::Group => 4,
        };
        if record.field_count != expected {
            self.report(Severity::Medium, FindingKind::FieldCount, file, line);
        }

        match record.name.first() {
            None => {
                // For musl the colon is the first character of the name, and
                // every field moves by one. The UID here can be the wrong one.
                let severity = match file {
                    AccountFile::Passwd => Severity::High,
                    AccountFile::Shadow | AccountFile::Group => Severity::Medium,
                };
                self.report(severity, FindingKind::NameEmpty, file, line);
            }
            Some(b'+' | b'-') => self.report(Severity::Medium, FindingKind::NisEntry, file, line),
            // Reported as a comment.
            Some(b'#') => {}
            Some(_) => {
                if !is_usual_name(record.name) {
                    self.report(Severity::Low, FindingKind::NameUnusual, file, line);
                }
            }
        }

        let first = records(file, bytes)
            .take_while(|other| other.line < record.line)
            .find(|other| !record.name.is_empty() && other.name == record.name);
        if let Some(first) = first {
            let kind = FindingKind::DuplicateName {
                first_line: first.line,
            };
            self.report(Severity::Medium, kind, file, line);
        }
    }

    /// Checks of one UID or GID, or of two in the same line.
    fn check_ids(&mut self, file: AccountFile, line: u32, ids: [Option<Number>; 2]) {
        if ids.iter().flatten().any(|id| !id.plain) {
            self.report(Severity::Medium, FindingKind::IdNotPlain, file, Some(line));
        }
        let is_reserved =
            |id: &Number| id.value.is_some_and(|value| RESERVED_IDS.contains(&value));
        if ids.iter().flatten().any(is_reserved) {
            self.report(Severity::Medium, FindingKind::ReservedId, file, Some(line));
        }
    }

    fn check_duplicate_id(
        &mut self,
        severity: Severity,
        file: AccountFile,
        bytes: &[u8],
        record: &Record<'_>,
    ) {
        let Some(id) = record.id.and_then(|id| id.value) else {
            return;
        };
        let first = records(file, bytes)
            .take_while(|other| other.line < record.line)
            .find(|other| {
                other.name != record.name && other.id.is_some_and(|other| other.value == Some(id))
            });
        if let Some(first) = first {
            let kind = FindingKind::DuplicateId {
                first_line: first.line,
            };
            self.report(severity, kind, file, Some(record.line));
        }
    }

    fn check_account(&mut self, record: &Record<'_>) {
        const FILE: AccountFile = AccountFile::Passwd;
        let line = Some(record.line);

        self.check_ids(FILE, record.line, [record.id, record.primary_gid]);
        if let Some(uid) = record.id {
            let is_root = record.name == b"root";
            if uid.is_zero() && !is_root {
                self.report(Severity::High, FindingKind::Uid0NotRoot, FILE, line);
            } else if !uid.is_zero() && is_root {
                self.report(Severity::Medium, FindingKind::RootNotUid0, FILE, line);
            }
            // A second account with UID 0 has been reported already.
            if !uid.is_zero() {
                let passwd = self.passwd.unwrap_or_default();
                self.check_duplicate_id(Severity::Medium, FILE, passwd, record);
            }
        }

        if let Some(state) = record.password {
            let exposed = record.has_login_shell() || record.may_be_superuser();
            self.check_password(FILE, record.line, state, exposed);
            self.check_shadow_partner(record, state);
        }

        let uid = record.id.and_then(|id| id.value);
        if matches!(uid, Some(1..=999 | 65_534)) && record.has_login_shell() {
            self.report(Severity::Low, FindingKind::ServiceAccountShell, FILE, line);
        }

        let gid = record.primary_gid.and_then(|gid| gid.value);
        if uid != Some(0) && self.is_privileged_group(b"", gid) {
            self.report(
                Severity::Medium,
                FindingKind::PrivilegedPrimaryGroup,
                FILE,
                line,
            );
        }
    }

    /// Compares an account with the names in shadow.
    fn check_shadow_partner(&mut self, record: &Record<'_>, state: PasswordState) {
        let Some(shadow) = self.shadow else {
            return;
        };
        let found = records(AccountFile::Shadow, shadow).any(|other| other.name == record.name);
        let (severity, kind) = match (state, found) {
            (PasswordState::Elsewhere, false) => {
                (Severity::Medium, FindingKind::ShadowEntryMissing)
            }
            (PasswordState::Elsewhere, true) | (_, false) => return,
            (_, true) => (Severity::Low, FindingKind::PasswordInBothFiles),
        };
        self.report(severity, kind, AccountFile::Passwd, Some(record.line));
    }

    fn check_shadow_entry(&mut self, record: &Record<'_>) {
        const FILE: AccountFile = AccountFile::Shadow;
        let line = Some(record.line);

        if !record.numbers_valid {
            self.report(Severity::Medium, FindingKind::ShadowNumberInvalid, FILE, line);
        }

        // Without a known account, the worst case is assumed.
        let mut exposed = true;
        if let Some(passwd) = self.passwd {
            let mut accounts = records(AccountFile::Passwd, passwd)
                .filter(|account| account.name == record.name)
                .peekable();
            if accounts.peek().is_some() {
                exposed =
                    accounts.any(|account| account.has_login_shell() || account.may_be_superuser());
            } else {
                self.report(Severity::Low, FindingKind::PasswdEntryMissing, FILE, line);
            }
        }

        let Some(state) = record.password else {
            return;
        };
        self.check_password(FILE, record.line, state, exposed);
        let change_forced = record.id.is_some_and(|day| day.is_zero() && day.plain);
        if change_forced && matches!(state, PasswordState::Hash(_)) {
            self.report(Severity::Info, FindingKind::ForcedChange, FILE, line);
        }
    }

    fn check_group(&mut self, record: &Record<'_>) {
        const FILE: AccountFile = AccountFile::Group;
        let line = Some(record.line);

        self.check_ids(FILE, record.line, [record.id, None]);
        let group = self.group.unwrap_or_default();
        self.check_duplicate_id(Severity::Low, FILE, group, record);

        let gid = record.id.and_then(|gid| gid.value);
        let is_privileged = self.is_privileged_group(record.name, gid);
        match record.password {
            Some(PasswordState::Empty) => {
                if is_privileged {
                    self.report(Severity::Low, FindingKind::GroupPasswordEmpty, FILE, line);
                }
            }
            Some(state) => self.check_password(FILE, record.line, state, true),
            None => {}
        }

        let has_members = record.members.is_some_and(|members| {
            members
                .split(|&byte| byte == b',')
                .any(|member| !member.is_empty() && member != b"root")
        });
        if is_privileged && has_members {
            self.report(
                Severity::Medium,
                FindingKind::PrivilegedGroupMember,
                FILE,
                line,
            );
        }
    }

    /// Whether the group is privileged by its name, by GID 0, or because it
    /// shares its GID with such a group.
    fn is_privileged_group(&self, name: &[u8], gid: Option<u32>) -> bool {
        if PRIVILEGED_GROUPS.contains(&name) || gid == Some(0) {
            return true;
        }
        let (Some(gid), Some(group)) = (gid, self.group) else {
            return false;
        };
        records(AccountFile::Group, group).any(|other| {
            PRIVILEGED_GROUPS.contains(&other.name)
                && other.id.is_some_and(|other| other.value == Some(gid))
        })
    }

    /// `exposed`: whether somebody could get a shell or UID 0 with the account.
    fn check_password(
        &mut self,
        file: AccountFile,
        line: u32,
        state: PasswordState,
        exposed: bool,
    ) {
        let line = Some(line);
        // passwd and group have to be readable for everybody.
        let is_readable = file != AccountFile::Shadow;
        match state {
            PasswordState::Elsewhere | PasswordState::Closed => {}
            PasswordState::Empty => {
                let severity = if exposed {
                    Severity::High
                } else {
                    Severity::Medium
                };
                self.report(severity, FindingKind::EmptyPassword, file, line);
            }
            PasswordState::LockedWithRemainder => {
                self.report(Severity::Low, FindingKind::LockedRemainder, file, line);
                if is_readable {
                    self.report(Severity::Medium, FindingKind::HashWorldReadable, file, line);
                }
            }
            PasswordState::Unrecognised => {
                // In passwd every user can read it, and it may be in clear text.
                // A group password only gives membership of the group.
                let severity = match file {
                    AccountFile::Passwd => Severity::High,
                    AccountFile::Shadow | AccountFile::Group => Severity::Medium,
                };
                self.report(severity, FindingKind::PasswordUnrecognised, file, line);
            }
            PasswordState::Hash(hash) => {
                if is_readable {
                    // A group password only gives membership of the group.
                    let severity = if file == AccountFile::Group {
                        Severity::Medium
                    } else {
                        Severity::High
                    };
                    self.report(severity, FindingKind::HashWorldReadable, file, line);
                }
                if file != AccountFile::Group {
                    let severity = match self.origin {
                        FileOrigin::ReleasedImage => Severity::Medium,
                        FileOrigin::SingleDevice => Severity::Info,
                    };
                    self.report(severity, FindingKind::PasswordSet, file, line);
                }
                self.check_hash(file, line, hash);
            }
        }
    }

    fn check_hash(&mut self, file: AccountFile, line: Option<u32>, hash: HashInfo) {
        let scheme = hash.scheme;
        if let Some(severity) = scheme.weakness() {
            self.report(severity, FindingKind::WeakScheme(scheme), file, line);
        }
        match hash.cost {
            Cost::NoObjection => {}
            Cost::TooLow(severity) => {
                self.report(severity, FindingKind::LowCost(scheme), file, line);
            }
            Cost::NotEvaluated => {
                let kind = FindingKind::CostNotEvaluated(scheme);
                self.report(Severity::Info, kind, file, line);
            }
        }
        if hash.short_salt {
            self.report(Severity::Medium, FindingKind::ShortSalt(scheme), file, line);
        }
        match hash.support {
            Support::Common => {}
            Support::NotMusl => {
                let kind = FindingKind::NotSupportedByMusl(scheme);
                self.report(Severity::Info, kind, file, line);
            }
            Support::Unknown => {
                let kind = FindingKind::NotSupportedByCrypt(scheme);
                self.report(Severity::Low, kind, file, line);
            }
        }
    }
}

/// `[A-Za-z0-9_.-]*[$]?`. The caller handles empty names and the first character
/// `-`.
fn is_usual_name(name: &[u8]) -> bool {
    let name = name.strip_suffix(b"$").unwrap_or(name);
    !name.is_empty()
        && name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usual_names() {
        for name in ["root", "www-data", "_apt", "a.b", "host$", "User1"] {
            assert!(is_usual_name(name.as_bytes()), "{name}");
        }
        for name in ["", "$", " root", "root ", "ro\u{43e}t", "a\tb", "a$b", "a/b"] {
            assert!(!is_usual_name(name.as_bytes()), "{name:?}");
        }
    }
}
