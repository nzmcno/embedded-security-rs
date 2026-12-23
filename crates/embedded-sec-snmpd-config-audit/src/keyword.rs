//! The keywords of net-snmp 5.9.5.2 and what the audit does with them.

use crate::text::Word;

/// Address families of a community line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
    Unix,
    /// IPv4, IPv6 and Unix sockets.
    All,
}

/// A line of the access control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Vacm {
    /// `rocommunity` and relatives.
    Community { family: Family, writes: bool },
    AuthCommunity,
    Com2sec(Family),
    Group,
    Access,
    SetAccess,
    AuthAccess,
    /// `rouser` and `rwuser`.
    User { writes: bool },
    AuthUser,
    AuthGroup,
    View,
}

/// What a keyword means for the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Vacm(Vacm),
    CreateUser,
    /// `usmUser`, written by the agent.
    StoredUser,
    /// The line holds a key, a passphrase or a community.
    Secret,
    /// Access lines that the agent wrote.
    StoredAccess,
    AgentAddress,
    Master,
    AgentxSocket,
    AgentxPerms,
    Smux,
    /// Runs a program if somebody reads.
    Command,
    /// Runs a program if somebody writes.
    CommandOnWrite,
    /// Hands requests, also writes, to a program.
    Pass,
    /// Loads code into the agent.
    Code,
    TrapSink,
    TrapCommunity,
    TrapSession,
    Proxy,
    /// The agent writes a value itself, at a time or after an event.
    InternalWrite,
    /// A fixed value takes the place of the agent's own answer.
    Override,
    /// The agent ends right after its start.
    Quit,
    /// Has to do with access or with values that leave the device, but is not
    /// evaluated.
    Unjudged,
    /// Not part of the audit.
    Ignored,
}

/// Settings under `[snmp]` that matter here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LibraryRole {
    /// `disableSNMPv1` and `disableSNMPv2c`.
    DisableOld,
    DisableV3,
    Secret,
    Ignored,
}

const VACM: [(&str, Vacm); 17] = [
    ("rocommunity", Vacm::Community { family: Family::V4, writes: false }),
    ("rwcommunity", Vacm::Community { family: Family::V4, writes: true }),
    ("rocommunity6", Vacm::Community { family: Family::V6, writes: false }),
    ("rwcommunity6", Vacm::Community { family: Family::V6, writes: true }),
    ("authcommunity", Vacm::AuthCommunity),
    ("com2sec", Vacm::Com2sec(Family::V4)),
    ("com2sec6", Vacm::Com2sec(Family::V6)),
    ("com2secunix", Vacm::Com2sec(Family::Unix)),
    ("group", Vacm::Group),
    ("access", Vacm::Access),
    ("setaccess", Vacm::SetAccess),
    ("authaccess", Vacm::AuthAccess),
    ("rouser", Vacm::User { writes: false }),
    ("rwuser", Vacm::User { writes: true }),
    ("authuser", Vacm::AuthUser),
    ("authgroup", Vacm::AuthGroup),
    ("view", Vacm::View),
];

const JUDGED: [(&str, Role); 54] = [
    ("createuser", Role::CreateUser),
    ("usmuser", Role::StoredUser),
    ("usersetauthpass", Role::Secret),
    ("usersetprivpass", Role::Secret),
    ("usersetauthkey", Role::Secret),
    ("usersetprivkey", Role::Secret),
    ("usersetauthlocalkey", Role::Secret),
    ("usersetprivlocalkey", Role::Secret),
    ("vacmview", Role::StoredAccess),
    ("vacmgroup", Role::StoredAccess),
    ("vacmaccess", Role::StoredAccess),
    ("vacmauthaccess", Role::StoredAccess),
    ("agentaddress", Role::AgentAddress),
    ("master", Role::Master),
    ("agentxsocket", Role::AgentxSocket),
    ("agentxperms", Role::AgentxPerms),
    ("smuxsocket", Role::Smux),
    ("smuxpeer", Role::Smux),
    ("exec", Role::Command),
    ("exec2", Role::Command),
    ("sh", Role::Command),
    ("sh2", Role::Command),
    ("extend", Role::Command),
    ("extend-sh", Role::Command),
    ("execfix", Role::CommandOnWrite),
    ("execfix2", Role::CommandOnWrite),
    ("extendfix", Role::CommandOnWrite),
    ("procfix", Role::CommandOnWrite),
    ("pass", Role::Pass),
    ("pass_persist", Role::Pass),
    ("perl", Role::Code),
    ("perlinitfile", Role::Code),
    ("dlmod", Role::Code),
    ("trapsink", Role::TrapSink),
    ("trap2sink", Role::TrapSink),
    ("informsink", Role::TrapSink),
    ("trapcommunity", Role::TrapCommunity),
    ("trapsess", Role::TrapSession),
    ("proxy", Role::Proxy),
    ("setevent", Role::InternalWrite),
    ("cron", Role::InternalWrite),
    ("at", Role::InternalWrite),
    ("repeat", Role::InternalWrite),
    ("_schedtable", Role::InternalWrite),
    ("_mteesettable", Role::InternalWrite),
    ("override", Role::Override),
    ("quit", Role::Quit),
    ("certsecname", Role::Unjudged),
    ("injecthandler", Role::Unjudged),
    ("sourcefiltertype", Role::Unjudged),
    ("sourcefilteraddress", Role::Unjudged),
    ("deliverbynotify", Role::Unjudged),
    ("targetaddr", Role::Unjudged),
    ("targetparams", Role::Unjudged),
];

/// Known keywords without a finding of their own. They open no access, write no value
/// and run no program. `monitor` and `notificationEvent` only send notifications
/// (what they write is in `setEvent`), `agentSecName`, `iquerySecName` and relatives
/// name the user of internal queries, whose rights the access lines still decide,
/// and `file` and `logmatch` read a file that the owner names.
const IGNORED: &[&str] = &[
    "_expetable",
    "_expotable",
    "_mteenottable",
    "_mteetable",
    "_mteotable",
    "_mtetbltable",
    "_mtetdtable",
    "_mtetextable",
    "_mtetthtable",
    "_mtettable",
    "add_row",
    "agentgroup",
    "agentsecname",
    "agentuser",
    "agentxpinginterval",
    "agentxretries",
    "agentxtimeout",
    "authtrapenable",
    "avgbulkvarbindsize",
    "count_kthreads",
    "defaultmonitors",
    "deliverbynotifyfrequencyoid",
    "deliverbynotifymaxmessagenumberoid",
    "deliverbynotifymaxpacketsize",
    "deliverbynotifymessagenumberoid",
    "deliverbynotifyoid",
    "disableperl",
    "disk",
    "diskio",
    "diskio_exclude_fd",
    "diskio_exclude_loop",
    "diskio_exclude_ram",
    "donotretainnotificationlogs",
    "dontlogtcpwrappersconnects",
    "dontretainlogs",
    "engineboots",
    "engineid",
    "engineidnic",
    "engineidtype",
    "exactengineid",
    "expexpressiontable",
    "expobjecttable",
    "expression",
    "file",
    "ifmib_max_num_ifaces",
    "ignoredisk",
    "ignoremount",
    "include_ifmib_iface_prefix",
    "includealldisks",
    "interface",
    "interface_fadeout",
    "interface_replace_old",
    "iqueryseclevel",
    "iquerysecname",
    "iqueryversion",
    "leave_pidfile",
    "linkupdownnotifications",
    "load",
    "logmatch",
    "lookupctltable",
    "lookupresultstable",
    "maxgetbulkrepeats",
    "maxgetbulkresponses",
    "monitor",
    "mteobjectstable",
    "mtetriggertable",
    "notificationevent",
    "notificationfilter",
    "oldengineid",
    "pauthtrapenable",
    "pdustatsmax",
    "pdustatsthreshold",
    "pingctltable",
    "pingprobehistorytable",
    "pingresultstable",
    "pload",
    "proc",
    "psyscontact",
    "psyslocation",
    "psysname",
    "realstorageunits",
    "sendmail_config",
    "sendmail_index",
    "sendmail_queue",
    "sendmail_queue_t",
    "sendmail_stats",
    "sendmail_stats_t",
    "setserialno",
    "skipnfsinhostresources",
    "snmpnotifyfilterprofiletable",
    "snmpnotifytable",
    "storageusenfs",
    "strictdisman",
    "swap",
    "syscontact",
    "sysdescr",
    "syslocation",
    "sysname",
    "sysobjectid",
    "sysservices",
    "table",
    "traceroutectltable",
    "traceroutehopstable",
    "tracerouteprobehistorytable",
    "tracerouteresultstable",
    "v1trapaddress",
];

const LIBRARY: [(&str, LibraryRole); 11] = [
    ("disablesnmpv1", LibraryRole::DisableOld),
    ("disablesnmpv2c", LibraryRole::DisableOld),
    ("disablesnmpv3", LibraryRole::DisableV3),
    ("defcommunity", LibraryRole::Secret),
    ("defpassphrase", LibraryRole::Secret),
    ("defauthpassphrase", LibraryRole::Secret),
    ("defprivpassphrase", LibraryRole::Secret),
    ("defauthmasterkey", LibraryRole::Secret),
    ("defprivmasterkey", LibraryRole::Secret),
    ("defauthlocalizedkey", LibraryRole::Secret),
    ("defprivlocalizedkey", LibraryRole::Secret),
];

const LIBRARY_IGNORED: &[&str] = &[
    "16bitids",
    "alias",
    "clientaddr",
    "clientaddrusesport",
    "clientcert",
    "clientrecvbuf",
    "clientsendbuf",
    "commenttoeol",
    "debugloglevel",
    "debugtokens",
    "defaultport",
    "defauthtype",
    "defcontext",
    "defdomain",
    "defksmkeytab",
    "defksmservicename",
    "defprivtype",
    "defsecuritylevel",
    "defsecuritymodel",
    "defsecurityname",
    "deftarget",
    "defversion",
    "dnssecwarnonly",
    "dodebugging",
    "dontbreakdownoids",
    "dontloadhostconfig",
    "dontprintunits",
    "dumppacket",
    "escapequotes",
    "extendedindex",
    "extrax509subdir",
    "hexoutputlength",
    "localcert",
    "logoption",
    "logtimestamp",
    "miballowunderline",
    "mibdirs",
    "mibfile",
    "mibreplacewithlatest",
    "mibs",
    "mibwarninglevel",
    "nocontextengineiddiscovery",
    "nodisplayhint",
    "nopersistentload",
    "nopersistentsave",
    "norangecheck",
    "notokenwarnings",
    "numerictimeticks",
    "oidoutputformat",
    "outputprecision",
    "peercert",
    "persistentdir",
    "printhextext",
    "printnumericenums",
    "printnumericoids",
    "printvalueonly",
    "quickprinting",
    "retries",
    "reverseencodeber",
    "sendmessagemaxsize",
    "servercert",
    "serverrecvbuf",
    "serversendbuf",
    "showmiberrors",
    "sshprivatekey",
    "sshpublickey",
    "sshtosnmpsocket",
    "sshtosnmpsocketperms",
    "sshusername",
    "strictcommentterm",
    "suffixprinting",
    "tempfilepattern",
    "timeout",
    "tlsalgorithms",
    "transport",
    "trustcert",
    "tsmusetransportprefix",
    "x509crlfile",
];

fn find<T: Copy>(table: &[(&str, T)], word: &Word<'_>) -> Option<T> {
    table
        .iter()
        .find(|(name, _)| word.is_ignoring_case(name))
        .map(|(_, role)| *role)
}

fn is_in(names: &[&str], word: &Word<'_>) -> bool {
    names.iter().any(|name| word.is_ignoring_case(name))
}

/// Looks up a keyword of the access control.
pub(crate) fn vacm(word: &Word<'_>) -> Option<Vacm> {
    let keyword = find(&VACM, word)?;
    // snmpd accepts any letter case, but compares this one again exactly. Written
    // differently, it works like `authuser`.
    if keyword == Vacm::AuthGroup && !word.is("authgroup") {
        return Some(Vacm::AuthUser);
    }
    Some(keyword)
}

/// Looks up a keyword of the agent.
pub(crate) fn agent(word: &Word<'_>) -> Option<Role> {
    vacm(word)
        .map(Role::Vacm)
        .or_else(|| find(&JUDGED, word))
        .or_else(|| is_in(IGNORED, word).then_some(Role::Ignored))
}

/// Looks up a keyword of the library.
pub(crate) fn library(word: &Word<'_>) -> Option<LibraryRole> {
    find(&LIBRARY, word)
        .or_else(|| is_in(LIBRARY_IGNORED, word).then_some(LibraryRole::Ignored))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Words;
    use std::collections::BTreeSet;

    fn word(text: &str) -> Word<'_> {
        Words::new(text.as_bytes()).next().unwrap()
    }

    #[test]
    fn names_are_unique_and_in_lower_case() {
        let agent: [&[&str]; 3] = [
            &VACM.map(|(name, _)| name),
            &JUDGED.map(|(name, _)| name),
            IGNORED,
        ];
        let library: [&[&str]; 2] = [&LIBRARY.map(|(name, _)| name), LIBRARY_IGNORED];
        for names in [&agent[..], &library[..]] {
            let names = names.concat();
            let unique: BTreeSet<_> = names.iter().collect();
            assert_eq!(unique.len(), names.len());
            for name in names {
                assert_eq!(name, name.to_ascii_lowercase());
            }
        }
    }

    #[test]
    fn letter_case() {
        assert_eq!(agent(&word("RoCommunity x")), agent(&word("rocommunity x")));
        assert_eq!(agent(&word("sysLocation")), Some(Role::Ignored));
        assert_eq!(agent(&word("authgroup")), Some(Role::Vacm(Vacm::AuthGroup)));
        assert_eq!(agent(&word("AuthGroup")), Some(Role::Vacm(Vacm::AuthUser)));
        assert_eq!(agent(&word("rocommunity7")), None);
        assert_eq!(agent(&word("disableSNMPv1")), None);
        assert_eq!(agent(&word("dontRetainLogs")), Some(Role::Ignored));
        // Only in a part of the source that is never compiled.
        assert_eq!(agent(&word("notificationLogMax")), None);
        assert_eq!(library(&word("disableSNMPv1")), Some(LibraryRole::DisableOld));
        assert_eq!(library(&word("rocommunity")), None);
    }
}
