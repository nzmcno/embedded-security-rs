//! The names of all settings.
//!
//! Names, synonyms and scopes are facts from the manual pages smb.conf(5) of Samba
//! 4.25.0 and 4.10.0, ksmbd.conf(5), and the release notes of both.

use core::cmp::Ordering;

use crate::policy::{Program, Version};
use crate::text::Text;

/// What a setting is about. Synonyms share a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    AdminUsers,
    AllowInsecureWideLinks,
    Available,
    BindInterfacesOnly,
    ClientLanmanAuth,
    ClientMinProtocol,
    ClientNtlmv2Auth,
    ClientPlaintextAuth,
    CreateMask,
    DebugEncryption,
    DirectoryMask,
    DisableNetbios,
    DomainLogons,
    Encrypt,
    EncryptPasswords,
    FollowSymlinks,
    ForceCreateMode,
    ForceDirectoryMode,
    ForceGroup,
    ForceUser,
    GuestAccount,
    GuestOk,
    GuestOnly,
    HostsAllow,
    HostsDeny,
    Interfaces,
    InvalidUsers,
    LanmanAuth,
    LdapSsl,
    MagicScript,
    MapToGuest,
    NtlmAuth,
    NullPasswords,
    PassdbBackend,
    PasswdChatDebug,
    Path,
    Ports,
    Printable,
    Printing,
    RawNtlmv2Auth,
    /// In Samba also for `writable` and its synonyms.
    ReadOnly,
    RestrictAnonymous,
    RootDirectory,
    Security,
    ServerMaxProtocol,
    ServerMinProtocol,
    ServerRole,
    ServerSigning,
    SmbPasswdFile,
    UnixExtensions,
    UnixPasswordSync,
    UsershareAllowGuests,
    UsershareMaxShares,
    UsershareOwnerOnly,
    Valid,
    ValidUsers,
    VfsObjects,
    WideLinks,
    WinsSupport,
    WriteList,
    /// These three in ksmbd only.
    Writable,
    Writeable,
    WriteOk,
    /// Judged line by line.
    Command,
    ConfigBackend,
    ConfigFile,
    Copy,
    Include,
    /// The last one; see [`Key::COUNT`].
    RegistryShares,
}

impl Key {
    pub(crate) const COUNT: usize = Self::RegistryShares as usize + 1;
}

/// Which values a setting takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Flag,
    Octal,
    Number,
    Protocol,
    Signing,
    Encryption,
    Ntlm,
    Guests,
    Anonymous,
    LdapSsl,
    Security,
    Role,
    Backend,
    ConfigBackend,
    Ports,
    /// A list or a name, not checked here.
    Any,
    /// A program that runs with the rights of the connected user.
    Command,
    /// A program that runs as root, or whose rights are not documented.
    RootCommand,
}

impl Form {
    pub(crate) const fn is_command(self) -> bool {
        matches!(self, Self::Command | Self::RootCommand)
    }
}

/// A setting that this crate judges.
#[derive(Debug)]
pub(crate) struct Entry {
    /// In lower case, with single blanks.
    pub(crate) name: &'static str,
    pub(crate) key: Key,
    pub(crate) form: Form,
    /// Only allowed in `[global]`.
    pub(crate) is_global: bool,
    /// `yes` means what `no` means for the key.
    pub(crate) is_inverted: bool,
    /// The first version that has it, if this is known and matters.
    pub(crate) since: Option<Version>,
}

const fn entry(name: &'static str, key: Key, form: Form, is_global: bool) -> Entry {
    Entry {
        name,
        key,
        form,
        is_global,
        is_inverted: false,
        since: None,
    }
}

const fn global(name: &'static str, key: Key, form: Form) -> Entry {
    entry(name, key, form, true)
}

const fn share(name: &'static str, key: Key, form: Form) -> Entry {
    entry(name, key, form, false)
}

/// A program that the server starts as root or with unknown rights.
const fn runs(name: &'static str) -> Entry {
    entry(name, Key::Command, Form::RootCommand, true)
}

/// A program for a share.
const fn runs_for_share(name: &'static str, form: Form) -> Entry {
    entry(name, Key::Command, form, false)
}

impl Entry {
    const fn inverted(mut self) -> Self {
        self.is_inverted = true;
        self
    }

    const fn since(mut self, major: u8, minor: u8, patch: u8) -> Self {
        self.since = Some(Version::new(major, minor, patch));
        self
    }
}

/// Settings of Samba that are judged, sorted by name without blanks.
static SAMBA: &[Entry] = &[
    share("-valid", Key::Valid, Form::Flag),
    runs("abort shutdown script"),
    runs("add group script"),
    runs("add machine script"),
    runs("addport command"),
    runs("addprinter command"),
    runs("add share command"),
    runs("add user script"),
    runs("add user to group script"),
    share("admin users", Key::AdminUsers, Form::Any),
    share("allow hosts", Key::HostsAllow, Form::Any),
    global("allow insecure wide links", Key::AllowInsecureWideLinks, Form::Flag),
    share("available", Key::Available, Form::Flag),
    global("bind interfaces only", Key::BindInterfacesOnly, Form::Flag),
    runs("change share command"),
    runs("check password script"),
    global("client lanman auth", Key::ClientLanmanAuth, Form::Flag),
    global("client min protocol", Key::ClientMinProtocol, Form::Protocol),
    global("client ntlmv2 auth", Key::ClientNtlmv2Auth, Form::Flag),
    global("client plaintext auth", Key::ClientPlaintextAuth, Form::Flag),
    global("config backend", Key::ConfigBackend, Form::ConfigBackend),
    global("config file", Key::ConfigFile, Form::Any),
    share("copy", Key::Copy, Form::Any),
    share("create mask", Key::CreateMask, Form::Octal),
    share("create mode", Key::CreateMask, Form::Octal),
    global("debug encryption", Key::DebugEncryption, Form::Flag),
    runs("delete group script"),
    runs("deleteprinter command"),
    runs("delete share command"),
    runs("delete user from group script"),
    runs("delete user script"),
    share("deny hosts", Key::HostsDeny, Form::Any),
    runs_for_share("dfree command", Form::RootCommand),
    share("directory", Key::Path, Form::Any),
    share("directory mask", Key::DirectoryMask, Form::Octal),
    share("directory mode", Key::DirectoryMask, Form::Octal),
    global("disable netbios", Key::DisableNetbios, Form::Flag),
    global("domain logons", Key::DomainLogons, Form::Flag),
    global("encrypt passwords", Key::EncryptPasswords, Form::Flag),
    runs("enumports command"),
    runs_for_share("exec", Form::Command),
    share("follow symlinks", Key::FollowSymlinks, Form::Flag),
    share("force create mode", Key::ForceCreateMode, Form::Octal),
    share("force directory mode", Key::ForceDirectoryMode, Form::Octal),
    share("force group", Key::ForceGroup, Form::Any),
    share("force user", Key::ForceUser, Form::Any),
    runs("get quota command"),
    share("group", Key::ForceGroup, Form::Any),
    global("guest account", Key::GuestAccount, Form::Any),
    share("guest ok", Key::GuestOk, Form::Flag),
    share("guest only", Key::GuestOnly, Form::Flag),
    share("hosts allow", Key::HostsAllow, Form::Any),
    share("hosts deny", Key::HostsDeny, Form::Any),
    share("include", Key::Include, Form::Any),
    global("interfaces", Key::Interfaces, Form::Any),
    share("invalid users", Key::InvalidUsers, Form::Any),
    global("lanman auth", Key::LanmanAuth, Form::Flag),
    global("ldap ssl", Key::LdapSsl, Form::LdapSsl),
    runs("log nt token command"),
    runs_for_share("lppause command", Form::Command),
    runs_for_share("lpq command", Form::Command),
    runs_for_share("lpresume command", Form::Command),
    runs_for_share("lprm command", Form::Command),
    share("magic script", Key::MagicScript, Form::Any),
    global("map to guest", Key::MapToGuest, Form::Guests),
    global("max protocol", Key::ServerMaxProtocol, Form::Protocol),
    global("message command", Key::Command, Form::Command),
    global("min protocol", Key::ServerMinProtocol, Form::Protocol),
    global("ntlm auth", Key::NtlmAuth, Form::Ntlm),
    global("null passwords", Key::NullPasswords, Form::Flag),
    share("only guest", Key::GuestOnly, Form::Flag),
    runs("panic action"),
    global("passdb backend", Key::PassdbBackend, Form::Backend),
    global("passwd chat debug", Key::PasswdChatDebug, Form::Flag),
    runs("passwd program"),
    share("path", Key::Path, Form::Any),
    runs_for_share("postexec", Form::Command),
    runs_for_share("preexec", Form::Command),
    share("printable", Key::Printable, Form::Flag),
    runs_for_share("print command", Form::Command),
    share("printing", Key::Printing, Form::Any),
    share("print ok", Key::Printable, Form::Flag),
    global("protocol", Key::ServerMaxProtocol, Form::Protocol),
    share("public", Key::GuestOk, Form::Flag),
    runs_for_share("queuepause command", Form::Command),
    runs_for_share("queueresume command", Form::Command),
    global("raw ntlmv2 auth", Key::RawNtlmv2Auth, Form::Flag),
    share("read only", Key::ReadOnly, Form::Flag),
    global("registry shares", Key::RegistryShares, Form::Flag),
    runs("rename user script"),
    global("restrict anonymous", Key::RestrictAnonymous, Form::Anonymous),
    global("root", Key::RootDirectory, Form::Any),
    global("root dir", Key::RootDirectory, Form::Any),
    global("root directory", Key::RootDirectory, Form::Any),
    runs_for_share("root postexec", Form::RootCommand),
    runs_for_share("root preexec", Form::RootCommand),
    global("security", Key::Security, Form::Security),
    global("server max protocol", Key::ServerMaxProtocol, Form::Protocol).since(4, 0, 0),
    global("server min protocol", Key::ServerMinProtocol, Form::Protocol).since(4, 0, 0),
    global("server role", Key::ServerRole, Form::Role).since(4, 0, 0),
    global("server signing", Key::ServerSigning, Form::Signing),
    share("server smb encrypt", Key::Encrypt, Form::Encryption).since(4, 14, 0),
    global("server smb transports", Key::Ports, Form::Ports).since(4, 23, 0),
    runs("set primary group script"),
    runs("set quota command"),
    runs("shutdown script"),
    global("smb1 unix extensions", Key::UnixExtensions, Form::Flag).since(4, 17, 0),
    share("smb encrypt", Key::Encrypt, Form::Encryption),
    global("smb passwd file", Key::SmbPasswdFile, Form::Any),
    global("smb ports", Key::Ports, Form::Ports),
    runs("sync machine password script").since(4, 21, 0),
    global("unix extensions", Key::UnixExtensions, Form::Flag),
    global("unix password sync", Key::UnixPasswordSync, Form::Flag),
    runs("username map script"),
    global("usershare allow guests", Key::UsershareAllowGuests, Form::Flag),
    global("usershare max shares", Key::UsershareMaxShares, Form::Number),
    global("usershare owner only", Key::UsershareOwnerOnly, Form::Flag),
    share("valid users", Key::ValidUsers, Form::Any),
    share("vfs object", Key::VfsObjects, Form::Any),
    share("vfs objects", Key::VfsObjects, Form::Any),
    share("wide links", Key::WideLinks, Form::Flag),
    runs("wins hook"),
    global("wins support", Key::WinsSupport, Form::Flag),
    share("writable", Key::ReadOnly, Form::Flag).inverted(),
    share("writeable", Key::ReadOnly, Form::Flag).inverted(),
    share("write list", Key::WriteList, Form::Any),
    share("write ok", Key::ReadOnly, Form::Flag).inverted(),
];

/// Settings of ksmbd that are judged, sorted by name without blanks.
static KSMBD: &[Entry] = &[
    global("allow insecure wide links", Key::AllowInsecureWideLinks, Form::Flag).since(3, 5, 7),
    global("bind interfaces only", Key::BindInterfacesOnly, Form::Flag),
    share("create mask", Key::CreateMask, Form::Octal),
    share("directory mask", Key::DirectoryMask, Form::Octal),
    // Also missing from 3.4.3 to 3.5.3, when it did nothing.
    share("follow symlinks", Key::FollowSymlinks, Form::Flag),
    share("force create mode", Key::ForceCreateMode, Form::Octal),
    share("force directory mode", Key::ForceDirectoryMode, Form::Octal),
    share("force group", Key::ForceGroup, Form::Any),
    share("force user", Key::ForceUser, Form::Any),
    share("guest account", Key::GuestAccount, Form::Any),
    share("guest ok", Key::GuestOk, Form::Flag),
    global("interfaces", Key::Interfaces, Form::Any),
    share("invalid users", Key::InvalidUsers, Form::Any),
    global("map to guest", Key::MapToGuest, Form::Guests),
    share("path", Key::Path, Form::Any),
    share("read only", Key::ReadOnly, Form::Flag),
    global("restrict anonymous", Key::RestrictAnonymous, Form::Anonymous),
    global("root directory", Key::RootDirectory, Form::Any),
    global("server max protocol", Key::ServerMaxProtocol, Form::Protocol),
    global("server min protocol", Key::ServerMinProtocol, Form::Protocol),
    global("server signing", Key::ServerSigning, Form::Signing),
    // Allowed in shares after 3.5.7; see `reader::status`.
    share("smb3 encryption", Key::Encrypt, Form::Encryption),
    global("tcp port", Key::Ports, Form::Number),
    share("valid users", Key::ValidUsers, Form::Any),
    share("vfs objects", Key::VfsObjects, Form::Any),
    share("writable", Key::Writable, Form::Flag).inverted(),
    share("writeable", Key::Writeable, Form::Flag).inverted(),
    share("write list", Key::WriteList, Form::Any),
    share("write ok", Key::WriteOk, Form::Flag).inverted(),
];

/// Names of ksmbd that are known and not judged, without blanks, sorted.
static KSMBD_OTHER: &[&str] = &[
    "aaplmodel", "browseable", "btrfsquotamap", "comment", "crossmnt", "deadtime",
    "durablehandles", "hidedotfiles", "hideunreadable", "inheritowner", "ipctimeout",
    "kerberoskeytabfile", "kerberosservicename", "kerberossupport", "maxactivesessions",
    "maxconnections", "maxipconnections", "maxopenfiles", "maxsessionsperconnection",
    "netbiosname", "oplocks", "readlist", "servermultichannelsupport", "serverrequestworkqueue",
    "serverstring", "smb2leases", "smb2maxcredits", "smb2maxread", "smb2maxtrans", "smb2maxwrite",
    "smbdmaxiosize", "storedosattributes", "timemachine", "vetofiles", "workgroup",
];

/// Names that Samba no longer has, without blanks, sorted, with the release that
/// removed them.
static SAMBA_REMOVED: &[(&str, Version)] = &[
    ("aclcompatibility", Version::new(4, 0, 0)),
    ("announceas", Version::new(4, 0, 0)),
    ("announceversion", Version::new(4, 0, 0)),
    ("authmethods", Version::new(4, 8, 0)),
    ("cldapport", Version::new(4, 22, 0)),
    ("clientusespnegoprincipal", Version::new(4, 21, 0)),
    ("displaycharset", Version::new(4, 0, 0)),
    ("getwdcache", Version::new(4, 25, 0)),
    ("ldapsslads", Version::new(4, 13, 0)),
    ("mapuntrustedtodomain", Version::new(4, 8, 0)),
    ("onlyuser", Version::new(4, 5, 0)),
    ("oplockcontentionlimit", Version::new(4, 8, 0)),
    ("paranoidserversecurity", Version::new(4, 0, 0)),
    ("passwordlevel", Version::new(4, 1, 0)),
    ("printeradmin", Version::new(4, 0, 0)),
    ("profileacls", Version::new(4, 8, 0)),
    ("rndccommand", Version::new(4, 12, 0)),
    ("sendspnegoprincipal", Version::new(4, 0, 0)),
    ("setdirectory", Version::new(4, 1, 0)),
    ("sharemodes", Version::new(4, 0, 0)),
    ("timeoffset", Version::new(4, 0, 0)),
    ("user", Version::new(4, 5, 0)),
    ("username", Version::new(4, 5, 0)),
    ("usespnego", Version::new(4, 8, 0)),
    ("winbindtrusteddomainsonly", Version::new(4, 8, 0)),
    ("writecachesize", Version::new(4, 12, 0)),
];

/// Names of Samba that are known and not judged, without blanks, sorted. Names
/// with a colon are not listed.
static SAMBA_OTHER: &[&str] = &[
    "accessbasedshareenum", "aclallowexecutealways", "aclcheckpermissions", "aclclaimsevaluation",
    "aclflaginheritedcanonicalization", "aclgroupcontrol", "aclmapfullcontrol",
    "addcfunctionallevel", "additionaldnshostnames", "administrativeshare", "afsshare",
    "afstokenlifetime", "afsusernamemap", "aiomaxthreads", "aioreadsize", "aiowritebehind",
    "aiowritesize", "algorithmicridbase", "allocationroundupsize", "allowdcerpcauthlevelconnect",
    "allowdnsupdates", "allownt4crypto", "allowtrusteddomains", "allowunsafeclusterupgrade",
    "applygrouppolicies", "asyncdnstimeout", "asyncsmbechohandler", "autheventnotification",
    "automountfstypes", "autoservices", "binddnsdir", "binddnsdirectory", "blockinglocks",
    "blocksize", "browsable", "browseable", "browselist", "cachedirectory", "casesensitive",
    "casesignames", "certificatebackdatingcompensation", "changenotify",
    "checkparentdirectorydeleteonclose", "clientipcmaxprotocol", "clientipcminprotocol",
    "clientipcsigning", "clientldapsaslwrapping", "clientmaxprotocol",
    "clientnetlogonpingprotocol", "clientprotection", "clientschannel", "clientsigning",
    "clientsmb3encryptionalgorithms", "clientsmb3signingalgorithms", "clientsmbencrypt",
    "clientsmbencryptionoverquic", "clientsmbtransports", "clientusekerberos",
    "clientusekrb5netlogon", "clientusespnego", "clusteraddresses", "clustering", "comment",
    "continuousavailability", "createkrb5conf", "cscpolicy", "ctdbdsocket",
    "ctdblocktimewarnthreshold", "ctdbtimeout", "cupsconnectiontimeout", "cupsencrypt",
    "cupsoptions", "cupsserver", "dcerpcendpointservers", "deadtime", "debugclass",
    "debughirestimestamp", "debuglevel", "debugpid", "debugprefixtimestamp", "debugsyslogformat",
    "debugtimestamp", "debuguid", "dedicatedkeytabfile", "default", "defaultcase",
    "defaultdevmode", "defaultservice", "defersharingviolations", "deletereadonly",
    "deletevetofiles", "dfreecachetime", "dgramport", "directorynamecachesize",
    "directorysecuritymask", "disablespoolss", "dmapisupport", "dnsforwarder", "dnshostname",
    "dnsport", "dnsproxy", "dnsupdatecommand", "dnszonescavenging", "dnszonetransferclientsallow",
    "dnszonetransferclientsdeny", "domainmaster", "dontdescend", "doscharset", "dosfilemode",
    "dosfiletimeresolution", "dosfiletimes", "dsdbeventnotification",
    "dsdbgroupchangenotification", "dsdbpasswordeventnotification", "durablehandles", "easupport",
    "enableasusupport", "enablecorefiles", "enableprivileges", "enablespoolss", "enhancedbrowsing",
    "eventloglist", "fakedirectorycreatetimes", "fakeoplocks", "forcedirectorysecuritymode",
    "forceprintername", "forcesecuritymode", "forceunknownacluser", "fstype", "gpoupdatecommand",
    "hidedotfiles", "hidefiles", "hidenewfilestimeout", "hidespecialfiles", "hideunreadable",
    "hideunwriteablefiles", "homedirmap", "honorchangenotifyprivilege", "hostmsdfs",
    "hostnamelookups", "idmapbackend", "idmapcachetime", "idmapgid", "idmapnegativecachetime",
    "idmapuid", "includesystemkrb5conf", "inheritacls", "inheritowner", "inheritpermissions",
    "initlogondelay", "initlogondelayedhosts", "iprintserver", "kdcalwaysincludepac",
    "kdcdefaultdomainsupportedenctypes", "kdcenablefast", "kdcforceenablerc4weaksessionkeys",
    "kdcnamematchimplicitdollarwithoutcanonicalization", "kdcrequirecanonicalization",
    "kdcsupportedenctypes", "keepalive", "kerberosencryptiontypes", "kerberosmethod",
    "kernelchangenotify", "kerneloplocks", "kernelsharemodes", "kpasswdport",
    "krb5acceptorreportcanonicalclientname", "krb5port", "largereadwrite", "ldapadmindn",
    "ldapconnectiontimeout", "ldapdebuglevel", "ldapdebugthreshold", "ldapdeletedn", "ldapderef",
    "ldapfollowreferral", "ldapgroupsuffix", "ldapidmapsuffix", "ldapmachinesuffix",
    "ldapmaxanonymousrequestsize", "ldapmaxauthenticatedrequestsize", "ldapmaxsearchrequestsize",
    "ldappagesize", "ldappasswdsync", "ldappasswordsync", "ldapreplicationsleep",
    "ldapserverrequirestrongauth", "ldapsuffix", "ldaptimeout", "ldapusersuffix", "level2oplocks",
    "lmannounce", "lminterval", "loadprinters", "localmaster", "lockdir", "lockdirectory",
    "locking", "lockspintime", "logfile", "logging", "loglevel", "logondrive", "logonhome",
    "logonpath", "logonscript", "logwriteablefilesonexit", "lpqcachetime", "lsaovernetlogon",
    "machinepasswordtimeout", "magicoutput", "manglednames", "mangleprefix", "manglingchar",
    "manglingmethod", "mapaclinherit", "maparchive", "maphidden", "mapreadonly", "mapsystem",
    "maxconnections", "maxdisksize", "maxlogsize", "maxmux", "maxopenfiles", "maxprintjobs",
    "maxreportedprintjobs", "maxsmbdprocesses", "maxstatcachesize", "maxttl", "maxwinsttl",
    "maxxmit", "mdnsname", "mindomainuid", "minprintspace", "minreceivefilesize", "minwinsttl",
    "mitkdccommand", "msdfsproxy", "msdfsroot", "msdfsshufflereferrals", "multicastdnsregister",
    "namecachetimeout", "nameresolveorder", "nbtclientsocketaddress", "nbtport", "ncalrpcdir",
    "netbiosaliases", "netbiosname", "netbiosscope", "neutralizent4emulation", "nishomedir",
    "nmbdbindexplicitbroadcast", "nsupdatecommand", "ntaclsupport", "nthashstore", "ntpipesupport",
    "ntpsigndsocketdirectory", "ntstatussupport", "ntvfshandler", "obeypamrestrictions",
    "oldpasswordallowedperiod", "oplockbreakwaittime", "oplocks", "os2drivermap", "oslevel",
    "pampasswordchange", "passdbexpandexplicit", "passwdchat", "passwdchattimeout",
    "passwordhashgpgkeyids", "passwordhashuserpasswordschemes", "passwordserver",
    "perfcountmodule", "persistenthandles", "persistenthandlesdurability", "piddirectory",
    "posixlocking", "preexecclose", "preferedmaster", "preferredmaster", "preforkbackoffincrement",
    "preforkchildren", "preforkmaximumbackoff", "preload", "preloadmodules", "preservecase",
    "printcap", "printcapcachetime", "printcapname", "printer", "printername", "printjobusername",
    "printnotifybackchannel", "privatedir", "privatedirectory", "readlist", "readraw", "realm",
    "rejectaesnetlogonservers", "rejectmd5clients", "rejectmd5servers", "remoteannounce",
    "remotebrowsesync", "requirestrongkey", "resetonzerovc", "rootpreexecclose", "rpcbigendian",
    "rpcserverdynamicportrange", "rpcserverport", "rpcstartondemandhelpers", "sambakcccommand",
    "securitymask", "serveraddresses", "servermultichannelsupport", "serverrejectaesschannel",
    "serverschannel", "serverschannelrequireseal", "serverservices",
    "serversmb3encryptionalgorithms", "serversmb3signingalgorithms", "serversmbencryptionoverquic",
    "serverstring", "serversupportkrb5netlogon", "sharebackend", "shortpreservecase",
    "showaddprinterwizard", "smb2disablelocksequencechecking", "smb2disableoplockbreakretry",
    "smb2leases", "smb2maxcredits", "smb2maxread", "smb2maxtrans", "smb2maxwrite",
    "smb3directoryleases", "smb3unixextensions", "smbdasyncdosmode", "smbdforceprocesslocks",
    "smbdgetinfoasksharemode", "smbdmaxasyncdosmode", "smbdmaxxattrsize", "smbdprofilinglevel",
    "smbdprofilingshare", "smbdsearchasksharemode", "socketaddress", "socketoptions",
    "spnupdatecommand", "spotlight", "spotlightbackend", "statcache", "statedirectory",
    "storedosattributes", "strictallocate", "strictlocking", "strictrename", "strictsync",
    "strongcertificatebindingenforcement", "svcctllist", "syncalways",
    "syncmachinepasswordtokeytab", "syslog", "syslogonly", "templatehomedir", "templateshell",
    "timeserver", "timestamplogs", "tlscadirectories", "tlscafile", "tlscertfile", "tlscrlfile",
    "tlsdhparamsfile", "tlsenabled", "tlskeyfile", "tlspriority", "tlstrustsystemcas",
    "tlsverifypeer", "unicode", "unixcharset", "useclientdriver", "usemmap", "usernamelevel",
    "usernamemap", "usernamemapcachetime", "usersharepath", "usershareprefixallowlist",
    "usershareprefixdenylist", "usersharetemplateshare", "usesendfile", "utmp", "utmpdirectory",
    "vetofiles", "vetooplockfiles", "vfsmkdirusetmpname", "volume", "volumeserialnumber",
    "webport", "winbindcachetime", "winbinddebugtraceid", "winbinddsocketdirectory",
    "winbindenumgroups", "winbindenumusers", "winbindexpandgroups", "winbindgid",
    "winbindmaxclients", "winbindmaxdomainconnections", "winbindnestedgroups",
    "winbindnormalizenames", "winbindnssinfo", "winbindofflinelogon", "winbindreconnectdelay",
    "winbindrefreshtickets", "winbindrequesttimeout", "winbindrpconly",
    "winbindscantrusteddomains", "winbindsealedpipes", "winbindseparator", "winbinduid",
    "winbindusedefaultdomain", "winbindusekrb5enterpriseprincipals", "winbindvarlinkservice",
    "winsproxy", "winsserver", "workgroup", "writeraw", "wsppropertyfile", "wtmpdirectory",
];

/// What is known about a name.
#[derive(Clone, Copy)]
pub(crate) enum Found {
    Judged(&'static Entry),
    /// Exists, and this crate does not judge it.
    Known,
    /// Samba had it before this version.
    Removed(Version),
    /// ksmbd does not have it, Samba does. With the name if this crate judges it in
    /// Samba.
    SambaOnly(Option<&'static str>),
    /// Has a colon: an option of a module.
    Module,
    Unknown,
}

pub(crate) fn find(name: Text<'_>, program: Program) -> Found {
    if name.contains(b':') {
        return Found::Module;
    }
    match program {
        Program::Samba(_) => find_samba(name),
        Program::Ksmbd(_) => match judged(KSMBD, name) {
            Some(entry) => Found::Judged(entry),
            None if is_listed(KSMBD_OTHER, name) => Found::Known,
            None => match find_samba(name) {
                Found::Judged(entry) => Found::SambaOnly(Some(entry.name)),
                Found::Known | Found::Removed(_) => Found::SambaOnly(None),
                other => other,
            },
        },
    }
}

fn find_samba(name: Text<'_>) -> Found {
    if let Some(entry) = judged(SAMBA, name) {
        return Found::Judged(entry);
    }
    if is_listed(SAMBA_OTHER, name) {
        return Found::Known;
    }
    let removed = SAMBA_REMOVED.binary_search_by(|(known, _)| compare(known, name));
    match removed.ok().and_then(|at| SAMBA_REMOVED.get(at)) {
        Some((_, version)) => Found::Removed(*version),
        None => Found::Unknown,
    }
}

fn judged(table: &'static [Entry], name: Text<'_>) -> Option<&'static Entry> {
    let at = table.binary_search_by(|entry| compare(entry.name, name)).ok()?;
    table.get(at)
}

fn is_listed(table: &[&str], name: Text<'_>) -> bool {
    table.binary_search_by(|known| compare(known, name)).is_ok()
}

/// Compares a name of a table with one from the input, both without blanks.
fn compare(known: &str, name: Text<'_>) -> Ordering {
    known.bytes().filter(|byte| *byte != b' ').cmp(name.compact())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn lookup(name: &str, program: Program) -> Found {
        find(Text::new(name.as_bytes()), program)
    }

    #[test]
    fn tables_are_sorted_and_disjoint() {
        let compact = |name: &str| name.replace(' ', "");
        let samba: Vec<String> = SAMBA.iter().map(|entry| compact(entry.name)).collect();
        let ksmbd: Vec<String> = KSMBD.iter().map(|entry| compact(entry.name)).collect();
        let others = |table: &[&str]| -> Vec<String> {
            table.iter().map(|name| String::from(*name)).collect()
        };
        let removed: Vec<String> = SAMBA_REMOVED
            .iter()
            .map(|(name, _)| String::from(*name))
            .collect();
        let samba_other = others(SAMBA_OTHER);
        let ksmbd_other = others(KSMBD_OTHER);
        for table in [&samba, &ksmbd, &removed, &samba_other, &ksmbd_other] {
            for pair in table.windows(2) {
                assert!(pair[0] < pair[1], "{pair:?}");
            }
            for name in table {
                assert!(!name.contains(' ') && *name == name.to_lowercase(), "{name}");
            }
        }
        for name in &samba {
            assert!(!samba_other.contains(name) && !removed.contains(name), "{name}");
        }
        for name in &removed {
            assert!(!samba_other.contains(name), "{name}");
        }
        for name in &ksmbd {
            assert!(!ksmbd_other.contains(name), "{name}");
        }
    }

    #[test]
    fn every_name_is_found() {
        for entry in SAMBA {
            let found = lookup(entry.name, Program::Samba(None));
            assert!(matches!(found, Found::Judged(same) if same.name == entry.name));
        }
        for entry in KSMBD {
            let found = lookup(entry.name, Program::Ksmbd(None));
            assert!(matches!(found, Found::Judged(same) if same.name == entry.name));
        }
    }

    #[test]
    fn spellings() {
        let samba = Program::Samba(None);
        let key = |name: &str| match lookup(name, samba) {
            Found::Judged(entry) => Some((entry.key, entry.is_inverted)),
            _ => None,
        };
        assert_eq!(key("READ  Only"), Some((Key::ReadOnly, false)));
        assert_eq!(key("writeOK"), Some((Key::ReadOnly, true)));
        assert_eq!(key("public"), Some((Key::GuestOk, false)));
        assert_eq!(key("raw NTLMv2 auth"), Some((Key::RawNtlmv2Auth, false)));
        assert_eq!(key("raed only"), None);
        assert!(matches!(lookup("log level", samba), Found::Known));
        assert!(matches!(lookup("only user", samba), Found::Removed(_)));
        assert!(matches!(lookup("fruit:metadata", samba), Found::Module));
        assert!(matches!(lookup("raed only", samba), Found::Unknown));
    }

    #[test]
    fn ksmbd_has_fewer_names() {
        let ksmbd = Program::Ksmbd(None);
        assert!(matches!(lookup("hosts allow", ksmbd), Found::SambaOnly(Some(_))));
        assert!(matches!(lookup("public", ksmbd), Found::SambaOnly(Some(_))));
        assert!(matches!(lookup("log level", ksmbd), Found::SambaOnly(None)));
        assert!(matches!(lookup("deadtime", ksmbd), Found::Known));
        assert!(matches!(lookup("nothing", ksmbd), Found::Unknown));
    }
}
