//! Names of modules and options, from lighttpd 1.4.85.

/// Where an option has an effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Outside all conditions only.
    Server,
    /// Outside all conditions, or in `$SERVER["socket"] == "…"`.
    Socket,
    /// In every condition.
    Request,
}

/// Form of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Flag,
    Number,
    Text,
    /// Path of a file or directory on the device.
    Path,
    List,
}

macro_rules! modules {
    ($($name:ident $text:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Module {
            $($name,)*
        }

        impl Module {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$name,)*];

            pub(crate) const fn name(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }
        }
    };
}

modules! {
    // The server itself.
    Core "";
    // Stands for all TLS modules.
    Tls "mod_openssl";
    Access "mod_access";
    Accesslog "mod_accesslog";
    Ajp13 "mod_ajp13";
    Alias "mod_alias";
    Auth "mod_auth";
    AuthnDbi "mod_authn_dbi";
    AuthnFile "mod_authn_file";
    AuthnGssapi "mod_authn_gssapi";
    AuthnLdap "mod_authn_ldap";
    AuthnPam "mod_authn_pam";
    AuthnSasl "mod_authn_sasl";
    Cgi "mod_cgi";
    Deflate "mod_deflate";
    Dirlisting "mod_dirlisting";
    Evhost "mod_evhost";
    Expire "mod_expire";
    Extforward "mod_extforward";
    Fastcgi "mod_fastcgi";
    Indexfile "mod_indexfile";
    Magnet "mod_magnet";
    Maxminddb "mod_maxminddb";
    Proxy "mod_proxy";
    Redirect "mod_redirect";
    Rewrite "mod_rewrite";
    Rrdtool "mod_rrdtool";
    Scgi "mod_scgi";
    Setenv "mod_setenv";
    SimpleVhost "mod_simple_vhost";
    Sockproxy "mod_sockproxy";
    Ssi "mod_ssi";
    Staticfile "mod_staticfile";
    Status "mod_status";
    Userdir "mod_userdir";
    Vhostdb "mod_vhostdb";
    VhostdbDbi "mod_vhostdb_dbi";
    VhostdbLdap "mod_vhostdb_ldap";
    VhostdbMysql "mod_vhostdb_mysql";
    VhostdbPgsql "mod_vhostdb_pgsql";
    Webdav "mod_webdav";
    Wstunnel "mod_wstunnel";
    // Loads by itself, no options of its own.
    H2 "mod_h2";
}

impl Module {
    pub(crate) const COUNT: usize = Self::ALL.len();

    /// Position in [`ALL`](Self::ALL).
    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    /// Loaded without being named.
    pub(crate) const fn is_default(self) -> bool {
        matches!(
            self,
            Self::Core | Self::Indexfile | Self::Dirlisting | Self::Staticfile | Self::H2
        )
    }

    /// Answers by URL, in the order of the list of modules, so that `mod_auth` and
    /// `mod_access` protect it only if they come before it.
    pub(crate) const fn answers_by_url(self) -> bool {
        matches!(
            self,
            Self::Ajp13
                | Self::Fastcgi
                | Self::Magnet
                | Self::Proxy
                | Self::Scgi
                | Self::Status
                | Self::Wstunnel
        )
    }
}

/// What the name of a module means.
pub(crate) enum NamedModule {
    Known(Module),
    /// Gone since this release of 1.4.
    Removed(u8),
    Unknown,
}

pub(crate) fn module(name: &[u8]) -> NamedModule {
    const TLS: [&[u8]; 5] = [
        b"mod_boringssl",
        b"mod_gnutls",
        b"mod_mbedtls",
        b"mod_nss",
        b"mod_wolfssl",
    ];
    if name == b"mod_compress" {
        return NamedModule::Known(Module::Deflate);
    }
    if TLS.contains(&name) {
        return NamedModule::Known(Module::Tls);
    }
    if let Some(module) = Module::ALL
        .iter()
        .find(|module| **module != Module::Core && module.name().as_bytes() == name)
    {
        return NamedModule::Known(*module);
    }
    REMOVED_MODULES
        .iter()
        .find(|(_, module)| module.as_bytes() == name)
        .map_or(NamedModule::Unknown, |(patch, _)| {
            NamedModule::Removed(*patch)
        })
}

const REMOVED_MODULES: [(u8, &str); 10] = [
    (64, "mod_authn_mysql"),
    (64, "mod_cml"),
    (64, "mod_flv_streaming"),
    (64, "mod_geoip"),
    (64, "mod_mysql_vhost"),
    (64, "mod_trigger_b4_dl"),
    (68, "mod_evasive"),
    (68, "mod_secdownload"),
    (68, "mod_uploadprogress"),
    (68, "mod_usertrack"),
];

macro_rules! judged {
    ($($name:ident $text:literal $module:ident $scope:ident $form:ident;)*) => {
        /// The options that this crate judges.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Opt {
            $($name,)*
        }

        impl Opt {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$name,)*];

            pub(crate) const fn name(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }

            pub(crate) const fn module(self) -> Module {
                match self {
                    $(Self::$name => Module::$module,)*
                }
            }

            pub(crate) const fn scope(self) -> Scope {
                match self {
                    $(Self::$name => Scope::$scope,)*
                }
            }

            pub(crate) const fn form(self) -> Form {
                match self {
                    $(Self::$name => Form::$form,)*
                }
            }
        }
    };
}

judged! {
    Modules "server.modules" Core Server List;
    Port "server.port" Core Server Number;
    Bind "server.bind" Core Server Text;
    UseIpv6 "server.use-ipv6" Core Socket Flag;
    CompatLoad "server.compat-module-load" Core Server Flag;
    SocketActivation "server.systemd-socket-activation" Core Server Flag;
    Username "server.username" Core Server Text;
    Parseopts "server.http-parseopts" Core Server List;
    HeaderStrict "server.http-parseopt-header-strict" Core Server Flag;
    HostStrict "server.http-parseopt-host-strict" Core Server Flag;
    MaxRequestSize "server.max-request-size" Core Request Number;
    CoreFilesOn "server.core-files" Core Server Flag;
    Tag "server.tag" Core Request Text;
    DocumentRoot "server.document-root" Core Request Path;
    Symlinks "server.follow-symlink" Core Request Flag;
    Errorlog "server.errorlog" Core Request Path;
    DebugRequest "debug.log-request-header" Core Request Flag;
    DebugRequestOnError "debug.log-request-header-on-error" Core Server Flag;
    DebugResponse "debug.log-response-header" Core Request Flag;
    DebugHandling "debug.log-request-handling" Core Request Flag;

    SslEngine "ssl.engine" Tls Socket Flag;
    SslPemfile "ssl.pemfile" Tls Request Path;
    SslPrivkey "ssl.privkey" Tls Request Path;
    SslConfCmd "ssl.openssl.ssl-conf-cmd" Tls Socket List;
    SslCipherList "ssl.cipher-list" Tls Socket Text;
    SslV2 "ssl.use-sslv2" Tls Request Flag;
    SslV3 "ssl.use-sslv3" Tls Request Flag;
    SslVerify "ssl.verifyclient.activate" Tls Request Flag;
    SslEnforce "ssl.verifyclient.enforce" Tls Request Flag;
    SslAcme "ssl.acme-tls-1" Tls Request Path;

    AccessAllow "url.access-allow" Access Request List;
    AccessDeny "url.access-deny" Access Request List;
    AuthRequire "auth.require" Auth Request List;
    AuthBackend "auth.backend" Auth Request Text;
    PlainUsers "auth.backend.plain.userfile" AuthnFile Request Path;
    HtdigestUsers "auth.backend.htdigest.userfile" AuthnFile Request Path;
    HtpasswdUsers "auth.backend.htpasswd.userfile" AuthnFile Request Path;
    LdapHost "auth.backend.ldap.hostname" AuthnLdap Request Text;
    LdapStarttls "auth.backend.ldap.starttls" AuthnLdap Request Flag;
    LdapEmptyPassword "auth.backend.ldap.allow-empty-pw" AuthnLdap Request Flag;
    LdapPassword "auth.backend.ldap.bind-pw" AuthnLdap Request Text;
    Forwarder "extforward.forwarder" Extforward Request List;

    AccesslogFile "accesslog.filename" Accesslog Request Path;
    AliasUrl "alias.url" Alias Request List;
    CgiAssign "cgi.assign" Cgi Request List;
    CgiSendfile "cgi.x-sendfile" Cgi Request Flag;
    CgiSendfileRoots "cgi.x-sendfile-docroot" Cgi Request List;
    DirListing "dir-listing.activate" Dirlisting Request Flag;
    DirListingOld "server.dir-listing" Dirlisting Request Flag;
    FastcgiServer "fastcgi.server" Fastcgi Request List;
    ProxyServer "proxy.server" Proxy Request List;
    RedirectUrl "url.redirect" Redirect Request List;
    ScgiServer "scgi.server" Scgi Request List;
    HeaderAdd "setenv.add-response-header" Setenv Request List;
    HeaderSet "setenv.set-response-header" Setenv Request List;
    SsiExtension "ssi.extension" Ssi Request List;
    SsiExec "ssi.exec" Ssi Request Flag;
    StatusUrl "status.status-url" Status Request Text;
    StatusConfigUrl "status.config-url" Status Request Text;
    StatusStatisticsUrl "status.statistics-url" Status Request Text;
    UserdirPath "userdir.path" Userdir Request Text;
    UserdirActive "userdir.active" Userdir Request Flag;
    WebdavActivate "webdav.activate" Webdav Request Flag;
    WebdavReadonly "webdav.is-readonly" Webdav Request Flag;
    WebdavDatabase "webdav.sqlite-db-name" Webdav Request Path;
}

/// What the name of an option means.
pub(crate) enum Named {
    Judged(Opt),
    /// Known, but its value is not judged.
    Known(Module, Scope, &'static str),
    /// Gone since this release of 1.4. `true` if it was a protection.
    Removed(u8, bool),
    Unknown,
}

/// Looks an option up. lighttpd compares names without regard to letter case.
pub(crate) fn option(name: &[u8]) -> Named {
    if let Some(option) = Opt::ALL
        .iter()
        .find(|option| name.eq_ignore_ascii_case(option.name().as_bytes()))
    {
        return Named::Judged(*option);
    }
    for (module, scope, names) in KNOWN {
        if let Some(known) = names
            .iter()
            .find(|known| name.eq_ignore_ascii_case(known.as_bytes()))
        {
            return Named::Known(*module, *scope, known);
        }
    }
    let starts_with = |prefix: &str| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
    };
    REMOVED_OPTIONS
        .iter()
        .find(|(_, prefix, _)| starts_with(prefix))
        .map_or(Named::Unknown, |(patch, _, is_protection)| {
            Named::Removed(*patch, *is_protection)
        })
}

/// Starts of names that are gone, with the release.
const REMOVED_OPTIONS: [(u8, &str, bool); 13] = [
    (64, "cml.", false),
    (64, "flv-streaming.", false),
    (64, "geoip.", false),
    (64, "mysql-vhost.", false),
    (64, "trigger-before-download.", true),
    (68, "evasive.", true),
    (68, "secdownload.", true),
    (68, "upload-progress.", false),
    (68, "usertrack.", false),
    (68, "ssl.dh-file", false),
    (68, "ssl.ec-curve", false),
    (68, "ssl.empty-fragments", false),
    (68, "ssl.honor-cipher-order", false),
];

/// First release of 1.4 that knows an option. Older ones ignore it.
pub(crate) const NEW: [(&str, u8); 10] = [
    ("auth.extern-authn", 46),
    ("server.compat-module-load", 52),
    ("server.http-parseopts", 50),
    ("setenv.set-response-header", 46),
    ("ssl.acme-tls-1", 53),
    ("ssl.openssl.ssl-conf-cmd", 48),
    ("ssl.privkey", 53),
    ("ssl.verifyclient.ca-crl-file", 60),
    ("ssl.verifyclient.ca-dn-file", 60),
    ("ssl.verifyclient.ca-file", 60),
];

type Group = (Module, Scope, &'static [&'static str]);

/// Options that are known but not judged.
const KNOWN: &[Group] = &[
    (
        Module::Core,
        Scope::Server,
        &[
            "mimetype.xattr-name",
            "server.breakagelog-placeholder-moved-to-config-insert",
            "server.chroot",
            "server.chunkqueue-chunk-sz",
            "server.errorlog-placeholder-moved-to-config-insert",
            "server.errorlog-use-syslog",
            "server.event-handler",
            "server.feature-flags",
            "server.groupname",
            "server.http-parseopt-host-normalize",
            "server.max-connections",
            "server.max-fds",
            "server.max-request-field-size",
            "server.max-worker",
            "server.network-backend",
            "server.pid-file",
            "server.reject-expect-100-with-417",
            "server.stat-cache-engine",
            "server.syslog-facility",
            "server.upload-dirs",
            "server.upload-temp-file-size",
        ],
    ),
    (
        Module::Core,
        Scope::Socket,
        &[
            "server.bsd-accept-filter",
            "server.defer-accept",
            "server.ip-transparent",
            "server.listen-backlog",
            "server.set-v6only",
            "server.socket-perms",
            "server.v4mapped",
        ],
    ),
    (
        Module::Core,
        Scope::Request,
        &[
            "connection.kbytes-per-second",
            "debug.log-condition-handling",
            "debug.log-file-not-found",
            "debug.log-state-handling",
            "debug.log-timeouts",
            "etag.use-inode",
            "etag.use-mtime",
            "etag.use-size",
            "mimetype.assign",
            "mimetype.use-xattr",
            "server.breakagelog",
            "server.error-handler",
            "server.error-handler-404",
            "server.error-intercept",
            "server.errorfile-prefix",
            "server.force-lowercase-filenames",
            "server.kbytes-per-second",
            "server.max-keep-alive-idle",
            "server.max-keep-alive-requests",
            "server.max-read-idle",
            "server.max-write-idle",
            "server.name",
            "server.protocol-http11",
            "server.range-requests",
            "server.stream-request-body",
            "server.stream-response-body",
        ],
    ),
    (
        Module::Tls,
        Scope::Request,
        &[
            "debug.log-ssl-noise",
            "ssl.ca-crl-file",
            "ssl.ca-dn-file",
            "ssl.ca-file",
            "ssl.disable-client-renegotiation",
            "ssl.ech-public-name",
            "ssl.read-ahead",
            "ssl.stapling-file",
            "ssl.verifyclient.ca-crl-file",
            "ssl.verifyclient.ca-dn-file",
            "ssl.verifyclient.ca-file",
            "ssl.verifyclient.depth",
            "ssl.verifyclient.exportcert",
            "ssl.verifyclient.username",
        ],
    ),
    (Module::Tls, Scope::Socket, &["ssl.ech-opts"]),
    (Module::Tls, Scope::Server, &["ssl.stek-file"]),
    (
        Module::Accesslog,
        Scope::Request,
        &[
            "accesslog.escaping",
            "accesslog.format",
            "accesslog.syslog-level",
            "accesslog.use-syslog",
        ],
    ),
    (
        Module::Ajp13,
        Scope::Request,
        &[
            "ajp13.balance",
            "ajp13.debug",
            "ajp13.map-extensions",
            "ajp13.server",
        ],
    ),
    (
        Module::Auth,
        Scope::Request,
        &["auth.cache", "auth.extern-authn"],
    ),
    (Module::AuthnDbi, Scope::Request, &["auth.backend.dbi"]),
    (
        Module::AuthnFile,
        Scope::Request,
        &["auth.backend.plain.groupfile"],
    ),
    (
        Module::AuthnGssapi,
        Scope::Request,
        &[
            "auth.backend.gssapi.keytab",
            "auth.backend.gssapi.principal",
            "auth.backend.gssapi.store-creds",
        ],
    ),
    (
        Module::AuthnLdap,
        Scope::Request,
        &[
            "auth.backend.ldap.base-dn",
            "auth.backend.ldap.bind-dn",
            "auth.backend.ldap.ca-file",
            "auth.backend.ldap.filter",
            "auth.backend.ldap.groupmember",
            "auth.backend.ldap.timeout",
        ],
    ),
    (Module::AuthnPam, Scope::Request, &["auth.backend.pam.opts"]),
    (
        Module::AuthnSasl,
        Scope::Request,
        &["auth.backend.sasl.opts"],
    ),
    (
        Module::Cgi,
        Scope::Request,
        &[
            "cgi.execute-x-only",
            "cgi.limits",
            "cgi.local-redir",
            "cgi.upgrade",
        ],
    ),
    (
        Module::Deflate,
        Scope::Request,
        &[
            "compress.allowed-encodings",
            "compress.cache-dir",
            "compress.filetype",
            "compress.max-filesize",
            "compress.max-loadavg",
            "deflate.allowed-encodings",
            "deflate.cache-dir",
            "deflate.compression-level",
            "deflate.max-compress-size",
            "deflate.max-loadavg",
            "deflate.mimetypes",
            "deflate.min-compress-size",
            "deflate.output-buffer-size",
            "deflate.params",
            "deflate.work-block-size",
        ],
    ),
    (
        Module::Dirlisting,
        Scope::Request,
        &[
            "dir-listing.auto-layout",
            "dir-listing.cache",
            "dir-listing.encode-header",
            "dir-listing.encode-readme",
            "dir-listing.encoding",
            "dir-listing.exclude",
            "dir-listing.external-css",
            "dir-listing.external-js",
            "dir-listing.hide-dotfiles",
            "dir-listing.hide-header-file",
            "dir-listing.hide-readme-file",
            "dir-listing.set-footer",
            "dir-listing.show-header",
            "dir-listing.show-readme",
            "dir-listing.sort",
        ],
    ),
    (Module::Evhost, Scope::Request, &["evhost.path-pattern"]),
    (
        Module::Expire,
        Scope::Request,
        &["expire.mimetypes", "expire.url"],
    ),
    (
        Module::Extforward,
        Scope::Request,
        &[
            "extforward.hap-PROXY",
            "extforward.hap-PROXY-ssl-client-verify",
            "extforward.headers",
            "extforward.params",
        ],
    ),
    (
        Module::Fastcgi,
        Scope::Request,
        &["fastcgi.balance", "fastcgi.debug", "fastcgi.map-extensions"],
    ),
    (
        Module::Indexfile,
        Scope::Request,
        &["index-file.names", "server.indexfiles"],
    ),
    (
        Module::Magnet,
        Scope::Request,
        &[
            "magnet.attract-physical-path-to",
            "magnet.attract-raw-url-to",
            "magnet.attract-response-start-to",
        ],
    ),
    (
        Module::Maxminddb,
        Scope::Request,
        &["maxminddb.activate", "maxminddb.db", "maxminddb.env"],
    ),
    (
        Module::Proxy,
        Scope::Request,
        &[
            "proxy.balance",
            "proxy.debug",
            "proxy.forwarded",
            "proxy.header",
            "proxy.map-extensions",
            "proxy.replace-http-host",
        ],
    ),
    (Module::Redirect, Scope::Request, &["url.redirect-code"]),
    (
        Module::Rewrite,
        Scope::Request,
        &[
            "url.rewrite",
            "url.rewrite-final",
            "url.rewrite-if-not-file",
            "url.rewrite-once",
            "url.rewrite-repeat",
            "url.rewrite-repeat-if-not-file",
        ],
    ),
    (Module::Rrdtool, Scope::Server, &["rrdtool.binary"]),
    (Module::Rrdtool, Scope::Request, &["rrdtool.db-name"]),
    (
        Module::Scgi,
        Scope::Request,
        &[
            "scgi.balance",
            "scgi.debug",
            "scgi.map-extensions",
            "scgi.protocol",
        ],
    ),
    (
        Module::Setenv,
        Scope::Request,
        &[
            "setenv.add-environment",
            "setenv.add-request-header",
            "setenv.set-environment",
            "setenv.set-request-header",
        ],
    ),
    (
        Module::SimpleVhost,
        Scope::Request,
        &[
            "simple-vhost.debug",
            "simple-vhost.default-host",
            "simple-vhost.document-root",
            "simple-vhost.server-root",
        ],
    ),
    (
        Module::Sockproxy,
        Scope::Request,
        &["sockproxy.balance", "sockproxy.debug", "sockproxy.server"],
    ),
    (
        Module::Ssi,
        Scope::Request,
        &[
            "ssi.conditional-requests",
            "ssi.content-type",
            "ssi.recursion-max",
        ],
    ),
    (
        Module::Staticfile,
        Scope::Request,
        &[
            "static-file.disable-pathinfo",
            "static-file.etags",
            "static-file.exclude-extensions",
        ],
    ),
    (Module::Status, Scope::Request, &["status.enable-sort"]),
    (
        Module::Userdir,
        Scope::Request,
        &[
            "userdir.basepath",
            "userdir.exclude-user",
            "userdir.include-user",
            "userdir.letterhomes",
        ],
    ),
    (
        Module::Vhostdb,
        Scope::Request,
        &["vhostdb.backend", "vhostdb.cache"],
    ),
    (Module::VhostdbDbi, Scope::Request, &["vhostdb.dbi"]),
    (Module::VhostdbLdap, Scope::Request, &["vhostdb.ldap"]),
    (Module::VhostdbMysql, Scope::Request, &["vhostdb.mysql"]),
    (Module::VhostdbPgsql, Scope::Request, &["vhostdb.pgsql"]),
    (
        Module::Webdav,
        Scope::Request,
        &["webdav.log-xml", "webdav.opts"],
    ),
    (
        Module::Wstunnel,
        Scope::Request,
        &[
            "wstunnel.balance",
            "wstunnel.debug",
            "wstunnel.frame-type",
            "wstunnel.map-extensions",
            "wstunnel.origins",
            "wstunnel.ping-interval",
            "wstunnel.server",
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = Opt::ALL.iter().map(|option| option.name()).collect();
        names.extend(KNOWN.iter().flat_map(|(_, _, names)| names.iter().copied()));
        for (index, name) in names.iter().enumerate() {
            assert!(name.contains('.'), "{name}");
            for other in names.iter().skip(index + 1) {
                assert!(!name.eq_ignore_ascii_case(other), "{name}");
            }
        }
    }

    #[test]
    fn options() {
        assert!(matches!(option(b"SSL.Engine"), Named::Judged(Opt::SslEngine)));
        assert!(matches!(
            option(b"server.groupname"),
            Named::Known(Module::Core, Scope::Server, "server.groupname")
        ));
        assert!(matches!(
            option(b"evasive.max-conns-per-ip"),
            Named::Removed(68, true)
        ));
        assert!(matches!(option(b"ssl.use-sslv3"), Named::Judged(Opt::SslV3)));
        assert!(matches!(option(b"url.acces-deny"), Named::Unknown));
        for (name, _) in NEW {
            assert!(!matches!(option(name.as_bytes()), Named::Unknown), "{name}");
        }
        assert_eq!(Opt::AuthRequire.module(), Module::Auth);
        assert_eq!(Opt::Port.scope(), Scope::Server);
        assert_eq!(Opt::Port.form(), Form::Number);
    }

    #[test]
    fn modules() {
        for name in [&b"mod_nss"[..], b"mod_openssl"] {
            assert!(matches!(module(name), NamedModule::Known(Module::Tls)));
        }
        assert!(matches!(
            module(b"mod_compress"),
            NamedModule::Known(Module::Deflate)
        ));
        assert!(matches!(module(b"mod_evasive"), NamedModule::Removed(68)));
        assert!(matches!(module(b""), NamedModule::Unknown));
        assert!(matches!(module(b"Mod_Auth"), NamedModule::Unknown));
        for (index, module) in Module::ALL.iter().enumerate() {
            assert_eq!(module.index(), index);
        }
        assert_eq!(Module::COUNT, Module::ALL.len());
    }
}
