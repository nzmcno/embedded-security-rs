//! The options of OpenVPN 2.4 to 2.7: which versions have them, how many parameters they
//! take, and what they mean here.

use crate::finding::FindingKind;
use crate::text::{has_entry, Line, Word, Words};
use crate::Version;
use Version::{V2_4, V2_5, V2_6, V2_7};

/// Meaning of an option for the audit. Several options can share one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opt {
    // Reading of the file.
    Config,
    Connection,
    IgnoreUnknown,
    Setenv,
    SetenvSafe,
    Push,
    /// OpenVPN does one thing and ends.
    EndsAtOnce,
    /// Not allowed in a configuration file.
    Refused,

    // Role.
    Client,
    Pull,
    /// `server`, `server-ipv6`, `server-bridge`.
    Server,
    Mode,
    TlsClient,
    TlsServer,
    Secret,
    /// Only for a client or point to point.
    ClientOnly,
    /// Only for a server.
    ServerOnly,

    // Data channel.
    Cipher,
    DataCiphers,
    FallbackCipher,
    NegotiationOff,
    Auth,
    NoReplay,
    NoIv,
    CompLzo,
    Compress,
    AllowCompression,
    CompatMode,
    /// Like [`Opt::Other`], and a server can push it.
    DataChannel,

    // Control channel.
    TlsAuth,
    TlsCrypt,
    TlsCryptV2,
    KeyDirection,
    TlsVersionMin,
    TlsVersionMax,
    TlsCipher,
    CertProfile,
    Providers,
    /// `reneg-sec` and `reneg-bytes`.
    Renewal,

    // Identity.
    Ca,
    CaPath,
    Pkcs12,
    Cert,
    Key,
    /// Other files that OpenVPN trusts.
    Material,
    PeerFingerprint,
    VerifyHash,
    RemoteCertTls,
    RemoteCertEku,
    RemoteCertKu,
    VerifyX509Name,
    NsCertType,
    TlsVerify,
    CrlVerify,
    VerifyClientCert,
    ClientCertNotRequired,
    UserPassOptional,
    UserPassVerify,
    NameFromLogin,
    DuplicateCn,
    AuthGenToken,
    TokenSecret,
    ManagementClientAuth,

    // Logins of a client.
    AuthUserPass,
    AuthNocache,
    AuthToken,
    Askpass,
    HttpProxy,
    HttpProxyLogin,
    HttpProxyOption,
    SocksProxy,

    // Network.
    ClientToClient,
    PortShare,
    RedirectGateway,
    BlockIpv6,
    PullFilter,
    Float,

    // Device.
    ScriptSecurity,
    Script,
    ServerScript,
    DnsUpdown,
    Plugin,
    /// Another program or library.
    Code,
    ClientConfigDir,
    Management,
    ManagementClientId,
    User,
    Group,
    Chroot,
    PersistTun,
    PersistKey,
    /// Files that OpenVPN writes.
    Output,
    Verb,

    /// Has to do with security, and this crate does not judge it.
    Other,
    /// Nothing to say about it.
    Plain,
}

impl Opt {
    /// Number of variants.
    pub(crate) const COUNT: usize = Self::Plain as usize + 1;
}

/// One option.
#[derive(Clone, Copy)]
pub(crate) struct Row {
    name: &'static str,
    /// Fewest and most parameters over all versions.
    min: u8,
    max: u8,
    pub(crate) opt: Opt,
    /// First and last version that have it.
    pub(crate) since: Version,
    pub(crate) until: Version,
}

const ANY: u8 = u8::MAX;

const fn row(name: &'static str, min: u8, max: u8, opt: Opt) -> Row {
    Row {
        name,
        min,
        max,
        opt,
        since: V2_4,
        until: V2_7,
    }
}

const fn since(since: Version, row: Row) -> Row {
    Row { since, ..row }
}

const fn until(until: Version, row: Row) -> Row {
    Row { until, ..row }
}

#[rustfmt::skip]
static ROWS: &[Row] = &[
    // Reading of the file.
    row("config", 1, 1, Opt::Config),
    row("connection", 1, 1, Opt::Connection),
    row("ignore-unknown-option", 1, ANY, Opt::IgnoreUnknown),
    row("setenv", 1, 2, Opt::Setenv),
    row("setenv-safe", 1, 2, Opt::SetenvSafe),
    row("push", 1, 1, Opt::Push),
    row("help", 0, ANY, Opt::EndsAtOnce),
    row("version", 0, 0, Opt::EndsAtOnce),
    row("genkey", 0, 3, Opt::EndsAtOnce),
    row("mktun", 0, 0, Opt::EndsAtOnce),
    row("rmtun", 0, 0, Opt::EndsAtOnce),
    row("test-crypto", 0, 0, Opt::EndsAtOnce),
    row("allow-nonadmin", 0, 1, Opt::EndsAtOnce),
    row("show-adapters", 0, 0, Opt::EndsAtOnce),
    row("show-ciphers", 0, 0, Opt::EndsAtOnce),
    row("show-curves", 0, 0, Opt::EndsAtOnce),
    row("show-digests", 0, 0, Opt::EndsAtOnce),
    row("show-engines", 0, 0, Opt::EndsAtOnce),
    row("show-gateway", 0, 1, Opt::EndsAtOnce),
    since(V2_5, row("show-groups", 0, 0, Opt::EndsAtOnce)),
    row("show-net", 0, 0, Opt::EndsAtOnce),
    row("show-pkcs11-ids", 0, 2, Opt::EndsAtOnce),
    row("show-tls", 0, 0, Opt::EndsAtOnce),
    row("show-valid-subnets", 0, 0, Opt::EndsAtOnce),
    // Only for files of client-config-dir, or sent by a server.
    row("disable", 0, 0, Opt::Refused),
    row("ifconfig-ipv6-push", 1, 2, Opt::Refused),
    row("ifconfig-push", 2, 3, Opt::Refused),
    row("iroute", 1, 2, Opt::Refused),
    row("iroute-ipv6", 1, 1, Opt::Refused),
    since(V2_7, row("override-username", 1, 1, Opt::Refused)),
    row("push-continuation", 1, 1, Opt::Refused),
    row("push-remove", 1, 1, Opt::Refused),
    row("push-reset", 0, 0, Opt::Refused),

    // Role.
    row("client", 0, 0, Opt::Client),
    row("pull", 0, 0, Opt::Pull),
    row("server", 2, 3, Opt::Server),
    row("server-ipv6", 1, 2, Opt::Server),
    row("server-bridge", 0, 4, Opt::Server),
    row("mode", 1, 1, Opt::Mode),
    row("tls-client", 0, 0, Opt::TlsClient),
    row("tls-server", 0, 0, Opt::TlsServer),
    row("secret", 1, 2, Opt::Secret),
    row("remote", 1, 3, Opt::ClientOnly),
    row("nobind", 0, 0, Opt::ClientOnly),
    row("ccd-exclusive", 0, 0, Opt::ServerOnly),
    row("connect-freq", 2, 2, Opt::ServerOnly),
    since(V2_6, row("connect-freq-initial", 2, 2, Opt::Plain)),
    row("ifconfig-pool", 2, 3, Opt::ServerOnly),
    row("ifconfig-ipv6-pool", 1, 1, Opt::ServerOnly),
    until(V2_4, row("ifconfig-pool-linear", 0, 0, Opt::ServerOnly)),
    row("stale-routes-check", 1, 2, Opt::ServerOnly),

    // Data channel.
    row("cipher", 1, 1, Opt::Cipher),
    since(V2_5, row("data-ciphers", 1, 1, Opt::DataCiphers)),
    row("ncp-ciphers", 1, 1, Opt::DataCiphers),
    since(V2_5, row("data-ciphers-fallback", 1, 1, Opt::FallbackCipher)),
    until(V2_5, row("ncp-disable", 0, 0, Opt::NegotiationOff)),
    row("auth", 1, 1, Opt::Auth),
    until(V2_6, row("no-replay", 0, 0, Opt::NoReplay)),
    until(V2_4, row("no-iv", 0, 0, Opt::NoIv)),
    row("comp-lzo", 0, 1, Opt::CompLzo),
    row("comp-noadapt", 0, 0, Opt::Plain),
    row("compress", 0, 1, Opt::Compress),
    since(V2_5, row("allow-compression", 1, 1, Opt::AllowCompression)),
    since(V2_6, row("compat-mode", 1, 2, Opt::CompatMode)),
    since(V2_7, row("allow-deprecated-insecure-static-crypto", 0, ANY, Opt::Plain)),
    until(V2_4, row("key-method", 1, 1, Opt::Other)),
    until(V2_5, row("keysize", 1, 1, Opt::DataChannel)),
    since(V2_6, row("key-derivation", 1, ANY, Opt::DataChannel)),
    since(V2_6, row("protocol-flags", 1, ANY, Opt::DataChannel)),
    row("prng", 1, 2, Opt::Other),
    row("replay-window", 0, 2, Opt::Other),
    row("disable-occ", 0, 0, Opt::Other),
    row("opt-verify", 0, 0, Opt::Other),
    row("mute-replay-warnings", 0, 0, Opt::Plain),
    since(V2_6, row("force-tls-key-material-export", 0, ANY, Opt::Plain)),
    row("use-prediction-resistance", 0, 0, Opt::Plain),

    // Control channel.
    row("tls-auth", 1, 2, Opt::TlsAuth),
    row("tls-crypt", 1, 2, Opt::TlsCrypt),
    since(V2_5, row("tls-crypt-v2", 1, 2, Opt::TlsCryptV2)),
    since(V2_7, row("tls-crypt-v2-max-age", 1, ANY, Opt::Plain)),
    row("key-direction", 1, 1, Opt::KeyDirection),
    row("tls-version-min", 1, 2, Opt::TlsVersionMin),
    row("tls-version-max", 1, 1, Opt::TlsVersionMax),
    row("tls-cipher", 1, 1, Opt::TlsCipher),
    row("tls-ciphersuites", 1, 1, Opt::TlsCipher),
    since(V2_5, row("tls-groups", 1, 1, Opt::Other)),
    row("ecdh-curve", 1, 1, Opt::Other),
    row("tls-cert-profile", 1, 1, Opt::CertProfile),
    since(V2_5, row("providers", 1, ANY, Opt::Providers)),
    row("reneg-sec", 1, 2, Opt::Renewal),
    row("reneg-bytes", 1, 1, Opt::Renewal),
    row("reneg-pkts", 1, 1, Opt::Plain),
    row("hand-window", 1, 1, Opt::Plain),
    row("tran-window", 1, 1, Opt::Plain),
    row("tls-timeout", 1, 1, Opt::Plain),
    row("tls-exit", 0, 0, Opt::Plain),
    row("single-session", 0, 0, Opt::Plain),

    // Identity.
    row("ca", 1, 1, Opt::Ca),
    row("capath", 1, 1, Opt::CaPath),
    row("pkcs12", 1, 1, Opt::Pkcs12),
    row("cert", 1, 1, Opt::Cert),
    row("key", 1, 1, Opt::Key),
    row("dh", 1, 1, Opt::Material),
    row("extra-certs", 1, 1, Opt::Material),
    row("cryptoapicert", 1, 1, Opt::Plain),
    row("pkcs11-id", 1, 1, Opt::Plain),
    row("pkcs11-id-management", 0, 0, Opt::Plain),
    row("pkcs11-pin-cache", 1, 1, Opt::Plain),
    row("pkcs11-cert-private", 0, ANY, Opt::Plain),
    row("pkcs11-private-mode", 1, ANY, Opt::Plain),
    row("pkcs11-protected-authentication", 0, ANY, Opt::Plain),
    row("management-external-cert", 1, 1, Opt::Plain),
    row("management-external-key", 0, ANY, Opt::Plain),
    since(V2_6, row("peer-fingerprint", 1, 1, Opt::PeerFingerprint)),
    row("verify-hash", 1, 2, Opt::VerifyHash),
    row("remote-cert-tls", 1, 1, Opt::RemoteCertTls),
    row("remote-cert-eku", 1, 1, Opt::RemoteCertEku),
    row("remote-cert-ku", 0, ANY, Opt::RemoteCertKu),
    row("verify-x509-name", 1, 2, Opt::VerifyX509Name),
    row("ns-cert-type", 1, 1, Opt::NsCertType),
    row("tls-verify", 1, 1, Opt::TlsVerify),
    row("crl-verify", 1, 2, Opt::CrlVerify),
    row("x509-username-field", 1, ANY, Opt::Other),
    until(V2_4, row("compat-names", 0, 1, Opt::Other)),
    until(V2_4, row("no-name-remapping", 0, 0, Opt::Other)),
    row("verify-client-cert", 0, 1, Opt::VerifyClientCert),
    until(V2_4, row("client-cert-not-required", 0, 0, Opt::ClientCertNotRequired)),
    row("auth-user-pass-optional", 0, 0, Opt::UserPassOptional),
    row("auth-user-pass-verify", 2, 2, Opt::UserPassVerify),
    row("username-as-common-name", 0, 0, Opt::NameFromLogin),
    row("duplicate-cn", 0, 0, Opt::DuplicateCn),
    row("auth-gen-token", 0, 3, Opt::AuthGenToken),
    since(V2_5, row("auth-gen-token-secret", 1, 1, Opt::TokenSecret)),
    row("management-client-auth", 0, 0, Opt::ManagementClientAuth),

    // Logins of a client.
    row("auth-user-pass", 0, 1, Opt::AuthUserPass),
    row("auth-nocache", 0, 0, Opt::AuthNocache),
    row("auth-token", 1, 1, Opt::AuthToken),
    since(V2_5, row("auth-token-user", 1, 1, Opt::Plain)),
    row("askpass", 0, 1, Opt::Askpass),
    row("http-proxy", 2, 4, Opt::HttpProxy),
    row("http-proxy-user-pass", 1, 1, Opt::HttpProxyLogin),
    row("http-proxy-option", 1, 3, Opt::HttpProxyOption),
    row("socks-proxy", 1, 3, Opt::SocksProxy),
    row("auth-retry", 1, 1, Opt::Plain),
    row("static-challenge", 2, 3, Opt::Plain),

    // Network.
    row("client-to-client", 0, 0, Opt::ClientToClient),
    row("port-share", 2, 3, Opt::PortShare),
    row("redirect-gateway", 0, ANY, Opt::RedirectGateway),
    since(V2_5, row("block-ipv6", 0, 0, Opt::BlockIpv6)),
    row("pull-filter", 2, 2, Opt::PullFilter),
    row("float", 0, 0, Opt::Float),
    row("allow-pull-fqdn", 0, 0, Opt::Other),
    row("gremlin", 1, 1, Opt::Other),

    // Device.
    row("script-security", 1, 1, Opt::ScriptSecurity),
    row("up", 1, 1, Opt::Script),
    row("down", 1, 1, Opt::Script),
    row("route-up", 1, 1, Opt::Script),
    row("route-pre-down", 1, 1, Opt::Script),
    row("ipchange", 1, 1, Opt::Script),
    since(V2_7, row("dns-updown", 1, 1, Opt::DnsUpdown)),
    row("client-connect", 1, 1, Opt::ServerScript),
    row("client-disconnect", 1, 1, Opt::ServerScript),
    since(V2_6, row("client-crresponse", 1, 1, Opt::ServerScript)),
    row("learn-address", 1, 1, Opt::ServerScript),
    since(V2_5, row("tls-crypt-v2-verify", 1, 1, Opt::Script)),
    row("plugin", 1, ANY, Opt::Plugin),
    row("engine", 0, 1, Opt::Code),
    row("iproute", 1, 1, Opt::Code),
    row("pkcs11-providers", 1, ANY, Opt::Code),
    row("client-config-dir", 1, 1, Opt::ClientConfigDir),
    row("management", 2, 3, Opt::Management),
    row("management-client", 0, 1, Opt::Plain),
    row("management-client-user", 1, 1, Opt::ManagementClientId),
    row("management-client-group", 1, 1, Opt::ManagementClientId),
    row("user", 1, 1, Opt::User),
    row("group", 1, 1, Opt::Group),
    row("chroot", 1, 1, Opt::Chroot),
    row("persist-tun", 0, 0, Opt::PersistTun),
    row("persist-key", 0, 0, Opt::PersistKey),
    row("log", 1, 1, Opt::Output),
    row("log-append", 1, 1, Opt::Output),
    row("status", 1, 2, Opt::Output),
    row("writepid", 1, 1, Opt::Output),
    row("ifconfig-pool-persist", 1, 2, Opt::Output),
    row("replay-persist", 1, 1, Opt::Output),
    row("tls-export-cert", 1, 1, Opt::Output),
    row("verb", 1, 1, Opt::Verb),

    // Nothing to say.
    row("allow-recursive-routing", 0, 0, Opt::Plain),
    row("bcast-buffers", 1, 1, Opt::Plain),
    row("bind", 0, 1, Opt::Plain),
    since(V2_5, row("bind-dev", 1, ANY, Opt::Plain)),
    row("block-outside-dns", 0, 0, Opt::Plain),
    row("cd", 1, 1, Opt::Plain),
    row("client-nat", 4, 4, Opt::Plain),
    row("connect-retry", 1, 2, Opt::Plain),
    row("connect-retry-max", 1, 1, Opt::Plain),
    row("connect-timeout", 1, 1, Opt::Plain),
    row("daemon", 0, 1, Opt::Plain),
    row("dev", 1, 1, Opt::Plain),
    row("dev-node", 1, 1, Opt::Plain),
    row("dev-type", 1, 1, Opt::Plain),
    row("dhcp-internal", 1, 1, Opt::Plain),
    row("dhcp-option", 1, ANY, Opt::Plain),
    row("dhcp-pre-release", 0, 0, Opt::Plain),
    row("dhcp-release", 0, 0, Opt::Plain),
    row("dhcp-renew", 0, 0, Opt::Plain),
    since(V2_6, row("disable-dco", 0, ANY, Opt::Plain)),
    since(V2_6, row("dns", 1, ANY, Opt::Plain)),
    row("down-pre", 0, 0, Opt::Plain),
    row("echo", 0, ANY, Opt::Plain),
    row("errors-to-stderr", 0, 0, Opt::Plain),
    row("explicit-exit-notify", 0, 1, Opt::Plain),
    row("fast-io", 0, 0, Opt::Plain),
    until(V2_5, row("foreign-option", 1, ANY, Opt::Plain)),
    row("fragment", 1, 2, Opt::Plain),
    row("hash-size", 2, 2, Opt::Plain),
    row("http-proxy-override", 2, 3, Opt::Plain),
    row("http-proxy-retry", 0, ANY, Opt::Plain),
    row("http-proxy-timeout", 0, ANY, Opt::Plain),
    row("ifconfig", 2, 2, Opt::Plain),
    row("ifconfig-ipv6", 2, 2, Opt::Plain),
    row("ifconfig-noexec", 0, 0, Opt::Plain),
    row("ifconfig-nowarn", 0, 0, Opt::Plain),
    row("ifconfig-push-constraint", 2, 2, Opt::Plain),
    row("inactive", 1, 2, Opt::Plain),
    until(V2_5, row("inetd", 0, 2, Opt::Plain)),
    row("ip-remote-hint", 0, 1, Opt::Plain),
    row("ip-win32", 1, 3, Opt::Plain),
    row("keepalive", 2, 2, Opt::Plain),
    row("keying-material-exporter", 2, 2, Opt::Plain),
    row("link-mtu", 1, 1, Opt::Plain),
    row("lladdr", 1, 1, Opt::Plain),
    row("local", 1, 3, Opt::Plain),
    row("lport", 1, 1, Opt::Plain),
    row("machine-readable-output", 0, 0, Opt::Plain),
    until(V2_5, row("management-client-pf", 0, 0, Opt::Plain)),
    row("management-forget-disconnect", 0, 0, Opt::Plain),
    row("management-hold", 0, 0, Opt::Plain),
    row("management-log-cache", 1, 1, Opt::Plain),
    row("management-query-passwords", 0, 0, Opt::Plain),
    row("management-query-proxy", 0, 0, Opt::Plain),
    row("management-query-remote", 0, 0, Opt::Plain),
    row("management-signal", 0, 0, Opt::Plain),
    row("management-up-down", 0, 0, Opt::Plain),
    row("mark", 1, 1, Opt::Plain),
    row("max-clients", 1, 1, Opt::Plain),
    since(V2_6, row("max-packet-size", 1, 1, Opt::Plain)),
    row("max-routes", 0, 1, Opt::Plain),
    row("max-routes-per-client", 1, 1, Opt::Plain),
    until(V2_6, row("memstats", 1, 1, Opt::Plain)),
    row("mlock", 0, 0, Opt::Plain),
    row("msg-channel", 1, ANY, Opt::Plain),
    row("mssfix", 0, 2, Opt::Plain),
    row("mtu-disc", 1, 1, Opt::Plain),
    row("mtu-dynamic", 0, ANY, Opt::Plain),
    row("mtu-test", 0, 0, Opt::Plain),
    row("multihome", 0, 1, Opt::Plain),
    row("mute", 1, 1, Opt::Plain),
    row("nice", 1, 1, Opt::Plain),
    row("parameter", 0, ANY, Opt::Plain),
    row("passtos", 0, 0, Opt::Plain),
    row("pause-exit", 0, 0, Opt::Plain),
    row("peer-id", 1, 1, Opt::Plain),
    row("persist-local-ip", 0, 0, Opt::Plain),
    row("persist-remote-ip", 0, 0, Opt::Plain),
    row("ping", 1, 1, Opt::Plain),
    row("ping-exit", 1, 1, Opt::Plain),
    row("ping-restart", 1, 1, Opt::Plain),
    row("ping-timer-rem", 0, 0, Opt::Plain),
    row("port", 1, 1, Opt::Plain),
    row("preresolve", 0, 1, Opt::Plain),
    row("proto", 1, 1, Opt::Plain),
    row("proto-force", 1, 1, Opt::Plain),
    row("push-peer-info", 0, 0, Opt::Plain),
    row("rcvbuf", 1, 1, Opt::Plain),
    row("rdns-internal", 0, 0, Opt::Plain),
    row("redirect-private", 0, ANY, Opt::Plain),
    row("register-dns", 0, 0, Opt::Plain),
    row("remap-usr1", 1, 1, Opt::Plain),
    row("remote-random", 0, 0, Opt::Plain),
    row("remote-random-hostname", 0, 0, Opt::Plain),
    row("resolv-retry", 1, 1, Opt::Plain),
    row("route", 1, 4, Opt::Plain),
    row("route-delay", 0, 2, Opt::Plain),
    row("route-gateway", 1, 1, Opt::Plain),
    row("route-ipv6", 1, 3, Opt::Plain),
    since(V2_5, row("route-ipv6-gateway", 1, 1, Opt::Plain)),
    row("route-method", 1, 1, Opt::Plain),
    row("route-metric", 1, 1, Opt::Plain),
    row("route-noexec", 0, 0, Opt::Plain),
    row("route-nopull", 0, 0, Opt::Plain),
    since(V2_7, row("route-table", 1, 1, Opt::Plain)),
    row("rport", 1, 1, Opt::Plain),
    row("server-poll-timeout", 1, 1, Opt::Plain),
    row("service", 1, 2, Opt::Plain),
    since(V2_6, row("session-timeout", 1, 1, Opt::Plain)),
    row("setcon", 1, 1, Opt::Plain),
    row("shaper", 1, 1, Opt::Plain),
    row("show-net-up", 0, 0, Opt::Plain),
    row("sndbuf", 1, 1, Opt::Plain),
    row("socket-flags", 0, ANY, Opt::Plain),
    row("socks-proxy-retry", 0, ANY, Opt::Plain),
    row("status-version", 1, 1, Opt::Plain),
    row("suppress-timestamps", 0, 0, Opt::Plain),
    row("syslog", 0, 1, Opt::Plain),
    row("tap-sleep", 1, 1, Opt::Plain),
    row("tcp-nodelay", 0, 0, Opt::Plain),
    row("tcp-queue-limit", 1, 1, Opt::Plain),
    row("tmp-dir", 1, 1, Opt::Plain),
    row("topology", 1, 1, Opt::Plain),
    row("tun-ipv6", 0, 0, Opt::Plain),
    row("tun-mtu", 1, 2, Opt::Plain),
    row("tun-mtu-extra", 1, 1, Opt::Plain),
    since(V2_6, row("tun-mtu-max", 1, 2, Opt::Plain)),
    row("txqueuelen", 1, 1, Opt::Plain),
    row("udp-mtu", 1, 1, Opt::Plain),
    row("up-delay", 0, 0, Opt::Plain),
    row("up-restart", 0, 0, Opt::Plain),
    since(V2_5, row("vlan-accept", 1, 1, Opt::Plain)),
    since(V2_5, row("vlan-pvid", 1, 1, Opt::Plain)),
    since(V2_5, row("vlan-tagging", 0, 0, Opt::Plain)),
    row("win-sys", 1, 1, Opt::Plain),
    since(V2_5, row("windows-driver", 1, 1, Opt::Plain)),
    row("x509-track", 1, 1, Opt::Plain),
];

/// Options that may stand in a `<connection>` block.
static IN_CONNECTION: [&str; 34] = [
    "bind",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "explicit-exit-notify",
    "float",
    "fragment",
    "http-proxy",
    "http-proxy-option",
    "http-proxy-retry",
    "http-proxy-timeout",
    "key-direction",
    "link-mtu",
    "local",
    "lport",
    "max-packet-size",
    "mssfix",
    "mtu-disc",
    "mtu-dynamic",
    "nobind",
    "port",
    "proto",
    "remote",
    "rport",
    "server-poll-timeout",
    "socks-proxy",
    "socks-proxy-retry",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "tun-mtu",
    "tun-mtu-extra",
    "tun-mtu-max",
    "udp-mtu",
];

impl Row {
    pub(crate) fn find(name: Word<'_>) -> Option<&'static Self> {
        ROWS.iter().find(|row| name.is(row.name))
    }

    /// Whether the option exists in the version, if that is known.
    pub(crate) fn exists_in(&self, version: Option<Version>) -> bool {
        version.map_or(true, |version| {
            (self.since..=self.until).contains(&version)
        })
    }

    pub(crate) fn takes(&self, parameters: usize) -> bool {
        (usize::from(self.min)..=usize::from(self.max)).contains(&parameters)
    }

    /// Whether it may stand in a `<connection>` block.
    fn in_connection(&self, version: Option<Version>) -> bool {
        let late = matches!(self.opt, Opt::TlsAuth | Opt::TlsCrypt | Opt::KeyDirection);
        IN_CONNECTION.contains(&self.name) && !(late && version == Some(V2_4))
    }

    /// Whether its value may be a block.
    fn as_block(&self, version: Option<Version>) -> bool {
        let since = match self.opt {
            Opt::Ca
            | Opt::Cert
            | Opt::Material
            | Opt::Key
            | Opt::Pkcs12
            | Opt::Secret
            | Opt::TlsAuth
            | Opt::TlsCrypt
            | Opt::HttpProxyLogin
            | Opt::CrlVerify
            | Opt::Connection => V2_4,
            Opt::TokenSecret | Opt::TlsCryptV2 => V2_5,
            Opt::AuthUserPass | Opt::PeerFingerprint | Opt::VerifyHash => V2_6,
            _ => return false,
        };
        version.map_or(true, |version| version >= since)
    }
}

/// What OpenVPN makes of a line.
pub(crate) enum Reading<'a> {
    /// Nothing, or a comment.
    Empty,
    /// It does not accept the line.
    Refused(FindingKind),
    Use(Directive<'a>),
}

/// An option that is in effect.
pub(crate) struct Directive<'a> {
    pub(crate) row: &'static Row,
    /// The name and the parameters.
    pub(crate) words: Words<'a>,
    /// The value, if it is a block.
    block: Option<&'a [u8]>,
    /// It stands behind `setenv opt`, where a mistake is only a warning.
    pub(crate) lenient: bool,
}

impl Directive<'_> {
    /// Whether `peer-fingerprint` names a certificate. OpenVPN also accepts a list
    /// without any, and then does not check the peer.
    pub(crate) fn has_fingerprint(&self) -> bool {
        self.block.map_or_else(
            || self.words.get(1).is_some_and(Word::has_entry),
            |list| has_entry(list.iter().copied()),
        )
    }
}

/// Reads one line. `nested` lines stand in a `<connection>` block.
pub(crate) fn read<'a>(line: &Line<'a>, nested: bool, version: Option<Version>) -> Reading<'a> {
    let Some(mut words) = line.words else {
        return Reading::Refused(FindingKind::LineBroken);
    };
    let Some(mut name) = words.get(0) else {
        return Reading::Empty;
    };
    let mut lenient = false;
    if let Some(block) = &line.block {
        name = block.name;
    } else if name.is("setenv") && words.get(1).is_some_and(|word| word.is("opt")) {
        words = words.skip(2);
        lenient = true;
        match words.get(0) {
            Some(word) => name = word,
            None => return Reading::Refused(FindingKind::OptionRefused),
        }
    }
    let Some(row) = Row::find(name) else {
        return Reading::Refused(FindingKind::OptionUnknown);
    };
    if !row.exists_in(version) {
        return Reading::Refused(FindingKind::OptionVersion);
    }
    let fits = if line.block.is_some() {
        row.as_block(version)
    } else {
        // Only `dir` may follow the file of `crl-verify`.
        let not_dir = |word: Word<'_>| !word.is("dir");
        row.takes(words.parameters())
            && row.opt != Opt::Connection
            && !(row.opt == Opt::CrlVerify && words.get(2).is_some_and(not_dir))
    };
    if !fits || row.opt == Opt::Refused || (nested && !row.in_connection(version)) {
        return Reading::Refused(FindingKind::OptionRefused);
    }
    Reading::Use(Directive {
        row,
        words,
        block: line.block.as_ref().map(|block| block.content),
        lenient,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_consistent() {
        for (at, row) in ROWS.iter().enumerate() {
            let same = |other: &Row| other.name == row.name;
            assert!(!ROWS.iter().skip(at + 1).any(same), "{} twice", row.name);
            assert!(row.min <= row.max, "{}", row.name);
            assert!(row.since <= row.until, "{}", row.name);
            assert!(!row.name.is_empty() && !row.name.starts_with("--"));
        }
    }

    #[test]
    fn connection_options_exist() {
        for name in IN_CONNECTION {
            assert!(ROWS.iter().any(|row| row.name == name), "{name}");
        }
    }

    #[test]
    fn versions() {
        let row = until(V2_5, row("x", 0, 1, Opt::Plain));
        assert!(row.exists_in(None) && row.exists_in(Some(V2_4)) && row.exists_in(Some(V2_5)));
        assert!(!row.exists_in(Some(V2_6)));
        assert!(row.takes(0) && row.takes(1) && !row.takes(2));
    }
}
