//! The options that `src/conf.c` of Mosquitto 1.6.15, 2.0.23 and 2.1.4 knows.

use crate::Version;

/// What an option belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// The broker, or an object that the option itself starts.
    Global,
    /// The broker or, with `per_listener_settings`, the current listener.
    Security,
    /// The current listener. Before the first `listener`, the default listener.
    Listener,
    /// The same, but refused before the first listener since 2.1 (`mount_point`: in
    /// every version).
    AfterListener,
    /// The current bridge.
    Bridge,
    /// The current plugin.
    Plugin,
}

/// What follows the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// `true`, `1`, `false` or `0`.
    Flag,
    Number,
    /// The rest of the line.
    Text,
    /// One or more words.
    Words,
    /// The broker ignores the option.
    Unused,
}

/// What happens if an option is given twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Repeat {
    /// Each one counts.
    Each,
    /// The last one counts.
    Last,
    /// Refused up to 2.0. Since 2.1 the last one counts.
    LastSince21,
    /// Refused.
    Refused,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) name: &'static str,
    /// Another name for the same option, or an empty text.
    alias: &'static str,
    pub(crate) scope: Scope,
    pub(crate) form: Form,
    pub(crate) repeat: Repeat,
    /// First version that has it, of those that this crate knows.
    since: Version,
    /// Gone in 2.0.
    is_gone: bool,
    /// Deprecated in 2.1.
    pub(crate) is_deprecated: bool,
}

const fn entry(name: &'static str, scope: Scope, form: Form) -> Entry {
    Entry {
        name,
        alias: "",
        scope,
        form,
        repeat: match form {
            Form::Text => Repeat::Refused,
            _ => Repeat::Last,
        },
        since: Version::V1_6,
        is_gone: false,
        is_deprecated: false,
    }
}

const fn global(name: &'static str, form: Form) -> Entry {
    entry(name, Scope::Global, form)
}

const fn security(name: &'static str, form: Form) -> Entry {
    entry(name, Scope::Security, form)
}

const fn listener(name: &'static str, form: Form) -> Entry {
    entry(name, Scope::Listener, form)
}

const fn after_listener(name: &'static str, form: Form) -> Entry {
    entry(name, Scope::AfterListener, form)
}

const fn bridge(name: &'static str, form: Form) -> Entry {
    entry(name, Scope::Bridge, form)
}

impl Entry {
    const fn or(mut self, alias: &'static str) -> Self {
        self.alias = alias;
        self
    }

    const fn since(mut self, version: Version) -> Self {
        self.since = version;
        self
    }

    const fn repeat(mut self, repeat: Repeat) -> Self {
        self.repeat = repeat;
        self
    }

    const fn gone(mut self) -> Self {
        self.is_gone = true;
        self
    }

    const fn deprecated(mut self) -> Self {
        self.is_deprecated = true;
        self
    }

    /// `true` if the version, or every version if it is unknown, has the option.
    pub(crate) const fn is_known_to(&self, version: Version) -> bool {
        match version {
            Version::V1_6 => matches!(self.since, Version::V1_6),
            Version::V2_0 => !self.is_gone && !matches!(self.since, Version::V2_1),
            Version::V2_1 => !self.is_gone,
            Version::Unknown => !self.is_gone && matches!(self.since, Version::V1_6),
        }
    }
}

use Form::{Flag, Number, Text, Unused, Words};
use Repeat::{Each, Last, LastSince21, Refused};
use Version::{V2_0, V2_1};

pub(crate) static OPTIONS: &[Entry] = &[
    // Listeners
    global("listener", Words).repeat(Each),
    global("port", Words).deprecated(),
    global("bind_address", Text).deprecated(),
    listener("bind_interface", Text),
    listener("capath", Text).repeat(LastSince21),
    listener("certfile", Text).repeat(LastSince21),
    listener("ciphers", Text).repeat(LastSince21),
    listener("ciphers_tls1.3", Text).since(V2_0).repeat(LastSince21),
    listener("crlfile", Text).repeat(LastSince21),
    listener("dhparamfile", Text),
    listener("keyfile", Text).repeat(LastSince21),
    listener("max_connections", Number),
    listener("maximum_qos", Number),
    listener("max_qos", Number).since(V2_0),
    listener("protocol", Words),
    listener("psk_hint", Text),
    listener("require_certificate", Flag),
    listener("socket_domain", Words),
    listener("tls_engine", Text),
    listener("tls_engine_kpass_sha1", Text).repeat(Last),
    listener("tls_keyform", Text).repeat(Last),
    listener("use_identity_as_username", Flag),
    listener("use_subject_as_username", Flag),
    listener("use_username_as_clientid", Flag),
    after_listener("accept_protocol_versions", Words).since(V2_1),
    after_listener("cafile", Text).repeat(LastSince21),
    after_listener("disable_client_cert_date_checks", Flag).since(V2_1),
    after_listener("enable_proxy_protocol", Number).since(V2_1),
    after_listener("http_dir", Text),
    after_listener("listener_allow_anonymous", Flag).since(V2_1),
    after_listener("listener_auto_id_prefix", Text).since(V2_1),
    after_listener("max_topic_alias", Number),
    after_listener("max_topic_alias_broker", Number).since(V2_1),
    after_listener("mount_point", Text).repeat(LastSince21),
    after_listener("plugin_use", Text).since(V2_1).repeat(Each),
    after_listener("proxy_protocol_v2_require_tls", Flag).since(V2_1),
    after_listener("tls_version", Text),
    after_listener("websockets_origin", Text).since(V2_1).repeat(Each),
    // Logins and topics
    global("per_listener_settings", Flag).deprecated(),
    security("acl_file", Text).repeat(LastSince21).deprecated(),
    security("allow_anonymous", Flag),
    security("allow_zero_length_clientid", Flag),
    security("auto_id_prefix", Text).deprecated(),
    security("password_file", Text).repeat(LastSince21).deprecated(),
    security("psk_file", Text).repeat(LastSince21),
    security("auth_plugin", Text).repeat(Each),
    security("plugin", Text).since(V2_0).repeat(Each),
    global("global_plugin", Text).since(V2_1).repeat(Each),
    global("plugin_load", Words).since(V2_1).repeat(Each),
    entry("auth_plugin_deny_special_chars", Scope::Plugin, Flag),
    // Bridges
    global("connection", Words).repeat(Each),
    bridge("address", Words).or("addresses").repeat(Refused),
    bridge("bridge_alpn", Text),
    bridge("bridge_attempt_unsubscribe", Flag),
    bridge("bridge_bind_address", Text).since(V2_0),
    bridge("bridge_cafile", Text),
    bridge("bridge_capath", Text),
    bridge("bridge_certfile", Text),
    bridge("bridge_ciphers", Text).since(V2_1),
    bridge("bridge_ciphers_tls1.3", Text).since(V2_1),
    bridge("bridge_identity", Text),
    bridge("bridge_insecure", Flag),
    bridge("bridge_keyfile", Text).repeat(LastSince21),
    bridge("bridge_max_packet_size", Number).since(V2_0),
    bridge("bridge_max_topic_alias", Number).since(V2_1),
    bridge("bridge_outgoing_retain", Flag).since(V2_0),
    bridge("bridge_protocol_version", Words),
    bridge("bridge_psk", Text),
    bridge("bridge_receive_maximum", Number).since(V2_1),
    bridge("bridge_reload_type", Words).since(V2_1),
    bridge("bridge_require_ocsp", Flag),
    bridge("bridge_session_expiry_interval", Number).since(V2_1),
    bridge("bridge_tcp_keepalive", Words).since(V2_1),
    bridge("bridge_tcp_user_timeout", Number).since(V2_1),
    bridge("bridge_tls_use_os_certs", Flag).since(V2_1),
    bridge("bridge_tls_version", Text),
    bridge("cleansession", Flag),
    bridge("idle_timeout", Number),
    bridge("keepalive_interval", Number),
    bridge("local_cleansession", Flag).since(V2_0),
    bridge("local_clientid", Text),
    bridge("local_password", Text),
    bridge("local_username", Text),
    bridge("notification_topic", Text),
    bridge("notifications", Flag),
    bridge("notifications_local_only", Flag),
    bridge("remote_clientid", Text).or("clientid"),
    bridge("remote_password", Text).or("password"),
    bridge("remote_username", Text).or("username"),
    bridge("restart_timeout", Words),
    bridge("round_robin", Flag),
    bridge("start_type", Words),
    bridge("threshold", Number),
    bridge("topic", Words).repeat(Each),
    bridge("try_private", Flag),
    // Limits
    global("global_max_clients", Number).since(V2_1),
    global("global_max_connections", Number).since(V2_1),
    global("max_inflight_bytes", Number),
    global("max_inflight_messages", Number),
    global("max_keepalive", Number),
    global("max_packet_size", Number),
    global("max_queued_bytes", Number),
    global("max_queued_messages", Number),
    global("memory_limit", Number),
    global("message_size_limit", Number),
    // Everything else
    global("allow_duplicate_messages", Flag).deprecated(),
    global("autosave_interval", Number),
    global("autosave_on_changes", Flag),
    global("check_retain_source", Flag),
    global("clientid_prefixes", Text).deprecated(),
    global("connection_messages", Flag),
    global("enable_control_api", Flag).since(V2_1),
    global("include_dir", Text).repeat(Each),
    global("log_dest", Words).repeat(Each),
    global("log_facility", Number),
    global("log_timestamp", Flag),
    global("log_timestamp_format", Text),
    global("log_type", Words).repeat(Each),
    global("packet_buffer_size", Number).since(V2_1),
    global("persistence", Flag).or("retained_persistence"),
    global("persistence_file", Text),
    global("persistence_location", Text),
    global("persistent_client_expiration", Words),
    global("pid_file", Text),
    global("queue_qos0_messages", Flag),
    global("retain_available", Flag),
    global("retain_expiry_interval", Number).since(V2_0),
    global("retry_interval", Unused),
    global("set_tcp_nodelay", Flag),
    global("sys_interval", Number),
    global("upgrade_outgoing_qos", Flag),
    global("user", Text).repeat(Last),
    global("websockets_headers_size", Number),
    global("websockets_log_level", Number),
    global("ffdc_output", Unused).gone(),
    global("max_log_entries", Unused).gone(),
    global("store_clean_interval", Unused).gone(),
    global("trace_level", Unused).gone(),
    global("trace_output", Unused).gone(),
];

/// Looks up an option by its exact name. Returns its place in the table too.
pub(crate) fn find(name: &[u8]) -> Option<(usize, &'static Entry)> {
    OPTIONS.iter().enumerate().find(|(_, entry)| {
        entry.name.as_bytes() == name || (!name.is_empty() && entry.alias.as_bytes() == name)
    })
}

/// The options that were given for one listener, one bridge or the broker.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Seen([u64; 3]);

impl Seen {
    pub(crate) const NONE: Self = Self([0; 3]);

    /// Marks an option by its place in the table. Returns `true` if it was marked
    /// before.
    pub(crate) fn mark(&mut self, index: usize) -> bool {
        let bit = 1_u64 << (index % 64);
        self.0.get_mut(index / 64).is_some_and(|word| {
            let was_marked = *word & bit != 0;
            *word |= bit;
            was_marked
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_fit() {
        assert!(OPTIONS.len() <= 192);
        for (index, entry) in OPTIONS.iter().enumerate() {
            assert_eq!(
                find(entry.name.as_bytes()).map(|(index, _)| index),
                Some(index),
                "{}",
                entry.name
            );
            if !entry.alias.is_empty() {
                let found = find(entry.alias.as_bytes()).map(|(index, _)| index);
                assert_eq!(found, Some(index), "{}", entry.alias);
            }
        }
        assert!(find(b"").is_none());
        assert!(find(b"Listener").is_none());
    }

    #[test]
    fn versions() {
        let known = |name: &str, version| find(name.as_bytes()).unwrap().1.is_known_to(version);
        let versions = [Version::Unknown, Version::V1_6, V2_0, V2_1];
        assert_eq!(versions.map(|v| known("port", v)), [true; 4]);
        assert_eq!(versions.map(|v| known("plugin", v)), [false, false, true, true]);
        assert_eq!(versions.map(|v| known("plugin_use", v)), [false, false, false, true]);
        assert_eq!(versions.map(|v| known("trace_level", v)), [false, true, false, false]);
    }

    #[test]
    fn marks() {
        let mut seen = Seen::NONE;
        for index in [0, 63, 64, 191] {
            assert!(!seen.mark(index));
            assert!(seen.mark(index));
        }
        assert!(!seen.mark(1));
        assert!(!seen.mark(192));
    }
}
