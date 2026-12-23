//! The names that a configuration file of the bus can have.

macro_rules! items {
    ($($variant:ident $name:literal,)*) => {
        /// An element, an attribute or a limit that this crate knows.
        ///
        /// `user` is both an element and an attribute.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Item {
            $(#[doc = concat!("`", $name, "`")] $variant,)*
        }

        const ALL: &[(Item, &str)] = &[$((Item::$variant, $name),)*];

        impl Item {
            /// The name as it is written in the file.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }
        }
    };
}

items! {
    // Attributes. Their numbers are places in an array, see `ATTRIBUTES`.
    Context "context",
    User "user",
    Group "group",
    AtConsole "at_console",
    Own "own",
    OwnPrefix "own_prefix",
    SendInterface "send_interface",
    SendMember "send_member",
    SendError "send_error",
    SendBroadcast "send_broadcast",
    SendDestination "send_destination",
    SendDestinationPrefix "send_destination_prefix",
    SendType "send_type",
    SendPath "send_path",
    SendRequestedReply "send_requested_reply",
    ReceiveInterface "receive_interface",
    ReceiveMember "receive_member",
    ReceiveError "receive_error",
    ReceiveSender "receive_sender",
    ReceiveType "receive_type",
    ReceivePath "receive_path",
    ReceiveRequestedReply "receive_requested_reply",
    Eavesdrop "eavesdrop",
    MinFds "min_fds",
    MaxFds "max_fds",
    Log "log",
    IgnoreMissing "ignore_missing",
    IfSelinuxEnabled "if_selinux_enabled",
    SelinuxRootRelative "selinux_root_relative",
    Name "name",
    Mode "mode",

    // Elements.
    BusConfig "busconfig",
    Type "type",
    Include "include",
    IncludeDir "includedir",
    Fork "fork",
    KeepUmask "keep_umask",
    Syslog "syslog",
    PidFile "pidfile",
    AllowAnonymous "allow_anonymous",
    Listen "listen",
    Auth "auth",
    ServiceDir "servicedir",
    StandardSessionServiceDirs "standard_session_servicedirs",
    StandardSystemServiceDirs "standard_system_servicedirs",
    ServiceHelper "servicehelper",
    Limit "limit",
    Policy "policy",
    Allow "allow",
    Deny "deny",
    Selinux "selinux",
    Associate "associate",
    Apparmor "apparmor",

    // Limits.
    MaxIncomingBytes "max_incoming_bytes",
    MaxIncomingUnixFds "max_incoming_unix_fds",
    MaxOutgoingBytes "max_outgoing_bytes",
    MaxOutgoingUnixFds "max_outgoing_unix_fds",
    MaxMessageSize "max_message_size",
    MaxMessageUnixFds "max_message_unix_fds",
    ServiceStartTimeout "service_start_timeout",
    AuthTimeout "auth_timeout",
    PendingFdTimeout "pending_fd_timeout",
    MaxCompletedConnections "max_completed_connections",
    MaxIncompleteConnections "max_incomplete_connections",
    MaxConnectionsPerUser "max_connections_per_user",
    MaxPendingServiceStarts "max_pending_service_starts",
    MaxNamesPerConnection "max_names_per_connection",
    MaxMatchRulesPerConnection "max_match_rules_per_connection",
    MaxRepliesPerConnection "max_replies_per_connection",
    ReplyTimeout "reply_timeout",
    MaxContainers "max_containers",
    MaxContainersPerUser "max_containers_per_user",
    MaxConnectionsPerContainer "max_connections_per_container",
    MaxContainerMetadataBytes "max_container_metadata_bytes",
}

/// The number of attributes. They come first in the list.
pub(crate) const ATTRIBUTES: usize = Item::Mode as usize + 1;
const FIRST_LIMIT: usize = Item::MaxIncomingBytes as usize;

fn find(items: Option<&[(Item, &str)]>, name: &str) -> Option<Item> {
    items
        .unwrap_or_default()
        .iter()
        .find(|(_, known)| *known == name)
        .map(|(item, _)| *item)
}

impl Item {
    pub(crate) fn attributes() -> impl Iterator<Item = Self> {
        ALL.iter().take(ATTRIBUTES).map(|(item, _)| *item)
    }

    pub(crate) fn attribute(name: &str) -> Option<Self> {
        find(ALL.get(..ATTRIBUTES), name)
    }

    pub(crate) fn element(name: &str) -> Option<Self> {
        if name == Self::User.name() {
            return Some(Self::User);
        }
        find(ALL.get(ATTRIBUTES..FIRST_LIMIT), name)
    }

    pub(crate) fn limit(name: &str) -> Option<Self> {
        find(ALL.get(FIRST_LIMIT..), name)
    }

    /// Whether this attribute has a meaning in that element.
    pub(crate) fn belongs_to(self, element: Self) -> bool {
        match element {
            Self::Policy => matches!(
                self,
                Self::Context | Self::User | Self::Group | Self::AtConsole
            ),
            Self::Allow | Self::Deny => {
                !matches!(self, Self::Context | Self::AtConsole)
                    && (self as usize) <= Self::Log as usize
            }
            Self::Include => matches!(
                self,
                Self::IgnoreMissing | Self::IfSelinuxEnabled | Self::SelinuxRootRelative
            ),
            Self::Limit => matches!(self, Self::Name),
            Self::Apparmor => matches!(self, Self::Mode),
            Self::Associate => matches!(self, Self::Own | Self::Context),
            _ => false,
        }
    }

    /// Whether this element stands directly in `busconfig`.
    pub(crate) fn is_setting(self) -> bool {
        self == Self::User
            || ((ATTRIBUTES..FIRST_LIMIT).contains(&(self as usize))
                && !matches!(
                    self,
                    Self::BusConfig | Self::Allow | Self::Deny | Self::Associate
                ))
    }

    /// Whether an element has text, or could have some.
    pub(crate) fn has_text(self) -> bool {
        self.is_setting()
            && !matches!(
                self,
                Self::Policy
                    | Self::Selinux
                    | Self::Apparmor
                    | Self::AllowAnonymous
                    | Self::Fork
                    | Self::KeepUmask
                    | Self::Syslog
                    | Self::StandardSessionServiceDirs
                    | Self::StandardSystemServiceDirs
            )
    }

    /// Whether the element belongs into the main file of a bus, not into a file for
    /// one service.
    pub(crate) fn is_main(self) -> bool {
        matches!(
            self,
            Self::Type
                | Self::User
                | Self::Listen
                | Self::Auth
                | Self::Fork
                | Self::IncludeDir
                | Self::PidFile
                | Self::ServiceDir
                | Self::StandardSessionServiceDirs
                | Self::StandardSystemServiceDirs
                | Self::ServiceHelper
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        assert_eq!(ATTRIBUTES, 31);
        assert_eq!(Item::attribute("mode"), Some(Item::Mode));
        assert_eq!(Item::attribute("busconfig"), None);
        assert_eq!(Item::attribute("Own"), None);
        assert_eq!(Item::element("user"), Some(Item::User));
        assert_eq!(Item::element("group"), None);
        assert_eq!(Item::element("busconfig"), Some(Item::BusConfig));
        assert_eq!(Item::element("apparmor"), Some(Item::Apparmor));
        assert_eq!(Item::element("reply_timeout"), None);
        assert_eq!(
            Item::limit("max_incoming_bytes"),
            Some(Item::MaxIncomingBytes)
        );
        assert_eq!(Item::limit("apparmor"), None);
    }

    #[test]
    fn places() {
        assert!(Item::Own.belongs_to(Item::Allow));
        assert!(Item::Own.belongs_to(Item::Associate));
        assert!(!Item::Own.belongs_to(Item::Policy));
        assert!(Item::User.belongs_to(Item::Policy));
        assert!(Item::User.belongs_to(Item::Deny));
        assert!(Item::Log.belongs_to(Item::Deny));
        assert!(!Item::Context.belongs_to(Item::Deny));
        assert!(!Item::Name.belongs_to(Item::Allow));
        assert!(!Item::Name.belongs_to(Item::Listen));

        assert!(Item::User.is_setting() && Item::User.has_text());
        assert!(Item::Policy.is_setting() && !Item::Policy.has_text());
        assert!(!Item::Allow.is_setting());
        assert!(!Item::Group.is_setting());
        assert!(!Item::MaxMessageSize.is_setting());
    }

    #[test]
    fn every_name_occurs_once_in_its_group() {
        for (index, (item, name)) in ALL.iter().enumerate() {
            assert_eq!(*item as usize, index);
            assert_eq!(item.name(), *name);
            let same = ALL.iter().filter(|(_, other)| other == name).count();
            assert_eq!(same, 1, "{name}");
        }
    }
}
