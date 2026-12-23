//! What the caller supplies.
//!
//! No type here prints a name, a value or an address. `Debug` shows lengths only.

use core::fmt;

/// One key of OCPP 1.6, as in the answer to `GetConfiguration`.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    pub(crate) name: &'a str,
    pub(crate) value: Option<&'a str>,
    pub(crate) read_only: bool,
    pub(crate) known: bool,
}

impl<'a> Key<'a> {
    /// A key of the list `configurationKey`. The value is `None` if the station sent none.
    #[must_use]
    pub const fn new(name: &'a str, value: Option<&'a str>, read_only: bool) -> Self {
        Self {
            name,
            value,
            read_only,
            known: true,
        }
    }

    /// A key of the list `unknownKey`: the station does not know it. It is judged like one
    /// that was not supplied, not like one without a value.
    #[must_use]
    pub const fn unknown(name: &'a str) -> Self {
        Self {
            name,
            value: None,
            read_only: false,
            known: false,
        }
    }
}

impl fmt::Debug for Key<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("name_len", &self.name.len())
            .field("value_len", &self.value.map(str::len))
            .field("read_only", &self.read_only)
            .field("known", &self.known)
            .finish()
    }
}

/// Which value of a variable it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Attribute {
    /// The value in use. Also meant if a message names none.
    #[default]
    Actual,
    /// The wanted value.
    Target,
    /// The lowest value that may be set.
    MinSet,
    /// The highest value that may be set.
    MaxSet,
}

/// What a variable allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Mutability {
    /// It can only be read.
    ReadOnly,
    /// It can only be written, like a password.
    WriteOnly,
    /// Both.
    ReadWrite,
}

/// One variable of a component of OCPP 2.0.1 or 2.1, as in a report of the device model.
#[derive(Clone, Copy)]
pub struct Variable<'a> {
    pub(crate) component: &'a str,
    pub(crate) component_instance: Option<&'a str>,
    pub(crate) evse: Option<i32>,
    pub(crate) connector: Option<i32>,
    pub(crate) name: &'a str,
    pub(crate) instance: Option<&'a str>,
    pub(crate) attribute: Attribute,
    pub(crate) mutability: Option<Mutability>,
    pub(crate) value: Option<&'a str>,
}

impl<'a> Variable<'a> {
    /// The value `Actual` of a variable. It is `None` if the station sent none.
    #[must_use]
    pub const fn new(component: &'a str, variable: &'a str, value: Option<&'a str>) -> Self {
        Self {
            component,
            component_instance: None,
            evse: None,
            connector: None,
            name: variable,
            instance: None,
            attribute: Attribute::Actual,
            mutability: None,
            value,
        }
    }

    /// Instance of the component. For `NetworkConfiguration` this is the number of the slot.
    #[must_use]
    pub const fn with_component_instance(mut self, instance: &'a str) -> Self {
        self.component_instance = Some(instance);
        self
    }

    /// The charging point that the component belongs to.
    #[must_use]
    pub const fn with_evse(mut self, evse: i32) -> Self {
        self.evse = Some(evse);
        self
    }

    /// The connector that the component belongs to.
    #[must_use]
    pub const fn with_connector(mut self, connector: i32) -> Self {
        self.connector = Some(connector);
        self
    }

    /// Instance of the variable, for example `TransactionEvent` for `MessageAttempts`.
    #[must_use]
    pub const fn with_variable_instance(mut self, instance: &'a str) -> Self {
        self.instance = Some(instance);
        self
    }

    /// Another value than the one in use.
    #[must_use]
    pub const fn with_attribute(mut self, attribute: Attribute) -> Self {
        self.attribute = attribute;
        self
    }

    /// What the station says about reading and writing.
    #[must_use]
    pub const fn with_mutability(mut self, mutability: Mutability) -> Self {
        self.mutability = Some(mutability);
        self
    }
}

impl fmt::Debug for Variable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variable")
            .field("component_len", &self.component.len())
            .field("name_len", &self.name.len())
            .field("value_len", &self.value.map(str::len))
            .field("attribute", &self.attribute)
            .field("mutability", &self.mutability)
            .finish_non_exhaustive()
    }
}

/// One network connection profile of OCPP 2.0.1 or 2.1, as in `SetNetworkProfile`.
#[derive(Clone, Copy)]
pub struct ConnectionProfile<'a> {
    pub(crate) slot: i32,
    pub(crate) address: &'a str,
    pub(crate) security_profile: i32,
    pub(crate) vpn: Option<&'a str>,
}

impl<'a> ConnectionProfile<'a> {
    /// `slot` is `configurationSlot`, `address` is `ocppCsmsUrl`.
    #[must_use]
    pub const fn new(slot: i32, address: &'a str, security_profile: i32) -> Self {
        Self {
            slot,
            address,
            security_profile,
            vpn: None,
        }
    }

    /// The connection goes through a VPN of this type: `IKEv2`, `IPSec`, `L2TP` or `PPTP`.
    #[must_use]
    pub const fn with_vpn(mut self, kind: &'a str) -> Self {
        self.vpn = Some(kind);
        self
    }
}

impl fmt::Debug for ConnectionProfile<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionProfile")
            .field("address_len", &self.address.len())
            .field("has_vpn", &self.vpn.is_some())
            .finish_non_exhaustive()
    }
}

/// What the caller knows about a password.
#[derive(Clone, Copy)]
pub(crate) enum Password<'a> {
    Unstated,
    Absent,
    Stated(&'a str),
}

impl fmt::Debug for Password<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unstated => "unstated",
            Self::Absent => "absent",
            Self::Stated(_) => "stated",
        })
    }
}

/// What the caller knows about the station that no setting shows.
///
/// Everything is optional. What is not stated gives an Info where it matters.
#[derive(Clone, Copy)]
pub struct Setup<'a> {
    pub(crate) identity: Option<&'a str>,
    pub(crate) authorization_key: Password<'a>,
    pub(crate) basic_auth_password: Password<'a>,
    pub(crate) address: Option<&'a str>,
    pub(crate) private_network: bool,
    pub(crate) free_charging: bool,
    pub(crate) station_certificate: Option<bool>,
    pub(crate) signed_firmware: Option<bool>,
    pub(crate) security_events: Option<bool>,
}

impl<'a> Setup<'a> {
    /// Nothing is stated.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            identity: None,
            authorization_key: Password::Unstated,
            basic_auth_password: Password::Unstated,
            address: None,
            private_network: false,
            free_charging: false,
            station_certificate: None,
            signed_firmware: None,
            security_events: None,
        }
    }

    /// The identity of the station. It is only compared with the password.
    #[must_use]
    pub const fn with_identity(mut self, identity: &'a str) -> Self {
        self.identity = Some(identity);
        self
    }

    /// The password as it is written in `AuthorizationKey` of OCPP 1.6, in hexadecimal
    /// digits.
    #[must_use]
    pub const fn with_authorization_key(mut self, digits: &'a str) -> Self {
        self.authorization_key = Password::Stated(digits);
        self
    }

    /// The password as it is written in `BasicAuthPassword` of OCPP 2.0.1 and 2.1.
    #[must_use]
    pub const fn with_basic_auth_password(mut self, password: &'a str) -> Self {
        self.basic_auth_password = Password::Stated(password);
        self
    }

    /// The station has no password.
    #[must_use]
    pub const fn without_password(mut self) -> Self {
        self.authorization_key = Password::Absent;
        self.basic_auth_password = Password::Absent;
        self
    }

    /// The address of the central system. OCPP 1.6 has no key for it. For OCPP 2.x, it is
    /// only used if there is no connection profile.
    #[must_use]
    pub const fn with_central_system(mut self, address: &'a str) -> Self {
        self.address = Some(address);
        self
    }

    /// The whole way to the central system is a network of the operator or an encrypted VPN.
    /// State this only if you have checked it; a mobile network alone is not enough.
    #[must_use]
    pub const fn with_private_network(mut self) -> Self {
        self.private_network = true;
        self
    }

    /// Everybody may charge, on purpose and without paying.
    #[must_use]
    pub const fn with_free_charging(mut self) -> Self {
        self.free_charging = true;
        self
    }

    /// Whether the station has a certificate of its own for the central system.
    #[must_use]
    pub const fn with_station_certificate(mut self, installed: bool) -> Self {
        self.station_certificate = Some(installed);
        self
    }

    /// Whether the station refuses every new firmware without a valid signature.
    #[must_use]
    pub const fn with_signed_firmware(mut self, checked: bool) -> Self {
        self.signed_firmware = Some(checked);
        self
    }

    /// Whether the station sends security events to the central system.
    #[must_use]
    pub const fn with_security_events(mut self, sent: bool) -> Self {
        self.security_events = Some(sent);
        self
    }
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Setup<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Setup")
            .field("has_identity", &self.identity.is_some())
            .field("authorization_key", &self.authorization_key)
            .field("basic_auth_password", &self.basic_auth_password)
            .field("has_address", &self.address.is_some())
            .field("private_network", &self.private_network)
            .field("free_charging", &self.free_charging)
            .field("station_certificate", &self.station_certificate)
            .field("signed_firmware", &self.signed_firmware)
            .field("security_events", &self.security_events)
            .finish()
    }
}
