//! Optional `serde::Serialize` implementations (feature `serde`).
//!
//! Implemented by hand (no derive macro dependency). Deserialization is not
//! offered: inventories should only be built through validated observations.
//! `BoundedText` serializes as bytes (`serialize_bytes`); how bytes appear
//! depends on the serializer (e.g. a JSON array of numbers).

use serde::ser::{Serialize, SerializeStruct, Serializer};

use crate::record::{ChangeSet, PortState, ServiceKey, ServiceRecord, SourceId, Transport};
use crate::text::{AuthorizationRef, BoundedText, Label};

impl<const N: usize> Serialize for Label<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for AuthorizationRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<const N: usize> Serialize for BoundedText<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl Serialize for Transport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for PortState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for SourceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.0)
    }
}

impl Serialize for ChangeSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.bits())
    }
}

impl Serialize for ServiceKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("ServiceKey", 3)?;
        st.serialize_field("addr", &self.addr())?;
        st.serialize_field("transport", &self.transport())?;
        st.serialize_field("port", &self.port())?;
        st.end()
    }
}

impl Serialize for ServiceRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("ServiceRecord", 12)?;
        st.serialize_field("key", self.key())?;
        st.serialize_field("state", &self.state())?;
        st.serialize_field("protocol", &self.protocol())?;
        st.serialize_field("tls", &self.tls())?;
        st.serialize_field("product", &self.product())?;
        st.serialize_field("version", &self.version())?;
        st.serialize_field("banner", &self.banner())?;
        st.serialize_field("first_seen", &self.first_seen())?;
        st.serialize_field("last_seen", &self.last_seen())?;
        st.serialize_field("source", &self.source())?;
        st.serialize_field("authorization", self.authorization())?;
        st.serialize_field("change_count", &self.change_count())?;
        st.end()
    }
}
