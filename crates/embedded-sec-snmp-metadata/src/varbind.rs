//! Variable bindings (RFC 3416 §3, `VarBind` / `VarBindList`, paraphrased).
//!
//! Values are reduced to metadata: numeric values of counters, gauges, time
//! ticks and integers are kept; OCTET STRING, Opaque and IpAddress values are
//! reported by length or presence only, because they routinely carry
//! identifiers or configuration secrets.

use core::fmt;
use core::iter::FusedIterator;

use crate::ber::{self, tag, Reader, Tlv};
use crate::{Error, Limits, Oid};

/// Metadata of a variable-binding value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Value<'a> {
    /// INTEGER / Integer32.
    Integer(i64),
    /// OCTET STRING; content not retained.
    OctetString {
        /// Content length in octets.
        len: usize,
    },
    /// NULL (typical in request PDUs).
    Null,
    /// OBJECT IDENTIFIER value.
    ObjectIdentifier(Oid<'a>),
    /// IpAddress (four octets, not retained: identifiers are personal data).
    IpAddress,
    /// Counter32.
    Counter32(u32),
    /// Gauge32 / Unsigned32.
    Gauge32(u32),
    /// TimeTicks (hundredths of a second).
    TimeTicks(u32),
    /// Opaque; content not retained.
    Opaque {
        /// Content length in octets.
        len: usize,
    },
    /// Counter64.
    Counter64(u64),
    /// noSuchObject exception.
    NoSuchObject,
    /// noSuchInstance exception.
    NoSuchInstance,
    /// endOfMibView exception.
    EndOfMibView,
    /// Any other tag (obsolete NsapAddress/UInteger32 or unassigned); content
    /// not interpreted.
    Unknown {
        /// Identifier octet.
        tag: u8,
        /// Content length in octets.
        len: usize,
    },
}

impl<'a> Value<'a> {
    pub(crate) fn from_tlv(tlv: Tlv<'a>, max_oid_arcs: usize) -> Result<Self, Error> {
        let content = tlv.content();
        let value = match tlv.tag() {
            tag::INTEGER => Self::Integer(ber::decode_i64(content)?),
            tag::OCTET_STRING => Self::OctetString { len: content.len() },
            tag::NULL => {
                require_empty(content)?;
                Self::Null
            }
            tag::OBJECT_IDENTIFIER => {
                Self::ObjectIdentifier(Oid::from_ber_content(content, max_oid_arcs)?)
            }
            tag::IP_ADDRESS => {
                if content.len() != 4 {
                    return Err(Error::InvalidIpAddress);
                }
                Self::IpAddress
            }
            tag::COUNTER32 => Self::Counter32(ber::decode_u32(content)?),
            tag::GAUGE32 => Self::Gauge32(ber::decode_u32(content)?),
            tag::TIME_TICKS => Self::TimeTicks(ber::decode_u32(content)?),
            tag::OPAQUE => Self::Opaque { len: content.len() },
            tag::COUNTER64 => Self::Counter64(ber::decode_u64(content)?),
            tag::NO_SUCH_OBJECT => {
                require_empty(content)?;
                Self::NoSuchObject
            }
            tag::NO_SUCH_INSTANCE => {
                require_empty(content)?;
                Self::NoSuchInstance
            }
            tag::END_OF_MIB_VIEW => {
                require_empty(content)?;
                Self::EndOfMibView
            }
            other => Self::Unknown {
                tag: other,
                len: content.len(),
            },
        };
        Ok(value)
    }
}

fn require_empty(content: &[u8]) -> Result<(), Error> {
    if content.is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidNull)
    }
}

/// One variable binding: requested/returned OID plus value metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VarBind<'a> {
    name: Oid<'a>,
    value: Value<'a>,
}

impl<'a> VarBind<'a> {
    /// The variable name (OID).
    #[must_use]
    pub const fn name(&self) -> Oid<'a> {
        self.name
    }

    /// Value metadata.
    #[must_use]
    pub const fn value(&self) -> Value<'a> {
        self.value
    }
}

/// A validated variable-binding list.
///
/// Every binding was validated when the enclosing message was parsed;
/// [`VarBindList::iter`] decodes them again lazily without allocating.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VarBindList<'a> {
    reader: Reader<'a>,
    count: usize,
    max_varbinds: usize,
    max_oid_arcs: usize,
}

impl<'a> VarBindList<'a> {
    /// Validates every binding in `reader` against `limits`.
    pub(crate) fn parse(reader: Reader<'a>, limits: &Limits) -> Result<Self, Error> {
        let mut list = Self {
            reader,
            count: 0,
            max_varbinds: limits.max_varbinds,
            max_oid_arcs: limits.max_oid_arcs,
        };
        let mut count: usize = 0;
        for item in list.iter() {
            item?;
            count = count.saturating_add(1);
        }
        list.count = count;
        Ok(list)
    }

    /// An empty list (used for PDUs whose body is not interpreted).
    pub(crate) const fn empty() -> Self {
        Self {
            reader: Reader::new(&[]),
            count: 0,
            max_varbinds: 0,
            max_oid_arcs: 0,
        }
    }

    /// Number of bindings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether the list has no bindings.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Lazy iterator over the bindings.
    #[must_use]
    pub const fn iter(&self) -> VarBinds<'a> {
        VarBinds {
            reader: self.reader,
            yielded: 0,
            max_varbinds: self.max_varbinds,
            max_oid_arcs: self.max_oid_arcs,
            done: false,
        }
    }
}

impl fmt::Debug for VarBindList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VarBindList")
            .field("count", &self.count)
            .finish()
    }
}

impl<'a> IntoIterator for &VarBindList<'a> {
    type Item = Result<VarBind<'a>, Error>;
    type IntoIter = VarBinds<'a>;

    fn into_iter(self) -> VarBinds<'a> {
        self.iter()
    }
}

/// Lazy, bounded iterator over variable bindings.
///
/// Yields at most `max_varbinds` bindings; one more binding yields
/// `Err(Error::TooManyVarBinds)`. After the first error the iterator is fused.
#[derive(Clone)]
pub struct VarBinds<'a> {
    reader: Reader<'a>,
    yielded: usize,
    max_varbinds: usize,
    max_oid_arcs: usize,
    done: bool,
}

impl fmt::Debug for VarBinds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VarBinds")
            .field("yielded", &self.yielded)
            .field("done", &self.done)
            .finish()
    }
}

impl<'a> Iterator for VarBinds<'a> {
    type Item = Result<VarBind<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.reader.is_empty() {
            return None;
        }
        if self.yielded >= self.max_varbinds {
            self.done = true;
            return Some(Err(Error::TooManyVarBinds));
        }
        match parse_varbind(&mut self.reader, self.max_oid_arcs) {
            Ok(binding) => {
                self.yielded = self.yielded.saturating_add(1);
                Some(Ok(binding))
            }
            Err(error) => {
                self.done = true;
                Some(Err(error))
            }
        }
    }
}

impl FusedIterator for VarBinds<'_> {}

fn parse_varbind<'a>(reader: &mut Reader<'a>, max_oid_arcs: usize) -> Result<VarBind<'a>, Error> {
    let mut seq = reader.enter(tag::SEQUENCE)?;
    let name = Oid::from_ber_content(seq.expect(tag::OBJECT_IDENTIFIER)?, max_oid_arcs)?;
    let value = Value::from_tlv(seq.read()?, max_oid_arcs)?;
    seq.finish()?;
    Ok(VarBind { name, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(bytes: &[u8]) -> Result<Value<'_>, Error> {
        let (tlv, _) = ber::read_tlv(bytes)?;
        Value::from_tlv(tlv, 128)
    }

    #[test]
    fn value_kinds() {
        assert_eq!(value(&[0x02, 0x01, 0xFF]), Ok(Value::Integer(-1)));
        assert_eq!(value(&[0x04, 0x03, 1, 2, 3]), Ok(Value::OctetString { len: 3 }));
        assert_eq!(value(&[0x05, 0x00]), Ok(Value::Null));
        assert_eq!(value(&[0x40, 0x04, 192, 0, 2, 1]), Ok(Value::IpAddress));
        assert_eq!(value(&[0x41, 0x02, 0x01, 0x00]), Ok(Value::Counter32(256)));
        assert_eq!(value(&[0x42, 0x01, 0x07]), Ok(Value::Gauge32(7)));
        assert_eq!(value(&[0x43, 0x02, 0x00, 0x80]), Ok(Value::TimeTicks(128)));
        assert_eq!(value(&[0x44, 0x02, 0x9F, 0x78]), Ok(Value::Opaque { len: 2 }));
        assert_eq!(value(&[0x46, 0x01, 0x05]), Ok(Value::Counter64(5)));
        assert_eq!(value(&[0x80, 0x00]), Ok(Value::NoSuchObject));
        assert_eq!(value(&[0x81, 0x00]), Ok(Value::NoSuchInstance));
        assert_eq!(value(&[0x82, 0x00]), Ok(Value::EndOfMibView));
        assert_eq!(
            value(&[0x45, 0x01, 0x00]),
            Ok(Value::Unknown { tag: 0x45, len: 1 })
        );
    }

    #[test]
    fn value_errors() {
        assert_eq!(value(&[0x05, 0x01, 0x00]), Err(Error::InvalidNull));
        assert_eq!(value(&[0x80, 0x01, 0x00]), Err(Error::InvalidNull));
        assert_eq!(value(&[0x40, 0x03, 1, 2, 3]), Err(Error::InvalidIpAddress));
        // Counter32 encoded as negative.
        assert_eq!(value(&[0x41, 0x01, 0xFF]), Err(Error::ValueOutOfRange));
        // Counter32 above u32::MAX (0x01_0000_0000).
        assert_eq!(
            value(&[0x41, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(Error::ValueOutOfRange)
        );
    }

    #[test]
    fn iterator_limit_and_fuse() {
        // Two bindings: { 1.3 = NULL } twice.
        let bytes = [
            0x30, 0x05, 0x06, 0x01, 0x2B, 0x05, 0x00, //
            0x30, 0x05, 0x06, 0x01, 0x2B, 0x05, 0x00,
        ];
        let mut limits = Limits::DEFAULT;
        limits.max_varbinds = 2;
        let list = VarBindList::parse(Reader::new(&bytes), &limits).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().filter(Result::is_ok).count(), 2);

        limits.max_varbinds = 1;
        assert_eq!(
            VarBindList::parse(Reader::new(&bytes), &limits),
            Err(Error::TooManyVarBinds)
        );
        let partial = VarBindList {
            reader: Reader::new(&bytes),
            count: 0,
            max_varbinds: 1,
            max_oid_arcs: 128,
        };
        let mut iter = partial.iter();
        assert!(matches!(iter.next(), Some(Ok(_))));
        assert_eq!(iter.next(), Some(Err(Error::TooManyVarBinds)));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn varbind_with_trailing_element_is_rejected() {
        // SEQUENCE { OID 1.3, NULL, NULL }
        let bytes = [0x30, 0x07, 0x06, 0x01, 0x2B, 0x05, 0x00, 0x05, 0x00];
        assert_eq!(
            VarBindList::parse(Reader::new(&bytes), &Limits::DEFAULT),
            Err(Error::TrailingData)
        );
    }

    #[test]
    fn empty_list() {
        let list = VarBindList::parse(Reader::new(&[]), &Limits::DEFAULT).unwrap();
        assert!(list.is_empty());
        assert_eq!(list.iter().next(), None);
    }
}
