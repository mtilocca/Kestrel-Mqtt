//! MQTT 5 properties (spec section 2.2.2).
//!
//! Most MQTT 5 packets carry an optional list of "properties": small typed
//! key/value fields such as Session Expiry Interval or Reason String.
//! On the wire a property block looks like this:
//!
//! ```text
//! ┌──────────────────┬────┬─────────┬────┬─────────┬─────┐
//! │ Property Length  │ id │ value   │ id │ value   │ ... │
//! │ (var int, bytes) │ 1B │ depends │ 1B │ depends │     │
//! │                  │    │ on id   │    │ on id   │     │
//! └──────────────────┴────┴─────────┴────┴─────────┴─────┘
//! ```
//!
//! The code is in three layers:
//!
//! 1. [`PropertyId`]: which property it is (one byte).
//! 2. [`Property`]: an id plus its typed value, read and written one at a time.
//!    Generic validation lives here (e.g. "a boolean byte must be 0 or 1").
//! 3. Per-packet structs (e.g. `DisconnectProperties` in `packet/disconnect.rs`)
//!    turn a list of `Property` into named fields and enforce the per-packet
//!    rules: "is this property allowed here?" and "at most once".

use alloc::string::String;
use bytes::{BufMut, Bytes, BytesMut};

use crate::macros::byte_enum;
use crate::primitives::{
    read_binary, read_string, read_string_pair, read_u8, read_u16, read_u32, read_var_int,
    var_int_len, write_binary, write_string, write_string_pair, write_var_int,
};
use crate::{DecodeError, EncodeError};

/// Converts a rejected byte into our error. Passed to `byte_enum!` below.
fn invalid_property_id(byte: u8) -> DecodeError {
    DecodeError::InvalidPropertyId(u32::from(byte))
}

byte_enum! {
    /// Identifier of an MQTT 5 property (spec table 2-4).
    pub enum PropertyId, error = invalid_property_id;

    /// Byte (0 or 1): is the payload UTF-8? PUBLISH, Will.
    PayloadFormatIndicator = 0x01,
    /// Four-byte integer, seconds. PUBLISH, Will.
    MessageExpiryInterval = 0x02,
    /// UTF-8 string (MIME type). PUBLISH, Will.
    ContentType = 0x03,
    /// UTF-8 string (topic name). PUBLISH, Will.
    ResponseTopic = 0x08,
    /// Binary data. PUBLISH, Will.
    CorrelationData = 0x09,
    /// Variable byte integer, 1..=268,435,455. PUBLISH, SUBSCRIBE.
    SubscriptionIdentifier = 0x0B,
    /// Four-byte integer, seconds. CONNECT, CONNACK, DISCONNECT.
    SessionExpiryInterval = 0x11,
    /// UTF-8 string. CONNACK.
    AssignedClientIdentifier = 0x12,
    /// Two-byte integer, seconds. CONNACK.
    ServerKeepAlive = 0x13,
    /// UTF-8 string. CONNECT, CONNACK, AUTH.
    AuthenticationMethod = 0x15,
    /// Binary data. CONNECT, CONNACK, AUTH.
    AuthenticationData = 0x16,
    /// Byte (0 or 1). CONNECT.
    RequestProblemInformation = 0x17,
    /// Four-byte integer, seconds. Will.
    WillDelayInterval = 0x18,
    /// Byte (0 or 1). CONNECT.
    RequestResponseInformation = 0x19,
    /// UTF-8 string. CONNACK.
    ResponseInformation = 0x1A,
    /// UTF-8 string. CONNACK, DISCONNECT.
    ServerReference = 0x1C,
    /// UTF-8 string, human readable. All acks, DISCONNECT, AUTH.
    ReasonString = 0x1F,
    /// Two-byte integer, not 0. CONNECT, CONNACK.
    ReceiveMaximum = 0x21,
    /// Two-byte integer. CONNECT, CONNACK.
    TopicAliasMaximum = 0x22,
    /// Two-byte integer, not 0. PUBLISH.
    TopicAlias = 0x23,
    /// Byte (0 or 1). CONNACK.
    MaximumQos = 0x24,
    /// Byte (0 or 1). CONNACK.
    RetainAvailable = 0x25,
    /// UTF-8 string pair. Every packet with properties; may repeat.
    UserProperty = 0x26,
    /// Four-byte integer, not 0. CONNECT, CONNACK.
    MaximumPacketSize = 0x27,
    /// Byte (0 or 1). CONNACK.
    WildcardSubscriptionAvailable = 0x28,
    /// Byte (0 or 1). CONNACK.
    SubscriptionIdentifierAvailable = 0x29,
    /// Byte (0 or 1). CONNACK.
    SharedSubscriptionAvailable = 0x2A,
}

/// One property: its identifier and a value of the right type.
///
/// Each variant *is* the id, and the data inside it is the value, so a
/// `ReceiveMaximum` can't accidentally hold a string. `Bytes` is used for
/// binary data so it can share memory with the packet buffer (no copy).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "`UserProperty` is the name the MQTT spec uses"
)]
pub(crate) enum Property {
    PayloadFormatIndicator(bool),
    MessageExpiryInterval(u32),
    ContentType(String),
    ResponseTopic(String),
    CorrelationData(Bytes),
    SubscriptionIdentifier(u32),
    SessionExpiryInterval(u32),
    AssignedClientIdentifier(String),
    ServerKeepAlive(u16),
    AuthenticationMethod(String),
    AuthenticationData(Bytes),
    RequestProblemInformation(bool),
    WillDelayInterval(u32),
    RequestResponseInformation(bool),
    ResponseInformation(String),
    ServerReference(String),
    ReasonString(String),
    ReceiveMaximum(u16),
    TopicAliasMaximum(u16),
    TopicAlias(u16),
    MaximumQos(u8),
    RetainAvailable(bool),
    UserProperty(String, String),
    MaximumPacketSize(u32),
    WildcardSubscriptionAvailable(bool),
    SubscriptionIdentifierAvailable(bool),
    SharedSubscriptionAvailable(bool),
}

/// A *borrowed* view of a property's value, grouped by wire type.
///
/// The `<'a>` is a lifetime parameter: it says "the `&str` and `&[u8]`
/// inside point into some `Property` that lives at least as long as `'a`".
/// Borrowing lets us measure and write a property without cloning its strings.
enum Value<'a> {
    Byte(u8),
    U16(u16),
    U32(u32),
    VarInt(u32),
    Str(&'a str),
    Bin(&'a [u8]),
    Pair(&'a str, &'a str),
}

impl Property {
    /// Reads one property (id + value) from the front of `buf`.
    pub(crate) fn read(buf: &mut Bytes) -> Result<Self, DecodeError> {
        // `use PropertyId as P` is a local alias to keep the match readable.
        use PropertyId as P;

        // The id is formally a variable byte integer. All real ids are < 128
        // and fit in one byte, but a peer could send e.g. [0x80, 0x01] = 128.
        let raw_id = read_var_int(buf)?;
        let id = u8::try_from(raw_id)
            .map_err(|_| DecodeError::InvalidPropertyId(raw_id))
            .and_then(PropertyId::try_from)?;

        Ok(match id {
            P::PayloadFormatIndicator => Self::PayloadFormatIndicator(read_bool(buf, id)?),
            P::MessageExpiryInterval => Self::MessageExpiryInterval(read_u32(buf)?),
            P::ContentType => Self::ContentType(read_string(buf)?),
            P::ResponseTopic => Self::ResponseTopic(read_string(buf)?),
            P::CorrelationData => Self::CorrelationData(read_binary(buf)?),
            P::SubscriptionIdentifier => {
                Self::SubscriptionIdentifier(non_zero(read_var_int(buf)?, id)?)
            }
            P::SessionExpiryInterval => Self::SessionExpiryInterval(read_u32(buf)?),
            P::AssignedClientIdentifier => Self::AssignedClientIdentifier(read_string(buf)?),
            P::ServerKeepAlive => Self::ServerKeepAlive(read_u16(buf)?),
            P::AuthenticationMethod => Self::AuthenticationMethod(read_string(buf)?),
            P::AuthenticationData => Self::AuthenticationData(read_binary(buf)?),
            P::RequestProblemInformation => Self::RequestProblemInformation(read_bool(buf, id)?),
            P::WillDelayInterval => Self::WillDelayInterval(read_u32(buf)?),
            P::RequestResponseInformation => Self::RequestResponseInformation(read_bool(buf, id)?),
            P::ResponseInformation => Self::ResponseInformation(read_string(buf)?),
            P::ServerReference => Self::ServerReference(read_string(buf)?),
            P::ReasonString => Self::ReasonString(read_string(buf)?),
            P::ReceiveMaximum => Self::ReceiveMaximum(non_zero(read_u16(buf)?, id)?),
            P::TopicAliasMaximum => Self::TopicAliasMaximum(read_u16(buf)?),
            P::TopicAlias => Self::TopicAlias(non_zero(read_u16(buf)?, id)?),
            P::MaximumQos => Self::MaximumQos(u8::from(read_bool(buf, id)?)),
            P::RetainAvailable => Self::RetainAvailable(read_bool(buf, id)?),
            P::UserProperty => {
                let (name, value) = read_string_pair(buf)?;
                Self::UserProperty(name, value)
            }
            P::MaximumPacketSize => Self::MaximumPacketSize(non_zero(read_u32(buf)?, id)?),
            P::WildcardSubscriptionAvailable => {
                Self::WildcardSubscriptionAvailable(read_bool(buf, id)?)
            }
            P::SubscriptionIdentifierAvailable => {
                Self::SubscriptionIdentifierAvailable(read_bool(buf, id)?)
            }
            P::SharedSubscriptionAvailable => {
                Self::SharedSubscriptionAvailable(read_bool(buf, id)?)
            }
        })
    }

    /// Splits the property into its id and a borrowed view of its value.
    ///
    /// `&self` is borrowed for the lifetime of the returned `Value`, which is
    /// what the elided lifetime `'_` says: "the result borrows from `self`".
    fn parts(&self) -> (PropertyId, Value<'_>) {
        use PropertyId as P;
        match self {
            Self::PayloadFormatIndicator(v) => (P::PayloadFormatIndicator, bool_value(*v)),
            Self::MessageExpiryInterval(v) => (P::MessageExpiryInterval, Value::U32(*v)),
            Self::ContentType(v) => (P::ContentType, Value::Str(v)),
            Self::ResponseTopic(v) => (P::ResponseTopic, Value::Str(v)),
            Self::CorrelationData(v) => (P::CorrelationData, Value::Bin(v)),
            Self::SubscriptionIdentifier(v) => (P::SubscriptionIdentifier, Value::VarInt(*v)),
            Self::SessionExpiryInterval(v) => (P::SessionExpiryInterval, Value::U32(*v)),
            Self::AssignedClientIdentifier(v) => (P::AssignedClientIdentifier, Value::Str(v)),
            Self::ServerKeepAlive(v) => (P::ServerKeepAlive, Value::U16(*v)),
            Self::AuthenticationMethod(v) => (P::AuthenticationMethod, Value::Str(v)),
            Self::AuthenticationData(v) => (P::AuthenticationData, Value::Bin(v)),
            Self::RequestProblemInformation(v) => (P::RequestProblemInformation, bool_value(*v)),
            Self::WillDelayInterval(v) => (P::WillDelayInterval, Value::U32(*v)),
            Self::RequestResponseInformation(v) => (P::RequestResponseInformation, bool_value(*v)),
            Self::ResponseInformation(v) => (P::ResponseInformation, Value::Str(v)),
            Self::ServerReference(v) => (P::ServerReference, Value::Str(v)),
            Self::ReasonString(v) => (P::ReasonString, Value::Str(v)),
            Self::ReceiveMaximum(v) => (P::ReceiveMaximum, Value::U16(*v)),
            Self::TopicAliasMaximum(v) => (P::TopicAliasMaximum, Value::U16(*v)),
            Self::TopicAlias(v) => (P::TopicAlias, Value::U16(*v)),
            Self::MaximumQos(v) => (P::MaximumQos, Value::Byte(*v)),
            Self::RetainAvailable(v) => (P::RetainAvailable, bool_value(*v)),
            Self::UserProperty(k, v) => (P::UserProperty, Value::Pair(k, v)),
            Self::MaximumPacketSize(v) => (P::MaximumPacketSize, Value::U32(*v)),
            Self::WildcardSubscriptionAvailable(v) => {
                (P::WildcardSubscriptionAvailable, bool_value(*v))
            }
            Self::SubscriptionIdentifierAvailable(v) => {
                (P::SubscriptionIdentifierAvailable, bool_value(*v))
            }
            Self::SharedSubscriptionAvailable(v) => {
                (P::SharedSubscriptionAvailable, bool_value(*v))
            }
        }
    }

    /// Which property this is.
    pub(crate) fn id(&self) -> PropertyId {
        self.parts().0
    }

    /// Bytes this property takes on the wire (id + value).
    fn encoded_len(&self) -> usize {
        let value_len = match self.parts().1 {
            Value::Byte(_) => 1,
            Value::U16(_) => 2,
            Value::U32(_) => 4,
            Value::VarInt(v) => var_int_len(v),
            // Strings and binary data have a 2-byte length prefix.
            Value::Str(s) => s.len().saturating_add(2),
            Value::Bin(b) => b.len().saturating_add(2),
            Value::Pair(k, v) => k.len().saturating_add(v.len()).saturating_add(4),
        };
        // +1 for the id byte. Saturating: a silly-large value can't overflow;
        // `write` rejects it with FieldTooLong anyway.
        value_len.saturating_add(1)
    }

    /// Appends this property (id + value) to `buf`.
    fn write(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        let (id, value) = self.parts();
        buf.put_u8(id as u8);
        match value {
            Value::Byte(v) => buf.put_u8(v),
            Value::U16(v) => buf.put_u16(v),
            Value::U32(v) => buf.put_u32(v),
            Value::VarInt(v) => write_var_int(v as usize, buf)?,
            Value::Str(s) => write_string(s, buf)?,
            Value::Bin(b) => write_binary(b, buf)?,
            Value::Pair(k, v) => write_string_pair(k, v, buf)?,
        }
        Ok(())
    }
}

fn bool_value(v: bool) -> Value<'static> {
    Value::Byte(u8::from(v))
}

/// Reads a byte that must be 0 or 1.
fn read_bool(buf: &mut Bytes, id: PropertyId) -> Result<bool, DecodeError> {
    match read_u8(buf)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DecodeError::InvalidPropertyValue(id)),
    }
}

/// Rejects 0 for properties where the spec forbids it.
///
/// Generic over `T`: works for u16 and u32 alike. The bounds say what `T`
/// must support: `PartialEq + Default` lets us compare with `T::default()`,
/// which is 0 for every integer type.
fn non_zero<T: PartialEq + Default>(value: T, id: PropertyId) -> Result<T, DecodeError> {
    if value == T::default() {
        Err(DecodeError::InvalidPropertyValue(id))
    } else {
        Ok(value)
    }
}

// ---------------------------------------------------------------------------
// Property blocks: length prefix + many properties
// ---------------------------------------------------------------------------

/// Iterator over the properties of one block.
///
/// Implementing the `Iterator` trait only needs `next()`. In return we get
/// `for` loops and every adapter (`map`, `filter`, `collect`...) for free.
#[derive(Debug)]
pub(crate) struct PropertyIter {
    buf: Bytes,
}

impl Iterator for PropertyIter {
    type Item = Result<Property, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let result = Property::read(&mut self.buf);
        if result.is_err() {
            // After a bad property the rest can't be trusted: stop here.
            self.buf.clear();
        }
        Some(result)
    }
}

/// Reads the Property Length and returns an iterator over that many bytes
/// of properties. Advances `buf` past the whole block.
pub(crate) fn read_block(buf: &mut Bytes) -> Result<PropertyIter, DecodeError> {
    let len = usize::try_from(read_var_int(buf)?).map_err(|_| DecodeError::UnexpectedEof)?;
    if buf.len() < len {
        return Err(DecodeError::UnexpectedEof);
    }
    Ok(PropertyIter {
        buf: buf.split_to(len), // zero-copy
    })
}

/// Sum of the encoded sizes of `props`, without the length prefix.
fn content_len(props: &[Property]) -> usize {
    props
        .iter()
        .map(Property::encoded_len)
        .fold(0, usize::saturating_add)
}

/// Total bytes of a property block: length prefix + properties.
pub(crate) fn block_len(props: &[Property]) -> usize {
    let content = content_len(props);
    let prefix = u32::try_from(content).map_or(4, var_int_len);
    content.saturating_add(prefix)
}

/// Writes a property block: length prefix, then each property.
pub(crate) fn write_block(props: &[Property], buf: &mut BytesMut) -> Result<(), EncodeError> {
    write_var_int(content_len(props), buf)?;
    for property in props {
        property.write(buf)?;
    }
    Ok(())
}

/// Stores `value` in `slot`, failing if the slot is already filled.
///
/// Most properties may appear at most once per packet; sending one twice is
/// a Protocol Error. `<T>` makes this work for any field type.
pub(crate) fn set_once<T>(
    slot: &mut Option<T>,
    value: T,
    id: PropertyId,
) -> Result<(), DecodeError> {
    if slot.is_some() {
        return Err(DecodeError::DuplicateProperty(id));
    }
    *slot = Some(value);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    /// One example of every property, used by the round-trip test.
    fn one_of_each() -> Vec<Property> {
        vec![
            Property::PayloadFormatIndicator(true),
            Property::MessageExpiryInterval(3600),
            Property::ContentType("application/json".into()),
            Property::ResponseTopic("reply/to/me".into()),
            Property::CorrelationData(Bytes::from_static(&[1, 2, 3])),
            Property::SubscriptionIdentifier(268_435_455),
            Property::SessionExpiryInterval(0xFFFF_FFFF),
            Property::AssignedClientIdentifier("auto-123".into()),
            Property::ServerKeepAlive(60),
            Property::AuthenticationMethod("SCRAM-SHA-256".into()),
            Property::AuthenticationData(Bytes::from_static(b"secret")),
            Property::RequestProblemInformation(false),
            Property::WillDelayInterval(10),
            Property::RequestResponseInformation(true),
            Property::ResponseInformation("resp/".into()),
            Property::ServerReference("other:1883".into()),
            Property::ReasonString("because".into()),
            Property::ReceiveMaximum(32),
            Property::TopicAliasMaximum(0), // 0 is allowed here: "no aliases"
            Property::TopicAlias(7),
            Property::MaximumQos(1),
            Property::RetainAvailable(false),
            Property::UserProperty("k".into(), "v".into()),
            Property::MaximumPacketSize(1024),
            Property::WildcardSubscriptionAvailable(true),
            Property::SubscriptionIdentifierAvailable(false),
            Property::SharedSubscriptionAvailable(true),
        ]
    }

    #[test]
    fn every_property_id_round_trips() {
        let mut valid = 0;
        for byte in u8::MIN..=u8::MAX {
            if let Ok(id) = PropertyId::try_from(byte) {
                assert_eq!(id as u8, byte);
                valid += 1;
            }
        }
        assert_eq!(valid, 27, "MQTT 5 defines 27 properties");
        assert_eq!(one_of_each().len(), 27, "test list covers every property");
    }

    #[test]
    fn block_round_trip_with_every_property() {
        let props = one_of_each();
        let mut out = BytesMut::new();
        write_block(&props, &mut out).unwrap();
        assert_eq!(
            out.len(),
            block_len(&props),
            "block_len matches what we wrote"
        );

        let mut buf = out.freeze();
        let decoded: Result<Vec<_>, _> = read_block(&mut buf).unwrap().collect();
        assert_eq!(decoded.unwrap(), props);
        assert!(buf.is_empty());
    }

    #[test]
    fn exact_bytes() {
        // Session Expiry Interval = 60, then User Property ("a", "b").
        let props = [
            Property::SessionExpiryInterval(60),
            Property::UserProperty("a".into(), "b".into()),
        ];
        let mut out = BytesMut::new();
        write_block(&props, &mut out).unwrap();
        #[rustfmt::skip]
        let expected = [
            12,                       // property length
            0x11, 0, 0, 0, 60,        // id, u32
            0x26, 0, 1, b'a', 0, 1, b'b', // id, string pair
        ];
        assert_eq!(&out[..], expected);
    }

    #[test]
    fn empty_block() {
        let mut buf = Bytes::from_static(&[0x00, 0xAA]);
        assert_eq!(read_block(&mut buf).unwrap().count(), 0);
        assert_eq!(&buf[..], [0xAA], "only the block is consumed");
    }

    #[test]
    fn invalid_properties() {
        use DecodeError as E;
        use PropertyId as P;
        let cases: [(&[u8], DecodeError); 9] = [
            (&[2, 0x00, 0], E::InvalidPropertyId(0x00)),
            (&[2, 0x04, 0], E::InvalidPropertyId(0x04)),
            (&[2, 0x80, 0x01], E::InvalidPropertyId(128)), // id as 2-byte var int
            (
                &[2, 0x01, 2],
                E::InvalidPropertyValue(P::PayloadFormatIndicator),
            ),
            (&[3, 0x21, 0, 0], E::InvalidPropertyValue(P::ReceiveMaximum)),
            (&[3, 0x23, 0, 0], E::InvalidPropertyValue(P::TopicAlias)),
            (
                &[2, 0x0B, 0],
                E::InvalidPropertyValue(P::SubscriptionIdentifier),
            ),
            (&[2, 0x24, 2], E::InvalidPropertyValue(P::MaximumQos)),
            (&[3, 0x11, 0, 0], E::UnexpectedEof), // u32 cut short by block length
        ];
        for (input, expected) in cases {
            let mut buf = Bytes::copy_from_slice(input);
            let first = read_block(&mut buf).unwrap().next();
            assert_eq!(first, Some(Err(expected)), "input {input:02X?}");
        }
    }

    #[test]
    fn block_longer_than_packet() {
        let mut buf = Bytes::from_static(&[10, 0x01, 1]);
        assert_eq!(
            read_block(&mut buf).unwrap_err(),
            DecodeError::UnexpectedEof
        );
    }

    #[test]
    fn iterator_stops_after_error() {
        // Bad id, then a valid property: we must not continue past the error.
        let mut buf = Bytes::from_static(&[4, 0x00, 0x01, 0x01, 0x01]);
        let mut iter = read_block(&mut buf).unwrap();
        assert!(matches!(iter.next(), Some(Err(_))));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn set_once_rejects_duplicates() {
        let mut slot = None;
        assert_eq!(
            set_once(&mut slot, 1u32, PropertyId::SessionExpiryInterval),
            Ok(())
        );
        assert_eq!(
            set_once(&mut slot, 2u32, PropertyId::SessionExpiryInterval),
            Err(DecodeError::DuplicateProperty(
                PropertyId::SessionExpiryInterval
            ))
        );
        assert_eq!(slot, Some(1), "first value is kept");
    }
}
