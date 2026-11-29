//! MQTT 5 reason codes (spec section 2.4).

/// Defines `enum ReasonCode` and its `TryFrom<u8>` from one list, so the two
/// can never get out of sync.
///
/// `macro_rules!` is pattern matching on code: `$( ... ),*` repeats for each
/// `Name = value` pair in the invocation below.
macro_rules! reason_codes {
    ($( $(#[$doc:meta])* $name:ident = $value:literal ),* $(,)?) => {
        /// A one-byte MQTT 5 reason code.
        ///
        /// Values below 0x80 mean success; 0x80 and above mean failure.
        /// `#[repr(u8)]` makes `code as u8` give the wire value.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        #[non_exhaustive]
        pub enum ReasonCode {
            $( $(#[$doc])* $name = $value, )*
        }

        impl TryFrom<u8> for ReasonCode {
            type Error = crate::DecodeError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                match value {
                    $( $value => Ok(Self::$name), )*
                    other => Err(crate::DecodeError::InvalidReasonCode(other)),
                }
            }
        }
    };
}

reason_codes! {
    /// Success. Also "Normal disconnection" (DISCONNECT) and "Granted QoS 0"
    /// (SUBACK): the spec gives 0x00 three names, Rust allows one.
    Success = 0x00,
    /// Granted QoS 1 (SUBACK).
    GrantedQos1 = 0x01,
    /// Granted QoS 2 (SUBACK).
    GrantedQos2 = 0x02,
    /// Disconnect with Will Message (DISCONNECT, client to server).
    DisconnectWithWillMessage = 0x04,
    /// No matching subscribers (PUBACK, PUBREC).
    NoMatchingSubscribers = 0x10,
    /// No subscription existed (UNSUBACK).
    NoSubscriptionExisted = 0x11,
    /// Continue authentication (AUTH).
    ContinueAuthentication = 0x18,
    /// Re-authenticate (AUTH).
    ReAuthenticate = 0x19,
    /// Unspecified error.
    UnspecifiedError = 0x80,
    /// Malformed Packet.
    MalformedPacket = 0x81,
    /// Protocol Error.
    ProtocolError = 0x82,
    /// Implementation specific error.
    ImplementationSpecificError = 0x83,
    /// Unsupported Protocol Version (CONNACK).
    UnsupportedProtocolVersion = 0x84,
    /// Client Identifier not valid (CONNACK).
    ClientIdentifierNotValid = 0x85,
    /// Bad User Name or Password (CONNACK).
    BadUserNameOrPassword = 0x86,
    /// Not authorized.
    NotAuthorized = 0x87,
    /// Server unavailable (CONNACK).
    ServerUnavailable = 0x88,
    /// Server busy.
    ServerBusy = 0x89,
    /// Banned (CONNACK).
    Banned = 0x8A,
    /// Server shutting down (DISCONNECT).
    ServerShuttingDown = 0x8B,
    /// Bad authentication method.
    BadAuthenticationMethod = 0x8C,
    /// Keep Alive timeout (DISCONNECT).
    KeepAliveTimeout = 0x8D,
    /// Session taken over (DISCONNECT).
    SessionTakenOver = 0x8E,
    /// Topic Filter invalid.
    TopicFilterInvalid = 0x8F,
    /// Topic Name invalid.
    TopicNameInvalid = 0x90,
    /// Packet Identifier in use.
    PacketIdentifierInUse = 0x91,
    /// Packet Identifier not found.
    PacketIdentifierNotFound = 0x92,
    /// Receive Maximum exceeded (DISCONNECT).
    ReceiveMaximumExceeded = 0x93,
    /// Topic Alias invalid (DISCONNECT).
    TopicAliasInvalid = 0x94,
    /// Packet too large.
    PacketTooLarge = 0x95,
    /// Message rate too high (DISCONNECT).
    MessageRateTooHigh = 0x96,
    /// Quota exceeded.
    QuotaExceeded = 0x97,
    /// Administrative action (DISCONNECT).
    AdministrativeAction = 0x98,
    /// Payload format invalid.
    PayloadFormatInvalid = 0x99,
    /// Retain not supported.
    RetainNotSupported = 0x9A,
    /// QoS not supported.
    QosNotSupported = 0x9B,
    /// Use another server.
    UseAnotherServer = 0x9C,
    /// Server moved.
    ServerMoved = 0x9D,
    /// Shared Subscriptions not supported.
    SharedSubscriptionsNotSupported = 0x9E,
    /// Connection rate exceeded.
    ConnectionRateExceeded = 0x9F,
    /// Maximum connect time (DISCONNECT).
    MaximumConnectTime = 0xA0,
    /// Subscription Identifiers not supported.
    SubscriptionIdentifiersNotSupported = 0xA1,
    /// Wildcard Subscriptions not supported.
    WildcardSubscriptionsNotSupported = 0xA2,
}

impl ReasonCode {
    /// True for codes 0x80 and above.
    #[must_use]
    pub fn is_error(self) -> bool {
        self as u8 >= 0x80
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodeError;

    #[test]
    fn every_byte_round_trips_or_is_rejected() {
        let mut valid = 0;
        for byte in u8::MIN..=u8::MAX {
            match ReasonCode::try_from(byte) {
                Ok(code) => {
                    assert_eq!(code as u8, byte);
                    valid += 1;
                }
                Err(err) => assert_eq!(err, DecodeError::InvalidReasonCode(byte)),
            }
        }
        assert_eq!(valid, 43, "MQTT 5 defines 43 distinct reason code values");
    }

    #[test]
    fn error_split() {
        assert!(!ReasonCode::Success.is_error());
        assert!(!ReasonCode::ReAuthenticate.is_error());
        assert!(ReasonCode::UnspecifiedError.is_error());
        assert!(ReasonCode::WildcardSubscriptionsNotSupported.is_error());
    }
}
