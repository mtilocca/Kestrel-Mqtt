//! Quality of Service levels (spec section 4.3).

use crate::macros::byte_enum;

byte_enum! {
    /// How hard the broker and client try to deliver a message.
    ///
    /// `PartialOrd`/`Ord` are not derived on purpose: "minimum of two QoS"
    /// is done with [`QoS::min`] so the intent is explicit.
    pub enum QoS, error = crate::DecodeError::InvalidQos;

    /// QoS 0: fire and forget. May be lost.
    AtMostOnce = 0,
    /// QoS 1: acknowledged with PUBACK. May be duplicated.
    AtLeastOnce = 1,
    /// QoS 2: four-step handshake. Delivered exactly once.
    ExactlyOnce = 2,
}

impl QoS {
    /// The lower of two QoS levels. A subscriber granted QoS 1 receives a
    /// QoS 2 publish at QoS 1, for example.
    #[must_use]
    pub fn min(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodeError;

    #[test]
    fn bytes() {
        assert_eq!(QoS::try_from(0), Ok(QoS::AtMostOnce));
        assert_eq!(QoS::try_from(2), Ok(QoS::ExactlyOnce));
        assert_eq!(QoS::try_from(3), Err(DecodeError::InvalidQos(3)));
    }

    #[test]
    fn min() {
        assert_eq!(QoS::ExactlyOnce.min(QoS::AtLeastOnce), QoS::AtLeastOnce);
        assert_eq!(QoS::AtMostOnce.min(QoS::ExactlyOnce), QoS::AtMostOnce);
    }
}
