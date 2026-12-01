//! Who a client is ([`Principal`]) and what it may do ([`Authorizer`]).
//!
//! **Contract (docs/14-phase-6-plan.md §4, ADR-044, ADR-059):** shared by both
//! Phase 6 writers. Writer B (kestrel-session / kestrel-broker) *authenticates*
//! a connection and puts the resulting [`Principal`] into
//! [`SessionRequest::principal`](crate::SessionRequest). Writer A
//! (kestrel-core) *authorises*: the router calls one
//! [`Authorizer::authorize`] on every path (publish, Wills, subscribe and
//! every delivery). Change these types only by agreement.
//!
//! ```text
//!   TLS handshake ─► CONNECT ─► authenticate (Writer B) ─► Principal
//!                                                             │
//!   router (Writer A):  authorize(principal, Publish,  topic) ◄┤  PUBLISH, Will
//!                       authorize(principal, Subscribe, filter)◄┤  SUBSCRIBE
//!                       authorize(subscriber, Receive,  topic) ◄┘  every delivery
//! ```

use std::fmt;
use std::sync::Arc;

/// How a client proved who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMethod {
    /// No credentials. Only possible when the operator turned anonymous
    /// access on (`allow_insecure_anonymous`), or in tests.
    Anonymous,
    /// Username + password checked against the password file (Argon2id).
    Password,
    /// A client certificate verified by mTLS; the username comes from the
    /// certificate (CN or a SAN, as configured).
    Certificate,
}

/// The authenticated identity of a connection.
///
/// Cheap to clone (two `Arc`s and a `Copy` enum): it travels with every
/// [`Message`](crate::Message), stored session and subscription, so the
/// router can re-check permissions at delivery time (ADR-044).
///
/// The *identity* is the username and the method: use [`same_user`](Self::same_user)
/// to compare users (session ownership). `==` compares all fields,
/// client id included. A user may connect with several client ids; the
/// client id is carried for `%c` substitution in ACL patterns.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    /// The user name the ACL rules are written for; `None` = anonymous.
    pub username: Option<Arc<str>>,
    /// How the identity was proven.
    pub method: AuthMethod,
    /// The connection's MQTT client id (for `%c` in ACL patterns).
    pub client_id: Arc<str>,
}

impl Principal {
    /// An anonymous client with this client id.
    #[must_use]
    pub fn anonymous(client_id: Arc<str>) -> Self {
        Self {
            username: None,
            method: AuthMethod::Anonymous,
            client_id,
        }
    }

    /// The same user (name and method) as `other`? Used for session
    /// ownership: a session may be resumed or taken over only by the
    /// principal that created it (ADR-039, ADR-044).
    #[must_use]
    pub fn same_user(&self, other: &Self) -> bool {
        self.username == other.username && self.method == other.method
    }
}

impl Default for Principal {
    /// Anonymous with an empty client id: what tests and pre-Phase 6 code
    /// paths get until authentication fills in the real one.
    fn default() -> Self {
        Self::anonymous(Arc::from(""))
    }
}

impl fmt::Debug for Principal {
    // Written by hand to keep logs short: `"alice"/Password ("sensor-7")`.
    // Username and client id come from the client: each is shown with
    // `{:?}` (quoted, newlines and control characters escaped, so a client
    // can't forge a log line) and cut to 64 characters (Phase 6 review M2).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.username.as_deref() {
            Some(name) => write!(f, "{:?}", Short(name))?,
            None => f.write_str("<anonymous>")?,
        }
        write!(f, "/{:?} ({:?})", self.method, Short(&self.client_id))
    }
}

/// At most 64 characters of an untrusted string, Debug-escaped, `…` if cut.
struct Short<'a>(&'a str);

impl fmt::Debug for Short<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.char_indices().nth(64) {
            None => write!(f, "{:?}", self.0),
            Some((cut, _)) => write!(f, "{:?}…", self.0.get(..cut).unwrap_or_default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_escapes_and_truncates_untrusted_fields() {
        let p = Principal {
            username: Some(Arc::from("eve\nINFO forged")),
            method: AuthMethod::Password,
            client_id: Arc::from("x".repeat(100).as_str()),
        };
        let shown = format!("{p:?}");
        assert!(!shown.contains('\n'), "{shown}");
        assert!(
            shown.starts_with(r#""eve\nINFO forged"/Password (""#),
            "{shown}"
        );
        assert!(shown.ends_with("\"…)"), "{shown}");
        assert_eq!(
            format!("{:?}", Principal::default()),
            r#"<anonymous>/Anonymous ("")"#
        );
    }
}

/// What a principal wants to do with a topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// PUBLISH to a topic name (also a Will, checked when it is published).
    Publish,
    /// SUBSCRIBE with a topic filter (wildcards allowed): the whole filter
    /// must be covered by a rule.
    Subscribe,
    /// Receive one message on a topic name: checked at every delivery,
    /// including retained replay, shared-group picks and session-queue
    /// flushes, so a changed rule applies to stored messages too.
    Receive,
}

/// The one authorisation check (ADR-044). Implementations must be cheap
/// and non-blocking: the router calls it for every delivery.
///
/// `topic` is a topic name for [`Action::Publish`] / [`Action::Receive`]
/// and a topic filter for [`Action::Subscribe`]. Shared subscriptions are
/// checked on the filter *without* the `$share/<group>/` prefix.
pub trait Authorizer: fmt::Debug + Send + Sync + 'static {
    /// `true` = allowed. Deny by default: anything no rule allows is denied.
    fn authorize(&self, principal: &Principal, action: Action, topic: &str) -> bool;
}

/// Allows everything except `$`-topics (`$SYS`, `$CONTROL`). The router's
/// default until a real ACL is configured, so pre-Phase 6 tests keep
/// working; never used by `kestrel broker` once authentication is on.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl Authorizer for AllowAll {
    fn authorize(&self, _principal: &Principal, _action: Action, topic: &str) -> bool {
        !topic.starts_with('$')
    }
}
