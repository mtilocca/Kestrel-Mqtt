//! Access control lists: the [`Authorizer`] `kestrel broker` uses (ADR-044).
//!
//! **Phase 6 contract (docs/14-phase-6-plan.md §4):** the *data* types
//! ([`AclRules`], [`Role`], [`Rule`], [`Permission`], [`UserRoles`]) are
//! shared: Writer B fills them from the `[acl]` section of the TOML config,
//! Writer A compiles them ([`Acl::compile`]) and enforces them
//! ([`SharedAcl`]). Change the data types only by agreement; Writer A owns
//! everything else in this file.
//!
//! ```toml
//! [[acl.role]]
//! name = "sensor"
//! rules = [
//!   { allow = "write", topic = "devices/%u/telemetry/#" },
//!   { allow = "read",  topic = "devices/%u/cmd/#" },
//! ]
//! [[acl.user]]
//! name = "gw-admin"
//! roles = ["admin"]
//! ```

use std::sync::Arc;

use crate::auth::{Action, Authorizer, Principal};

/// What a rule grants. `Deny` wins over any allow (docs/04 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// Subscribe and receive.
    Read,
    /// Publish (including Wills).
    Write,
    /// Both.
    ReadWrite,
    /// Neither, even if another rule allows it.
    Deny,
}

/// One rule: a permission on a topic pattern. The pattern uses MQTT
/// wildcards (`+`, `#`) and the substitutions `%u` (username) and `%c`
/// (client id).
///
/// Substitution rules (ADR-059): a rule with `%u` / `%c` **doesn't match**
/// when the value is empty, contains `/`, `+` or `#`, or starts with `$`;
/// a substituted value is never a wildcard. `+` and `#` never match a
/// first level starting with `$`. With passwords the client picks its
/// client id, so prefer `%u`; `%c` isolates devices only with
/// `require_identity_matches_client_id` or one user per device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What the rule grants or denies.
    pub permission: Permission,
    /// Topic pattern, e.g. `devices/%u/telemetry/#`.
    pub pattern: String,
}

/// A named set of rules. The role [`ADMIN_ROLE`] is built in and allows
/// everything, `$`-topics included; a config may not redefine it, and it
/// may not be in [`AclRules::anonymous_roles`].
///
/// No username is special (ADR-059): a user named `admin` gets nothing
/// unless a [`UserRoles`] entry gives it the `admin` role. With development
/// credentials, Writer B adds that entry for the generated user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    /// Role name, referenced by [`UserRoles::roles`].
    pub name: String,
    /// The rules, in any order (deny wins, so order doesn't matter).
    pub rules: Vec<Rule>,
}

/// Which roles a user has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRoles {
    /// The username (password file entry or certificate identity).
    pub username: String,
    /// Role names; each must exist.
    pub roles: Vec<String>,
}

/// Everything in the `[acl]` config section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AclRules {
    /// Named roles.
    pub roles: Vec<Role>,
    /// User → roles. A user not listed has no permissions (deny by default).
    pub users: Vec<UserRoles>,
    /// Roles for anonymous clients (only reachable when the operator turned
    /// on `allow_insecure_anonymous`).
    pub anonymous_roles: Vec<String>,
}

/// The built-in role that may do everything, `$SYS` and `$CONTROL` included.
pub const ADMIN_ROLE: &str = "admin";

/// A config error in the ACL (unknown role, bad pattern…).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclError(pub String);

impl core::fmt::Display for AclError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AclError {}

/// A compiled ACL, ready for fast checks. Writer A: the real engine.
#[derive(Debug, Default)]
pub struct Acl {
    _rules: AclRules,
}

impl Acl {
    /// Validates and compiles the rules.
    ///
    /// # Errors
    /// A rule refers to an unknown role, a pattern is invalid, or a config
    /// redefines [`ADMIN_ROLE`].
    pub fn compile(rules: AclRules) -> Result<Self, AclError> {
        // Contract stub (Writer A replaces it).
        Ok(Self { _rules: rules })
    }

    /// The decision for one check. Contract stub: denies everything.
    #[must_use]
    pub fn allows(&self, _principal: &Principal, _action: Action, _topic: &str) -> bool {
        false
    }
}

/// The ACL shared by the connections and the router, swappable at runtime
/// (SIGHUP) without blocking readers. Writer A: back it with `arc-swap`.
#[derive(Debug)]
pub struct SharedAcl {
    current: std::sync::RwLock<Arc<Acl>>,
}

impl SharedAcl {
    /// Starts with `acl`.
    #[must_use]
    pub fn new(acl: Acl) -> Self {
        Self {
            current: std::sync::RwLock::new(Arc::new(acl)),
        }
    }

    /// Replaces the ACL; checks after this use the new rules (including
    /// deliveries of messages stored before).
    pub fn reload(&self, acl: Acl) {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *current = Arc::new(acl);
    }
}

impl Authorizer for SharedAcl {
    fn authorize(&self, principal: &Principal, action: Action, topic: &str) -> bool {
        let current = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.allows(principal, action, topic)
    }
}
