//! Access control lists: the [`Authorizer`] `kestrel broker` uses (ADR-044,
//! ADR-060).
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
//!
//! # Semantics (ADR-060)
//!
//! * **Deny by default.** A user with no roles, or no matching rule, may do
//!   nothing.
//! * **Deny wins.** A `Deny` rule that matches beats every allow, the
//!   built-in admin role included.
//! * `Publish` / `Receive` check a topic *name* against each pattern.
//! * `Subscribe` checks a topic *filter*: it is allowed when the whole
//!   filter lies inside one allowed read pattern (`a/+/c` allows `a/b/c` and
//!   `a/+/c`, not `a/#`) and not entirely inside a deny pattern. A deny that
//!   only overlaps the filter (`allow read a/#`, `deny a/secret`) doesn't
//!   refuse the SUBSCRIBE: it is enforced per message at `Receive`, which
//!   the router checks on every delivery.
//! * `+` and `#` never match a first level starting with `$` (spec 4.7.2).
//!   Only the built-in [`ADMIN_ROLE`] or a literal `$…` pattern reaches
//!   `$SYS` / `$CONTROL`.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;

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

// --- the compiled form --------------------------------------------------------

/// One piece of a pattern level that contains `%u` / `%c`: `dev-%u` is
/// `[Text("dev-"), User]`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    User,
    Client,
}

/// One level of a compiled pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Level {
    /// Matches exactly this text.
    Literal(String),
    /// Text with substitutions, resolved per principal at check time.
    Template(Vec<Piece>),
    /// `+`: any one level.
    Plus,
    /// `#`: this level and everything below (always the last level).
    Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledRule {
    permission: Permission,
    levels: Vec<Level>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CompiledRole {
    /// The built-in admin role: everything allowed (deny rules of the
    /// user's other roles still win).
    admin: bool,
    rules: Vec<CompiledRule>,
}

/// A compiled ACL, ready for fast checks. Built once per (re)load; checks
/// never allocate.
#[derive(Debug, Default)]
pub struct Acl {
    roles: Vec<CompiledRole>,
    /// Username → indices into `roles`.
    users: HashMap<String, Vec<usize>>,
    /// Role indices for principals without a username.
    anonymous: Vec<usize>,
}

impl Acl {
    /// Validates and compiles the rules.
    ///
    /// # Errors
    /// A user or `anonymous_roles` refers to an unknown role, a role or user
    /// is listed twice, a pattern is invalid, a config redefines
    /// [`ADMIN_ROLE`], or `anonymous_roles` contains it.
    pub fn compile(config: AclRules) -> Result<Self, AclError> {
        // Index 0 is always the built-in admin role.
        let mut roles = vec![CompiledRole {
            admin: true,
            rules: Vec::new(),
        }];
        let mut by_name: HashMap<String, usize> = HashMap::new();
        by_name.insert(ADMIN_ROLE.to_owned(), 0);

        for role in config.roles {
            if role.name == ADMIN_ROLE {
                return Err(AclError(format!(
                    "the role {ADMIN_ROLE:?} is built in and can't be redefined"
                )));
            }
            if by_name.contains_key(&role.name) {
                return Err(AclError(format!("role {:?} is defined twice", role.name)));
            }
            let mut compiled = CompiledRole::default();
            for rule in role.rules {
                let levels = compile_pattern(&rule.pattern).map_err(|why| {
                    AclError(format!(
                        "role {:?}: invalid pattern {:?}: {why}",
                        role.name, rule.pattern
                    ))
                })?;
                compiled.rules.push(CompiledRule {
                    permission: rule.permission,
                    levels,
                });
            }
            by_name.insert(role.name, roles.len());
            roles.push(compiled);
        }

        let lookup = |name: &str, whose: &str| {
            by_name
                .get(name)
                .copied()
                .ok_or_else(|| AclError(format!("{whose} refers to unknown role {name:?}")))
        };

        let mut users = HashMap::new();
        for user in config.users {
            let whose = format!("user {:?}", user.username);
            let indices = user
                .roles
                .iter()
                .map(|name| lookup(name, &whose))
                .collect::<Result<Vec<_>, _>>()?;
            if users.insert(user.username, indices).is_some() {
                return Err(AclError(format!("{whose} is listed twice")));
            }
        }

        if config.anonymous_roles.iter().any(|name| name == ADMIN_ROLE) {
            return Err(AclError(format!(
                "anonymous clients can't have the {ADMIN_ROLE:?} role"
            )));
        }
        let anonymous = config
            .anonymous_roles
            .iter()
            .map(|name| lookup(name, "anonymous_roles"))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            roles,
            users,
            anonymous,
        })
    }

    /// The decision for one check. See the module docs for the semantics.
    #[must_use]
    pub fn allows(&self, principal: &Principal, action: Action, topic: &str) -> bool {
        let role_ids = match principal.username.as_deref() {
            Some(name) => self.users.get(name).map_or(&[][..], Vec::as_slice),
            None => &self.anonymous,
        };
        // Rules are written for the filter without `$share/<group>/`. The
        // router already strips it; strip it here too, so a caller that
        // forgets can't get a `$share/…` filter past a `+`/`#` rule.
        let topic = match action {
            Action::Subscribe => strip_share(topic),
            Action::Publish | Action::Receive => topic,
        };

        let mut allowed = false;
        for role in role_ids.iter().filter_map(|&i| self.roles.get(i)) {
            allowed |= role.admin;
            for rule in &role.rules {
                // `topic.split('/')` is a fresh, lazy iterator over the
                // levels each time: no allocation.
                let covers = match action {
                    Action::Publish | Action::Receive => {
                        name_matches(&rule.levels, topic.split('/'), principal)
                    }
                    Action::Subscribe => filter_covered(&rule.levels, topic.split('/'), principal),
                };
                if !covers {
                    continue;
                }
                match (rule.permission, action) {
                    // Deny wins: nothing else can bring it back.
                    (Permission::Deny, _) => return false,
                    (Permission::Write | Permission::ReadWrite, Action::Publish)
                    | (
                        Permission::Read | Permission::ReadWrite,
                        Action::Subscribe | Action::Receive,
                    ) => allowed = true,
                    _ => {}
                }
            }
        }
        allowed
    }
}

/// `$share/<group>/rest` → `rest`; anything else unchanged.
fn strip_share(filter: &str) -> &str {
    filter
        .strip_prefix("$share/")
        .and_then(|rest| rest.split_once('/'))
        .map_or(filter, |(_group, rest)| rest)
}

/// Parses a rule pattern into levels; `Err` says what's wrong.
fn compile_pattern(pattern: &str) -> Result<Vec<Level>, &'static str> {
    if pattern.is_empty() {
        return Err("empty pattern");
    }
    if pattern.contains('\0') {
        return Err("contains a NUL character");
    }
    if pattern.starts_with("$share/") {
        return Err("rules apply to the filter without the $share/<group>/ prefix");
    }
    let count = pattern.split('/').count();
    pattern
        .split('/')
        .enumerate()
        .map(|(i, part)| match part {
            "#" if i + 1 == count => Ok(Level::Hash),
            "#" => Err("`#` must be the last level"),
            "+" => Ok(Level::Plus),
            p if p.contains(['+', '#']) => Err("`+` and `#` must fill a whole level"),
            p if p.contains('%') => compile_template(p).map(Level::Template),
            p => Ok(Level::Literal(p.to_owned())),
        })
        // Collecting an iterator of `Result`s into `Result<Vec<_>, _>`
        // stops at the first `Err`.
        .collect()
}

/// `dev-%u` → `[Text("dev-"), User]`. Only `%u` and `%c` are allowed.
fn compile_template(level: &str) -> Result<Vec<Piece>, &'static str> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut chars = level.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            text.push(c);
            continue;
        }
        let piece = match chars.next() {
            Some('u') => Piece::User,
            Some('c') => Piece::Client,
            _ => return Err("`%` must be followed by `u` or `c`"),
        };
        if !text.is_empty() {
            // `mem::take` moves the string out and leaves an empty one.
            pieces.push(Piece::Text(std::mem::take(&mut text)));
        }
        pieces.push(piece);
    }
    if !text.is_empty() {
        pieces.push(Piece::Text(text));
    }
    Ok(pieces)
}

/// A substituted value is usable only if it can't change the shape of the
/// pattern (ADR-059): non-empty, no `/`, `+`, `#`, not starting with `$`.
fn safe_value(value: &str) -> bool {
    !value.is_empty() && !value.contains(['/', '+', '#']) && !value.starts_with('$')
}

/// Does `level` equal this template with the principal's values filled in?
/// `false` if a value is unsafe or missing (anonymous `%u`).
fn template_matches(pieces: &[Piece], level: &str, principal: &Principal) -> bool {
    let mut rest = level;
    for piece in pieces {
        let part = match piece {
            Piece::Text(text) => text.as_str(),
            Piece::User => match principal.username.as_deref() {
                Some(user) if safe_value(user) => user,
                _ => return false,
            },
            Piece::Client if safe_value(&principal.client_id) => &principal.client_id,
            Piece::Client => return false,
        };
        // `strip_prefix` is `None` when `rest` doesn't start with `part`;
        // `let … else` turns that into an early "no match".
        let Some(after) = rest.strip_prefix(part) else {
            return false;
        };
        rest = after;
    }
    rest.is_empty()
}

/// Does a non-wildcard pattern level match one concrete level?
fn level_matches(pattern: &Level, level: &str, principal: &Principal) -> bool {
    match pattern {
        Level::Literal(text) => text == level,
        Level::Template(pieces) => template_matches(pieces, level, principal),
        Level::Plus | Level::Hash => true,
    }
}

/// Topic name ∈ pattern? Used for `Publish` and `Receive`.
fn name_matches<'a>(
    pattern: &[Level],
    mut topic: impl Iterator<Item = &'a str>,
    principal: &Principal,
) -> bool {
    for (i, level) in pattern.iter().enumerate() {
        let Some(part) = topic.next() else {
            // The topic ended first: `a/#` still matches `a` (spec 4.7.1.2).
            return matches!(level, Level::Hash);
        };
        // Spec 4.7.2: wildcards never match a first level starting with `$`.
        if i == 0 && part.starts_with('$') && matches!(level, Level::Plus | Level::Hash) {
            return false;
        }
        if matches!(level, Level::Hash) {
            return true;
        }
        if !level_matches(level, part, principal) {
            return false;
        }
    }
    topic.next().is_none()
}

/// Filter ⊆ pattern? Every topic the filter can match must also match the
/// pattern. Used for `Subscribe`. Errs on the safe side: when unsure it
/// says "not covered" (e.g. filter `#` against pattern `+/#`).
fn filter_covered<'a>(
    pattern: &[Level],
    mut filter: impl Iterator<Item = &'a str>,
    principal: &Principal,
) -> bool {
    for (i, level) in pattern.iter().enumerate() {
        let Some(part) = filter.next() else {
            // Filter `a` vs pattern `a/#`: `a/#` matches `a`, covered.
            return matches!(level, Level::Hash);
        };
        let dollar = i == 0 && part.starts_with('$');
        match level {
            // Pattern `#` covers anything below, except a filter whose first
            // level is a `$` literal (the pattern never reaches those).
            Level::Hash => return !dollar,
            // Pattern `+` covers a literal level or `+`, not `#` (which
            // spans several levels).
            Level::Plus => {
                if part == "#" || dollar {
                    return false;
                }
            }
            // A literal pattern level covers only the same literal: a
            // filter wildcard there would reach other values.
            Level::Literal(_) | Level::Template(_) => {
                if part == "+" || part == "#" || !level_matches(level, part, principal) {
                    return false;
                }
            }
        }
    }
    // Pattern used up: covered only if the filter is too (filter `a/#`
    // reaches `a/b`, which pattern `a` doesn't).
    filter.next().is_none()
}

// --- the shared, reloadable ACL ---------------------------------------------

/// The ACL shared by the connections and the router, swappable at runtime
/// (SIGHUP) without blocking readers.
///
/// `ArcSwap` holds an `Arc<Acl>` that readers `load` without a lock (an
/// atomic pointer read plus a cheap guard) and a reload replaces whole.
/// A check that started before a reload finishes on the old rules; every
/// check after it sees the new ones, including deliveries of messages
/// stored before.
#[derive(Debug)]
pub struct SharedAcl {
    current: ArcSwap<Acl>,
}

impl SharedAcl {
    /// Starts with `acl`.
    #[must_use]
    pub fn new(acl: Acl) -> Self {
        Self {
            current: ArcSwap::from_pointee(acl),
        }
    }

    /// Replaces the ACL; checks after this use the new rules (including
    /// deliveries of messages stored before).
    pub fn reload(&self, acl: Acl) {
        self.current.store(Arc::new(acl));
    }
}

impl Authorizer for SharedAcl {
    fn authorize(&self, principal: &Principal, action: Action, topic: &str) -> bool {
        self.current.load().allows(principal, action, topic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthMethod;
    use Action::{Publish, Receive, Subscribe};
    use Permission::{Deny, Read, ReadWrite, Write};

    fn user(name: &str, client_id: &str) -> Principal {
        Principal {
            username: Some(Arc::from(name)),
            method: AuthMethod::Password,
            client_id: Arc::from(client_id),
        }
    }

    fn role(name: &str, rules: &[(Permission, &str)]) -> Role {
        Role {
            name: name.into(),
            rules: rules
                .iter()
                .map(|(permission, pattern)| Rule {
                    permission: *permission,
                    pattern: (*pattern).into(),
                })
                .collect(),
        }
    }

    fn roles_of(username: &str, roles: &[&str]) -> UserRoles {
        UserRoles {
            username: username.into(),
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    /// The ACL most table rows run against.
    fn sample() -> Acl {
        Acl::compile(AclRules {
            roles: vec![
                role(
                    "sensor",
                    &[
                        (Write, "devices/%u/telemetry/#"),
                        (Read, "devices/%u/cmd/+"),
                        (ReadWrite, "dev-%c/x"),
                    ],
                ),
                role(
                    "viewer",
                    &[
                        (Read, "sensors/#"),
                        (Deny, "sensors/private/#"),
                        (Read, "a/+/c"),
                    ],
                ),
                role("public", &[(Read, "public/#")]),
                role("sys-reader", &[(Read, "$SYS/#")]),
                role("everything", &[(ReadWrite, "#")]),
                role("no-secrets", &[(Deny, "secret/#")]),
            ],
            users: vec![
                roles_of("s1", &["sensor"]),
                roles_of("viewer", &["viewer"]),
                roles_of("root", &["admin"]),
                roles_of("ops", &["sys-reader"]),
                roles_of("wide", &["everything"]),
                roles_of("boxed", &["admin", "no-secrets"]),
                roles_of("a/b", &["sensor"]),
                roles_of("+", &["sensor"]),
                roles_of("$SYS", &["sensor"]),
                roles_of("", &["sensor"]),
            ],
            anonymous_roles: vec!["public".into()],
        })
        .unwrap()
    }

    /// The firewall-style table: (principal, action, topic) → decision.
    #[test]
    fn decision_table() {
        let acl = sample();
        let s1 = user("s1", "c1");
        let viewer = user("viewer", "v");
        let root = user("root", "r");
        let named_admin = user("admin", "a"); // not listed: nothing
        let ops = user("ops", "o");
        let wide = user("wide", "w");
        let boxed = user("boxed", "b");
        let anon = Principal::anonymous(Arc::from("x"));
        let slash = user("a/b", "c");
        let plus = user("+", "c");
        let dollar = user("$SYS", "c");
        let empty = user("", "c");
        let s1_bad_client = user("s1", "evil/x");

        #[rustfmt::skip]
        let table: &[(&Principal, Action, &str, bool)] = &[
            // %u: own subtree only, with the right permission.
            (&s1, Publish,   "devices/s1/telemetry/temp", true),
            (&s1, Publish,   "devices/s1/telemetry",      true),
            (&s1, Publish,   "devices/s2/telemetry/temp", false),
            (&s1, Subscribe, "devices/s1/telemetry/#",    false), // write-only
            (&s1, Receive,   "devices/s1/cmd/reboot",     true),
            (&s1, Subscribe, "devices/s1/cmd/+",          true),
            (&s1, Subscribe, "devices/s1/cmd/#",          false), // # wider than +
            (&s1, Subscribe, "devices/+/cmd/reboot",      false), // other users
            (&s1, Publish,   "devices/s1/cmd/reboot",     false), // read-only
            // %c inside a level.
            (&s1, Publish,   "dev-c1/x",                  true),
            (&s1, Publish,   "dev-c2/x",                  false),
            // Unsafe substitution values never match.
            (&slash,  Publish, "devices/a/b/telemetry/t",  false),
            (&plus,   Publish, "devices/+/telemetry/t",    false),
            (&dollar, Publish, "devices/$SYS/telemetry/t", false),
            (&empty,  Publish, "devices//telemetry/t",     false),
            (&s1_bad_client, Publish, "dev-evil/x/x",      false),
            // Deny wins; an overlapping deny is enforced per message.
            (&viewer, Receive,   "sensors/room1/temp",    true),
            (&viewer, Receive,   "sensors/private/key",   false),
            (&viewer, Subscribe, "sensors/#",             true),
            (&viewer, Subscribe, "sensors/private/#",     false),
            (&viewer, Subscribe, "sensors/private/x",     false),
            (&viewer, Publish,   "sensors/room1/temp",    false),
            // Filter ⊆ pattern.
            (&viewer, Subscribe, "a/b/c",                 true),
            (&viewer, Subscribe, "a/+/c",                 true),
            (&viewer, Subscribe, "a/#",                   false),
            (&viewer, Subscribe, "a/b/+",                 false),
            (&viewer, Subscribe, "$share/g/a/b/c",        true),
            (&viewer, Subscribe, "$share/g/a/#",          false),
            // Admin role: everything, $-topics included.
            (&root, Publish,   "$CONTROL/shutdown",       true),
            (&root, Subscribe, "#",                       true),
            (&root, Receive,   "$SYS/broker/uptime",      true),
            // No username is special.
            (&named_admin, Publish,   "x",                false),
            (&named_admin, Subscribe, "#",                false),
            // $-topics: wildcards don't reach them, literal rules do.
            (&wide, Publish,   "a/b",                     true),
            (&wide, Subscribe, "#",                       true),
            (&wide, Receive,   "$SYS/broker/uptime",      false),
            (&wide, Subscribe, "$SYS/#",                  false),
            (&wide, Subscribe, "+/broker",                true), // never delivers $SYS
            (&ops,  Subscribe, "$SYS/#",                  true),
            (&ops,  Receive,   "$SYS/broker/uptime",      true),
            (&ops,  Publish,   "$SYS/broker/uptime",      false),
            // Deny wins over admin too.
            (&boxed, Publish,  "secret/a",                false),
            (&boxed, Publish,  "other",                   true),
            // Anonymous gets anonymous_roles only.
            (&anon, Receive,   "public/news",             true),
            (&anon, Publish,   "public/news",             false),
            (&anon, Publish,   "devices/x/telemetry/t",   false),
        ];
        for (principal, action, topic, want) in table {
            assert_eq!(
                acl.allows(principal, *action, topic),
                *want,
                "{principal:?} {action:?} {topic}"
            );
        }
    }

    #[test]
    fn unlisted_users_and_the_empty_acl_deny_everything() {
        let acl = Acl::default();
        assert!(!acl.allows(&user("anyone", "c"), Publish, "a"));
        assert!(!acl.allows(&Principal::default(), Receive, "a"));
        let acl = sample();
        assert!(!acl.allows(&user("nobody", "c"), Receive, "public/news"));
    }

    #[test]
    fn compile_errors() {
        let bad = |rules: AclRules| Acl::compile(rules).unwrap_err().0;
        let with_pattern = |p: &str| AclRules {
            roles: vec![role("r", &[(Read, p)])],
            ..AclRules::default()
        };
        assert!(bad(with_pattern("")).contains("empty"));
        assert!(bad(with_pattern("a/#/b")).contains("last"));
        assert!(bad(with_pattern("a/b+")).contains("whole level"));
        assert!(bad(with_pattern("a/%x")).contains('%'));
        assert!(bad(with_pattern("$share/g/a")).contains("$share"));
        let admin_redefined = AclRules {
            roles: vec![role("admin", &[])],
            ..AclRules::default()
        };
        assert!(bad(admin_redefined).contains("built in"));
        let duplicate_role = AclRules {
            roles: vec![role("r", &[]), role("r", &[])],
            ..AclRules::default()
        };
        assert!(bad(duplicate_role).contains("twice"));
        let unknown_role = AclRules {
            users: vec![roles_of("u", &["ghost"])],
            ..AclRules::default()
        };
        assert!(bad(unknown_role).contains("unknown role"));
        let duplicate_user = AclRules {
            users: vec![roles_of("u", &[]), roles_of("u", &[])],
            ..AclRules::default()
        };
        assert!(bad(duplicate_user).contains("twice"));
        let anonymous_admin = AclRules {
            anonymous_roles: vec!["admin".into()],
            ..AclRules::default()
        };
        assert!(bad(anonymous_admin).contains("anonymous"));
        let anonymous_unknown = AclRules {
            anonymous_roles: vec!["ghost".into()],
            ..AclRules::default()
        };
        assert!(bad(anonymous_unknown).contains("unknown role"));
    }

    #[test]
    fn reload_swaps_the_rules() {
        let shared = SharedAcl::new(sample());
        let s1 = user("s1", "c1");
        assert!(shared.authorize(&s1, Publish, "devices/s1/telemetry/t"));
        shared.reload(Acl::default());
        assert!(!shared.authorize(&s1, Publish, "devices/s1/telemetry/t"));
    }

    mod properties {
        use super::*;
        use kestrel_topic::{TopicFilter, TopicName, matches};
        use proptest::prelude::*;

        /// Paths over a tiny alphabet (with wildcards and a `$` level) so
        /// random patterns, filters and topics overlap often.
        fn path(levels: &'static [&'static str]) -> impl Strategy<Value = String> {
            prop::collection::vec(prop::sample::select(levels), 1..=4)
                .prop_map(|levels| levels.join("/"))
        }

        const WILD: &[&str] = &["a", "b", "$x", "+", "#"];
        const PLAIN: &[&str] = &["a", "b", "$x"];

        proptest! {
            /// Soundness of the subscribe check: if a filter is allowed by
            /// a read rule, every topic that filter delivers is allowed at
            /// `Receive`.
            #[test]
            fn allowed_filters_only_reach_allowed_topics(
                pattern in path(WILD),
                filter in path(WILD),
                topic in path(PLAIN),
            ) {
                let (Ok(filter), Ok(topic)) =
                    (TopicFilter::parse(&filter), TopicName::parse(&topic))
                else {
                    return Ok(());
                };
                let Ok(acl) = Acl::compile(AclRules {
                    roles: vec![role("r", &[(Read, &pattern)])],
                    users: vec![roles_of("u", &["r"])],
                    ..AclRules::default()
                }) else {
                    return Ok(());
                };
                let p = user("u", "c");
                if acl.allows(&p, Subscribe, filter.as_str()) && matches(&filter, &topic) {
                    prop_assert!(
                        acl.allows(&p, Receive, topic.as_str()),
                        "pattern {} filter {} topic {}", pattern, filter.as_str(), topic.as_str()
                    );
                }
            }

            /// `devices/%u/#` never allows a topic outside the user's own
            /// subtree, whatever the username.
            #[test]
            fn substitution_cannot_escape_its_level(
                name in "[a-z/+#$]{0,6}",
                topic in "devices/[a-z/+#$]{0,8}",
            ) {
                let acl = Acl::compile(AclRules {
                    roles: vec![role("r", &[(Write, "devices/%u/#")])],
                    users: vec![roles_of(&name, &["r"])],
                    ..AclRules::default()
                }).unwrap();
                if acl.allows(&user(&name, "c"), Publish, &topic) {
                    let second = topic.split('/').nth(1).unwrap_or_default();
                    prop_assert_eq!(second, name.as_str());
                }
            }
        }
    }
}
