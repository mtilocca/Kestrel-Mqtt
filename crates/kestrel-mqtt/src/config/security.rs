//! The security part of the config file: `state_dir`, `[listener.plain]`,
//! `[tls]`, `[auth]`, `[acl]` and `limits.max_connection_rate_per_ip`
//! (ADR-063..066).
//!
//! Same three steps as the rest of the file (parse → validate → build): the
//! structs below mirror the TOML, [`validate`] checks values and their
//! combinations, and the result is a [`SecuritySettings`] of plain paths and
//! choices. Reading the files those paths point to (certificates, password
//! file) happens later, in `crate::security`, at startup and on SIGHUP.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use kestrel_broker::ConnectionRate;
use kestrel_broker::password::validate_username;
use kestrel_broker::tls::{ClientAuth, IdentitySource, TlsVersion};
use kestrel_core::acl::{AclRules, Permission, Role, Rule, UserRoles};
use serde::Deserialize;
use toml::Spanned;

use super::{ConfigError, Ctx, Dur, V};

// ---------------------------------------------------------------------------
// The file layout
// ---------------------------------------------------------------------------

/// `[listener.plain]`: an extra plain-TCP listener, only with
/// `allow_insecure_plain = true`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct PlainSection {
    bind: V<String>,
    allow_insecure_plain: V<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct TlsSection {
    cert_file: V<String>,
    key_file: V<String>,
    min_version: V<String>,
    client_auth: V<String>,
    client_ca_file: V<String>,
    crl_files: V<Vec<String>>,
    identity: V<String>,
    require_identity_matches_client_id: V<bool>,
    allow_insecure_dev_credentials: V<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct AuthSection {
    password_file: V<String>,
    allow_insecure_anonymous: V<bool>,
    max_concurrent_hashes: V<u64>,
    failure_backoff: V<Dur>,
    failure_backoff_max: V<Dur>,
}

/// `[acl]` with its arrays of tables `[[acl.role]]` and `[[acl.user]]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct AclSection {
    anonymous_roles: V<Vec<String>>,
    role: Vec<Spanned<RoleToml>>,
    user: Vec<Spanned<UserToml>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleToml {
    name: String,
    #[serde(default)]
    rules: Vec<Spanned<RuleToml>>,
}

/// `{ allow = "read" | "write" | "readwrite", topic = "…" }` or
/// `{ deny = true, topic = "…" }`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleToml {
    allow: Option<String>,
    deny: Option<bool>,
    topic: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserToml {
    name: String,
    #[serde(default)]
    roles: Vec<String>,
}

/// The parts of the file this module reads.
pub(super) struct Sections<'a> {
    pub state_dir: &'a V<String>,
    pub plain: &'a Option<Spanned<PlainSection>>,
    pub tls: &'a TlsSection,
    pub auth: &'a AuthSection,
    pub acl: &'a AclSection,
    pub rate: &'a V<String>,
}

// ---------------------------------------------------------------------------
// The validated result
// ---------------------------------------------------------------------------

/// Everything security-related from the config, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySettings {
    /// Where development credentials live (`None` = the default search,
    /// `dev_credentials::default_state_dir`).
    pub state_dir: Option<PathBuf>,
    /// Extra plain-TCP listener (only with `allow_insecure_plain`).
    pub plain_bind: Option<SocketAddr>,
    /// Server certificate and key; `None` = development credentials (ADR-058).
    pub cert: Option<(PathBuf, PathBuf)>,
    /// Oldest TLS version.
    pub min_version: TlsVersion,
    /// Client certificates (mTLS).
    pub client_auth: ClientAuth,
    /// CA for client certificates.
    pub client_ca_file: Option<PathBuf>,
    /// CRLs for client certificates.
    pub crl_files: Vec<PathBuf>,
    /// Certificate field → username.
    pub identity: IdentitySource,
    /// Client id must equal the certificate identity.
    pub require_identity_matches_client_id: bool,
    /// Development credentials on a non-loopback address.
    pub allow_insecure_dev_credentials: bool,
    /// The password file (`None` with dev credentials = the generated one).
    pub password_file: Option<PathBuf>,
    /// Clients without credentials get in as anonymous.
    pub allow_insecure_anonymous: bool,
    /// Argon2 checks at once.
    pub max_concurrent_hashes: usize,
    /// First block after a failed login.
    pub failure_backoff: Duration,
    /// Longest block.
    pub failure_backoff_max: Duration,
    /// The `[acl]` section as the ACL engine's data types.
    pub acl: AclRules,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            state_dir: None,
            plain_bind: None,
            cert: None,
            min_version: TlsVersion::V1_2,
            client_auth: ClientAuth::Off,
            client_ca_file: None,
            crl_files: Vec::new(),
            identity: IdentitySource::CommonName,
            require_identity_matches_client_id: false,
            allow_insecure_dev_credentials: false,
            password_file: None,
            allow_insecure_anonymous: false,
            // ADR-065: one 19 MiB Argon2 run at a time by default.
            max_concurrent_hashes: 1,
            failure_backoff: Duration::from_secs(1),
            failure_backoff_max: Duration::from_secs(60),
            acl: AclRules::default(),
        }
    }
}

/// Default `limits.max_connection_rate_per_ip`: 50 new connections per 10 s
/// (ADR-068; 20 was too tight for a gateway's local services restarting
/// together, or several clients behind one NAT).
pub const DEFAULT_CONNECTION_RATE: ConnectionRate = ConnectionRate {
    max: 50,
    per: Duration::from_secs(10),
};

/// Parses `"20/10s"`.
pub fn parse_rate(text: &str) -> Result<ConnectionRate, String> {
    let bad = || format!("{text:?} is not a rate like \"20/10s\" (connections / period)");
    let (count, period) = text.split_once('/').ok_or_else(bad)?;
    let max: u32 = count.trim().parse().map_err(|_| bad())?;
    let per = Dur::parse(period)?.0;
    if !(1..=100_000).contains(&max)
        || per < Duration::from_secs(1)
        || per > Duration::from_secs(3600)
    {
        return Err(format!(
            "{text:?}: the count must be 1..=100000 and the period 1s..=1h"
        ));
    }
    Ok(ConnectionRate { max, per })
}

/// `"20/10s"` again.
#[must_use]
pub fn render_rate(rate: ConnectionRate) -> String {
    format!("{}/{}", rate.max, Dur(rate.per))
}

#[allow(
    clippy::ref_option,
    reason = "callers pass `&section.key` straight from the parsed file"
)]
fn path(value: &V<String>) -> Option<PathBuf> {
    value.as_ref().map(|v| PathBuf::from(v.get_ref()))
}

#[allow(
    clippy::ref_option,
    reason = "callers pass `&section.key` straight from the parsed file"
)]
fn flag(value: &V<bool>) -> bool {
    value.as_ref().is_some_and(|v| *v.get_ref())
}

/// Validates the security sections. Returns the settings and the rate limit.
#[allow(
    clippy::too_many_lines,
    reason = "one flat list of keys, in file order, like `validate` in the parent"
)]
pub(super) fn validate(
    ctx: &Ctx<'_>,
    s: &Sections<'_>,
) -> Result<(SecuritySettings, ConnectionRate), ConfigError> {
    let mut out = SecuritySettings {
        state_dir: path(s.state_dir),
        ..SecuritySettings::default()
    };

    // [listener.plain]
    if let Some(plain) = s.plain {
        let section = plain.get_ref();
        if !flag(&section.allow_insecure_plain) {
            return Err(ctx.error(
                Some(plain.span()),
                "[listener.plain] serves MQTT without encryption: it needs \
                 allow_insecure_plain = true in that section"
                    .into(),
            ));
        }
        let Some(bind) = &section.bind else {
            return Err(ctx.error(
                Some(plain.span()),
                "[listener.plain] needs bind = \"address:port\"".into(),
            ));
        };
        out.plain_bind = Some(bind.get_ref().parse().map_err(|_| {
            ctx.error(
                Some(bind.span()),
                format!(
                    "listener.plain.bind = {:?} is not an address",
                    bind.get_ref()
                ),
            )
        })?);
    }

    // [tls]
    let t = s.tls;
    out.cert = match (&t.cert_file, &t.key_file) {
        (Some(cert), Some(key)) => Some((cert.get_ref().into(), key.get_ref().into())),
        (None, None) => None,
        (Some(one), None) | (None, Some(one)) => {
            return Err(ctx.error(
                Some(one.span()),
                "tls.cert_file and tls.key_file go together: set both, or neither \
                 (development credentials)"
                    .into(),
            ));
        }
    };
    if let Some(v) = &t.min_version {
        out.min_version = match v.get_ref().as_str() {
            "1.2" => TlsVersion::V1_2,
            "1.3" => TlsVersion::V1_3,
            other => {
                return Err(ctx.error(
                    Some(v.span()),
                    format!("tls.min_version = {other:?}: use \"1.2\" or \"1.3\""),
                ));
            }
        };
    }
    if let Some(v) = &t.client_auth {
        out.client_auth = match v.get_ref().as_str() {
            "off" => ClientAuth::Off,
            "optional" => ClientAuth::Optional,
            "required" => ClientAuth::Required,
            other => {
                return Err(ctx.error(
                    Some(v.span()),
                    format!("tls.client_auth = {other:?}: use off, optional or required"),
                ));
            }
        };
    }
    out.client_ca_file = path(&t.client_ca_file);
    if out.client_auth != ClientAuth::Off && out.client_ca_file.is_none() {
        return Err(ctx.error(
            t.client_auth.as_ref().map(Spanned::span),
            "tls.client_auth needs tls.client_ca_file (the CA that signs client certificates)"
                .into(),
        ));
    }
    if let Some(crls) = &t.crl_files {
        out.crl_files = crls.get_ref().iter().map(PathBuf::from).collect();
        if !out.crl_files.is_empty() && out.client_auth == ClientAuth::Off {
            return Err(ctx.error(
                Some(crls.span()),
                "tls.crl_files only apply to client certificates: set tls.client_auth".into(),
            ));
        }
    }
    if let Some(v) = &t.identity {
        out.identity = match v.get_ref().as_str() {
            "cn" => IdentitySource::CommonName,
            "san_dns" => IdentitySource::SanDns,
            "san_uri" => IdentitySource::SanUri,
            other => {
                return Err(ctx.error(
                    Some(v.span()),
                    format!("tls.identity = {other:?}: use cn, san_dns or san_uri"),
                ));
            }
        };
    }
    out.require_identity_matches_client_id = flag(&t.require_identity_matches_client_id);
    out.allow_insecure_dev_credentials = flag(&t.allow_insecure_dev_credentials);

    // [auth]
    let a = s.auth;
    out.password_file = path(&a.password_file);
    out.allow_insecure_anonymous = flag(&a.allow_insecure_anonymous);
    out.max_concurrent_hashes = usize::try_from(ctx.range(
        "auth.max_concurrent_hashes",
        &a.max_concurrent_hashes,
        1,
        1,
        64,
    )?)
    .unwrap_or(1);
    out.failure_backoff = ctx
        .range(
            "auth.failure_backoff",
            &a.failure_backoff,
            Dur(out.failure_backoff),
            Dur(Duration::from_millis(10)),
            Dur(Duration::from_secs(600)),
        )?
        .0;
    out.failure_backoff_max = ctx
        .range(
            "auth.failure_backoff_max",
            &a.failure_backoff_max,
            Dur(out.failure_backoff_max.max(out.failure_backoff)),
            Dur(out.failure_backoff),
            Dur(Duration::from_secs(3600)),
        )?
        .0;

    // limits.max_connection_rate_per_ip
    let rate = match s.rate {
        None => DEFAULT_CONNECTION_RATE,
        Some(v) => parse_rate(v.get_ref()).map_err(|m| {
            ctx.error(
                Some(v.span()),
                format!("limits.max_connection_rate_per_ip: {m}"),
            )
        })?,
    };

    // [acl]: shapes and names here; Acl::compile (role references, patterns)
    // runs when the broker starts and in check-config.
    out.acl = acl(ctx, s.acl)?;
    Ok((out, rate))
}

fn acl(ctx: &Ctx<'_>, section: &AclSection) -> Result<AclRules, ConfigError> {
    let mut rules = AclRules::default();
    for role in &section.role {
        let span = role.span();
        let role = role.get_ref();
        let mut out = Role {
            name: role.name.clone(),
            rules: Vec::new(),
        };
        for rule in &role.rules {
            let rule_span = rule.span();
            let entry = rule.get_ref();
            let permission = match (&entry.allow, entry.deny) {
                (Some(allow), None) => match allow.as_str() {
                    "read" => Permission::Read,
                    "write" => Permission::Write,
                    "readwrite" => Permission::ReadWrite,
                    other => {
                        return Err(ctx.error(
                            Some(rule_span),
                            format!("acl rule allow = {other:?}: use read, write or readwrite"),
                        ));
                    }
                },
                (None, Some(true)) => Permission::Deny,
                _ => {
                    return Err(ctx.error(
                        Some(rule_span),
                        "an acl rule is { allow = \"read|write|readwrite\", topic = \"…\" } \
                         or { deny = true, topic = \"…\" }"
                            .into(),
                    ));
                }
            };
            out.rules.push(Rule {
                permission,
                pattern: entry.topic.clone(),
            });
        }
        if out.name.is_empty() {
            return Err(ctx.error(Some(span), "an acl role needs a name".into()));
        }
        rules.roles.push(out);
    }
    for user in &section.user {
        let span = user.span();
        let user = user.get_ref();
        validate_username(&user.name)
            .map_err(|m| ctx.error(Some(span.clone()), format!("acl user {:?}: {m}", user.name)))?;
        if rules.users.iter().any(|u| u.username == user.name) {
            return Err(ctx.error(
                Some(span),
                format!("acl user {:?} is listed twice", user.name),
            ));
        }
        rules.users.push(UserRoles {
            username: user.name.clone(),
            roles: user.roles.clone(),
        });
    }
    if let Some(roles) = &section.anonymous_roles {
        rules.anonymous_roles.clone_from(roles.get_ref());
    }
    Ok(rules)
}

#[allow(
    clippy::format_push_string,
    reason = "rare, short strings; readability first"
)]
/// A TOML basic string: `"…"` with `\` `"` and control characters escaped.
fn q(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn q_path(p: &std::path::Path) -> String {
    q(&p.display().to_string())
}

fn q_list(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(", "))
}

impl SecuritySettings {
    /// The top-level `state_dir` line, if set (must come before any table).
    pub(super) fn render_top(&self) -> Option<String> {
        self.state_dir
            .as_ref()
            .map(|d| format!("state_dir = {}", q_path(d)))
    }

    /// `[listener.plain]`, if configured.
    pub(super) fn render_plain(&self) -> Option<String> {
        self.plain_bind.map(|bind| {
            format!("[listener.plain]\nbind = \"{bind}\"\nallow_insecure_plain = true\n")
        })
    }

    /// `[tls]`, `[auth]` and `[acl]`.
    #[allow(
        clippy::format_push_string,
        reason = "runs once per check-config; readability first"
    )]
    pub(super) fn render_sections(&self) -> String {
        let mut out = String::from("[tls]\n");
        if let Some((cert, key)) = &self.cert {
            out.push_str(&format!(
                "cert_file = {}\nkey_file = {}\n",
                q_path(cert),
                q_path(key)
            ));
        }
        let min = match self.min_version {
            TlsVersion::V1_2 => "1.2",
            TlsVersion::V1_3 => "1.3",
        };
        let client_auth = match self.client_auth {
            ClientAuth::Off => "off",
            ClientAuth::Optional => "optional",
            ClientAuth::Required => "required",
        };
        let identity = match self.identity {
            IdentitySource::CommonName => "cn",
            IdentitySource::SanDns => "san_dns",
            IdentitySource::SanUri => "san_uri",
        };
        out.push_str(&format!(
            "min_version = \"{min}\"\nclient_auth = \"{client_auth}\"\n"
        ));
        if let Some(ca) = &self.client_ca_file {
            out.push_str(&format!("client_ca_file = {}\n", q_path(ca)));
        }
        out.push_str(&format!(
            "crl_files = {}\nidentity = \"{identity}\"\n\
             require_identity_matches_client_id = {}\nallow_insecure_dev_credentials = {}\n\n",
            q_list(self.crl_files.iter().map(|p| q_path(p))),
            self.require_identity_matches_client_id,
            self.allow_insecure_dev_credentials,
        ));
        out.push_str("[auth]\n");
        if let Some(file) = &self.password_file {
            out.push_str(&format!("password_file = {}\n", q_path(file)));
        }
        out.push_str(&format!(
            "allow_insecure_anonymous = {}\nmax_concurrent_hashes = {}\n\
             failure_backoff = \"{}\"\nfailure_backoff_max = \"{}\"\n\n",
            self.allow_insecure_anonymous,
            self.max_concurrent_hashes,
            Dur(self.failure_backoff),
            Dur(self.failure_backoff_max),
        ));
        out.push_str(&format!(
            "[acl]\nanonymous_roles = {}\n",
            q_list(self.acl.anonymous_roles.iter().map(|r| q(r)))
        ));
        for role in &self.acl.roles {
            let rules = role.rules.iter().map(|rule| {
                let what = match rule.permission {
                    Permission::Read => "allow = \"read\"",
                    Permission::Write => "allow = \"write\"",
                    Permission::ReadWrite => "allow = \"readwrite\"",
                    Permission::Deny => "deny = true",
                };
                format!("{{ {what}, topic = {} }}", q(&rule.pattern))
            });
            out.push_str(&format!(
                "\n[[acl.role]]\nname = {}\nrules = {}\n",
                q(&role.name),
                q_list(rules)
            ));
        }
        for user in &self.acl.users {
            out.push_str(&format!(
                "\n[[acl.user]]\nname = {}\nroles = {}\n",
                q(&user.username),
                q_list(user.roles.iter().map(|r| q(r)))
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Settings, from_toml};
    use super::*;

    fn parse(text: &str) -> Result<Settings, ConfigError> {
        from_toml("test.toml", text)
    }

    fn line_of(text: &str) -> Option<usize> {
        parse(text).unwrap_err().position.map(|p| p.0)
    }

    #[test]
    fn defaults_are_secure() {
        let s = parse("").unwrap();
        let sec = &s.security;
        assert_eq!(sec.cert, None, "no certificate = development credentials");
        assert_eq!(sec.plain_bind, None, "no plain listener");
        assert!(!sec.allow_insecure_anonymous);
        assert_eq!(sec.client_auth, ClientAuth::Off);
        assert_eq!(s.broker.bind.port(), 8883);
        assert!(s.broker.bind.ip().is_loopback());
        assert_eq!(
            s.broker.max_connection_rate_per_ip,
            Some(DEFAULT_CONNECTION_RATE)
        );
    }

    #[test]
    fn plain_listener_needs_the_insecure_flag() {
        assert_eq!(
            line_of("[listener.plain]\nbind = \"127.0.0.1:1883\"\n"),
            Some(1)
        );
        let s = parse("[listener.plain]\nbind = \"127.0.0.1:1883\"\nallow_insecure_plain = true\n")
            .unwrap();
        assert_eq!(s.security.plain_bind, Some(([127, 0, 0, 1], 1883).into()));
        assert!(
            parse("[listener.plain]\nallow_insecure_plain = true\n").is_err(),
            "no bind"
        );
    }

    #[test]
    fn tls_combinations() {
        assert_eq!(
            line_of("[tls]\ncert_file = \"a.pem\"\n"),
            Some(2),
            "key missing"
        );
        assert_eq!(
            line_of("[tls]\nclient_auth = \"required\"\n"),
            Some(2),
            "CA missing"
        );
        assert_eq!(
            line_of("[tls]\ncrl_files = [\"x.crl\"]\n"),
            Some(2),
            "CRL without mTLS"
        );
        assert_eq!(line_of("[tls]\nmin_version = \"1.1\"\n"), Some(2));
        assert_eq!(line_of("[tls]\nidentity = \"email\"\n"), Some(2));
        let s = parse(
            "[tls]\ncert_file = \"c.pem\"\nkey_file = \"k.pem\"\nmin_version = \"1.3\"\n\
             client_auth = \"optional\"\nclient_ca_file = \"ca.pem\"\ncrl_files = [\"a.crl\"]\n\
             identity = \"san_uri\"\nrequire_identity_matches_client_id = true\n",
        )
        .unwrap();
        let sec = &s.security;
        assert_eq!(sec.cert, Some(("c.pem".into(), "k.pem".into())));
        assert_eq!(sec.min_version, TlsVersion::V1_3);
        assert_eq!(sec.client_auth, ClientAuth::Optional);
        assert_eq!(sec.crl_files, [PathBuf::from("a.crl")]);
        assert_eq!(sec.identity, IdentitySource::SanUri);
        assert!(sec.require_identity_matches_client_id);
    }

    #[test]
    fn auth_ranges_and_rate() {
        assert_eq!(line_of("[auth]\nmax_concurrent_hashes = 0\n"), Some(2));
        assert_eq!(
            line_of("[auth]\nfailure_backoff = \"10s\"\nfailure_backoff_max = \"5s\"\n"),
            Some(3),
            "max below base"
        );
        assert_eq!(
            line_of("[limits]\nmax_connection_rate_per_ip = \"0/10s\"\n"),
            Some(2)
        );
        assert_eq!(
            line_of("[limits]\nmax_connection_rate_per_ip = \"fast\"\n"),
            Some(2)
        );
        let s = parse("[limits]\nmax_connection_rate_per_ip = \"5/1m\"\n").unwrap();
        assert_eq!(
            s.broker.max_connection_rate_per_ip,
            Some(ConnectionRate {
                max: 5,
                per: Duration::from_secs(60)
            })
        );
    }

    #[test]
    fn session_and_will_upper_bounds() {
        // Phase 5 review minor 6: no "never expires" (u32::MAX) any more.
        assert_eq!(
            line_of("[sessions]\nmax_session_expiry = 4294967295\n"),
            Some(2)
        );
        assert!(parse("[sessions]\nmax_session_expiry = \"365d\"\n").is_ok());
        assert_eq!(line_of("[wills]\nmax_delay = \"31d\"\n"), Some(2));
    }

    #[test]
    fn acl_section() {
        let s = parse(
            r#"
[acl]
anonymous_roles = ["guest"]

[[acl.role]]
name = "sensor"
rules = [
  { allow = "write", topic = "devices/%u/telemetry/#" },
  { deny = true, topic = "devices/%u/secret" },
]

[[acl.user]]
name = "sensor-7"
roles = ["sensor"]
"#,
        )
        .unwrap();
        let acl = &s.security.acl;
        assert_eq!(acl.anonymous_roles, ["guest"]);
        assert_eq!(acl.roles.len(), 1);
        assert_eq!(acl.roles[0].rules[0].permission, Permission::Write);
        assert_eq!(acl.roles[0].rules[1].permission, Permission::Deny);
        assert_eq!(acl.users[0].username, "sensor-7");

        // Bad rules and users point at their line.
        assert_eq!(
            line_of("[[acl.role]]\nname = \"r\"\nrules = [{ allow = \"all\", topic = \"#\" }]\n"),
            Some(3)
        );
        assert!(
            parse(
                "[[acl.role]]\nname = \"r\"\nrules = [{ allow = \"read\", deny = true, topic = \"#\" }]\n"
            )
            .is_err()
        );
        assert!(parse("[[acl.user]]\nname = \"a/b\"\n").is_err());
        assert!(parse("[[acl.user]]\nname = \"u\"\n[[acl.user]]\nname = \"u\"\n").is_err());
        assert!(
            parse("[[acl.role]]\nname = \"r\"\nbogus = 1\n").is_err(),
            "unknown key"
        );
    }

    #[test]
    fn render_round_trips_security() {
        let text = r#"
state_dir = "/tmp/k state"
[listener.plain]
bind = "127.0.0.1:1883"
allow_insecure_plain = true
[tls]
cert_file = "/etc/k/c.pem"
key_file = "/etc/k/k.pem"
client_auth = "required"
client_ca_file = "/etc/k/ca.pem"
crl_files = ["/etc/k/a.crl"]
[auth]
password_file = "/etc/k/passwd"
allow_insecure_anonymous = true
[[acl.role]]
name = "r"
rules = [{ allow = "readwrite", topic = "a/\"q\"/#" }, { deny = true, topic = "a/x" }]
[[acl.user]]
name = "u"
roles = ["r", "admin"]
"#;
        let original = parse(text).unwrap();
        let again = parse(&original.render()).unwrap();
        assert_eq!(again.security, original.security);
        assert_eq!(again.render(), original.render());
    }

    #[test]
    fn rate_text_round_trip() {
        let rate = parse_rate("20/10s").unwrap();
        assert_eq!(render_rate(rate), "20/10s");
        assert!(parse_rate("20").is_err());
        assert!(parse_rate("20/0s").is_err());
    }
}
