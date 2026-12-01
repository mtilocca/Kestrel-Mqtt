//! From validated settings to the running broker's security objects, at
//! startup and again on SIGHUP (ADR-063..067).
//!
//! ```text
//!   Settings ──► prepare(): dev credentials (create if missing), password
//!                file, ACL rules (+ admin role for the dev user), Acl::compile,
//!                "can anyone log in at all?"
//!        │
//!   startup: Security::start() ──► TlsServer, BrokerAuthenticator, SharedAcl
//!   SIGHUP:  Security::reload() ──► every fallible step first, then the swaps
//! ```
//!
//! One `Arc<SharedAcl>` serves both the connections (PUBLISH) and the
//! router (Wills, SUBSCRIBE, every delivery), so a reload changes both at
//! once (ADR-059). `kestrel broker` never uses `AllowAll` or
//! `NoAuthentication`.

use std::path::PathBuf;
use std::sync::Arc;

use kestrel_broker::authn::{AuthSettings, BrokerAuthenticator};
use kestrel_broker::password::PasswordFile;
use kestrel_broker::tls::{ClientAuth, TlsServer, TlsSettings};
use kestrel_core::acl::{ADMIN_ROLE, Acl, AclRules, SharedAcl, UserRoles};

use crate::config::Settings;
use crate::dev_credentials::{self, DevCredentials};

/// Why the security setup failed: the config (exit 2) or the machine (exit 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    /// Fix the configuration (or the files it names).
    Config(String),
    /// Something outside the config: e.g. the state directory isn't writable.
    Runtime(String),
}

impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) | Self::Runtime(m) => f.write_str(m),
        }
    }
}

/// Everything read from disk and checked, not yet in use.
#[derive(Debug)]
pub struct Prepared {
    /// Certificate paths and TLS choices.
    pub tls: TlsSettings,
    /// The password file in use (`None` = no password logins).
    pub password_file: Option<PathBuf>,
    /// Its parsed content.
    pub passwords: PasswordFile,
    /// The ACL rules (with the dev admin entry if applicable).
    pub rules: AclRules,
    /// The compiled ACL.
    pub acl: Acl,
    /// Development credentials, when no certificate is configured.
    pub dev: Option<DevCredentials>,
}

/// Whether [`prepare`] may create missing development credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `kestrel broker run` and SIGHUP: create what's missing.
    Create,
    /// `kestrel broker check-config`: change nothing on disk; checks that
    /// need missing dev files are skipped (they'd be generated at startup).
    CheckOnly,
}

/// Reads and checks everything the security setup needs. With
/// [`Mode::CheckOnly`] and dev credentials not generated yet, `dev` is
/// `None` and the password file is empty.
pub fn prepare(
    settings: &Settings,
    env: &dyn Fn(&str) -> Option<String>,
    mode: Mode,
) -> Result<Prepared, SetupError> {
    let s = &settings.security;

    // Development credentials (ADR-058) when no certificate is configured.
    let dev = if s.cert.is_some() {
        None
    } else {
        let bind = settings.broker.bind;
        if !bind.ip().is_loopback() && !s.allow_insecure_dev_credentials {
            return Err(SetupError::Config(format!(
                "listener.bind = {bind} is not a loopback address, but no tls.cert_file / \
                     tls.key_file are configured: development credentials are for localhost \
                     only. Configure a real certificate (and a password file), or set \
                     tls.allow_insecure_dev_credentials = true"
            )));
        }
        let dir = s
            .state_dir
            .clone()
            .or_else(|| dev_credentials::default_state_dir(env))
            .ok_or_else(|| {
                SetupError::Config(
                    "no state directory for development credentials: set state_dir \
                         (or KESTREL_STATE_DIR), or configure tls.cert_file / tls.key_file"
                        .into(),
                )
            })?;
        match mode {
            Mode::Create => Some(dev_credentials::ensure(&dir).map_err(SetupError::Runtime)?),
            Mode::CheckOnly => dev_credentials::existing(&dir),
        }
    };

    let (cert_file, key_file) = match (&s.cert, &dev) {
        (Some((cert, key)), _) => (cert.clone(), key.clone()),
        (None, Some(dev)) => (dev.paths.server_cert.clone(), dev.paths.server_key.clone()),
        // CheckOnly before the first run: the files will be generated here.
        (None, None) => {
            let dir = s
                .state_dir
                .clone()
                .or_else(|| dev_credentials::default_state_dir(env));
            let paths = dev_credentials::DevPaths::in_dir(&dir.unwrap_or_default());
            (paths.server_cert, paths.server_key)
        }
    };
    let tls = TlsSettings {
        cert_file,
        key_file,
        min_version: s.min_version,
        client_auth: s.client_auth,
        client_ca_file: s.client_ca_file.clone(),
        crl_files: s.crl_files.clone(),
        identity: s.identity,
    };

    // The password file: the configured one, else the generated one.
    let dev_passwd = dev.as_ref().map(|d| d.paths.password_file.clone());
    let password_file = s.password_file.clone().or_else(|| dev_passwd.clone());
    let passwords = match &password_file {
        Some(path) => PasswordFile::load(path).map_err(|e| SetupError::Config(e.to_string()))?,
        None => PasswordFile::default(),
    };

    // ACL rules. The generated `admin` user gets the admin role only when the
    // generated password file is the one in use (ADR-059: no username is
    // special; an operator's own user called `admin` gets nothing for free).
    let mut rules = s.acl.clone();
    if dev_passwd.is_some() && password_file == dev_passwd {
        grant_admin(&mut rules, dev_credentials::ADMIN_USER);
    }
    let acl = Acl::compile(rules.clone()).map_err(|e| SetupError::Config(format!("[acl]: {e}")))?;

    // Can anyone log in at all? Otherwise the broker would refuse everyone.
    // (Not decidable in CheckOnly before the dev files exist: they'll add
    // the admin user.)
    let pending_dev = s.cert.is_none() && dev.is_none();
    if !pending_dev
        && passwords.is_empty()
        && s.client_auth == ClientAuth::Off
        && !s.allow_insecure_anonymous
    {
        return Err(SetupError::Config(
            "nobody can log in: no password file users, no client certificates \
             (tls.client_auth = \"off\") and no anonymous access. Set auth.password_file, \
             tls.client_auth, or (for testing only) auth.allow_insecure_anonymous = true"
                .into(),
        ));
    }

    Ok(Prepared {
        tls,
        password_file,
        passwords,
        rules,
        acl,
        dev,
    })
}

/// Adds `role admin` to `user`, merging with an existing entry.
fn grant_admin(rules: &mut AclRules, user: &str) {
    if let Some(entry) = rules.users.iter_mut().find(|u| u.username == user) {
        if !entry.roles.iter().any(|r| r == ADMIN_ROLE) {
            entry.roles.push(ADMIN_ROLE.to_owned());
        }
    } else {
        rules.users.push(UserRoles {
            username: user.to_owned(),
            roles: vec![ADMIN_ROLE.to_owned()],
        });
    }
}

/// The running broker's security objects.
#[derive(Debug, Clone)]
pub struct Security {
    /// The TLS listener's configuration.
    pub tls: Arc<TlsServer>,
    /// Checks CONNECT credentials.
    pub authenticator: Arc<BrokerAuthenticator>,
    /// The one ACL (connections and router).
    pub acl: Arc<SharedAcl>,
}

impl Security {
    /// Builds the objects from prepared material (startup).
    pub fn start(settings: &Settings, prepared: Prepared) -> Result<Self, SetupError> {
        let tls = TlsServer::new(&prepared.tls).map_err(|e| SetupError::Config(e.to_string()))?;
        let s = &settings.security;
        let authenticator = BrokerAuthenticator::new(
            AuthSettings {
                allow_anonymous: s.allow_insecure_anonymous,
                require_identity_matches_client_id: s.require_identity_matches_client_id,
                max_concurrent_hashes: s.max_concurrent_hashes,
                failure_backoff: s.failure_backoff,
                failure_backoff_max: s.failure_backoff_max,
            },
            prepared.passwords,
        )
        .map_err(SetupError::Runtime)?;
        Ok(Self {
            tls: Arc::new(tls),
            authenticator: Arc::new(authenticator),
            acl: Arc::new(SharedAcl::new(prepared.acl)),
        })
    }

    /// SIGHUP: certificates, CRLs, password file and ACL. Everything that
    /// can fail runs before anything is swapped; on error nothing changes.
    /// (TLS is built last among the fallible steps and swaps only if it
    /// succeeded; the password file and ACL swaps that follow can't fail.)
    pub fn reload(&self, prepared: Prepared) -> Result<(), SetupError> {
        self.tls
            .reload(&prepared.tls)
            .map_err(|e| SetupError::Config(e.to_string()))?;
        self.authenticator.reload_passwords(prepared.passwords);
        self.acl.reload(prepared.acl);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::from_toml;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kestrel-sec-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn settings(text: &str) -> Settings {
        from_toml("test.toml", text).unwrap()
    }

    #[test]
    fn dev_admin_gets_the_admin_role_only_with_the_dev_password_file() {
        let state = temp("dev-admin");
        let env = |_: &str| None;
        let with_dev = settings(&format!("state_dir = \"{}\"\n", state.display()));
        let prepared = prepare(&with_dev, &env, Mode::Create).unwrap();
        assert!(prepared.dev.is_some());
        assert_eq!(
            prepared.rules.users,
            [UserRoles {
                username: "admin".into(),
                roles: vec!["admin".into()]
            }]
        );

        // The operator's own password file: no free admin role, even for a
        // user called `admin` (ADR-059).
        let own = state.join("own-passwd");
        std::fs::write(
            &own,
            format!(
                "admin:{}\n",
                kestrel_broker::password::hash_password(
                    b"x",
                    kestrel_broker::password::HashParams {
                        memory_kib: 64,
                        iterations: 1,
                        parallelism: 1
                    }
                )
                .unwrap()
            ),
        )
        .unwrap();
        let operator = settings(&format!(
            "state_dir = \"{}\"\n[auth]\npassword_file = \"{}\"\n",
            state.display(),
            own.display()
        ));
        let prepared = prepare(&operator, &env, Mode::Create).unwrap();
        assert_eq!(prepared.rules.users, []);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn nobody_can_log_in_is_a_config_error() {
        let config = settings(
            "[tls]\ncert_file = \"/nonexistent/c.pem\"\nkey_file = \"/nonexistent/k.pem\"\n",
        );
        let err = prepare(&config, &|_| None, Mode::CheckOnly).unwrap_err();
        assert!(
            matches!(&err, SetupError::Config(m) if m.contains("nobody can log in")),
            "{err}"
        );
    }

    #[test]
    fn unwritable_state_dir_is_a_clear_runtime_error() {
        let config = settings("state_dir = \"/dev/null/kestrel\"\n");
        let err = prepare(&config, &|_| None, Mode::Create).unwrap_err();
        assert!(
            matches!(&err, SetupError::Runtime(m) if m.contains("state directory")),
            "{err}"
        );
    }

    #[test]
    fn dev_credentials_are_reused_and_half_pairs_refused() {
        let state = temp("reuse");
        let first = dev_credentials::ensure(&state).unwrap();
        assert_eq!(first.created.len(), 6);
        let again = dev_credentials::ensure(&state).unwrap();
        assert!(again.created.is_empty(), "nothing regenerated");
        std::fs::remove_file(state.join(dev_credentials::SERVER_KEY)).unwrap();
        assert!(
            dev_credentials::ensure(&state)
                .unwrap_err()
                .contains("incomplete")
        );
        let _ = std::fs::remove_dir_all(&state);
    }
}
