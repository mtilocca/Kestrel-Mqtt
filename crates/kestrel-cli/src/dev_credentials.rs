//! Where the first-run development credentials live (ADR-058).
//!
//! **Phase 6 contract (docs/14-phase-6-plan.md §4):** Writer B's
//! `kestrel broker` *creates* these files when no certificate is
//! configured; Writer A's `kestrel pub` / `sub` / `health` *read* them when
//! connecting to `localhost` without `--cafile` / `-u` / `-P`. Both use the
//! paths below, so they always agree.
//!
//! ```text
//!   <state_dir>/
//!     dev-ca.pem          the development CA certificate (clients trust it)  0644
//!     dev-ca-key.pem      its private key (signs the server certificate)     0600
//!     dev-server.pem      server certificate: localhost, 127.0.0.1, ::1      0644
//!     dev-server-key.pem  its private key                                     0600
//!     passwd              password file with user `admin` (Argon2id)         0600
//!     admin-password      the admin password in plain text, for the tools    0600
//! ```

use std::path::{Path, PathBuf};

/// The development CA certificate (PEM).
pub const CA_CERT: &str = "dev-ca.pem";
/// The development CA private key (PEM).
pub const CA_KEY: &str = "dev-ca-key.pem";
/// The server certificate, signed by the development CA (PEM).
pub const SERVER_CERT: &str = "dev-server.pem";
/// The server private key (PEM).
pub const SERVER_KEY: &str = "dev-server-key.pem";
/// The password file holding [`ADMIN_USER`].
pub const PASSWORD_FILE: &str = "passwd";
/// The admin password in plain text (one line, no newline at the end).
pub const ADMIN_PASSWORD: &str = "admin-password";
/// The generated user; it gets the built-in `admin` role.
pub const ADMIN_USER: &str = "admin";

/// The state directory when the config doesn't set `state_dir`:
/// `$KESTREL_STATE_DIR`, else systemd's `$STATE_DIRECTORY` (set by
/// `StateDirectory=` in the unit), else `/var/lib/kestrel` if it exists, else
/// `$XDG_STATE_HOME/kestrel`, else `~/.local/state/kestrel`. `None` if
/// none can be determined (no `HOME`).
///
/// `env` is passed in (instead of reading `std::env` here) so tests can
/// use a fake environment, like `config::load` does.
#[must_use]
pub fn default_state_dir(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(dir) = env("KESTREL_STATE_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    // systemd may list several directories separated by ':'; ours is first.
    if let Some(dirs) = env("STATE_DIRECTORY").filter(|d| !d.is_empty()) {
        let first = dirs.split(':').next().unwrap_or_default();
        return Some(PathBuf::from(first));
    }
    let system = Path::new("/var/lib/kestrel");
    if system.is_dir() {
        return Some(system.to_path_buf());
    }
    if let Some(xdg) = env("XDG_STATE_HOME").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(xdg).join("kestrel"));
    }
    let home = env("HOME").filter(|d| !d.is_empty())?;
    Some(PathBuf::from(home).join(".local/state/kestrel"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_state_dir_wins() {
        let env = |name: &str| (name == "KESTREL_STATE_DIR").then(|| "/tmp/k".to_owned());
        assert_eq!(default_state_dir(&env), Some(PathBuf::from("/tmp/k")));
    }

    #[test]
    fn systemd_state_directory_next() {
        let env =
            |name: &str| (name == "STATE_DIRECTORY").then(|| "/var/lib/kestrel:/x".to_owned());
        assert_eq!(
            default_state_dir(&env),
            Some(PathBuf::from("/var/lib/kestrel"))
        );
    }

    #[test]
    fn falls_back_to_home() {
        if Path::new("/var/lib/kestrel").is_dir() {
            return; // this machine has a system state dir; the fallback isn't reached
        }
        let env = |name: &str| (name == "HOME").then(|| "/home/u".to_owned());
        assert_eq!(
            default_state_dir(&env),
            Some(PathBuf::from("/home/u/.local/state/kestrel"))
        );
        assert_eq!(default_state_dir(&|_| None), None);
    }
}
