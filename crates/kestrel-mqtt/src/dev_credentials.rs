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

// ---------------------------------------------------------------------------
// Creation side (`kestrel broker`, Writer B)
// ---------------------------------------------------------------------------

/// The development files in one state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevPaths {
    /// The state directory.
    pub dir: PathBuf,
    /// [`CA_CERT`].
    pub ca_cert: PathBuf,
    /// [`CA_KEY`].
    pub ca_key: PathBuf,
    /// [`SERVER_CERT`].
    pub server_cert: PathBuf,
    /// [`SERVER_KEY`].
    pub server_key: PathBuf,
    /// [`PASSWORD_FILE`].
    pub password_file: PathBuf,
    /// [`ADMIN_PASSWORD`].
    pub admin_password: PathBuf,
}

impl DevPaths {
    /// The file names inside `dir`.
    #[must_use]
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            ca_cert: dir.join(CA_CERT),
            ca_key: dir.join(CA_KEY),
            server_cert: dir.join(SERVER_CERT),
            server_key: dir.join(SERVER_KEY),
            password_file: dir.join(PASSWORD_FILE),
            admin_password: dir.join(ADMIN_PASSWORD),
        }
    }
}

/// What [`ensure`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevCredentials {
    /// Where the files are.
    pub paths: DevPaths,
    /// Names of the files created by this call (empty = all reused).
    pub created: Vec<&'static str>,
}

/// Characters of the generated admin password: letters and digits only, so
/// it survives copy-paste and shell quoting. 24 of them ≈ 142 bits.
const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const PASSWORD_LEN: usize = 24;

/// The development credentials in `dir` if all six files exist (no
/// changes on disk; for `check-config`).
#[must_use]
pub fn existing(dir: &Path) -> Option<DevCredentials> {
    let paths = DevPaths::in_dir(dir);
    let all = [
        &paths.ca_cert,
        &paths.ca_key,
        &paths.server_cert,
        &paths.server_key,
        &paths.password_file,
        &paths.admin_password,
    ]
    .iter()
    .all(|p| p.exists());
    all.then_some(DevCredentials {
        paths,
        created: Vec::new(),
    })
}

/// Creates whatever development credentials are missing in `dir`, reusing
/// the rest (never overwriting a file). See the module docs for the list.
///
/// * The directory is created with mode 0700 (only us).
/// * Each file is created **with its final mode** at open (`create_new`,
///   which also refuses to follow a symlink planted at that name) and never
///   `chmod`ed afterwards, so there is no moment where a key is readable by
///   others.
/// * The dev CA is **name-constrained** to `localhost`, 127.0.0.0/8 and
///   `::1`: even if its key leaks, it can't sign a certificate a client would
///   accept for a real host.
///
/// Errors (an unwritable directory, half a key pair) are returned for the
/// caller to report; there is no silent fallback (ADR-058).
pub fn ensure(dir: &Path) -> Result<DevCredentials, String> {
    create_dir(dir)?;
    let paths = DevPaths::in_dir(dir);
    let mut created = Vec::new();

    // The CA: both files or neither.
    let ca = match (paths.ca_cert.exists(), paths.ca_key.exists()) {
        (true, true) => load_ca(&paths)?,
        (false, false) => {
            let ca = new_ca()?;
            write_new(&paths.ca_key, ca.key.serialize_pem().as_bytes(), 0o600)?;
            write_new(&paths.ca_cert, ca.cert_pem.as_bytes(), 0o644)?;
            created.extend([CA_KEY, CA_CERT]);
            ca
        }
        _ => return Err(half_pair(&paths.ca_cert, &paths.ca_key)),
    };

    // The server certificate, signed by the CA.
    match (paths.server_cert.exists(), paths.server_key.exists()) {
        (true, true) => {}
        (false, false) => {
            let (cert_pem, key_pem) = new_server_cert(&ca)?;
            write_new(&paths.server_key, key_pem.as_bytes(), 0o600)?;
            write_new(&paths.server_cert, cert_pem.as_bytes(), 0o644)?;
            created.extend([SERVER_KEY, SERVER_CERT]);
        }
        _ => return Err(half_pair(&paths.server_cert, &paths.server_key)),
    }

    // The admin user: password file and the plain password, together.
    match (paths.password_file.exists(), paths.admin_password.exists()) {
        (true, true) => {}
        (false, false) => {
            let password = random_password()?;
            let hash = kestrel_broker::password::hash_password(
                password.expose_secret().as_bytes(),
                kestrel_broker::password::HashParams::default(),
            )?;
            let mut file = kestrel_broker::password::PasswordFile::default();
            file.insert(ADMIN_USER.to_owned(), hash);
            write_new(
                &paths.admin_password,
                password.expose_secret().as_bytes(),
                0o600,
            )?;
            write_new(&paths.password_file, file.render().as_bytes(), 0o600)?;
            created.extend([ADMIN_PASSWORD, PASSWORD_FILE]);
        }
        _ => return Err(half_pair(&paths.password_file, &paths.admin_password)),
    }
    Ok(DevCredentials { paths, created })
}

fn half_pair(a: &Path, b: &Path) -> String {
    format!(
        "development credentials are incomplete: only one of {} and {} exists; \
         remove the other one too so both are generated again",
        a.display(),
        b.display()
    )
}

fn create_dir(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| {
        format!(
            "can't create the state directory {} for development credentials: {err}. \
             Set state_dir (or KESTREL_STATE_DIR) to a writable directory, or configure \
             tls.cert_file / tls.key_file",
            dir.display()
        )
    })?;
    // `symlink_metadata` looks at the link itself, not where it points.
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    Ok(())
}

/// Creates `path` with `mode` and writes `data`; fails if it exists.
fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    // `create_new` = O_CREAT | O_EXCL: fails if anything (also a symlink)
    // is already there, so we never write through a planted link.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .map_err(|err| format!("can't create {}: {err}", path.display()))?;
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("can't write {}: {err}", path.display()))
}

/// A random password from [`PASSWORD_ALPHABET`] (OS randomness, rejection
/// sampling so every character is equally likely).
fn random_password() -> Result<secrecy::SecretString, String> {
    // 62 characters: accept bytes below 248 (= 4 × 62) so `% 62` is unbiased.
    let limit = u8::try_from(PASSWORD_ALPHABET.len() * 4).unwrap_or(u8::MAX);
    let mut password = String::with_capacity(PASSWORD_LEN);
    let mut buf = [0u8; 64];
    while password.len() < PASSWORD_LEN {
        getrandom::fill(&mut buf).map_err(|err| format!("no OS randomness: {err}"))?;
        for &b in buf.iter().filter(|&&b| b < limit) {
            if password.len() == PASSWORD_LEN {
                break;
            }
            if let Some(&c) = PASSWORD_ALPHABET.get(usize::from(b) % PASSWORD_ALPHABET.len()) {
                password.push(char::from(c));
            }
        }
    }
    Ok(secrecy::SecretString::from(password))
}

use secrecy::ExposeSecret as _;

struct DevCa {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    cert_pem: String,
}

/// The dev CA's fixed parameters (the key is new or loaded).
fn ca_params() -> Result<rcgen::CertificateParams, String> {
    use rcgen::{
        BasicConstraints, CidrSubnet, DnType, GeneralSubtree, IsCa, KeyUsagePurpose,
        NameConstraints,
    };
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    params.distinguished_name.push(
        DnType::CommonName,
        "Kestrel development CA (localhost only)",
    );
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![
            GeneralSubtree::DnsName("localhost".into()),
            GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([127, 0, 0, 0], 8)),
            GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                std::net::Ipv6Addr::LOCALHOST.into(),
                128,
            )),
        ],
        excluded_subtrees: Vec::new(),
    });
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(10 * 365);
    Ok(params)
}

fn new_ca() -> Result<DevCa, String> {
    let params = ca_params()?;
    let key = rcgen::KeyPair::generate().map_err(|e| format!("key generation: {e}"))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("dev CA: {e}"))?;
    Ok(DevCa {
        cert_pem: cert.pem(),
        params,
        key,
    })
}

fn load_ca(paths: &DevPaths) -> Result<DevCa, String> {
    let key_pem = std::fs::read_to_string(&paths.ca_key)
        .map_err(|e| format!("{}: {e}", paths.ca_key.display()))?;
    let key = rcgen::KeyPair::from_pem(&key_pem)
        .map_err(|e| format!("{}: {e}", paths.ca_key.display()))?;
    let cert_pem = std::fs::read_to_string(&paths.ca_cert)
        .map_err(|e| format!("{}: {e}", paths.ca_cert.display()))?;
    // Same name and key usages as when it was created: that's all signing
    // a new server certificate needs from the CA side.
    Ok(DevCa {
        params: ca_params()?,
        key,
        cert_pem,
    })
}

/// A server certificate for `localhost`, `127.0.0.1` and `::1`, valid one
/// year. Returns (certificate PEM, key PEM).
fn new_server_cert(ca: &DevCa) -> Result<(String, String), String> {
    use rcgen::{DnType, ExtendedKeyUsagePurpose, KeyUsagePurpose};
    let mut params = rcgen::CertificateParams::new(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ])
    .map_err(|e| e.to_string())?;
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost (Kestrel development)");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    let key = rcgen::KeyPair::generate().map_err(|e| format!("key generation: {e}"))?;
    let issuer = rcgen::Issuer::new(ca.params.clone(), &ca.key);
    let cert = params
        .signed_by(&key, &issuer)
        .map_err(|e| format!("dev server certificate: {e}"))?;
    Ok((cert.pem(), key.serialize_pem()))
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
