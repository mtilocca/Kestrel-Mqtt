//! `kestrel admin passwd add|delete|list`: manage the password file (ADR-065).
//!
//! ```text
//!   kestrel admin passwd add sensor-7              # prompts twice, no echo
//!   echo "$PW" | kestrel admin passwd add sensor-7 --password-stdin
//!   kestrel admin passwd delete sensor-7
//!   kestrel admin passwd list
//! ```
//!
//! The file is `--file`, else `auth.password_file` from the broker's config,
//! else the development password file in the state directory. Changes are
//! written to a new file (mode 0600) that then replaces the old one in one
//! `rename`, so the broker never reads a half-written file. The running
//! broker picks them up on SIGHUP (`systemctl reload kestrel`).

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use kestrel_broker::password::{self, HashParams, PasswordFile, validate_username};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use crate::config;
use crate::dev_credentials;

/// Arguments of `kestrel admin`.
#[derive(Debug, clap::Args)]
pub struct AdminArgs {
    #[command(subcommand)]
    what: AdminCommand,
}

#[derive(Debug, clap::Subcommand)]
enum AdminCommand {
    /// Manage users in the password file.
    #[command(subcommand)]
    Passwd(PasswdCommand),
}

#[derive(Debug, clap::Subcommand)]
enum PasswdCommand {
    /// Add a user, or set a new password for an existing one.
    Add {
        /// The username.
        user: String,
        /// Read the password from the first line of stdin (for scripts).
        #[arg(long)]
        password_stdin: bool,
        /// Argon2id memory in KiB (default 19456 = 19 MiB, OWASP).
        #[arg(long, default_value_t = HashParams::default().memory_kib)]
        memory_kib: u32,
        /// Argon2id passes (default 2).
        #[arg(long, default_value_t = HashParams::default().iterations)]
        iterations: u32,
        /// Argon2id lanes (default 1).
        #[arg(long, default_value_t = HashParams::default().parallelism)]
        parallelism: u32,
        #[command(flatten)]
        file: FileArgs,
    },
    /// Remove a user.
    Delete {
        /// The username.
        user: String,
        #[command(flatten)]
        file: FileArgs,
    },
    /// List the usernames.
    List {
        #[command(flatten)]
        file: FileArgs,
    },
}

#[derive(Debug, clap::Args)]
struct FileArgs {
    /// The password file (default: `auth.password_file` from the config, else
    /// the development one in the state directory).
    #[arg(long, short = 'f')]
    file: Option<PathBuf>,
    /// The broker's config file, to find `auth.password_file`.
    #[arg(long, short = 'c')]
    config: Option<PathBuf>,
}

/// Runs `kestrel admin`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "same shape as the other subcommands' `run`"
)]
pub fn run(args: AdminArgs) -> ExitCode {
    let AdminCommand::Passwd(command) = args.what;
    match passwd(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("kestrel admin passwd: {message}");
            ExitCode::FAILURE
        }
    }
}

fn passwd(command: PasswdCommand) -> Result<(), String> {
    match command {
        PasswdCommand::Add {
            user,
            password_stdin,
            memory_kib,
            iterations,
            parallelism,
            file,
        } => {
            validate_username(&user)?;
            let path = password_file(&file)?;
            let mut entries = load_or_empty(&path)?;
            let password = if password_stdin {
                read_stdin_password()?
            } else {
                prompt_password()?
            };
            if password.expose_secret().is_empty() {
                return Err("empty password".into());
            }
            if password.expose_secret().chars().count() < 12 {
                eprintln!("warning: passwords shorter than 12 characters are easy to guess");
            }
            let params = HashParams {
                memory_kib,
                iterations,
                parallelism,
            };
            let hash = password::hash_password(password.expose_secret().as_bytes(), params)?;
            let existed = entries.get(&user).is_some();
            entries.insert(user.clone(), hash);
            save(&path, &entries)?;
            let verb = if existed { "updated" } else { "added" };
            eprintln!(
                "{verb} {user} in {}; reload the broker to apply (kill -HUP, systemctl reload kestrel)",
                path.display()
            );
            Ok(())
        }
        PasswdCommand::Delete { user, file } => {
            let path = password_file(&file)?;
            let mut entries = PasswordFile::load(&path).map_err(|e| e.to_string())?;
            if !entries.remove(&user) {
                return Err(format!("no user {user} in {}", path.display()));
            }
            save(&path, &entries)?;
            eprintln!(
                "deleted {user} from {}; reload the broker to apply. Existing connections stay \
                 until they reconnect",
                path.display()
            );
            Ok(())
        }
        PasswdCommand::List { file } => {
            let path = password_file(&file)?;
            let entries = PasswordFile::load(&path).map_err(|e| e.to_string())?;
            let mut out = std::io::stdout().lock();
            for user in entries.users() {
                writeln!(out, "{user}").map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }
}

/// `--file`, else the config's `auth.password_file`, else the dev one.
fn password_file(args: &FileArgs) -> Result<PathBuf, String> {
    if let Some(file) = &args.file {
        return Ok(file.clone());
    }
    let env = |name: &str| std::env::var(name).ok();
    let settings = config::load(args.config.as_deref(), &env).map_err(|e| e.to_string())?;
    if let Some(file) = settings.security.password_file {
        return Ok(file);
    }
    settings
        .security
        .state_dir
        .or_else(|| dev_credentials::default_state_dir(&env))
        .map(|dir| dir.join(dev_credentials::PASSWORD_FILE))
        .ok_or_else(|| "no password file: pass --file or set auth.password_file".into())
}

fn load_or_empty(path: &Path) -> Result<PasswordFile, String> {
    if path.exists() {
        PasswordFile::load(path).map_err(|e| e.to_string())
    } else {
        Ok(PasswordFile::default())
    }
}

/// Writes `entries` to a new file next to `path` (mode 0600, created
/// exclusively) and renames it over `path`: readers see the old file or
/// the new one, never half of one.
///
/// If `path` exists, the new file gets its owner, group and mode first
/// (`fchown` / `fchmod` on the open file, before the rename), so a
/// `root:kestrel 0640` file stays readable by the broker (ADR-068). If that
/// isn't allowed (not root, not the owner), nothing is changed.
fn save(path: &Path, entries: &PasswordFile) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map_or_else(|| "passwd".into(), |n| n.to_string_lossy().into_owned());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let original = std::fs::metadata(path).ok();
    let result = options
        .open(&tmp)
        .and_then(|mut f| {
            if let Some(meta) = &original {
                keep_owner_and_mode(&f, meta)?;
            }
            f.write_all(entries.render().as_bytes())?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("can't write {}: {err}", path.display()));
    }
    Ok(())
}

/// Gives the open file `meta`'s owner, group and permission bits.
#[cfg(unix)]
fn keep_owner_and_mode(file: &std::fs::File, meta: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::os::unix::fs::fchown(file, Some(meta.uid()), Some(meta.gid()))?;
    file.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o777))
}

#[cfg(not(unix))]
fn keep_owner_and_mode(_file: &std::fs::File, _meta: &std::fs::Metadata) -> std::io::Result<()> {
    Ok(())
}

fn read_stdin_password() -> Result<SecretString, String> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("reading stdin: {e}"))?;
    let trimmed = line.trim_end_matches(['\n', '\r']).to_owned();
    // Wipe the read buffer; the `SecretString` wipes its own copy on drop.
    line.zeroize();
    Ok(SecretString::from(trimmed))
}

/// Asks twice on the terminal, without echo (`stty -echo`; no extra crate,
/// no `unsafe`). Refuses when stdin isn't a terminal: use `--password-stdin`.
fn prompt_password() -> Result<SecretString, String> {
    if !std::io::stdin().is_terminal() {
        return Err("stdin is not a terminal: pass the password with --password-stdin".into());
    }
    let first = prompt("New password: ")?;
    let second = prompt("Again: ")?;
    if first.expose_secret() != second.expose_secret() {
        return Err("the passwords don't match".into());
    }
    Ok(first)
}

fn prompt(text: &str) -> Result<SecretString, String> {
    let stty = |arg: &str| {
        Command::new("stty")
            .arg(arg)
            .stdin(Stdio::inherit())
            .status()
            .is_ok_and(|s| s.success())
    };
    eprint!("{text}");
    let _ = std::io::stderr().flush();
    let hidden = stty("-echo");
    let result = read_stdin_password();
    if hidden {
        stty("echo");
    }
    eprintln!();
    result
}
