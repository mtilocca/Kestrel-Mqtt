//! The password file: `user:$argon2id$...` lines (ADR-065).
//!
//! ```text
//!   # comments and blank lines are ignored
//!   sensor-7:$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
//! ```
//!
//! Each hash is a **PHC string**: algorithm, version, parameters, salt and
//! hash in one self-describing text, so a file can mix old and new
//! parameters. Only Argon2id is accepted (the OWASP recommendation: memory
//! hard, so GPUs gain little), with bounded parameters so a hand-edited file
//! can't make one login take a gigabyte.
//!
//! Hashing is slow **on purpose** (~19 MiB and tens of milliseconds per
//! check): that's what makes a stolen file expensive to brute-force. The
//! broker therefore runs it on tokio's blocking threads behind a semaphore
//! (see `authn`), never on the async threads that serve connections.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub iterations: u32,
    /// Lanes.
    pub parallelism: u32,
}

impl Default for HashParams {
    /// The OWASP minimum for Argon2id: m = 19 MiB, t = 2, p = 1.
    fn default() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// Memory one default check needs, for the startup memory summary.
pub const HASH_MEMORY_BYTES: u64 = 19 * 1024 * 1024;

/// Largest parameters accepted from a file: 64 MiB, 10 passes, 4 lanes.
const MAX_MEMORY_KIB: u32 = 64 * 1024;
const MAX_ITERATIONS: u32 = 10;
const MAX_PARALLELISM: u32 = 4;

/// A problem with the password file, with its line when known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordFileError {
    /// 1-based line, if the problem is on one line.
    pub line: Option<usize>,
    /// What's wrong.
    pub message: String,
}

impl fmt::Display for PasswordFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {line}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for PasswordFileError {}

/// A parsed password file: usernames → PHC strings, in file order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasswordFile {
    entries: Vec<(String, String)>,
    index: HashMap<String, usize>,
}

/// A username must be usable in ACL rules and logs: 1–256 characters, no
/// `:` (the file's separator), no whitespace or control characters, and
/// none of MQTT's wildcard / separator characters `/ + #`, nor a leading `$`
/// (ADR-059: substitution can't escape a topic level).
pub fn validate_username(name: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > 256 {
        return Err("a username must be 1 to 256 characters".into());
    }
    if name.starts_with('$') {
        return Err("a username can't start with '$'".into());
    }
    if let Some(bad) = name
        .chars()
        .find(|c| matches!(c, ':' | '/' | '+' | '#') || c.is_whitespace() || c.is_control())
    {
        return Err(format!("a username can't contain {bad:?}"));
    }
    Ok(())
}

/// Checks a PHC string: Argon2id, parameters within bounds.
fn validate_hash(phc: &str) -> Result<(), String> {
    let hash = PasswordHash::new(phc).map_err(|err| format!("not a PHC hash string ({err})"))?;
    if hash.algorithm != argon2::ARGON2ID_IDENT {
        return Err(format!(
            "algorithm {} is not accepted, only argon2id",
            hash.algorithm
        ));
    }
    let params = Params::try_from(&hash).map_err(|err| format!("bad Argon2 parameters ({err})"))?;
    if params.m_cost() > MAX_MEMORY_KIB
        || params.t_cost() > MAX_ITERATIONS
        || params.p_cost() > MAX_PARALLELISM
    {
        return Err(format!(
            "Argon2 parameters too large (at most m={MAX_MEMORY_KIB},t={MAX_ITERATIONS},p={MAX_PARALLELISM})"
        ));
    }
    if hash.hash.is_none() {
        return Err("the PHC string has no hash".into());
    }
    Ok(())
}

impl PasswordFile {
    /// Parses the file's text.
    pub fn parse(text: &str) -> Result<Self, PasswordFileError> {
        let mut file = Self::default();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |message: String| PasswordFileError {
                line: Some(n + 1),
                message,
            };
            let Some((user, phc)) = line.split_once(':') else {
                return Err(err("expected `user:$argon2id$...`".into()));
            };
            validate_username(user).map_err(err)?;
            validate_hash(phc).map_err(|m| err(format!("user {user}: {m}")))?;
            if file.index.contains_key(user) {
                return Err(err(format!("user {user} is listed twice")));
            }
            file.insert(user.to_owned(), phc.to_owned());
        }
        Ok(file)
    }

    /// Reads and parses a file. Errors name the file.
    pub fn load(path: &Path) -> Result<Self, PasswordFileError> {
        let text = std::fs::read_to_string(path).map_err(|err| PasswordFileError {
            line: None,
            message: format!("{}: {err}", path.display()),
        })?;
        Self::parse(&text).map_err(|e| PasswordFileError {
            message: format!("{}: {}", path.display(), e.message),
            ..e
        })
    }

    /// The PHC hash for `user`.
    #[must_use]
    pub fn get(&self, user: &str) -> Option<&str> {
        let i = *self.index.get(user)?;
        self.entries.get(i).map(|(_, phc)| phc.as_str())
    }

    /// Usernames, in file order.
    pub fn users(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(user, _)| user.as_str())
    }

    /// Number of users.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No users?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds `user` or replaces its hash (keeping its place in the file).
    pub fn insert(&mut self, user: String, phc: String) {
        if let Some(&i) = self.index.get(&user)
            && let Some(entry) = self.entries.get_mut(i)
        {
            entry.1 = phc;
            return;
        }
        self.index.insert(user.clone(), self.entries.len());
        self.entries.push((user, phc));
    }

    /// Removes `user`; `false` if it wasn't there.
    pub fn remove(&mut self, user: &str) -> bool {
        if self.index.remove(user).is_none() {
            return false;
        }
        self.entries.retain(|(u, _)| u != user);
        self.index = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, (u, _))| (u.clone(), i))
            .collect();
        true
    }

    /// The file's text (one `user:hash` line each, comments not kept).
    #[must_use]
    pub fn render(&self) -> String {
        let mut out =
            String::from("# Kestrel password file: user:$argon2id$... (kestrel admin passwd)\n");
        for (user, phc) in &self.entries {
            out.push_str(user);
            out.push(':');
            out.push_str(phc);
            out.push('\n');
        }
        out
    }
}

/// Hashes `password` with Argon2id and a fresh random salt (from the OS).
pub fn hash_password(password: &[u8], params: HashParams) -> Result<String, String> {
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        None,
    )
    .map_err(|err| format!("bad Argon2 parameters: {err}"))?;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password, &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| format!("hashing failed: {err}"))
}

/// Does `password` match the PHC string? Slow by design: call it on a
/// blocking thread. The comparison of the computed and stored hash is
/// constant-time (inside `password-hash`, using `subtle`), so how long it
/// takes says nothing about how much of the hash matched.
#[must_use]
pub fn verify(phc: &str, password: &[u8]) -> bool {
    let Ok(hash) = PasswordHash::new(phc) else {
        return false;
    };
    // `Argon2::default()` is only the "engine": verification uses the
    // algorithm and parameters written in the PHC string itself.
    Argon2::default().verify_password(password, &hash).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters so tests run fast (never in production).
    const FAST: HashParams = HashParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn hash_then_verify() {
        let phc = hash_password(b"s3cret", FAST).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        assert!(verify(&phc, b"s3cret"));
        assert!(!verify(&phc, b"s3cret!"));
        assert!(!verify("garbage", b"s3cret"));
        // A fresh salt each time.
        assert_ne!(phc, hash_password(b"s3cret", FAST).unwrap());
    }

    #[test]
    fn parse_render_round_trip() {
        let a = hash_password(b"a", FAST).unwrap();
        let b = hash_password(b"b", FAST).unwrap();
        let text = format!("# users\n\nalice:{a}\n  bob:{b}  \n");
        let file = PasswordFile::parse(&text).unwrap();
        assert_eq!(file.users().collect::<Vec<_>>(), ["alice", "bob"]);
        assert_eq!(file.get("bob"), Some(b.as_str()));
        assert_eq!(PasswordFile::parse(&file.render()).unwrap(), file);
    }

    #[test]
    fn bad_lines_are_refused_with_their_line_number() {
        let good = hash_password(b"x", FAST).unwrap();
        let bcrypt = "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234";
        for (text, line) in [
            ("no-colon\n".to_owned(), 1),
            (format!("\nbad user:{good}\n"), 2),
            (format!("a/b:{good}\n"), 1),
            (format!("$sys:{good}\n"), 1),
            ("alice:plaintext\n".to_owned(), 1),
            (format!("alice:{bcrypt}\n"), 1),
            (format!("alice:{good}\nalice:{good}\n"), 2),
            (
                "alice:$argon2id$v=19$m=1048576,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo\n".to_owned(),
                1,
            ),
        ] {
            let err = PasswordFile::parse(&text).unwrap_err();
            assert_eq!(err.line, Some(line), "{text:?}: {err}");
        }
    }

    #[test]
    fn insert_and_remove_keep_order() {
        let mut file = PasswordFile::default();
        file.insert("a".into(), "1".into());
        file.insert("b".into(), "2".into());
        file.insert("a".into(), "3".into());
        assert_eq!(file.users().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(file.get("a"), Some("3"));
        assert!(file.remove("a"));
        assert!(!file.remove("a"));
        assert_eq!(file.get("b"), Some("2"));
        assert_eq!(file.len(), 1);
    }
}
