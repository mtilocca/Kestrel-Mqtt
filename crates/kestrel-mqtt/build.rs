//! Build script: records the git commit and target for `kestrel broker version`.
//!
//! `KESTREL_GIT_HASH` from the environment wins (Docker builds have no
//! `.git`; CI can pass it in). Otherwise `git rev-parse`, otherwise
//! "unknown". A build script runs on the build machine, before the crate
//! compiles; `cargo:rustc-env=NAME=value` makes `env!("NAME")` work in it.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=KESTREL_GIT_HASH");
    // Re-run after a commit or checkout: git appends to `logs/HEAD` then.
    // (Naming any rerun-if trigger turns off cargo's default of re-running
    // on every file change, so this one is needed for a fresh hash.)
    if let Some(path) = git(&["rev-parse", "--git-path", "logs/HEAD"]) {
        println!("cargo:rerun-if-changed={path}");
    }
    let hash = std::env::var("KESTREL_GIT_HASH")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .or_else(|| git(&["rev-parse", "--short=12", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=KESTREL_GIT_HASH={hash}");
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=KESTREL_TARGET={target}");
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=KESTREL_PROFILE={profile}");
}

/// Runs git; its trimmed output, or `None` (no git, not a repository, ...).
fn git(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}
