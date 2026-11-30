//! One module per subcommand. Owners (docs/13-phase-5-plan.md §3):
//! Writer A: `pub_cmd`, `sub` (+ shared connection flags they need).
//! Writer B: `broker`, `health`, `completions` (+ config and logging modules).

pub mod broker;
pub mod completions;
pub mod health;
pub mod pub_cmd;
pub mod sub;

use std::process::ExitCode;

/// Exit code for a subcommand that the skeleton doesn't implement yet.
fn not_implemented(name: &str) -> ExitCode {
    eprintln!("kestrel {name}: not implemented yet (Phase 5 in progress)");
    ExitCode::from(2)
}
