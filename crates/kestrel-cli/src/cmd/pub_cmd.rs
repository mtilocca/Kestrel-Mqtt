//! `kestrel pub`: Publish. Owner: Writer A (docs/13-phase-5-plan.md).
//!
//! CONTRACT SKELETON: the argument struct and `run` signature are fixed;
//! the owner fills in fields and behaviour.

use std::process::ExitCode;

/// Arguments of `kestrel pub`.
#[derive(Debug, clap::Args)]
pub struct PubArgs {}

/// Runs `kestrel pub`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "skeleton: the owner uses the arguments"
)]
pub fn run(_args: PubArgs) -> ExitCode {
    super::not_implemented("pub")
}
