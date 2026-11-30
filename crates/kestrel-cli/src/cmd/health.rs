//! `kestrel health`: Health check. Owner: Writer B (docs/13-phase-5-plan.md).
//!
//! CONTRACT SKELETON: the argument struct and `run` signature are fixed;
//! the owner fills in fields and behaviour.

use std::process::ExitCode;

/// Arguments of `kestrel health`.
#[derive(Debug, clap::Args)]
pub struct HealthArgs {}

/// Runs `kestrel health`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "skeleton: the owner uses the arguments"
)]
pub fn run(_args: HealthArgs) -> ExitCode {
    super::not_implemented("health")
}
