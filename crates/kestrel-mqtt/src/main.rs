//! `kestrel`: one binary for the broker and its tools (docs/06-cli.md).
//!
//! CONTRACT SKELETON (Phase 5 step 0, docs/13-phase-5-plan.md). The command
//! tree is fixed here; each subcommand lives in its own module under `cmd/`,
//! owned by one writer, so both can work in parallel without touching the
//! same file. `main` stays thin: parse arguments, dispatch, turn the result
//! into an exit code.

use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod cmd;
mod config;
#[allow(dead_code, reason = "Phase 6 contract: used by Writer A and Writer B")]
mod dev_credentials;
mod logging;
mod security;

/// A lightweight, secure-by-default MQTT 5 broker and its tools.
#[derive(Debug, Parser)]
#[command(name = "kestrel", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the broker, check a config file, or show build information.
    Broker(cmd::broker::BrokerArgs),
    /// Publish a message.
    Pub(cmd::pub_cmd::PubArgs),
    /// Subscribe and print messages.
    Sub(cmd::sub::SubArgs),
    /// Check that a local broker answers (for Docker and systemd health checks).
    Health(cmd::health::HealthArgs),
    /// Print a shell completion script.
    Completions(cmd::completions::CompletionsArgs),
    /// Administration: manage the password file.
    Admin(cmd::admin::AdminArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Broker(args) => cmd::broker::run(args),
        Command::Pub(args) => cmd::pub_cmd::run(args),
        Command::Sub(args) => cmd::sub::run(args),
        Command::Health(args) => cmd::health::run(args),
        Command::Completions(args) => cmd::completions::run(args),
        Command::Admin(args) => cmd::admin::run(args),
    }
}
