//! `kestrel completions <shell>`: prints a shell completion script.
//!
//! `clap_complete` walks the same command tree `clap` parses with, so the
//! script always matches the binary. Install, e.g. for bash:
//! `kestrel completions bash > /etc/bash_completion.d/kestrel`.

use std::process::ExitCode;

use clap::CommandFactory;
use clap_complete::Shell;

/// Arguments of `kestrel completions`.
#[derive(Debug, clap::Args)]
pub struct CompletionsArgs {
    /// The shell to generate completions for.
    #[arg(value_enum)]
    shell: Shell,
}

/// Runs `kestrel completions`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature is fixed by the CLI contract"
)]
pub fn run(args: CompletionsArgs) -> ExitCode {
    let mut command = crate::Cli::command();
    clap_complete::generate(args.shell, &mut command, "kestrel", &mut std::io::stdout());
    ExitCode::SUCCESS
}
