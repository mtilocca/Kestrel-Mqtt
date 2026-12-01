//! One module per subcommand. Owners (docs/13-phase-5-plan.md §3):
//! Writer A: `pub_cmd`, `sub` (+ shared connection flags they need).
//! Writer B: `broker`, `admin`, `completions` (+ config and logging modules).

pub mod admin;
pub mod broker;
pub mod completions;
/// Connection flags and helpers shared by `pub` and `sub` (Writer A).
pub mod conn;
pub mod health;
pub mod pub_cmd;
pub mod sub;
