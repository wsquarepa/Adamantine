//! Adamantine Chat client binary: headless chat and CLI subcommands.

pub mod app;
pub mod cli;
mod data_dir;
mod edit;
pub mod exit;
mod import;
mod interactive;
mod os_reauth;
mod recover;
mod sessionless;
mod time;
pub mod update;
mod validation;

/// An `anyhow` error with its causes, for a log field.
fn anyhow_chain(error: &anyhow::Error) -> String {
    format!("{error:#}")
}
