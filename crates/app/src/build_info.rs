//! What this build is: the release channel, commit, target and version descriptor stamped in by
//! `build.rs`. Shared by the CLI and the desktop app so both report and compare the same build.

/// Release channel (`stable`, `preview`, a branch name), or `unknown` for a developer build.
pub const CHANNEL: &str = env!("ADAMANTINE_CHANNEL");
/// The short commit hash, or `unknown` for a developer build and for one made from a source archive.
pub const COMMIT: &str = env!("ADAMANTINE_COMMIT");
/// `+dirty` when tracked files differed from the commit, otherwise empty. Always empty where the
/// commit is `unknown`.
pub const GIT_DIRTY: &str = env!("ADAMANTINE_GIT_DIRTY");
/// The target triple this build is for, which the release assets have in their names.
pub const TARGET: &str = env!("ADAMANTINE_TARGET");
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The string rendered by `--version`.
pub const VERSION_LONG: &str = concat!(
    "Adamantine Chat version ",
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("ADAMANTINE_VERSION_DESCRIPTOR"),
    ")"
);

#[cfg(test)]
#[path = "../build.rs"]
#[expect(
    dead_code,
    reason = "its tests call only the part that reads the checkout"
)]
mod build_script;
