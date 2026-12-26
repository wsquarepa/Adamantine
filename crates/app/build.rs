use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=ADAMANTINE_CHANNEL");
    let Ok(channel) = std::env::var("ADAMANTINE_CHANNEL") else {
        // A developer build names no commit. Watching the commit would rebuild this crate and
        // every crate and test binary above it after each `git commit`.
        stamp("unknown", "unknown", "", "-dev");
        return;
    };

    // Cargo runs a build script in the directory of its package.
    let package = Path::new(".");
    let checkout = read_checkout(package);
    let (commit, dirty) = checkout.as_ref().map_or(("unknown", ""), |checkout| {
        (&checkout.commit, checkout.dirty_marker)
    });
    let separator = if channel == "stable" { '+' } else { '-' };
    stamp(
        &channel,
        commit,
        dirty,
        &format!("{separator}{commit}{dirty}"),
    );
    if checkout.is_some() {
        for path in git_state_files(package) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

struct Checkout {
    /// The short hash of the commit that is checked out.
    commit: String,
    /// `+dirty` when tracked files differ from the commit, otherwise empty.
    dirty_marker: &'static str,
}

/// The state of the checkout that the package in `package` belongs to. `None` for a source archive:
/// it is no repository itself, though it can be unpacked inside another one, as `makepkg` does in a
/// clone of the AUR package.
fn read_checkout(package: &Path) -> Option<Checkout> {
    const PACKAGE_IN_REPOSITORY: &str = "crates/app/";
    const DIFFERS: Option<i32> = Some(1);

    if git_output(package, &["rev-parse", "--show-prefix"])? != PACKAGE_IN_REPOSITORY {
        return None;
    }
    let commit = git_output(package, &["rev-parse", "--short", "HEAD"])?;
    let diff = git(package, &["diff-index", "--quiet", "HEAD", "--"]).status();
    let dirty = diff.is_ok_and(|status| status.code() == DIFFERS);
    Some(Checkout {
        commit,
        dirty_marker: if dirty { "+dirty" } else { "" },
    })
}

/// Hands the values that `build_info` reads to rustc.
fn stamp(channel: &str, commit: &str, dirty: &str, descriptor: &str) {
    println!("cargo:rustc-env=ADAMANTINE_CHANNEL={channel}");
    println!("cargo:rustc-env=ADAMANTINE_COMMIT={commit}");
    println!("cargo:rustc-env=ADAMANTINE_GIT_DIRTY={dirty}");
    println!("cargo:rustc-env=ADAMANTINE_VERSION_DESCRIPTOR={descriptor}");
}

/// The files whose change moves the commit reported above: `HEAD` and the ref it points to (or
/// `packed-refs` when that ref is packed). Resolved through git so worktrees, where `.git` is a
/// file, work. Only existing files are returned because cargo reruns a build script on every
/// build when a watched path is missing.
///
/// The index is deliberately not watched: `git status` and editors' git integrations rewrite it
/// constantly, and each rewrite rebuilt this crate and every test binary above it. The dirty flag
/// is therefore sampled when the commit moves (and on every clean build, which is how releases
/// are built), not on every working-tree edit.
fn git_state_files(package: &Path) -> Vec<PathBuf> {
    let current_ref = git_output(package, &["symbolic-ref", "--quiet", "HEAD"]);
    ["HEAD", "packed-refs"]
        .into_iter()
        .map(str::to_owned)
        .chain(current_ref)
        .filter_map(|name| git_path(package, &name))
        .filter(|path| path.exists())
        .collect()
}

fn git_path(package: &Path, name: &str) -> Option<PathBuf> {
    let printed = git_output(package, &["rev-parse", "--git-path", name])?;
    Some(package.join(printed))
}

fn git_output(package: &Path, args: &[&str]) -> Option<String> {
    git(package, args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn git(package: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command.args(args).current_dir(package);
    command
}

// `src/build_info.rs` compiles this file as a module, so that these tests run.
#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use super::read_checkout;

    /// Makes `root` a repository with one commit of everything in it. The cleared environment keeps
    /// the user's git configuration, and the repository of a git hook that runs the tests, out.
    fn commit_all(root: &Path) {
        for args in [&["init", "-q"][..], &["add", "."], &["commit", "-qm", "x"]] {
            let status = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t"])
                .args(args)
                .current_dir(root)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        }
    }

    #[test]
    fn a_build_names_the_commit_of_its_own_repository_only() {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("crates/app");
        let archive = dir.path().join("src/Adamantine-4.0.0/crates/app");
        for package in [&package, &archive] {
            fs::create_dir_all(package).unwrap();
            fs::write(package.join("lib.rs"), "").unwrap();
        }
        assert!(read_checkout(&archive).is_none(), "outside a repository");

        commit_all(dir.path());
        assert!(read_checkout(&archive).is_none(), "in another repository");
        assert_eq!(read_checkout(&package).unwrap().dirty_marker, "");

        fs::write(package.join("lib.rs"), "changed").unwrap();
        assert_eq!(read_checkout(&package).unwrap().dirty_marker, "+dirty");
    }
}
