//! Tests of the shell code that nothing else runs before a release: the steps of the GitHub
//! workflows and the repository-root `install.sh`. No test reaches GitHub: the programs that would are
//! stubs or run behind an unreachable proxy.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::workspace_root;

/// The `run: |` script of the step called `step` in `.github/workflows/<workflow>`.
fn step_script(workflow: &str, step: &str) -> String {
    let path = workspace_root().join(".github/workflows").join(workflow);
    let text = fs::read_to_string(path).unwrap();
    let (_, step) = text.split_once(&format!("- name: {step}\n")).unwrap();
    let (_, body) = step.split_once("run: |\n").unwrap();
    body.lines()
        .map_while(|line| match line.strip_prefix("          ") {
            None if !line.is_empty() => None,
            code => Some(format!("{}\n", code.unwrap_or_default())),
        })
        .collect()
}

/// Puts an executable shell script in `dir`.
fn write_stub(dir: &Path, name: &str, script: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{script}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The search path with the stubs in `dir` first.
fn path_with_stubs(dir: &Path) -> String {
    format!("{}:/usr/bin:/bin", dir.display())
}

/// Deletes `branch` for the clean-up workflow and says whether that deleted a release. A release
/// with the branch's name exists and is a prerelease or not.
fn cleanup_deletes_release(branch: &str, prerelease: bool) -> bool {
    let dir = tempfile::tempdir().unwrap();
    write_stub(
        dir.path(),
        "gh",
        &format!(
            "echo \"$*\" >>'{}/calls'\ncase \"$2\" in view) echo {prerelease} ;; esac\n",
            dir.path().display()
        ),
    );
    let script = step_script("cleanup.yml", "Delete branch release")
        .replace("${{ github.repository }}", "owner/repo");
    let output = Command::new("bash")
        .args(["-e", "-c", &script])
        .env("PATH", path_with_stubs(dir.path()))
        .env("BRANCH", branch)
        .output()
        .unwrap();
    assert!(output.status.success(), "{branch}: {output:?}");
    fs::read_to_string(dir.path().join("calls"))
        .unwrap_or_default()
        .contains("release delete")
}

#[test]
fn deleting_a_branch_removes_only_the_nextgen_prerelease() {
    for reserved in ["v4.0.0", "preview", "stable", "master", "legacy-migrate"] {
        assert!(!cleanup_deletes_release(reserved, true), "{reserved}");
    }
    assert!(!cleanup_deletes_release("nextgen", false));
    assert!(cleanup_deletes_release("nextgen", true));
}

/// A GitHub release in the line layout of the API's answers, which `install.sh` depends on.
fn release_json(tag: &str, prerelease: bool) -> String {
    format!("  {{\n    \"tag_name\": \"{tag}\",\n    \"prerelease\": {prerelease},\n  }},\n")
}

/// A `curl` for `install.sh`. The release list answers `list_status` with `list`, and the releases
/// `beta` and `v1.0.0` each have an asset for this machine. Any other URL is refused with the exit
/// status curl has for a malformed one.
fn stub_curl(dir: &Path, list_status: u16, list: &str) {
    let arch = std::env::consts::ARCH;
    fs::write(dir.join("list"), list).unwrap();
    fs::write(
        dir.join("release"),
        format!(
            "\"url\": \"https://api.github.com/repos/wsquarepa/Adamantine/releases/assets/1\",\n\
             \"name\": \"admc-{arch}-unknown-linux-gnu\",\n"
        ),
    )
    .unwrap();
    write_stub(
        dir,
        "curl",
        &format!(
            r#"
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift ;;
        -w | -H) shift ;;
        https://*) url=$1 ;;
    esac
    shift
done
case "$url" in
    *per_page=100) cat "{dir}/list" >"$out"; printf {list_status} ;;
    */assets/*) echo program >"$out" ;;
    */tags/beta | */tags/v1.0.0) cat "{dir}/release" >"$out"; printf 200 ;;
    *) exit 3 ;;
esac
"#,
            dir = dir.display()
        ),
    );
}

/// Runs `install.sh` on a terminal where `answers` are typed, with the stubs of `dir` and an
/// unreachable proxy, so that no request leaves the machine. Installs to `dir/bin`; the terminal's
/// output is the returned stdout.
fn run_installer(dir: &Path, answers: &str) -> Output {
    let installer = format!("sh '{}'", workspace_root().join("install.sh").display());
    let mut child = Command::new("script")
        .args(["-qec", &installer, "/dev/null"])
        .env_clear()
        .env("PATH", path_with_stubs(dir))
        .env("HOME", dir)
        .env("INSTALL_DIR", dir.join("bin"))
        .env("https_proxy", "http://127.0.0.1:1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(answers.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn the_installer_asks_for_the_branch_again_after_an_answer_that_is_not_in_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let list = [
        release_json("alpha", true),
        release_json("beta", true),
        release_json("v1.0.0", false),
    ];
    stub_curl(dir.path(), 200, &list.concat());
    let output = run_installer(dir.path(), "3\n\n1,2\nabc\n0\n9\n2\n");
    let terminal = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{terminal}");
    assert_eq!(terminal.matches("Invalid selection.").count(), 5);
    assert!(terminal.contains("Installed admc (beta)"), "{terminal}");
    assert!(dir.path().join("bin/admc").exists());
}

#[test]
fn the_installer_never_installs_stable_for_a_user_who_chose_a_branch() {
    let stable = release_json("v1.0.0", false);
    for (list_status, reason) in [
        (403, "Error: GitHub API returned 403."),
        (200, "Error: no branch builds available."),
    ] {
        let dir = tempfile::tempdir().unwrap();
        stub_curl(dir.path(), list_status, &stable);
        let output = run_installer(dir.path(), "3\n");
        let terminal = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{terminal}");
        assert!(terminal.contains(reason), "{terminal}");
        assert!(!terminal.contains("Falling back"), "{terminal}");
        assert!(!dir.path().join("bin/admc").exists(), "{terminal}");
    }
}

#[test]
fn the_installer_names_the_reason_when_github_cannot_be_reached() {
    for channel in ["1", "2", "3"] {
        let dir = tempfile::tempdir().unwrap();
        let output = run_installer(dir.path(), &format!("{channel}\n"));
        let terminal = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{terminal}");
        assert!(terminal.contains("Error: could not reach"), "{terminal}");
    }
}

#[test]
fn the_guide_links_of_the_release_notes_work_on_the_release_page() {
    let dir = tempfile::tempdir().unwrap();
    let notes = dir.path().join("docs/release-notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(
        notes.join("9.8.7.md"),
        "See [Presets](../configuration.md#presets) and [Import](../cli.md#import).\n",
    )
    .unwrap();
    let step = step_script("release.yml", "Determine release params")
        .replace("${{ github.server_url }}", "https://github.com")
        .replace("${{ github.repository }}", "owner/repo")
        .replace("${{ github.ref }}", "refs/tags/v9.8.7");
    let output = Command::new("bash")
        .args(["-eo", "pipefail", "-c"])
        .arg(format!(
            "git init -q; git add .; git commit -qm x; git tag v9.8.7\n{step}"
        ))
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(["GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"].map(|key| (key, "t")))
        .envs(["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"].map(|key| (key, "t")))
        .env("GITHUB_REF", "refs/tags/v9.8.7")
        .env("GITHUB_OUTPUT", dir.path().join("output"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let published = fs::read_to_string(dir.path().join("notes.md")).unwrap();
    let guides = "https://github.com/owner/repo/blob/v9.8.7/docs";
    assert!(
        published.starts_with(&format!(
            "See [Presets]({guides}/configuration.md#presets) and [Import]({guides}/cli.md#import).\n"
        )),
        "{published}"
    );
}
