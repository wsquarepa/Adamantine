//! Tests of the shell code that nothing else runs before a release: the steps of the GitHub
//! workflows and the repository-root `install.sh`. Every program that would reach GitHub is a stub.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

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
