//! Subprocess tests for the default data directory.
//! `XDG_DATA_HOME` points the platform default inside a temp dir.

#![cfg(target_os = "linux")]
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test helpers: a failed setup step should panic at its call site"
)]

use crate::common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use adamantine_config::DATA_DIR_NAME;
use common::client_bin;

const DEV_DEFAULT_ENV: &str = "ADAMANTINE_DEV_DEFAULT_DATA_DIR";

fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            if path.is_dir() {
                out.insert(relative, None);
                walk(root, &path, out);
            } else {
                out.insert(relative, Some(fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn recover_list(xdg: &Path, allow_dev_default: bool) -> Output {
    let mut command = Command::new(client_bin());
    command.args(["recover", "list"]).env("XDG_DATA_HOME", xdg);
    if allow_dev_default {
        command.env(DEV_DEFAULT_ENV, "1");
    } else {
        command.env_remove(DEV_DEFAULT_ENV);
    }
    command.output().expect("spawn client")
}

#[test]
fn an_older_default_directory_is_left_as_it_is_and_a_new_one_is_started_beside_it() {
    let xdg = common::temp_dir();
    let old = xdg.path().join("libllm");
    let new = xdg.path().join(DATA_DIR_NAME);
    fs::create_dir_all(old.join("sessions")).unwrap();
    fs::write(old.join("config.toml"), "not a config file").unwrap();
    fs::write(old.join("sessions/one.json"), "{}").unwrap();
    let before = tree(&old);

    let listed = recover_list(xdg.path(), true);

    let stderr = String::from_utf8_lossy(&listed.stderr);
    assert!(listed.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("libllm"), "stderr: {stderr}");
    assert!(!new.exists(), "listing backup points writes nothing");

    let scripts = common::temp_dir();
    let written = Command::new(client_bin())
        .args(["db", "sql", "--write", "SELECT 1;"])
        .env("XDG_DATA_HOME", xdg.path())
        .env(DEV_DEFAULT_ENV, "1")
        .env(
            "ADAMANTINE_ASKPASS",
            common::askpass_script(scripts.path(), "echo test-passkey"),
        )
        .output()
        .expect("spawn client");

    let stderr = String::from_utf8_lossy(&written.stderr);
    assert!(written.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("libllm"), "stderr: {stderr}");
    assert!(new.join("data.db").is_file());
    assert_eq!(tree(&old), before);
}

#[test]
fn dev_build_refuses_the_default_directory_without_the_opt_in() {
    let xdg = common::temp_dir();

    let output = recover_list(xdg.path(), false);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("You are running a dev build."),
        "stderr: {stderr}"
    );
    assert!(!xdg.path().join(DATA_DIR_NAME).exists());
}

#[cfg(target_os = "linux")]
#[test]
fn the_command_a_dev_build_suggests_reaches_a_default_directory_with_a_space_in_its_path() {
    let base = common::temp_dir();
    let xdg = base.path().join("Application Support");

    let output = recover_list(&xdg, false);

    let stderr = String::from_utf8_lossy(&output.stderr);
    let suggested = stderr
        .split('`')
        .nth(1)
        .unwrap_or_else(|| panic!("no command in: {stderr}"));
    let words = Command::new("/bin/sh")
        .args(["-c", &format!("printf '%s\\n' {suggested}")])
        .output()
        .expect("run the shell");
    assert_eq!(
        String::from_utf8_lossy(&words.stdout),
        format!("admc\n--data\n{}\n", xdg.join(DATA_DIR_NAME).display())
    );
}
