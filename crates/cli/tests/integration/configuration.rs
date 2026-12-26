use crate::common;
use adamantine_app::data_dir_validation::{
    DataDirContents, is_adamantine_data_dir, validate_data_dir,
};

use std::process::Command;

// ---------------------------------------------------------------------------
// Config tests
// ---------------------------------------------------------------------------

#[test]
fn a_message_command_rejects_malformed_config_without_overwriting() {
    let dir = common::temp_dir();
    let path = dir.path().join("config.toml");
    let contents = b"api_url = \"http://127.0.0.1:1/v1\"\ntls_skip_verify = nope\n";
    std::fs::write(&path, contents).unwrap();
    std::fs::write(dir.path().join("data.db"), []).unwrap();

    let output = Command::new(common::client_bin())
        .arg("-d")
        .arg(dir.path())
        .args(["--no-encrypt", "--api-url", "http://127.0.0.1:1/v1"])
        .args(["-m", "hi"])
        .env_remove("ADAMANTINE_PASSKEY")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(std::fs::read(&path).unwrap(), contents);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains(&format!(
            "Error: failed to parse {} at line 2, column 19:",
            path.display()
        )),
        "stderr: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// Summarization config tests
// ---------------------------------------------------------------------------

#[test]
fn summarization_config_custom() {
    let toml_str = r#"
[summarization]
enabled = false
api_url = "http://other:8080/v1"
context_size = 16384
trigger_percent = 10
keep_last = 6
prompt = "Custom prompt"
"#;
    let config: adamantine_core::config::Config = toml::from_str(toml_str).unwrap();
    assert!(!config.summarization.enabled);
    assert_eq!(
        config.summarization.api_url.as_deref(),
        Some("http://other:8080/v1")
    );
    assert_eq!(config.summarization.context_size, 16384);
    assert_eq!(config.summarization.trigger_percent, 10);
    assert_eq!(config.summarization.keep_last, 6);
    assert_eq!(config.summarization.prompt, "Custom prompt");
}

#[test]
fn summarization_trigger_percent_clamps_on_out_of_range() {
    let toml_str = r#"
[summarization]
trigger_percent = 250
"#;
    let config: adamantine_core::config::Config = toml::from_str(toml_str).unwrap();
    assert_eq!(config.summarization.trigger_percent, 250);
    assert_eq!(config.summarization.effective_trigger_percent(), 100);
}

#[test]
fn summarization_trigger_percent_clamps_zero() {
    let toml_str = r#"
[summarization]
trigger_percent = 0
"#;
    let config: adamantine_core::config::Config = toml::from_str(toml_str).unwrap();
    assert_eq!(config.summarization.trigger_percent, 0);
    assert_eq!(config.summarization.effective_trigger_percent(), 1);
}

// ---------------------------------------------------------------------------
// Data directory validation tests
// ---------------------------------------------------------------------------

#[test]
fn validate_data_dir_accepts_a_missing_dir_and_does_not_create_it() {
    let parent = common::temp_dir();
    let new_path = parent.path().join("brand_new");

    let contents = validate_data_dir(&new_path, false).unwrap();
    assert_eq!(contents, DataDirContents::Fresh);
    assert!(!new_path.exists());
}

#[test]
fn validate_data_dir_accepts_encrypted_dir_with_salt_and_data_db() {
    let dir = common::temp_dir();
    std::fs::write(dir.path().join(".salt"), [0u8; 16]).unwrap();
    std::fs::write(dir.path().join("data.db"), "").unwrap();

    let contents = validate_data_dir(dir.path(), false).unwrap();
    assert_eq!(contents, DataDirContents::Existing);
}

#[test]
fn validate_data_dir_rejects_config_only_in_encrypted_mode() {
    let dir = common::temp_dir();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();

    let err = validate_data_dir(dir.path(), false).unwrap_err();
    assert!(
        format!("{err}").contains("does not appear to be an Adamantine Chat data directory"),
        "unexpected error: {err}"
    );
}

#[test]
fn validate_data_dir_rejects_salt_without_data_db_in_encrypted_mode() {
    let dir = common::temp_dir();
    std::fs::write(dir.path().join(".salt"), [0u8; 16]).unwrap();

    let err = validate_data_dir(dir.path(), false).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains(".salt") && msg.contains("data.db"),
        "expected error to mention .salt/data.db mismatch, got: {msg}"
    );
}

#[test]
fn validate_data_dir_rejects_data_db_without_salt_in_encrypted_mode() {
    let dir = common::temp_dir();
    std::fs::write(dir.path().join("data.db"), "").unwrap();

    let err = validate_data_dir(dir.path(), false).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("data.db") && msg.contains(".salt") && msg.contains("--no-encrypt"),
        "expected error to mention data.db/.salt mismatch and suggest --no-encrypt, got: {msg}"
    );
}

#[test]
fn validate_data_dir_rejects_file_path() {
    let dir = common::temp_dir();
    let file_path = dir.path().join("not_a_dir");
    std::fs::write(&file_path, "").unwrap();

    let err = validate_data_dir(&file_path, false).unwrap_err();
    assert!(
        format!("{err}").contains("is not a directory"),
        "unexpected error: {err}"
    );
}

#[test]
fn is_adamantine_data_dir_encrypted_requires_salt_and_data_db() {
    let dir = common::temp_dir();
    assert!(!is_adamantine_data_dir(dir.path(), false));

    std::fs::write(dir.path().join(".salt"), [0u8; 16]).unwrap();
    assert!(!is_adamantine_data_dir(dir.path(), false));

    std::fs::write(dir.path().join("data.db"), "").unwrap();
    assert!(is_adamantine_data_dir(dir.path(), false));
}

#[test]
fn is_adamantine_data_dir_plaintext_requires_data_db() {
    let dir = common::temp_dir();
    assert!(!is_adamantine_data_dir(dir.path(), true));

    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    assert!(!is_adamantine_data_dir(dir.path(), true));

    std::fs::write(dir.path().join("data.db"), "").unwrap();
    assert!(is_adamantine_data_dir(dir.path(), true));
}

#[test]
fn log_filter_without_debug_is_a_parse_error() {
    use clap::Parser;
    let result = adamantine_cli::cli::Args::try_parse_from(["admc", "--log-filter", "info"]);
    assert!(
        result.is_err(),
        "expected parse failure but parsing succeeded"
    );
    let err = result.err().unwrap().to_string();
    assert!(
        err.contains("--debug") || err.contains("debug"),
        "unexpected error message: {err}"
    );
}

#[test]
fn validate_data_dir_rejects_directories_named_lock_or_pid() {
    for name in [".lock", ".lock.pid"] {
        let dir = common::temp_dir();
        std::fs::create_dir(dir.path().join(name)).unwrap();
        assert!(validate_data_dir(dir.path(), true).is_err());
        assert!(validate_data_dir(dir.path(), false).is_err());
    }
}
