use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use unlatch_core::privilege::is_current_process_elevated;

fn unique_temp_file(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("{tag}_{}_{nanos}.txt", std::process::id()));
    fs::write(&path, b"cli exit code test").unwrap();
    path
}

/// Regression test for audit Finding #7 (P1):
/// `unlatch unlock <file> --delete-on-reboot --json` without elevation fails to schedule
/// reboot deletion; the CLI MUST return a non-zero exit code (3), never 0.
#[test]
fn cli_unlock_delete_on_reboot_non_elevated_returns_nonzero() {
    if is_current_process_elevated() {
        return;
    }
    let file = unique_temp_file("unlatch_cli_reboot");
    let exe = env!("CARGO_BIN_EXE_unlatch");
    let out = Command::new(exe)
        .args([
            "unlock",
            &file.to_string_lossy(),
            "--delete-on-reboot",
            "--json",
        ])
        .output()
        .expect("failed to run unlatch cli");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON ({e}): {stdout}"));
    assert_eq!(parsed["scheduled_delete_on_reboot"], false);
    assert_eq!(
        out.status.code(),
        Some(3),
        "expected non-zero exit code 3 when --delete-on-reboot failed, got {:?}; stdout={stdout}",
        out.status.code()
    );

    let _ = fs::remove_file(&file);
}
