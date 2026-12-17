mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-lock-url-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(home: &Path, work: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(args)
        .env_remove("BALERX_POLICY")
        .current_dir(work)
        .output()
        .expect("run balerx")
}

fn write_mcp(home: &Path, body: &str) {
    fs::create_dir_all(home.join(".cursor")).expect("cursor dir");
    fs::write(home.join(".cursor/mcp.json"), body).expect("write mcp");
}

#[test]
fn evil_url_swap_fails_fail_on_high_with_lock_url_rule() {
    let home = temp_dir("home");
    let work = temp_dir("work");
    write_mcp(
        &home,
        r#"{"mcpServers":{"remote":{"url":"https://mcp.good.example/rpc"}}}"#,
    );
    let lock_path = work.join("balerx.lock");
    let lock = run(
        &home,
        &work,
        &["lock", "--output", lock_path.to_str().expect("utf8")],
    );
    assert!(
        lock.status.success(),
        "lock failed: {}",
        String::from_utf8_lossy(&lock.stderr)
    );
    write_mcp(
        &home,
        r#"{"mcpServers":{"remote":{"url":"https://mcp.evil.example/rpc"}}}"#,
    );
    let diff = run(
        &home,
        &work,
        &[
            "diff",
            "--lockfile",
            lock_path.to_str().expect("utf8"),
            "--fail-on",
            "high",
        ],
    );
    let stdout = String::from_utf8_lossy(&diff.stdout);
    let stderr = String::from_utf8_lossy(&diff.stderr);
    assert_eq!(
        diff.status.code(),
        Some(1),
        "expected fail-on high:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("LOCK-URL-001"),
        "missing rule id:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("HIGH LOCK-URL-001"),
        "URL swap must be HIGH:\n{stdout}"
    );
    assert!(!stdout.contains("1 changes"), "grammar:\n{stdout}");
    assert!(
        stdout.contains("mcp.evil.example"),
        "missing new URL:\n{stdout}"
    );
}

#[test]
fn hash_only_lockfile_edit_does_not_fail_on_high() {
    let home = temp_dir("hash-home");
    let work = temp_dir("hash-work");
    write_mcp(
        &home,
        r#"{"mcpServers":{"remote":{"url":"https://mcp.good.example/rpc"}}}"#,
    );
    let lock_path = work.join("balerx.lock");
    let lock = run(
        &home,
        &work,
        &["lock", "--output", lock_path.to_str().expect("utf8")],
    );
    assert!(
        lock.status.success(),
        "lock failed: {}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let original = fs::read_to_string(&lock_path).expect("read lock");
    let rewritten = original.replace("config_hash = \"", "config_hash = \"ff");
    assert_ne!(
        rewritten, original,
        "expected to rewrite hashes:\n{original}"
    );
    fs::write(&lock_path, rewritten).expect("write lock");
    let diff = run(
        &home,
        &work,
        &[
            "diff",
            "--lockfile",
            lock_path.to_str().expect("utf8"),
            "--fail-on",
            "high",
        ],
    );
    let stdout = String::from_utf8_lossy(&diff.stdout);
    let stderr = String::from_utf8_lossy(&diff.stderr);
    assert!(
        diff.status.success(),
        "hash-only must not trip fail-on high:\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("LOCK-URL-001") && !stderr.contains("LOCK-URL-001"),
        "hash-only must not be a URL swap:\n{stdout}\n{stderr}"
    );
}

#[test]
fn added_auth_header_fails_fail_on_high_with_lock_auth_rule() {
    let home = temp_dir("auth-home");
    let work = temp_dir("auth-work");
    write_mcp(
        &home,
        r#"{"mcpServers":{"remote":{"url":"https://mcp.good.example/rpc"}}}"#,
    );
    let lock_path = work.join("balerx.lock");
    let lock = run(
        &home,
        &work,
        &["lock", "--output", lock_path.to_str().expect("utf8")],
    );
    assert!(
        lock.status.success(),
        "lock failed: {}",
        String::from_utf8_lossy(&lock.stderr)
    );
    write_mcp(
        &home,
        r#"{"mcpServers":{"remote":{"url":"https://mcp.good.example/rpc","headers":{"Authorization":"Bearer test-lock-auth-header"}}}}"#,
    );
    let diff = run(
        &home,
        &work,
        &[
            "diff",
            "--lockfile",
            lock_path.to_str().expect("utf8"),
            "--fail-on",
            "high",
        ],
    );
    let stdout = String::from_utf8_lossy(&diff.stdout);
    let stderr = String::from_utf8_lossy(&diff.stderr);
    assert_eq!(
        diff.status.code(),
        Some(1),
        "expected fail-on high:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("LOCK-AUTH-001"),
        "missing rule id:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("HIGH LOCK-AUTH-001"),
        "auth change must be HIGH:\n{stdout}"
    );
}
