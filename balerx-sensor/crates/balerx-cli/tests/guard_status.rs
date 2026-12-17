mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-guard-status-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn status(home: &Path, work: &Path, extra: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .current_dir(work)
        .arg("guard")
        .arg("status")
        .args(extra)
        .output()
        .expect("guard status")
}

#[test]
fn fresh_install_exits_0_and_names_the_install_command() {
    let home = temp_dir("home");
    let work = temp_dir("work");
    let output = status(&home, &work, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "fresh status failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("Not installed — run: balerx guard install claude-code"));
    assert!(stdout.contains("Not installed — run: balerx guard install cursor"));
    assert!(stdout.contains("not installed"));

    let strict = status(&home, &work, &["--strict"]);
    assert_eq!(strict.status.code(), Some(1));
    let strict_out = String::from_utf8_lossy(&strict.stdout);
    assert!(strict_out.contains("Not installed — run: balerx guard install claude-code"));

    let check = status(&home, &work, &["--check"]);
    assert_eq!(check.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&check.stdout).contains("balerx guard install cursor"));
}

#[test]
fn installed_hook_exits_0_even_with_strict() {
    let home = temp_dir("hook-home");
    let work = temp_dir("hook-work");
    let hooks = home.join(".cursor").join("hooks.json");
    fs::create_dir_all(hooks.parent().expect("parent")).expect("dir");
    let binary = env!("CARGO_BIN_EXE_balerx");
    let payload = serde_json::json!({ "command": format!("{binary} hook") });
    fs::write(&hooks, payload.to_string()).expect("hook");
    let output = status(&home, &work, &["--strict"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "installed status failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!stdout.contains("Not installed —"));
    assert!(stdout.contains("Cursor hooks: installed"));
}

#[test]
fn status_from_home_does_not_label_user_hooks_as_project() {
    let home = temp_dir("scope-home");
    fs::create_dir_all(home.join(".claude")).expect("claude");
    let binary = env!("CARGO_BIN_EXE_balerx");
    let payload = serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{binary} hook --event-type pre_tool_use")
                }]
            }]
        }
    });
    fs::write(
        home.join(".claude").join("settings.json"),
        payload.to_string(),
    )
    .expect("settings");
    let output = status(&home, &home, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "status failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("Claude Code user hooks: installed"));
    assert!(stdout
        .contains("Claude Code project hooks: not installed (working directory is the user home)"));
    assert!(!stdout.contains("Claude Code project hooks: installed"));
}

#[test]
fn status_from_a_project_folder_shows_the_project_path() {
    let home = temp_dir("scope-user");
    let work = temp_dir("scope-project");
    fs::create_dir_all(work.join(".claude")).expect("project claude");
    let binary = env!("CARGO_BIN_EXE_balerx");
    let payload = serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": format!("{binary} hook --event-type pre_tool_use")
                }]
            }]
        }
    });
    fs::write(
        work.join(".claude").join("settings.json"),
        payload.to_string(),
    )
    .expect("settings");
    let output = status(&home, &work, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "status failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("Claude Code user hooks: not installed"));
    assert!(stdout.contains("Claude Code project hooks: installed"));
    assert!(stdout.contains(
        &work
            .join(".claude")
            .join("settings.json")
            .display()
            .to_string()
    ));
}

#[test]
fn missing_hook_binary_exits_nonzero() {
    let home = temp_dir("missing-bin-home");
    let work = temp_dir("missing-bin-work");
    let hooks = home.join(".cursor").join("hooks.json");
    fs::create_dir_all(hooks.parent().expect("parent")).expect("dir");
    fs::write(
        &hooks,
        r#"{"command":"/definitely/missing/balerx hook --event-type pre_tool_use"}"#,
    )
    .expect("hook");
    let output = status(&home, &work, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "missing binary should fail: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("missing")
            || stderr.contains("missing")
            || stderr.contains("not executable"),
        "expected a missing/not-executable message:\n{stdout}\n{stderr}"
    );
}

#[test]
fn doctor_exits_nonzero_when_hook_binary_missing() {
    let home = temp_dir("doctor-missing-home");
    let work = temp_dir("doctor-missing-work");
    let hooks = home.join(".cursor").join("hooks.json");
    fs::create_dir_all(hooks.parent().expect("parent")).expect("dir");
    fs::write(
        &hooks,
        r#"{"command":"/definitely/missing/balerx hook --event-type pre_tool_use"}"#,
    )
    .expect("hook");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command
        .current_dir(&work)
        .arg("doctor")
        .output()
        .expect("doctor");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "doctor should fail: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("missing")
            || stderr.contains("missing")
            || stderr.contains("not executable"),
        "expected a missing/not-executable message:\n{stdout}\n{stderr}"
    );
}
