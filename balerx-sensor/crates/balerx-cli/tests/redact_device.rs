mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-redact-device-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn scan(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(args)
        .env_remove("BALERX_POLICY")
        .current_dir(cwd)
        .output()
        .expect("balerx")
}

fn parse_stdout_json(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
        panic!(
            "json stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn read_json(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).expect("read json");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("parse json:\n{text}"))
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn scan_json_keeps_hostname_unless_redact_device_is_set() {
    let home = temp_dir("home-scan");
    let project = temp_dir("project-scan");
    let plain_path = project.join("plain.json");
    let redacted_path = project.join("redacted.json");
    let alias_path = project.join("alias.json");

    let plain = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--json",
            plain_path.to_str().expect("plain"),
            "--format",
            "json",
        ],
    );
    assert_success(&plain);
    let plain_file = read_json(&plain_path);
    let plain_stdout = parse_stdout_json(&plain);
    let hostname = plain_file["device"]["hostname"]
        .as_str()
        .expect("hostname")
        .to_string();
    let os_version = plain_file["device"]["os_version"]
        .as_str()
        .expect("os version")
        .to_string();
    assert_ne!(hostname, "[REDACTED]");
    assert!(!hostname.is_empty());
    assert_ne!(os_version, "[REDACTED]");
    assert!(!os_version.is_empty());
    assert_eq!(plain_stdout["device"]["hostname"], hostname);
    assert_eq!(plain_stdout["device"]["os_version"], os_version);
    assert_eq!(
        plain_file["device"]["platform"],
        plain_stdout["device"]["platform"]
    );

    let redacted = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--redact-device",
            "--json",
            redacted_path.to_str().expect("redacted"),
            "--format",
            "json",
        ],
    );
    assert_success(&redacted);
    let redacted_file = read_json(&redacted_path);
    let redacted_stdout = parse_stdout_json(&redacted);
    for report in [&redacted_file, &redacted_stdout] {
        assert_eq!(report["device"]["hostname"], "[REDACTED]");
        assert_eq!(report["device"]["os_version"], "[REDACTED]");
        assert!(report["device"]["id"].is_null());
        assert_eq!(
            report["device"]["platform"],
            plain_file["device"]["platform"]
        );
        assert_eq!(
            report["device"]["balerx_version"],
            plain_file["device"]["balerx_version"]
        );
    }
    let redacted_text = fs::read_to_string(&redacted_path).expect("redacted text");
    assert!(!redacted_text.contains(&hostname), "{redacted_text}");
    assert!(!redacted_text.contains(&os_version), "{redacted_text}");

    let alias = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--no-device",
            "--json",
            alias_path.to_str().expect("alias"),
        ],
    );
    assert_success(&alias);
    let alias_file = read_json(&alias_path);
    assert_eq!(alias_file["device"]["hostname"], "[REDACTED]");
    assert_eq!(alias_file["device"]["os_version"], "[REDACTED]");
    assert!(alias_file["device"]["id"].is_null());
}

#[test]
fn scan_help_clears_device_id_to_null() {
    let home = temp_dir("scan-help");
    let output = scan(&home, &home, &["scan", "--help"]);
    assert_success(&output);
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("clear device id to null"), "{help}");
    assert!(
        !help.contains("device id in this report with [REDACTED]"),
        "{help}"
    );
}

const ACTIVITY_SOURCE: &str = concat!(
    r#"{"timestamp":"2026-01-01T00:00:00Z","event_id":"11111111-1111-4111-8111-111111111111","event_type":"pre_tool_use","agent":"cursor","action":"read","resource":"~/notes.txt","decision":"allow","metadata":{"machine":"synth-host","user":"synth-user","os":"linux","cwd":"~/proj","matched_rule":"deny_env_files"}}"#,
    "\n"
);

fn write_activity(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let home = temp_dir(label);
    let data = home.join("data");
    let log_path = data.join("logs").join("activity.jsonl");
    fs::create_dir_all(log_path.parent().expect("logs")).expect("logs");
    fs::write(&log_path, ACTIVITY_SOURCE).expect("write log");
    (home, data, log_path)
}

fn view_log(home: &Path, data: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    let output = command
        .args(args)
        .env("BALERX_DATA_DIR", data)
        .output()
        .expect("balerx");
    assert_success(&output);
    output
}

fn assert_log_unchanged(log_path: &Path) {
    assert_eq!(
        fs::read_to_string(log_path).expect("source"),
        ACTIVITY_SOURCE
    );
}

fn first_jsonl(path: &Path) -> serde_json::Value {
    let body = fs::read_to_string(path).expect("jsonl");
    serde_json::from_str(body.lines().next().expect("line")).expect("parse")
}

fn first_array_event(output: &Output) -> serde_json::Value {
    parse_stdout_json(output)
        .as_array()
        .and_then(|entries| entries.first().cloned())
        .expect("json array")
}

#[test]
fn activity_json_out_keeps_device_fields_and_text_omits_them() {
    let (home, data, log_path) = write_activity("home-log");
    let plain_path = home.join("plain.jsonl");
    let plain = view_log(
        &home,
        &data,
        &[
            "log",
            "view",
            "--json-out",
            plain_path.to_str().expect("plain"),
        ],
    );
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_text.contains("Recent activity"), "{plain_text}");
    assert!(!plain_text.contains("synth-host"), "{plain_text}");
    let event = first_jsonl(&plain_path);
    assert_eq!(event["metadata"]["machine"], "synth-host");
    assert_eq!(event["metadata"]["user"], "synth-user");
    assert_eq!(event["metadata"]["cwd"], "~/proj");
    assert_eq!(event["metadata"]["os"], "linux");
    assert_eq!(event["metadata"]["matched_rule"], "deny_env_files");
    assert_log_unchanged(&log_path);

    let json = view_log(&home, &data, &["log", "view", "--json"]);
    let event = first_array_event(&json);
    assert_eq!(event["metadata"]["machine"], "synth-host");
    assert_eq!(event["timestamp"], "2026-01-01T00:00:00Z");
    assert_log_unchanged(&log_path);
}

#[test]
fn activity_json_redact_device_covers_stdout_file_and_text() {
    let (home, data, log_path) = write_activity("home-redact");
    let redacted_path = home.join("redacted.jsonl");
    let redacted = view_log(
        &home,
        &data,
        &[
            "log",
            "view",
            "--no-device",
            "--json",
            "--json-out",
            redacted_path.to_str().expect("redacted"),
        ],
    );
    let stdout = String::from_utf8_lossy(&redacted.stdout);
    assert!(
        !stdout.contains("Recent activity"),
        "json stdout should replace the text view\n{stdout}"
    );
    let event = first_array_event(&redacted);
    assert_eq!(event["metadata"]["machine"], "[REDACTED]");
    assert_eq!(event["metadata"]["user"], "[REDACTED]");
    assert_eq!(event["metadata"]["cwd"], "[REDACTED]");
    assert_eq!(event["metadata"]["os"], "linux");
    assert_eq!(event["resource"], "~/notes.txt");
    let file = fs::read_to_string(&redacted_path).expect("redacted jsonl");
    assert!(!file.contains("synth-host"), "{file}");
    assert!(!file.contains("synth-user"), "{file}");
    assert!(!file.contains("~/proj"), "{file}");
    let written = first_jsonl(&redacted_path);
    assert_eq!(written["metadata"]["machine"], "[REDACTED]");
    assert_eq!(written["metadata"]["matched_rule"], "deny_env_files");
    assert_eq!(written["resource"], "~/notes.txt");
    assert_log_unchanged(&log_path);

    let text = view_log(&home, &data, &["log", "view", "--redact-device"]);
    let human = String::from_utf8_lossy(&text.stdout);
    assert!(human.contains("Recent activity"), "{human}");
    assert!(
        human.contains("11111111-1111-4111-8111-111111111111"),
        "{human}"
    );
    assert!(!human.contains("synth-host"), "{human}");
    assert!(!human.contains("synth-user"), "{human}");
    assert!(!human.contains("~/proj"), "{human}");
    assert!(human.contains("~/notes.txt"), "{human}");
    assert_log_unchanged(&log_path);
}
