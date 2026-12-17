//! Piped `balerx scan` stays on the classic report. Live progress is a TTY-only path,
//! covered by the presentation unit tests in `balerx-core`.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-scan-tty-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write_http_mcp(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(
        path,
        r#"{
  "mcpServers": {
    "remote": {
      "url": "http://example.test/mcp"
    }
  }
}
"#,
    )
    .expect("config");
}

fn scan(home: &Path, project: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(args)
        .env_remove("BALERX_POLICY")
        .env_remove("NO_COLOR")
        .env("RUST_LOG", "error")
        .current_dir(project)
        .output()
        .expect("scan")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n")
}

fn normalize_text(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.starts_with("Scanned:") {
                "Scanned: <time>"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn normalize_json(text: &str) -> serde_json::Value {
    let mut value: serde_json::Value = serde_json::from_str(text).unwrap_or_else(|_| {
        panic!("json stdout:\n{text}");
    });
    if let Some(object) = value.as_object_mut() {
        object.remove("scan_id");
        object.remove("scanned_at");
    }
    if let Some(findings) = value
        .get_mut("findings")
        .and_then(|item| item.as_array_mut())
    {
        for finding in findings {
            if let Some(object) = finding.as_object_mut() {
                object.remove("id");
            }
        }
    }
    value
}

#[test]
fn piped_text_ignores_tty_flags_and_stays_classic() {
    let home = temp_dir("home-text");
    let project = temp_dir("project-text");
    write_http_mcp(&project.join(".cursor/mcp.json"));

    let variants = [
        vec!["scan", "."],
        vec!["scan", ".", "--plain"],
        vec!["scan", ".", "--details", "--no-pager"],
        vec!["scan", ".", "--format", "text"],
        vec!["scan", ".", "--plain", "--details"],
    ];
    let mut reports = Vec::new();
    for args in &variants {
        let output = scan(&home, &project, args);
        let text = stdout(&output);
        assert!(
            text.contains("Balerx Gate Security Scan Results"),
            "{args:?}\n{text}"
        );
        assert!(
            text.contains("┌─ [HIGH    ]"),
            "classic finding box missing:\n{text}"
        );
        assert!(
            !text.contains("Next: balerx scan --details"),
            "interactive summary leaked into a pipe:\n{text}"
        );
        assert!(
            !text.contains('\u{1b}'),
            "pipe should not be colored:\n{text}"
        );
        assert!(!text.contains('⠋'), "spinner leaked into a pipe:\n{text}");
        reports.push((output.status.code(), normalize_text(&text)));
    }
    let (code, body) = &reports[0];
    assert_eq!(*code, Some(1), "plain HTTP is a high finding");
    for (other_code, other_body) in &reports[1..] {
        assert_eq!(other_code, code);
        assert_eq!(other_body, body);
    }

    let dumb = scan_with_term(&home, &project, &["scan", "."], "dumb");
    assert_eq!(normalize_text(&stdout(&dumb)), *body);
    assert_eq!(dumb.status.code(), Some(1));
}

fn scan_with_term(home: &Path, project: &Path, args: &[&str], term: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(args)
        .env_remove("BALERX_POLICY")
        .env_remove("NO_COLOR")
        .env("TERM", term)
        .env("RUST_LOG", "error")
        .current_dir(project)
        .output()
        .expect("scan")
}

#[test]
fn piped_json_and_sarif_ignore_presentation_flags() {
    let home = temp_dir("home-json");
    let project = temp_dir("project-json");
    write_http_mcp(&project.join(".cursor/mcp.json"));

    let plain = scan(&home, &project, &["scan", ".", "--format", "json"]);
    let flagged = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--format",
            "json",
            "--plain",
            "--details",
            "--no-pager",
        ],
    );
    assert!(plain.status.code() == Some(1) && flagged.status.code() == Some(1));
    let plain_text = stdout(&plain);
    let flagged_text = stdout(&flagged);
    assert!(plain_text.trim_start().starts_with('{'), "{plain_text}");
    assert!(!plain_text.contains("Balerx Gate Security Scan Results"));
    assert!(!plain_text.contains("Next: balerx scan --details"));
    assert_eq!(normalize_json(&plain_text), normalize_json(&flagged_text));

    let sarif = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "sarif",
            "--fail-on",
            "high",
            "--no-color",
        ],
    );
    let sarif_text = stdout(&sarif);
    assert_eq!(sarif.status.code(), Some(1), "{sarif_text}");
    let parsed: serde_json::Value = serde_json::from_str(&sarif_text).expect("sarif json");
    assert!(
        parsed.to_string().contains("sarif"),
        "github action report changed:\n{sarif_text}"
    );
    assert!(!sarif_text.contains("Next: balerx scan --details"));
    assert!(!sarif_text.contains("Balerx Gate Security Scan Results"));
}

#[test]
fn piped_fail_on_semantics_stay_put() {
    let home = temp_dir("home-fail");
    let project = temp_dir("project-fail");
    write_http_mcp(&project.join(".cursor/mcp.json"));

    let high = scan(
        &home,
        &project,
        &["scan", ".", "--fail-on", "high", "--plain"],
    );
    let critical = scan(
        &home,
        &project,
        &["scan", ".", "--fail-on", "critical", "--details"],
    );
    let info = scan(&home, &project, &["scan", ".", "--fail-on", "info"]);
    assert_eq!(high.status.code(), Some(1));
    assert_eq!(critical.status.code(), Some(0), "high is below critical");
    assert_eq!(info.status.code(), Some(1));
    assert!(stdout(&critical).contains("Balerx Gate Security Scan Results"));
}
