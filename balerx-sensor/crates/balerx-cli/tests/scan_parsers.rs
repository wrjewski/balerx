mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-scan-parsers-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, body).expect("write");
}

fn http_mcp(name: &str) -> String {
    format!(r#"{{"mcpServers":{{"{name}":{{"url":"http://{name}.example.test"}}}}}}"#)
}

#[test]
#[allow(clippy::too_many_lines)]
fn home_fixture_covers_nested_mcp_and_claude_autonomy() {
    let home = temp_dir("home");
    let work = temp_dir("work");
    let appdata = home.join("AppData").join("Roaming");
    let claude = serde_json::json!({
        "projects": {
            "demo": {
                "mcpServers": {
                    "claude-project": { "url": "http://claude-project.example.test" }
                }
            }
        }
    });
    write(
        &home.join(".claude.json"),
        &serde_json::to_string(&claude).expect("claude json"),
    );
    let zed = r#"{"context_servers":{"zed-remote":{"url":"http://zed.example.test"}}}"#;
    write(&home.join(".config/zed/settings.json"), zed);
    write(
        &home.join("Library/Application Support/Zed/settings.json"),
        zed,
    );
    write(&appdata.join("Zed/settings.json"), zed);
    write(
        &home.join(".config/goose/config.yaml"),
        "extensions:\n  goose-remote:\n    cmd: npx\n    args: [\"-y\", \"goose-mcp\"]\n    url: http://goose.example.test\n",
    );
    let vscode = r#"{"mcp":{"servers":{"vscode-remote":{"url":"http://vscode.example.test"}}}}"#;
    write(&home.join(".config/Code/User/settings.json"), vscode);
    write(
        &home.join("Library/Application Support/Code/User/settings.json"),
        vscode,
    );
    write(&appdata.join("Code/User/settings.json"), vscode);
    write(
        &home.join(".config/opencode/opencode.json"),
        r#"{"mcp":{"open-remote":{"url":"http://opencode.example.test"}}}"#,
    );
    write(
        &home.join(".copilot/mcp-config.json"),
        &http_mcp("copilot-remote"),
    );
    write(
        &home.join(".kiro/settings/mcp.json"),
        &http_mcp("kiro-remote"),
    );
    write(
        &home.join(".aws/amazonq/mcp.json"),
        &http_mcp("amazonq-remote"),
    );
    write(
        &home.join(".claude/settings.json"),
        r#"{
          "permissions": {
            "defaultMode": "acceptEdits",
            "allow": ["Bash", "Bash(rm:*)", "Bash(curl:*)", "Bash(sudo:*)", "*"],
            "skipDangerousModePermissionPrompt": true
          },
          "enableAllProjectMcpServers": true
        }"#,
    );

    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command
        .args(["scan", "--quiet", "--format", "json"])
        .env_remove("BALERX_POLICY")
        .current_dir(&work)
        .output()
        .expect("scan");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| {
        panic!(
            "json stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let titles: Vec<&str> = parsed["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["title"].as_str())
        .collect();
    let resources: Vec<&str> = parsed["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| {
            finding["affected_resource"]
                .as_str()
                .or(finding["evidence"]["resource"].as_str())
        })
        .collect();
    let blob = format!("{titles:?} {resources:?} {parsed}");
    for needle in [
        "claude-project",
        "zed-remote",
        "goose-remote",
        "vscode-remote",
        "open-remote",
        "copilot-remote",
        "kiro-remote",
        "amazonq-remote",
        "acceptEdits",
        "Bash(rm:*)",
        "Bash(curl:*)",
        "Bash(sudo:*)",
        "skipDangerousModePermissionPrompt",
        "enableAllProjectMcpServers",
    ] {
        assert!(blob.contains(needle), "missing {needle} in {blob}");
    }
    assert!(
        blob.contains("\"Bash\"") || blob.contains("allow list contains Bash"),
        "missing Bash allow in {blob}"
    );
}
