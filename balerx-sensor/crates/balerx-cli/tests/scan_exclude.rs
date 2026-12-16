mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-scan-exclude-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write_http_mcp(path: &Path, server: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(
        path,
        format!(
            r#"{{
  "mcpServers": {{
    "{server}": {{
      "url": "http://example.test/{server}"
    }}
  }}
}}
"#
        ),
    )
    .expect("config");
}

fn scan(home: &Path, project: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["scan", ".", "--quiet", "--format", "json"];
    args.extend_from_slice(extra);
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(args)
        .env_remove("BALERX_POLICY")
        .current_dir(project)
        .output()
        .expect("scan")
}

fn parse_json(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|_| {
        panic!(
            "json stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn resources(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| {
            finding["affected_resource"]
                .as_str()
                .unwrap_or("")
                .replace('\\', "/")
        })
        .collect()
}

fn descriptions(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["description"].as_str().map(ToOwned::to_owned))
        .collect()
}

#[test]
fn exclude_glob_drops_cursor_and_keeps_other_project_files() {
    let home = temp_dir("home-glob");
    let project = temp_dir("project-glob");
    write_http_mcp(&project.join(".cursor/mcp.json"), "cursor-remote");
    write_http_mcp(&project.join(".mcp.json"), "claude-remote");

    let full = parse_json(&scan(&home, &project, &[]));
    let full_resources = resources(&full);
    assert!(
        full_resources.iter().any(|path| path.contains(".cursor/")),
        "{full_resources:?}"
    );
    assert!(
        full_resources
            .iter()
            .any(|path| path.ends_with(".mcp.json") && !path.contains(".cursor/")),
        "{full_resources:?}"
    );

    let filtered = parse_json(&scan(&home, &project, &["--exclude", "**/.cursor/**"]));
    let filtered_resources = resources(&filtered);
    assert!(
        filtered_resources
            .iter()
            .all(|path| !path.contains("/.cursor/") && !path.ends_with("/.cursor")),
        "{filtered_resources:?}"
    );
    assert!(
        filtered_resources
            .iter()
            .any(|path| path.ends_with(".mcp.json")),
        "{filtered_resources:?}"
    );
}

#[test]
fn exclude_relative_path_drops_cursor() {
    let home = temp_dir("home-rel");
    let project = temp_dir("project-rel");
    write_http_mcp(&project.join(".cursor/mcp.json"), "cursor-remote");
    write_http_mcp(&project.join(".mcp.json"), "claude-remote");
    let filtered = parse_json(&scan(&home, &project, &["--exclude", ".cursor"]));
    let filtered_resources = resources(&filtered);
    assert!(
        filtered_resources
            .iter()
            .all(|path| !path.contains("/.cursor/")),
        "{filtered_resources:?}"
    );
    assert!(
        filtered_resources
            .iter()
            .any(|path| path.ends_with(".mcp.json")),
        "{filtered_resources:?}"
    );
}

#[test]
fn text_and_json_name_the_server_and_file() {
    let home = temp_dir("home-text");
    let project = temp_dir("project-text");
    write_http_mcp(&project.join(".cursor/mcp.json"), "remote");
    let json = parse_json(&scan(&home, &project, &[]));
    let texts = descriptions(&json);
    assert!(
        texts.iter().any(|text| text.contains("MCP server 'remote'")
            && text.contains("mcp.json")
            && !text.contains("MCP server configuration issue detected")),
        "{texts:?}"
    );

    let mut text_command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut text_command, &home);
    let text_out = text_command
        .args(["scan", ".", "--quiet", "--format", "text"])
        .env_remove("BALERX_POLICY")
        .current_dir(&project)
        .output()
        .expect("text scan");
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains("MCP server 'remote'") && stdout.contains("mcp.json"),
        "{stdout}"
    );
    assert!(!stdout.contains("MCP server configuration issue detected"));
}
