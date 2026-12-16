mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-scan-baseline-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write_http_config(project: &Path) {
    fs::create_dir_all(project.join(".cursor")).expect("cursor dir");
    fs::write(
        project.join(".cursor/mcp.json"),
        r#"{
  "mcpServers": {
    "demo": {
      "url": "http://example.test"
    }
  }
}
"#,
    )
    .expect("cursor config");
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

fn parse_json(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|_| {
        panic!(
            "json stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn remote_http_findings(report: &serde_json::Value) -> Vec<&serde_json::Value> {
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["rule_id"] == "MCP-REMOTE-001")
        .collect()
}

#[test]
fn json_rule_id_matches_sarif_rule_id() {
    let home = temp_dir("home-ids");
    let project = temp_dir("project-ids");
    write_http_config(&project);
    let json_path = project.join("scan.json");
    let sarif_path = project.join("scan.sarif");
    let output = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--json",
            json_path.to_str().expect("json"),
            "--sarif",
            sarif_path.to_str().expect("sarif"),
            "--format",
            "json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "plain HTTP is high: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_path).expect("json")).expect("parse json");
    let sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).expect("sarif"))
            .expect("parse sarif");
    let json_ids: Vec<&str> = json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["rule_id"].as_str().expect("json rule_id"))
        .collect();
    let sarif_ids: Vec<&str> = sarif["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|result| result["ruleId"].as_str().expect("sarif ruleId"))
        .collect();
    assert_eq!(json_ids, sarif_ids);
    assert!(json_ids.contains(&"MCP-REMOTE-001"));
    assert!(json_ids.iter().all(|id| id.contains('-')));
}

#[test]
fn write_baseline_from_json_ids_suppresses_the_same_findings() {
    let home = temp_dir("home-write");
    let project = temp_dir("project-write");
    write_http_config(&project);
    let baseline = project.join("baseline.json");
    let first = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--write-baseline",
            baseline.to_str().expect("baseline"),
        ],
    );
    let first_json = parse_json(&first);
    assert_eq!(remote_http_findings(&first_json).len(), 1, "{first_json}");
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&baseline).expect("read baseline"))
            .expect("parse");
    let ignore = written["ignore"].as_array().expect("ignore");
    let remote = ignore
        .iter()
        .find(|item| item["rule_id"] == "MCP-REMOTE-001")
        .expect("wrote MCP-REMOTE-001");
    assert!(
        remote["resource"]
            .as_str()
            .expect("resource")
            .contains("mcp.json"),
        "{remote}"
    );

    let second = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--baseline",
            baseline.to_str().expect("baseline"),
        ],
    );
    assert!(
        second.status.success(),
        "baselined high finding should not fail: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_json = parse_json(&second);
    assert_eq!(remote_http_findings(&second_json).len(), 0, "{second_json}");

    let from_json = project.join("from-json.json");
    let ignore_from_json: Vec<serde_json::Value> = first_json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| {
            serde_json::json!({
                "rule_id": finding["rule_id"],
                "resource": finding["affected_resource"],
            })
        })
        .collect();
    fs::write(
        &from_json,
        serde_json::to_string(&serde_json::json!({ "ignore": ignore_from_json }))
            .expect("serialize"),
    )
    .expect("write json baseline");
    let from_json_scan = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--baseline",
            from_json.to_str().expect("from json"),
        ],
    );
    assert!(
        from_json_scan.status.success(),
        "{}",
        String::from_utf8_lossy(&from_json_scan.stderr)
    );
    assert_eq!(remote_http_findings(&parse_json(&from_json_scan)).len(), 0);
}

#[test]
fn baseline_accepts_legacy_rust_rule_names() {
    let home = temp_dir("home-legacy");
    let project = temp_dir("project-legacy");
    write_http_config(&project);
    let baseline = project.join("legacy.json");
    fs::write(
        &baseline,
        r#"{"ignore":[{"rule_id":"McpRemotePlainHttp","resource":".cursor/mcp.json"}]}"#,
    )
    .expect("legacy baseline");
    let output = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--baseline",
            baseline.to_str().expect("baseline"),
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(remote_http_findings(&parse_json(&output)).len(), 0);
}

#[test]
fn unmatched_baseline_entry_warns_and_does_not_hide_other_findings() {
    let home = temp_dir("home-warn");
    let project = temp_dir("project-warn");
    write_http_config(&project);
    let baseline = project.join("unmatched.json");
    fs::write(
        &baseline,
        r#"{"ignore":[{"rule_id":"MCP-REMOTE-001","resource":"missing-server.json"}]}"#,
    )
    .expect("unmatched baseline");
    let output = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--baseline",
            baseline.to_str().expect("baseline"),
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Baseline entry did not match a finding")
            && stderr.contains("MCP-REMOTE-001")
            && stderr.contains("missing-server.json"),
        "{stderr}"
    );
    assert_eq!(remote_http_findings(&parse_json(&output)).len(), 1);
}

#[test]
fn missing_baseline_resource_exits_64() {
    let home = temp_dir("home-resource");
    let project = temp_dir("project-resource");
    write_http_config(&project);
    let baseline = project.join("bad.json");
    fs::write(&baseline, r#"{"ignore":[{"rule_id":"MCP-REMOTE-001"}]}"#).expect("bad baseline");
    let output = scan(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--baseline",
            baseline.to_str().expect("baseline"),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(64),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn unknown_scan_flag_exits_64_and_help_stays_0() {
    let home = temp_dir("home-usage");
    let work = temp_dir("work-usage");
    let usage = scan(&home, &work, &["scan", "--not-a-flag"]);
    assert_eq!(
        usage.status.code(),
        Some(64),
        "{}",
        String::from_utf8_lossy(&usage.stderr)
    );
    let help = scan(&home, &work, &["scan", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--write-baseline"));
    assert!(help_text.contains("--baseline"));
}
