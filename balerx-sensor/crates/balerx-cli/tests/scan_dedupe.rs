mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-scan-dedupe-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn scanner(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command.env_remove("BALERX_POLICY");
    command
}

fn scan_json(home: &Path, cwd: &Path, target: &Path) -> serde_json::Value {
    let output = scanner(home)
        .args([
            "scan",
            target.to_str().expect("utf8 path"),
            "--quiet",
            "--format",
            "json",
        ])
        .current_dir(cwd)
        .output()
        .expect("scan json");
    parse_json(&output)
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

fn write_project_cursor_config(project: &Path) {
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

#[test]
fn scan_dot_matches_the_absolute_project_path() {
    let home = temp_dir("home");
    let project = temp_dir("project");
    let other = temp_dir("other");
    write_project_cursor_config(&project);

    let from_dot = scan_json(&home, &project, Path::new("."));
    let from_abs = scan_json(&home, &other, &project);

    assert_eq!(
        from_dot["summary"]["findings_count"], from_abs["summary"]["findings_count"],
        "dot={from_dot}\nabs={from_abs}"
    );
    assert_eq!(
        from_dot["summary"]["agents_found"],
        from_abs["summary"]["agents_found"]
    );
    assert!(
        from_dot["summary"]["agents_found"]
            .as_u64()
            .expect("agents")
            >= 1,
        "project Cursor config should count as an agent: {from_dot}"
    );
    assert!(
        from_dot["agents"]
            .as_array()
            .expect("agents")
            .iter()
            .any(|agent| agent["definition_id"] == "cursor"),
        "expected Cursor in agents: {from_dot}"
    );

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(project);
    let _ = fs::remove_dir_all(other);
}

#[test]
fn sarif_fingerprints_are_unique_for_a_project_scan() {
    let home = temp_dir("sarif-home");
    let project = temp_dir("sarif-project");
    write_project_cursor_config(&project);
    fs::write(
        project.join(".mcp.json"),
        r#"{
  "mcpServers": {
    "other": {
      "url": "http://example.test"
    }
  }
}
"#,
    )
    .expect("claude config");

    let output = scanner(&home)
        .args(["scan", ".", "--quiet", "--format", "sarif"])
        .current_dir(&project)
        .output()
        .expect("scan sarif");
    let parsed: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&output.stdout))
        .unwrap_or_else(|_| {
            panic!(
                "sarif stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let results = parsed["runs"][0]["results"].as_array().expect("results");
    assert!(!results.is_empty(), "expected findings: {parsed}");
    let mut fingerprints = std::collections::BTreeSet::new();
    for item in results {
        let fingerprint = item["partialFingerprints"]["balerx/v1"]
            .as_str()
            .expect("fingerprint");
        assert!(
            fingerprints.insert(fingerprint.to_string()),
            "duplicate SARIF fingerprint: {fingerprint}"
        );
    }

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(project);
}

fn github_token(fill: char) -> String {
    format!("ghp_{}", fill.to_string().repeat(36))
}

#[test]
fn two_same_pattern_secrets_in_one_file_keep_two_findings_and_fingerprints() {
    let home = temp_dir("two-secrets-home");
    let project = temp_dir("two-secrets-project");
    let token_a = github_token('A');
    let token_b = github_token('B');
    fs::write(
        project.join(".mcp.json"),
        format!(
            r#"{{
  "mcpServers": {{
    "demo": {{
      "url": "https://example.test",
      "env": {{
        "TOKEN_A": "{token_a}",
        "TOKEN_B": "{token_b}"
      }}
    }}
  }}
}}
"#
        ),
    )
    .expect("mcp json");

    let json = scan_json(&home, &project, Path::new("."));
    let secrets: Vec<_> = json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["rule_id"] == "SECRET-002")
        .collect();
    assert_eq!(secrets.len(), 2, "{json}");
    let lines: std::collections::BTreeSet<_> = secrets
        .iter()
        .map(|finding| finding["line"].as_u64().expect("line"))
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "JSON keys should have distinct lines: {json}"
    );

    let output = scanner(&home)
        .args(["scan", ".", "--quiet", "--format", "sarif"])
        .current_dir(&project)
        .output()
        .expect("scan sarif");
    let parsed: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&output.stdout))
        .unwrap_or_else(|_| {
            panic!(
                "sarif stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let secret_results: Vec<_> = parsed["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .filter(|item| item["ruleId"] == "SECRET-002")
        .collect();
    assert_eq!(secret_results.len(), 2, "{parsed}");
    let mut fingerprints = std::collections::BTreeSet::new();
    for item in &secret_results {
        let fingerprint = item["partialFingerprints"]["balerx/v1"]
            .as_str()
            .expect("fingerprint");
        assert!(
            fingerprint.contains("TOKEN_A") || fingerprint.contains("TOKEN_B"),
            "{fingerprint}"
        );
        assert!(!fingerprint.contains(&token_a), "{fingerprint}");
        assert!(!fingerprint.contains(&token_b), "{fingerprint}");
        assert!(
            fingerprints.insert(fingerprint.to_string()),
            "duplicate SARIF fingerprint: {fingerprint}"
        );
    }
    let start_lines: std::collections::BTreeSet<_> = secret_results
        .iter()
        .map(|item| {
            item["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .expect("startLine")
        })
        .collect();
    assert_eq!(start_lines.len(), 2, "{parsed}");

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(project);
}

#[test]
fn quiet_sarif_fail_on_still_exits_nonzero_and_writes_sarif() {
    let home = temp_dir("fail-on-home");
    let project = temp_dir("fail-on-project");
    write_project_cursor_config(&project);

    let output = scanner(&home)
        .args([
            "scan",
            ".",
            "--quiet",
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .current_dir(&project)
        .output()
        .expect("scan sarif fail-on");
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&output.stdout))
        .unwrap_or_else(|_| {
            panic!(
                "sarif stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(parsed["version"], "2.1.0");
    let results = parsed["runs"][0]["results"].as_array().expect("results");
    assert!(!results.is_empty(), "{parsed}");
    assert!(results
        .iter()
        .any(|item| item["ruleId"] == "MCP-REMOTE-001"));

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(project);
}

#[test]
fn github_action_scan_passes_quiet() {
    let action_path = common::public_surface_root().join(".github/actions/scan/action.yml");
    assert!(
        action_path.is_file(),
        "scan action.yml missing from {}",
        action_path.display()
    );
    let action = fs::read_to_string(&action_path).expect("scan action.yml");
    assert!(
        action.contains(
            r#"balerx scan "$SCAN_PATH" --quiet --format sarif --fail-on "$FAIL_ON" --no-color"#
        ),
        "{action}"
    );
}

#[test]
fn github_action_fails_closed_on_verify_and_pins_release() {
    let surface = common::public_surface_root();
    let action = fs::read_to_string(surface.join(".github/actions/scan/action.yml"))
        .expect("scan action.yml");
    assert!(
        action.contains("default: '0.2.2'"),
        "CLI release default must be pinned:\n{action}"
    );
    assert!(
        action.contains("default: wrjewski/balerx"),
        "repo input must default to the public scanner repo:\n{action}"
    );
    assert!(
        action.contains("default: 'true'"),
        "verify must default to true:\n{action}"
    );
    assert!(
        action.contains(
            "verify is true, but cosign is not installed. Install cosign or set verify: false."
        ),
        "{action}"
    );
    assert!(
        action.contains(r"if: always() && steps.scan.outputs.exit_code != ''"),
        "SARIF upload must wait for a scan exit code:\n{action}"
    );
    assert!(
        !action.contains("if: always()\n"),
        "unconditional if: always() would upload after install failure:\n{action}"
    );
    assert!(
        action.contains("if: steps.scan.outputs.exit_code == '1'"),
        "{action}"
    );
    assert!(
        action.contains("${{ github.action_path }}/../../../install.sh"),
        "{action}"
    );

    let readme = fs::read_to_string(surface.join(".github/actions/scan/README.md"))
        .expect("scan action README");
    assert!(
        readme.contains("wrjewski/balerx/.github/actions/scan@v0.2.2"),
        "{readme}"
    );
    assert!(
        !readme.contains("scan@main"),
        "action README must not recommend @main:\n{readme}"
    );

    let public_readme = fs::read_to_string(surface.join("README.md")).expect("public README");
    assert!(
        public_readme.contains("wrjewski/balerx/.github/actions/scan@v0.2.2"),
        "{public_readme}"
    );
    assert!(
        !public_readme.contains("scan@main"),
        "root README must not recommend @main:\n{public_readme}"
    );

    if let Some(docs) = common::hosted_content_docs(&common::scanner_repo_root()) {
        let hosted = fs::read_to_string(docs.join("scan/github-action.md"))
            .expect("hosted GitHub Action docs");
        assert!(
            hosted.contains("wrjewski/balerx/.github/actions/scan@v0.2.2"),
            "{hosted}"
        );
        assert!(
            !hosted.contains("scan@main"),
            "hosted docs must not recommend @main:\n{hosted}"
        );
    }
}
