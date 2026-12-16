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

fn scan_json(home: &Path, cwd: &Path, target: &Path) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_balerx"))
        .args([
            "scan",
            target.to_str().expect("utf8 path"),
            "--quiet",
            "--format",
            "json",
        ])
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("BALERX_POLICY")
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

    let output = Command::new(env!("CARGO_BIN_EXE_balerx"))
        .args(["scan", ".", "--quiet", "--format", "sarif"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env_remove("BALERX_POLICY")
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

    let output = Command::new(env!("CARGO_BIN_EXE_balerx"))
        .args(["scan", ".", "--quiet", "--format", "sarif"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env_remove("BALERX_POLICY")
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

    let output = Command::new(env!("CARGO_BIN_EXE_balerx"))
        .args([
            "scan",
            ".",
            "--quiet",
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env_remove("BALERX_POLICY")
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
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let action_path = [
        crate_dir.join("../../../scripts/oss-public/.github/actions/scan/action.yml"),
        crate_dir.join("../../../.github/actions/scan/action.yml"),
    ]
    .into_iter()
    .find(|path| path.is_file())
    .unwrap_or_else(|| {
        panic!(
            "scan action.yml missing from {} and {}",
            crate_dir
                .join("../../../scripts/oss-public/.github/actions/scan/action.yml")
                .display(),
            crate_dir
                .join("../../../.github/actions/scan/action.yml")
                .display()
        )
    });
    let action = fs::read_to_string(&action_path).expect("scan action.yml");
    assert!(
        action.contains(
            r#"balerx scan "$SCAN_PATH" --quiet --format sarif --fail-on "$FAIL_ON" --no-color"#
        ),
        "{action}"
    );
}
