mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn command(home: &Path, work: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command.current_dir(work);
    command
}

fn write_ungarded_cursor(dir: &Path) {
    fs::create_dir_all(dir.join(".cursor")).expect("cursor dir");
    fs::write(dir.join(".cursor/mcp.json"), "{ \"mcpServers\": {} }\n").expect("cursor config");
}

fn write_ungarded_claude(dir: &Path) {
    fs::create_dir_all(dir.join(".claude")).expect("claude dir");
    fs::write(dir.join(".claude/settings.json"), "{}\n").expect("claude settings");
}

fn write_http_cursor(dir: &Path) {
    fs::create_dir_all(dir.join(".cursor")).expect("cursor dir");
    fs::write(
        dir.join(".cursor/mcp.json"),
        "{\n  \"mcpServers\": {\n    \"demo\": { \"url\": \"http://example.test\" }\n  }\n}\n",
    )
    .expect("cursor config");
}

fn scan_output(home: &Path, work: &Path, args: &[&str]) -> std::process::Output {
    command(home, work).args(args).output().expect("run scan")
}

fn parse_json(output: &std::process::Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|_| {
        panic!(
            "json stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn rule_ids(json: &serde_json::Value) -> Vec<&str> {
    json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect()
}

fn sarif_rule_ids(sarif: &serde_json::Value) -> Vec<&str> {
    sarif["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .filter_map(|result| result["ruleId"].as_str())
        .collect()
}

fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "scan failed: {}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn hook_gap_reports_name_the_install_command_in_every_format() {
    let home = temp_dir("home");
    let work = temp_dir("work");
    fs::create_dir_all(home.join(".claude")).expect("claude dir");
    fs::write(home.join(".claude/settings.json"), "{}\n").expect("claude settings");
    fs::create_dir_all(home.join(".cursor")).expect("cursor dir");
    fs::write(home.join(".cursor/mcp.json"), "{}\n").expect("cursor config");

    let json = work.join("scan.json");
    let sarif = work.join("scan.sarif");
    let html = work.join("scan.html");
    let output = command(&home, &work)
        .args([
            "scan",
            "--quiet",
            "--json",
            json.to_str().expect("json path"),
            "--sarif",
            sarif.to_str().expect("sarif path"),
            "--html",
            html.to_str().expect("html path"),
            "--format",
            "text",
        ])
        .output()
        .expect("run scan");
    assert!(
        output.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = String::from_utf8_lossy(&output.stdout);
    let json_text = fs::read_to_string(&json).expect("read json");
    let sarif_text = fs::read_to_string(&sarif).expect("read sarif");
    let html_text = fs::read_to_string(&html).expect("read html");
    for report in [&text.to_string(), &json_text, &sarif_text, &html_text] {
        assert!(report.contains("Run: balerx guard install claude-code"));
        assert!(report.contains("Run: balerx guard install cursor"));
        assert!(report.contains("More: https://balerxgate.com/docs/guard"));
        assert!(!report.contains("for this agent"));
    }
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("json");
    let fixes: Vec<&str> = parsed["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["rule_id"] == "HOOK-GAP-001")
        .map(|finding| finding["suggested_fix"].as_str().unwrap_or(""))
        .collect();
    assert!(fixes.contains(
        &"Run: balerx guard install claude-code\nMore: https://balerxgate.com/docs/guard"
    ));
    assert!(fixes
        .contains(&"Run: balerx guard install cursor\nMore: https://balerxgate.com/docs/guard"));
    assert!(text.contains("│     Run: balerx guard install claude-code"));
    assert!(text.contains("│     More: https://balerxgate.com/docs/guard"));
}

#[test]
fn installed_hook_clears_hook_gap() {
    let home = temp_dir("hook-home");
    let work = temp_dir("hook-work");
    fs::create_dir_all(home.join(".claude")).expect("claude dir");
    fs::write(
        home.join(".claude/settings.json"),
        "{\"hooks\":{\"PreToolUse\":[{\"command\":\"balerx hook\"}]}}\n",
    )
    .expect("claude settings");
    let output = command(&home, &work)
        .args(["scan", "--quiet", "--format", "json"])
        .output()
        .expect("run scan");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "scan failed: {}\n{stdout}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!stdout.contains("HOOK-GAP-001"));
    assert!(!stdout.contains("for this agent"));
}

#[test]
fn project_scan_skips_hook_gap_by_default() {
    let home = temp_dir("project-skip-home");
    let project = temp_dir("project-skip-work");
    write_ungarded_claude(&home);
    write_ungarded_cursor(&project);

    let json = scan_output(
        &home,
        &project,
        &["scan", ".", "--quiet", "--format", "json"],
    );
    assert_success(&json);
    let parsed = parse_json(&json);
    let ids = rule_ids(&parsed);
    assert!(
        !ids.contains(&"HOOK-GAP-001"),
        "project scan must not raise HOOK-GAP-001 by default: {parsed}"
    );

    let fail_on = scan_output(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--fail-on",
            "medium",
        ],
    );
    assert_eq!(
        fail_on.status.code(),
        Some(0),
        "CI scan . must not fail on HOOK-GAP-001: {}\n{}",
        String::from_utf8_lossy(&fail_on.stderr),
        String::from_utf8_lossy(&fail_on.stdout)
    );
}

#[test]
fn project_scan_opt_in_raises_hook_gap_in_json_and_sarif() {
    let home = temp_dir("project-opt-in-home");
    let project = temp_dir("project-opt-in-work");
    write_ungarded_claude(&home);
    write_ungarded_cursor(&project);
    let json_path = project.join("scan.json");
    let sarif_path = project.join("scan.sarif");

    let skipped = scan_output(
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
    assert_success(&skipped);
    let skipped_json = parse_json(&skipped);
    assert!(!rule_ids(&skipped_json).contains(&"HOOK-GAP-001"));
    let skipped_sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).expect("sarif")).expect("sarif json");
    assert!(!sarif_rule_ids(&skipped_sarif).contains(&"HOOK-GAP-001"));

    let included = scan_output(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--include-hook-gap",
            "--quiet",
            "--fail-on",
            "medium",
            "--json",
            json_path.to_str().expect("json"),
            "--sarif",
            sarif_path.to_str().expect("sarif"),
            "--format",
            "json",
        ],
    );
    assert_eq!(
        included.status.code(),
        Some(1),
        "opt-in project scan should fail --fail-on medium: {}\n{}",
        String::from_utf8_lossy(&included.stderr),
        String::from_utf8_lossy(&included.stdout)
    );
    let included_json = parse_json(&included);
    let ids = rule_ids(&included_json);
    assert!(
        ids.contains(&"HOOK-GAP-001"),
        "opt-in project scan must raise HOOK-GAP-001: {included_json}"
    );
    let included_sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).expect("sarif")).expect("sarif json");
    assert!(
        sarif_rule_ids(&included_sarif).contains(&"HOOK-GAP-001"),
        "opt-in SARIF must include HOOK-GAP-001: {included_sarif}"
    );
    let stdout = String::from_utf8_lossy(&included.stdout);
    assert!(stdout.contains("HOOK-GAP-001"));
    assert!(stdout.contains("Run: balerx guard install"));
}

#[test]
fn default_and_home_directory_scans_still_raise_hook_gap() {
    let home = temp_dir("home-scan-home");
    let project = temp_dir("home-scan-work");
    write_ungarded_claude(&home);
    write_ungarded_cursor(&home);

    let default_scan = scan_output(
        &home,
        &project,
        &["scan", "--quiet", "--format", "json", "--fail-on", "medium"],
    );
    assert_eq!(
        default_scan.status.code(),
        Some(1),
        "default scan should still fail --fail-on medium on HOOK-GAP-001: {}\n{}",
        String::from_utf8_lossy(&default_scan.stderr),
        String::from_utf8_lossy(&default_scan.stdout)
    );
    let default_json = parse_json(&default_scan);
    assert!(
        rule_ids(&default_json).contains(&"HOOK-GAP-001"),
        "default scan must raise HOOK-GAP-001: {default_json}"
    );

    let home_path = home.to_str().expect("home utf8");
    let home_scan = scan_output(
        &home,
        &project,
        &[
            "scan",
            home_path,
            "--quiet",
            "--format",
            "json",
            "--fail-on",
            "medium",
        ],
    );
    assert_eq!(
        home_scan.status.code(),
        Some(1),
        "explicit home scan should still fail --fail-on medium: {}\n{}",
        String::from_utf8_lossy(&home_scan.stderr),
        String::from_utf8_lossy(&home_scan.stdout)
    );
    let home_json = parse_json(&home_scan);
    assert!(
        rule_ids(&home_json).contains(&"HOOK-GAP-001"),
        "explicit home scan must raise HOOK-GAP-001: {home_json}"
    );

    let from_home_dot = command(&home, &home)
        .args([
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--fail-on",
            "medium",
        ])
        .output()
        .expect("scan home as .");
    assert_eq!(
        from_home_dot.status.code(),
        Some(1),
        "scan . from HOME should still raise HOOK-GAP-001: {}\n{}",
        String::from_utf8_lossy(&from_home_dot.stderr),
        String::from_utf8_lossy(&from_home_dot.stdout)
    );
    let from_home_json = parse_json(&from_home_dot);
    assert!(
        rule_ids(&from_home_json).contains(&"HOOK-GAP-001"),
        "scan . from HOME must raise HOOK-GAP-001: {from_home_json}"
    );
}

#[test]
fn project_scan_still_reports_other_findings() {
    let home = temp_dir("other-findings-home");
    let project = temp_dir("other-findings-work");
    write_http_cursor(&project);

    let output = scan_output(
        &home,
        &project,
        &[
            "scan",
            ".",
            "--quiet",
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "HTTP MCP on a project scan should still fail --fail-on high: {}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let parsed = parse_json(&output);
    let ids = rule_ids(&parsed);
    assert!(
        ids.contains(&"MCP-REMOTE-001"),
        "project scan must still report MCP-REMOTE-001: {parsed}"
    );
    assert!(
        !ids.contains(&"HOOK-GAP-001"),
        "project scan must not mix in HOOK-GAP-001: {parsed}"
    );
}

#[test]
fn scan_help_documents_include_hook_gap() {
    let home = temp_dir("help");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command.args(["scan", "--help"]).output().expect("help");
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{help}");
    assert!(
        help.contains("--include-hook-gap"),
        "scan help is missing --include-hook-gap:\n{help}"
    );
    assert!(
        help.contains("HOOK-GAP-001"),
        "scan help should name HOOK-GAP-001:\n{help}"
    );
}

#[test]
fn guard_install_help_keeps_the_documented_agent_values() {
    let home = temp_dir("help");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command
        .args(["guard", "install", "--help"])
        .output()
        .expect("help");
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{help}");
    assert!(help.contains("[possible values: claude-code, cursor]"));
    assert!(!help.contains("claude_code"));
}

#[test]
fn unknown_agent_lists_the_documented_values() {
    for args in [
        vec!["guard", "install", "claude"],
        vec!["guard", "install", "Claude", "Code"],
        vec!["guard", "install", "Claude Code"],
        vec!["guard", "uninstall", "claude"],
    ] {
        let home = temp_dir("unknown");
        let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
        common::isolate_agent_discovery(&mut command, &home);
        let output = command.args(&args).output().expect("run");
        let err = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{} should be a usage error, not a finding: {err}",
            args.join(" ")
        );
        assert!(
            err.contains("possible values")
                && err.contains("claude-code")
                && err.contains("cursor"),
            "{} did not list the agent values:\n{err}",
            args.join(" ")
        );
        assert!(
            !err.contains("claude_code"),
            "hidden alias leaked into the error:\n{err}"
        );
    }
}

#[test]
fn guard_install_accepts_case_and_underscore() {
    for agent in ["Claude-Code", "claude_code", "CURSOR"] {
        let home = temp_dir("install-home");
        let work = temp_dir("install-work");
        let output = command(&home, &work)
            .args(["guard", "install", agent])
            .output()
            .expect("install");
        assert!(
            output.status.success(),
            "{agent} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if agent.eq_ignore_ascii_case("cursor") {
            let hooks = fs::read_to_string(home.join(".cursor/hooks.json")).expect("cursor hooks");
            assert!(hooks.contains("balerx"), "{hooks}");
        } else {
            let settings =
                fs::read_to_string(home.join(".claude/settings.json")).expect("claude settings");
            assert!(settings.contains("balerx"), "{settings}");
        }
    }
}
