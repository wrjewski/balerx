use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-unread-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    #[cfg(unix)]
    chmod_mode(&dir, 0o755);
    dir
}

#[cfg(unix)]
fn chmod_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).expect("metadata").permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).expect("chmod");
}

fn scan_command(home: &Path, work: &Path) -> Command {
    let mut command = scanner_binary(work);
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .current_dir(work);
    command
}

#[cfg(unix)]
fn scanner_binary(work: &Path) -> Command {
    use std::os::unix::process::CommandExt;
    if running_as_root() {
        let bin = work.join("balerx-test-bin");
        fs::copy(env!("CARGO_BIN_EXE_balerx"), &bin).expect("copy scanner");
        chmod_mode(&bin, 0o755);
        let mut command = Command::new(&bin);
        command.uid(65534).gid(65534);
        command
    } else {
        Command::new(env!("CARGO_BIN_EXE_balerx"))
    }
}

#[cfg(not(unix))]
fn scanner_binary(_work: &Path) -> Command {
    Command::new(env!("CARGO_BIN_EXE_balerx"))
}

#[cfg(unix)]
fn running_as_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .is_some_and(|text| text.trim() == "0")
}

fn scan_json(home: &Path, work: &Path, target: &Path, extra: &[&str]) -> Output {
    let mut command = scan_command(home, work);
    command
        .arg("scan")
        .arg(target)
        .args(["--quiet", "--format", "json"])
        .args(extra);
    command.output().expect("scan")
}

fn parse_json(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|_| {
        panic!(
            "json: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn unreadable_finding(parsed: &serde_json::Value) -> &serde_json::Value {
    parsed["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "CONFIG-002")
        .expect("CONFIG-002 finding")
}

fn unread_findings(parsed: &serde_json::Value) -> Vec<&serde_json::Value> {
    parsed["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["rule_id"] == "CONFIG-002")
        .collect()
}

fn assert_skipped_once(parsed: &serde_json::Value, resource: &Path) {
    assert_eq!(parsed["summary"]["skipped"], 1);
    let unread = unread_findings(parsed);
    assert_eq!(unread.len(), 1, "{:?}", parsed["findings"]);
    assert_human_finding(parsed, resource);
}

fn assert_human_finding(parsed: &serde_json::Value, resource: &Path) {
    let found = unreadable_finding(parsed);
    assert_eq!(found["severity"], "info");
    assert_eq!(found["title"], "Configuration file could not be read");
    assert_eq!(
        found["description"],
        "The scanner could not read this file, so it was not checked."
    );
    let resource_text = found["affected_resource"].as_str().expect("resource");
    assert!(
        resource_text.contains(resource.file_name().expect("name").to_str().expect("utf8")),
        "{resource_text}"
    );
    assert!(!resource_text.to_ascii_lowercase().contains("secret"));
    assert!(!resource_text.to_ascii_lowercase().contains("password"));
    assert!(!resource_text.to_ascii_lowercase().contains("token"));
    let blob = parsed.to_string();
    assert!(!blob.contains("os error"));
    assert!(!blob.contains("Permission denied"));
    assert!(!blob.contains("invalid utf-8"));
}

#[cfg(unix)]
#[test]
fn chmod_zero_is_a_finding_and_never_a_clean_scan() {
    let home = temp_dir("home-perm");
    let work = temp_dir("work-perm");
    let file = work.join("blocked.json");
    fs::write(&file, b"{\"mcpServers\":{}}").expect("write");
    chmod_mode(&file, 0o000);

    let output = scan_json(&home, &work, &file, &[]);
    assert!(
        output.status.success(),
        "default exit must stay 0 for an info skip: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_eq!(parsed["summary"]["skipped"], 1);
    assert_eq!(parsed["summary"]["info_count"], 1);
    assert_human_finding(&parsed, &file);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("No security findings"));

    let fail = scan_json(&home, &work, &file, &["--fail-on-unreadable"]);
    assert_eq!(fail.status.code(), Some(1));
    let high = scan_json(&home, &work, &file, &["--fail-on", "high"]);
    assert!(
        high.status.success(),
        "info skip must not trip --fail-on high"
    );

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[test]
fn invalid_utf8_is_an_io_skip_and_not_a_clean_scan() {
    let home = temp_dir("home-utf8");
    let work = temp_dir("work-utf8");
    let file = work.join("opaque.json");
    fs::write(&file, [0xff, 0xfe, 0x00, 0x01]).expect("write bytes");

    let output = scan_json(&home, &work, &file, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_eq!(parsed["summary"]["skipped"], 1);
    assert_human_finding(&parsed, &file);

    let fail = scan_json(&home, &work, &file, &["--fail-on-unreadable"]);
    assert_eq!(fail.status.code(), Some(1));

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[cfg(unix)]
#[test]
fn mixed_readable_and_unreadable_keeps_the_valid_config() {
    let home = temp_dir("home-mix");
    let work = temp_dir("work-mix");
    let readable = work.join(".vscode").join("mcp.json");
    fs::create_dir_all(readable.parent().expect("parent")).expect("dir");
    chmod_mode(readable.parent().expect("parent"), 0o755);
    fs::write(&readable, b"{\"servers\":{}}").expect("readable");
    let blocked = work.join(".mcp.json");
    fs::write(&blocked, b"{\"mcpServers\":{}}").expect("blocked");
    chmod_mode(&blocked, 0o000);

    let output = scan_json(&home, &work, &work, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_skipped_once(&parsed, &blocked);
    let unread = unread_findings(&parsed);
    let resource = unread[0]["affected_resource"].as_str().expect("resource");
    assert!(resource.contains(".mcp.json"), "{resource}");
    assert!(!resource.contains(".vscode"));

    let fail = scan_json(&home, &work, &work, &["--fail-on-unreadable"]);
    assert_eq!(fail.status.code(), Some(1));

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[test]
fn relative_dot_scan_counts_an_unreadable_file_once() {
    let home = temp_dir("home-dot");
    let work = temp_dir("work-dot");
    let file = work.join(".mcp.json");
    fs::write(&file, [0xff, 0xfe, 0x00, 0x01]).expect("write bytes");

    let output = scan_json(&home, &work, Path::new("."), &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_skipped_once(&parsed, &file);

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[test]
fn noncanonical_project_path_counts_an_unreadable_file_once() {
    let home = temp_dir("home-dotdir");
    let work = temp_dir("work-dotdir");
    let file = work.join(".mcp.json");
    fs::write(&file, [0xff, 0xfe, 0x00, 0x01]).expect("write bytes");
    let dotted = work.join(".");

    let output = scan_json(&home, &work, &dotted, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_skipped_once(&parsed, &file);

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[cfg(unix)]
#[test]
fn symlink_alias_of_the_project_dir_counts_once() {
    let home = temp_dir("home-alias");
    let work = temp_dir("work-alias");
    let file = work.join(".mcp.json");
    fs::write(&file, [0xff, 0xfe, 0x00, 0x01]).expect("write bytes");
    let alias = home.join("work-link");
    std::os::unix::fs::symlink(&work, &alias).expect("symlink");

    let output = scan_json(&home, &work, &alias, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_skipped_once(&parsed, &file);

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[test]
fn valid_config_is_unaffected_and_has_zero_skipped() {
    let home = temp_dir("home-ok");
    let work = temp_dir("work-ok");
    let file = work.join("mcp.json");
    fs::write(&file, b"{\"servers\": {}}").expect("valid");

    let output = scan_json(
        &home,
        &work,
        &file,
        &["--fail-on", "info", "--fail-on-unreadable"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_json(&output);
    assert_eq!(parsed["summary"]["skipped"], 0);
    assert_eq!(parsed["findings"].as_array().expect("findings").len(), 0);

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

#[test]
fn skipped_count_is_in_text_json_and_sarif() {
    let home = temp_dir("home-fmt");
    let work = temp_dir("work-fmt");
    let file = work.join("opaque.json");
    fs::write(&file, [0xff, 0xfe, 0x00, 0x01]).expect("write bytes");

    let mut text = scan_command(&home, &work);
    let text = text
        .arg("scan")
        .arg(&file)
        .args(["--format", "text"])
        .output()
        .expect("text");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("1 file skipped"), "{stdout}");
    assert!(!stdout.contains("1 files skipped"), "{stdout}");
    assert!(
        stdout.contains("Configuration file could not be read"),
        "{stdout}"
    );
    assert!(!stdout.contains("No security findings"));
    assert!(!stdout.contains("os error"));

    let mut sarif = scan_command(&home, &work);
    let sarif = sarif
        .arg("scan")
        .arg(&file)
        .args(["--quiet", "--format", "sarif"])
        .output()
        .expect("sarif");
    let parsed: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&sarif.stdout)).expect("sarif json");
    assert_eq!(parsed["runs"][0]["properties"]["skipped"], 1);
    assert_eq!(parsed["runs"][0]["results"][0]["ruleId"], "CONFIG-002");
    let message = parsed["runs"][0]["results"][0]["message"]["text"]
        .as_str()
        .expect("message");
    assert!(message.contains("could not be read"));
    assert!(!message.contains("os error"));

    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}
