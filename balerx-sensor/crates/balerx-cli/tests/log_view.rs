mod common;

use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::process::Command;

fn write_twenty(data: &Path) {
    let logs = data.join("logs");
    fs::create_dir_all(&logs).expect("logs");
    let mut body = String::new();
    for index in 0..20 {
        let _ = write!(
            body,
            r#"{{"timestamp":"2026-06-01T12:00:{index:02}.{index:09}Z","event_id":"id-{index}","event_type":"pre_tool_use","agent":"cursor","action":"file_read","resource":"/tmp/fixture/file-{index}.txt","decision":"Allow","metadata":{{}}}}"#
        );
        body.push('\n');
    }
    fs::write(logs.join("activity.jsonl"), body).expect("log");
}

fn run(data: &Path, args: &[&str]) -> std::process::Output {
    let home = common::fixture_dir("log-view");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    command
        .args(args)
        .env("BALERX_DATA_DIR", data)
        .output()
        .expect("run balerx")
}

fn stdout(data: &Path, args: &[&str]) -> String {
    let output = run(data, args);
    assert!(
        output.status.success(),
        "balerx {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n")
}

#[test]
fn limit_flags_show_the_newest_five_in_chronological_order() {
    let data = common::fixture_dir("log-view-tail");
    write_twenty(&data);

    let short_l = stdout(&data, &["log", "view", "-l", "5"]);
    let short_n = stdout(&data, &["log", "view", "-n", "5"]);
    assert_eq!(short_l, short_n);
    assert!(short_n.contains("showing 5 entries"), "{short_n}");

    let mut previous = 0;
    for index in 15..20 {
        let marker = format!("ID: id-{index}\n");
        let position = short_n
            .find(&marker)
            .unwrap_or_else(|| panic!("missing {marker}\n{short_n}"));
        assert!(position > previous, "{marker} out of order\n{short_n}");
        previous = position;
        assert!(
            !short_n.contains(&format!(".{index:09}")),
            "nanoseconds leaked into the text view\n{short_n}"
        );
    }
    for index in 0..15 {
        assert!(
            !short_n.contains(&format!("ID: id-{index}\n")),
            "oldest id-{index} was shown\n{short_n}"
        );
    }

    for line in short_n.lines() {
        let Some(rest) = line.strip_prefix("┌─ ") else {
            continue;
        };
        let stamp = rest.split(" [").next().unwrap_or(rest);
        assert!(!stamp.contains('.'), "noisy timestamp {stamp}");
        assert!(
            stamp.split_whitespace().count() >= 3,
            "timestamp needs a zone label: {stamp}"
        );
    }
}

#[test]
fn json_output_keeps_rfc3339_timestamps_for_the_newest_five() {
    let data = common::fixture_dir("log-view-json");
    write_twenty(&data);

    let text = stdout(&data, &["log", "view", "--json", "-n", "5"]);
    assert!(!text.contains("Recent activity"), "{text}");
    let parsed: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    let entries = parsed.as_array().expect("array");
    assert_eq!(entries.len(), 5);
    for (offset, entry) in entries.iter().enumerate() {
        let index = 15 + offset;
        assert_eq!(entry["event_id"], format!("id-{index}"));
        assert_eq!(
            entry["timestamp"],
            format!("2026-06-01T12:00:{index:02}.{index:09}Z")
        );
    }

    let from_l = stdout(&data, &["log", "view", "--json", "-l", "5"]);
    assert_eq!(text, from_l);
}

#[test]
fn json_empty_log_is_an_array_and_text_stays_a_sentence() {
    let data = common::fixture_dir("log-view-empty");
    let text = stdout(&data, &["log", "view", "--json"]);
    let parsed: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    assert_eq!(parsed, serde_json::json!([]));

    let human = stdout(&data, &["log", "view", "-n", "5"]);
    assert!(human.contains("No activity logged yet."), "{human}");
    assert!(!human.contains('['), "{human}");
}

#[test]
fn help_lists_n_l_and_json() {
    let data = common::fixture_dir("log-view-help");
    let help = stdout(&data, &["log", "view", "--help"]);
    assert!(help.contains("-n"), "{help}");
    assert!(help.contains("-l"), "{help}");
    assert!(help.contains("--limit"), "{help}");
    assert!(help.contains("--json"), "{help}");
    assert!(help.contains("RFC3339"), "{help}");
    assert!(help.contains("newest"), "{help}");
}
