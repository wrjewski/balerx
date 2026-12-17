mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn docs_dir() -> PathBuf {
    repo_root().join("apps/balerx-web/content/docs")
}

fn run_help(args: &[&str]) -> String {
    let home = common::fixture_dir("cli-docs");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command
        .args(args)
        .env("COLUMNS", "100")
        .output()
        .expect("run balerx help");
    assert!(
        output.status.success(),
        "balerx {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .replace("\r\n", "\n")
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

fn help_commands() -> Vec<Vec<&'static str>> {
    vec![
        vec!["--help"],
        vec!["scan", "--help"],
        vec!["lock", "--help"],
        vec!["diff", "--help"],
        vec!["guard", "--help"],
        vec!["guard", "install", "--help"],
        vec!["guard", "uninstall", "--help"],
        vec!["guard", "status", "--help"],
        vec!["hook", "--help"],
        vec!["log", "--help"],
        vec!["log", "view", "--help"],
        vec!["canary", "--help"],
        vec!["canary", "plant", "--help"],
        vec!["canary", "remove", "--help"],
        vec!["canary", "list", "--help"],
        vec!["canary", "check", "--help"],
        vec!["upload", "--help"],
        vec!["setup", "--help"],
        vec!["policy", "--help"],
        vec!["policy", "init", "--help"],
        vec!["policy", "show", "--help"],
        vec!["policy", "edit", "--help"],
        vec!["policy", "pull", "--help"],
        vec!["uninstall", "--help"],
        vec!["doctor", "--help"],
        vec!["completions", "--help"],
        vec!["version", "--help"],
        vec!["self-update", "--help"],
    ]
}

fn render_help() -> String {
    let mut blocks = Vec::new();
    for args in help_commands() {
        let heading = if args == ["--help"] {
            "balerx --help".to_string()
        } else {
            format!("balerx {}", args.join(" "))
        };
        blocks.push(format!("{heading}\n\n{}", run_help(&args).trim_end()));
    }
    format!("\n```\n{}\n```\n", blocks.join("\n\n"))
}

fn walk_markdown(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|_| panic!("read {}", dir.display())) {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            walk_markdown(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "md") {
            files.push(path);
        }
    }
}

fn is_boundary(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(value) => !value.is_ascii_alphanumeric() && value != '_' && value != '-',
    }
}

fn is_invocation(line: &str) -> bool {
    let mut rest = line;
    while let Some(index) = rest.find("balerx") {
        let before = rest[..index].chars().next_back();
        let after = rest[index + "balerx".len()..].chars().next();
        if is_boundary(before) && matches!(after, Some(ch) if ch.is_whitespace()) {
            return true;
        }
        rest = &rest[index + "balerx".len()..];
    }
    false
}

fn long_flags(line: &str) -> Vec<String> {
    let mut flags = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut index = 0;
    while index + 1 < chars.len() {
        if chars[index] == '-' && chars[index + 1] == '-' {
            let start = index;
            index += 2;
            let name_start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '-')
            {
                index += 1;
            }
            if index > name_start {
                flags.push(chars[start..index].iter().collect());
            }
            continue;
        }
        index += 1;
    }
    flags
}

fn subcommand_token(line: &str) -> Option<String> {
    let mut search = 0;
    while let Some(rel) = line[search..].find("balerx") {
        let index = search + rel;
        let before = if index == 0 {
            None
        } else {
            line[..index].chars().next_back()
        };
        let after_index = index + "balerx".len();
        let after = line[after_index..].chars().next();
        if is_boundary(before) && matches!(after, Some(ch) if ch.is_whitespace()) {
            let token = line[after_index..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|ch: char| ch == '"' || ch == '\'' || ch == '`');
            if token.len() > 1
                && token.starts_with(|ch: char| ch.is_ascii_lowercase())
                && token
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
            {
                return Some(token.to_string());
            }
        }
        search = after_index;
    }
    None
}

#[test]
fn documented_cli_flags_exist() {
    let cli_path = docs_dir().join("cli.md");
    // The public scanner repository does not include the web app docs.
    if !cli_path.is_file() {
        return;
    }

    let mut known_flags = std::collections::BTreeSet::new();
    let mut known_commands = std::collections::BTreeSet::new();
    let rendered = render_help();
    for flag in long_flags(&rendered) {
        known_flags.insert(flag);
    }
    for args in help_commands() {
        if let Some(command) = args.iter().find(|arg| !arg.starts_with('-')) {
            known_commands.insert((*command).to_string());
        }
    }
    known_commands.insert("help".to_string());

    let original = fs::read_to_string(&cli_path).expect("read cli.md");
    let start = original
        .find("<!-- cli-help:start -->")
        .expect("cli help start marker");
    let end = original
        .find("<!-- cli-help:end -->")
        .expect("cli help end marker");
    let updated = format!(
        "{}<!-- cli-help:start -->{}<!-- cli-help:end -->{}",
        &original[..start],
        rendered,
        &original[end + "<!-- cli-help:end -->".len()..]
    );
    if std::env::var("BALERX_UPDATE_CLI_DOCS").ok().as_deref() == Some("1") {
        fs::write(&cli_path, &updated).expect("write cli.md");
    }

    let mut files = Vec::new();
    walk_markdown(&docs_dir(), &mut files);
    files.sort();
    let mut missing_flags = Vec::new();
    let mut missing_commands = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path)
            .expect("read doc")
            .replace("\r\n", "\n");
        let mut in_fence = false;
        for line in text.lines() {
            if line.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if !in_fence || !is_invocation(line) {
                continue;
            }
            for flag in long_flags(line) {
                if !known_flags.contains(&flag) {
                    missing_flags.push(format!("{}: {flag}", path.display()));
                }
            }
            if let Some(command) = subcommand_token(line) {
                if !known_commands.contains(&command) {
                    missing_commands.push(format!("{}: {command}", path.display()));
                }
            }
        }
    }
    assert!(
        missing_flags.is_empty(),
        "documented flags missing from clap help:\n{}",
        missing_flags.join("\n")
    );
    assert!(
        missing_commands.is_empty(),
        "documented commands missing from clap help:\n{}",
        missing_commands.join("\n")
    );
}

fn top_level_commands() -> Vec<String> {
    let help = run_help(&["--help"]);
    let mut commands = Vec::new();
    let mut in_commands = false;
    for line in help.lines() {
        if line == "Commands:" {
            in_commands = true;
            continue;
        }
        if !in_commands {
            continue;
        }
        if line.is_empty() || line.starts_with("Options:") {
            break;
        }
        let name = line.split_whitespace().next().unwrap_or("");
        if !name.is_empty() {
            commands.push(name.to_string());
        }
    }
    commands
}

#[test]
fn every_cli_subcommand_is_documented() {
    let commands = top_level_commands();
    assert!(commands.iter().any(|command| command == "setup"));
    assert!(commands.iter().any(|command| command == "version"));
    assert!(commands.iter().any(|command| command == "self-update"));

    let cli_page = docs_dir().join("cli.md");
    if cli_page.is_file() {
        let text = fs::read_to_string(&cli_page).expect("read cli.md");
        let prose = text
            .split("<!-- cli-help:start -->")
            .next()
            .expect("cli help marker");
        for command in &commands {
            assert!(
                prose.contains(&format!("`{command}`")),
                "apps/balerx-web/content/docs/cli.md command table is missing {command}"
            );
        }
        for needle in [
            "balerx setup",
            "balerx self-update --check",
            "https://balerxgate.com/docs/cli",
        ] {
            assert!(text.contains(needle), "cli.md is missing {needle}");
        }
    }

    let mut exported = String::new();
    let docs = repo_root().join("docs/cli");
    for entry in fs::read_dir(&docs).unwrap_or_else(|_| panic!("read {}", docs.display())) {
        let path = entry.expect("docs/cli entry").path();
        if path.extension().is_some_and(|ext| ext == "md") {
            exported.push_str(&fs::read_to_string(&path).expect("read exported cli doc"));
            exported.push('\n');
        }
    }
    for command in &commands {
        let needle = format!("balerx {command}");
        assert!(exported.contains(&needle), "docs/cli is missing {needle}");
    }

    let completions = run_help(&["completions", "bash"]);
    for name in [
        "setup",
        "policy",
        "version",
        "self-update",
        "doctor",
        "uninstall",
    ] {
        assert!(
            completions.contains(name),
            "bash completions are missing {name}"
        );
    }
}

fn parse_flag_token(after_flag: &str) -> Option<String> {
    let rest = after_flag
        .strip_prefix('=')
        .unwrap_or(after_flag)
        .trim_start();
    if rest.is_empty() {
        return None;
    }
    if let Some(inner) = rest.strip_prefix('"') {
        return Some(inner.split('"').next().unwrap_or("").to_string());
    }
    if let Some(inner) = rest.strip_prefix('\'') {
        return Some(inner.split('\'').next().unwrap_or("").to_string());
    }
    let token = rest
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|ch: char| matches!(ch, '`' | ',' | ';' | ')' | '.'));
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn api_key_flag_values(line: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut search = 0;
    while let Some(rel) = line[search..].find("--api-key") {
        let index = search + rel;
        let after_index = index + "--api-key".len();
        let after = &line[after_index..];
        let bounded =
            after.is_empty() || after.starts_with(|ch: char| ch.is_whitespace() || ch == '=');
        if bounded {
            if let Some(value) = parse_flag_token(after) {
                values.push(value);
            }
        }
        search = after_index;
    }
    values
}

fn is_allowed_api_key_example(value: &str) -> bool {
    value == "-" || (value.starts_with('<') && value.ends_with('>'))
}

fn walk_upload_sources(dir: &Path, files: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap_or_else(|_| panic!("read {}", dir.display())) {
        let path = entry.expect("dir entry").path();
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if name == "node_modules" || name == "target" || name == "dist" || name.starts_with('.')
            {
                continue;
            }
            walk_upload_sources(&path, files);
            continue;
        }
        let ext = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if matches!(ext, "md" | "tsx" | "sh" | "ps1") {
            files.push(path);
        }
    }
}

fn upload_example_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut files = Vec::new();
    for rel in [
        "docs/cli",
        "apps/balerx-web/content/docs",
        "packaging",
        "scripts/oss-public",
    ] {
        walk_upload_sources(&root.join(rel), &mut files);
    }
    for rel in [
        "balerx-sensor/README.md",
        "apps/balerx-web/src/components/onboarding-wizard.tsx",
    ] {
        let path = root.join(rel);
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    files.dedup();
    files
}

fn literal_api_key_examples(text: &str) -> Vec<(usize, String)> {
    literal_api_key_examples_in(text, true)
}

fn literal_api_key_examples_in(text: &str, fenced_only: bool) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut in_fence = !fenced_only;
    for (index, line) in text.lines().enumerate() {
        if fenced_only && line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence || !is_invocation(line) {
            continue;
        }
        for value in api_key_flag_values(line) {
            if !is_allowed_api_key_example(&value) {
                found.push((index + 1, value));
            }
        }
    }
    found
}

#[test]
fn upload_examples_do_not_pass_a_literal_api_key() {
    let mut violations = Vec::new();
    for path in upload_example_files() {
        let text = fs::read_to_string(&path).expect("read upload example source");
        let fenced_only = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "md");
        for (line, value) in literal_api_key_examples_in(&text, fenced_only) {
            violations.push(format!("{}:{line}: --api-key {value}", path.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "copy-paste commands must use BALERX_API_KEY or --api-key -, not a literal value:\n{}",
        violations.join("\n")
    );
}

#[test]
fn literal_api_key_example_is_detected() {
    let fixture = "```bash\nbalerx upload --api-url https://example.invalid --api-key YOUR_INGEST_KEY --scan scan.json\n```\n";
    let found = literal_api_key_examples(fixture);
    assert_eq!(
        found,
        vec![(2, "YOUR_INGEST_KEY".to_string())],
        "a fenced upload with --api-key YOUR_INGEST_KEY must fail the docs check"
    );

    let equals =
        "balerx upload --api-key=local-test-ingest-key-not-for-production --scan scan.json\n";
    assert_eq!(
        literal_api_key_examples_in(equals, false),
        vec![(1, "local-test-ingest-key-not-for-production".to_string())]
    );

    let allowed = "printf '%s' \"$BALERX_API_KEY\" | balerx upload --api-url https://example.invalid --api-key - --scan scan.json\n";
    assert_eq!(
        literal_api_key_examples(allowed),
        Vec::<(usize, String)>::new()
    );
}

fn has_unquoted_angle_export(line: &str) -> bool {
    line.contains("export BALERX_API_KEY=<") || line.contains("export BALERX_API_URL=<")
}

#[test]
fn copy_paste_exports_quote_angle_placeholders() {
    assert!(has_unquoted_angle_export("export BALERX_API_KEY=<key>"));
    assert!(has_unquoted_angle_export("export BALERX_API_URL=<url>"));
    assert!(!has_unquoted_angle_export(
        "export BALERX_API_KEY=\"<key>\""
    ));
    assert!(!has_unquoted_angle_export(
        "export BALERX_API_URL=\"<url>\""
    ));

    let mut files = upload_example_files();
    files.push(repo_root().join("balerx-sensor/crates/balerx-cli/src/main.rs"));
    let mut violations = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).expect("read export example source");
        for (index, line) in text.lines().enumerate() {
            if has_unquoted_angle_export(line) {
                violations.push(format!("{}:{}", path.display(), index + 1));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "copy-paste export placeholders must be quoted so <key> is not a redirect:\n{}",
        violations.join("\n")
    );
}

#[test]
fn upload_help_lists_required_scopes() {
    let help = run_help(&["upload", "--help"]);
    assert!(
        help.contains("scan:upload"),
        "upload help must name the scan:upload scope:\n{help}"
    );
    assert!(
        help.contains("activity:write"),
        "upload help must name the activity:write scope:\n{help}"
    );
}

#[test]
fn policy_pull_help_lists_required_scope() {
    let help = run_help(&["policy", "pull", "--help"]);
    assert!(
        help.contains("policy:read"),
        "policy pull help must name the policy:read scope:\n{help}"
    );
}

#[test]
fn upload_and_policy_pull_help_name_allow_insecure() {
    for args in [vec!["upload", "--help"], vec!["policy", "pull", "--help"]] {
        let help = run_help(&args);
        assert!(
            help.contains("--allow-insecure"),
            "{} must name --allow-insecure:\n{help}",
            args.join(" ")
        );
        assert!(
            help.contains("loopback"),
            "{} must say loopback HTTP is allowed:\n{help}",
            args.join(" ")
        );
    }
}

#[test]
fn upload_help_rejects_a_literal_api_key_value() {
    let help = run_help(&["upload", "--help"]);
    assert!(
        help.contains("literal value is rejected"),
        "upload help must say a literal --api-key value is rejected:\n{help}"
    );
    assert!(
        help.contains("BALERX_API_KEY"),
        "upload help must name BALERX_API_KEY:\n{help}"
    );
    assert!(
        help.contains("stdin"),
        "upload help must mention stdin for --api-key -:\n{help}"
    );
    assert!(
        !help.contains("YOUR_INGEST_KEY"),
        "upload help must not show a copy-paste --api-key value"
    );
}
