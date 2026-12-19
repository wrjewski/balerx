mod common;

use std::process::Command;

fn completions(shell: &str) -> String {
    let home = common::fixture_dir("completions");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command
        .args(["completions", shell])
        .output()
        .expect("run balerx completions");
    assert!(
        output.status.success(),
        "balerx completions {shell} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "balerx completions {shell} wrote stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n")
}

fn mentions_long_flag(script: &str, flag: &str) -> bool {
    script.contains(&format!("--{flag}")) || script.contains(&format!("-l {flag}"))
}

fn assert_full_cli_coverage(shell: &str, script: &str) {
    assert!(!script.is_empty(), "{shell} completions must not be empty");
    for name in [
        "scan",
        "guard",
        "install",
        "policy",
        "pull",
        "setup",
        "doctor",
        "uninstall",
        "version",
        "self-update",
    ] {
        assert!(
            script.contains(name),
            "{shell} completions are missing subcommand {name}:\n{script}"
        );
    }
    for flag in ["sarif", "json", "exclude", "fail-on"] {
        assert!(
            mentions_long_flag(script, flag),
            "{shell} completions are missing flag --{flag}:\n{script}"
        );
    }
}

#[test]
fn bash_completions_include_nested_commands_and_scan_flags() {
    let script = completions("bash");
    assert!(
        !script.contains("complete -W "),
        "bash completions must not be a top-level word list:\n{script}"
    );
    assert!(
        script.contains("_balerx") && script.contains("complete -F"),
        "bash completions must be a clap function completer:\n{script}"
    );
    assert!(
        script.contains("balerx,scan") || script.contains("balerx__subcmd__scan"),
        "bash completions must name the scan subcommand context:\n{script}"
    );
    assert!(
        script.contains("balerx__subcmd__guard,install")
            || script.contains("balerx__subcmd__guard__subcmd__install"),
        "bash completions must name nested guard install:\n{script}"
    );
    assert_full_cli_coverage("bash", &script);
}

#[test]
fn zsh_completions_include_nested_commands_and_scan_flags() {
    let script = completions("zsh");
    assert!(
        script.contains("#compdef balerx"),
        "zsh completions must start with #compdef:\n{script}"
    );
    assert!(
        !script.trim_start().starts_with("#compdef balerx\ncompadd "),
        "zsh completions must not be a top-level compadd word list:\n{script}"
    );
    assert_full_cli_coverage("zsh", &script);
}

#[test]
fn fish_completions_include_nested_commands_and_scan_flags() {
    let script = completions("fish");
    assert!(
        script.contains("complete -c balerx"),
        "fish completions must use complete -c balerx:\n{script}"
    );
    assert!(
        script.contains("__fish_seen_subcommand_from scan")
            || script.contains("__fish_seen_subcommand_from 'scan'"),
        "fish completions must gate scan flags on the scan subcommand:\n{script}"
    );
    assert!(
        script.contains("__fish_seen_subcommand_from guard")
            || script.contains("__fish_seen_subcommand_from 'guard'"),
        "fish completions must gate nested commands on guard:\n{script}"
    );
    assert_full_cli_coverage("fish", &script);
}

#[test]
fn powershell_completions_include_nested_commands_and_scan_flags() {
    let script = completions("powershell");
    assert!(
        script.contains("Register-ArgumentCompleter"),
        "powershell completions must register an argument completer:\n{script}"
    );
    assert!(
        !script.contains(".Split(' ')"),
        "powershell completions must not be a top-level word split:\n{script}"
    );
    assert_full_cli_coverage("powershell", &script);
}

#[test]
fn completions_reject_an_unsupported_shell() {
    let home = common::fixture_dir("completions-unknown");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    let output = command
        .args(["completions", "elvish"])
        .output()
        .expect("run balerx completions elvish");
    assert!(
        !output.status.success(),
        "elvish is not a documented shell and must be rejected"
    );
}
