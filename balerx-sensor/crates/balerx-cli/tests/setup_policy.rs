mod common;

use balerx_core::policy::{Policy, PolicyAction, PolicyRule};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::time::Duration;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-setup-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(home: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(args)
        .env_remove("BALERX_POLICY")
        .current_dir(home)
        .output()
        .expect("run balerx")
}

fn policy_file(home: &Path) -> PathBuf {
    home.join(".balerx").join("policy.yaml")
}

#[test]
fn non_tty_setup_writes_balanced_without_prompting() {
    let home = temp_dir("tty");
    let output = run(&home, &["setup"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "setup hung or failed: {stderr}\n{stdout}"
    );
    assert!(stdout.contains("No terminal attached. Wrote the balanced policy."));
    let text = fs::read_to_string(policy_file(&home)).expect("policy");
    let policy = Policy::from_yaml_str(&text).expect("yaml");
    assert!(policy.global.fail_open);
    assert_eq!(policy.global.timeout_ms, 250);
    assert!(policy.rules.iter().all(|rule| rule.enabled));
    assert_eq!(rule(&policy, "deny_env_files").action, PolicyAction::Deny);
    assert_eq!(rule(&policy, "guard_rm_rf").action, PolicyAction::Ask);
    assert_eq!(
        rule(&policy, "guard_download_pipe").action,
        PolicyAction::Ask
    );
    assert_eq!(
        rule(&policy, "guard_package_install").action,
        PolicyAction::Ask
    );
    assert_eq!(rule(&policy, "guard_mcp_server").action, PolicyAction::Ask);
    assert!(text.contains("**/.aws/credentials"));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn presets_write_distinct_yaml_and_policy_init_matches_setup() {
    let home = temp_dir("presets");
    for (preset, secret_on, shell_action) in [
        ("minimal", true, "ask"),
        ("balanced", true, "ask"),
        ("strict", true, "deny"),
    ] {
        let output = run(&home, &["setup", "--preset", preset, "--replace"]);
        assert!(
            output.status.success(),
            "{preset}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = fs::read_to_string(policy_file(&home)).expect("policy");
        let policy = Policy::from_yaml_str(&text).expect("yaml");
        if preset == "strict" {
            assert!(!policy.global.fail_open);
            assert_eq!(policy.global.timeout_ms, 250);
        } else if preset == "balanced" {
            assert!(policy.global.fail_open);
            assert_eq!(policy.global.timeout_ms, 250);
        } else {
            assert!(policy.global.fail_open);
            assert_eq!(policy.global.timeout_ms, 50);
        }
        assert_eq!(rule(&policy, "deny_ssh_keys").enabled, secret_on);
        assert_eq!(
            rule(&policy, "guard_force_push").action,
            if shell_action == "ask" {
                PolicyAction::Ask
            } else {
                PolicyAction::Deny
            }
        );
        let shell_on = preset != "minimal";
        assert_eq!(rule(&policy, "guard_force_push").enabled, shell_on);
        assert_eq!(rule(&policy, "guard_mcp_server").enabled, shell_on);
    }
    fs::remove_file(policy_file(&home)).expect("remove");
    let output = run(&home, &["policy", "init", "--preset", "minimal"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = fs::read_to_string(policy_file(&home)).expect("policy");
    let policy = Policy::from_yaml_str(&text).expect("yaml");
    assert!(!rule(&policy, "guard_package_install").enabled);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn existing_policy_is_kept_until_replace_copies_a_backup() {
    let home = temp_dir("backup");
    fs::create_dir_all(home.join(".balerx")).expect("dir");
    let path = policy_file(&home);
    fs::write(&path, "version: \"1.0.0\"\nrules: []\n").expect("seed");
    let refused = run(&home, &["setup", "--yes"]);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("A policy already exists"));
    assert!(stderr.contains("--replace is required"));
    assert!(stderr.contains("--yes and --preset do not replace it"));
    let preset_refused = run(&home, &["setup", "--preset", "minimal"]);
    assert_eq!(preset_refused.status.code(), Some(1));
    let preset_err = String::from_utf8_lossy(&preset_refused.stderr);
    assert!(preset_err.contains("--replace is required"));
    assert_eq!(
        fs::read_to_string(&path).expect("unchanged"),
        "version: \"1.0.0\"\nrules: []\n"
    );
    assert!(!path.with_file_name("policy.yaml.bak").exists());

    let replaced = run(&home, &["setup", "--yes", "--replace"]);
    assert!(
        replaced.status.success(),
        "{}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    let stdout = String::from_utf8_lossy(&replaced.stdout);
    assert!(stdout.contains("policy.yaml.bak"));
    assert_eq!(
        fs::read_to_string(path.with_file_name("policy.yaml.bak")).expect("bak"),
        "version: \"1.0.0\"\nrules: []\n"
    );
    let again = run(&home, &["policy", "edit", "--preset", "strict"]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert!(path.with_file_name("policy.yaml.bak.1").is_file());
    let shown = run(&home, &["policy", "show"]);
    let show_out = String::from_utf8_lossy(&shown.stdout);
    assert!(shown.status.success(), "{show_out}");
    assert!(show_out.contains("[deny] on guard_rm_rf"));
    assert!(show_out.contains("deny_aws_credentials"));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn setup_does_not_install_hooks_and_scan_mentions_a_missing_policy() {
    let home = temp_dir("hint");
    let work = temp_dir("work");
    fs::create_dir_all(home.join(".claude")).expect("claude");
    fs::write(home.join(".claude/settings.json"), "{\"theme\":\"dark\"}\n").expect("settings");
    let mut setup_command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut setup_command, &home);
    let setup = setup_command
        .args(["setup", "--yes"])
        .env_remove("BALERX_POLICY")
        .current_dir(&work)
        .output()
        .expect("setup");
    let stdout = String::from_utf8_lossy(&setup.stdout);
    assert!(setup.status.success(), "{stdout}");
    assert!(stdout.contains("Run: balerx guard install claude-code"));
    assert!(!stdout.contains("api.github.com"));
    let settings = fs::read_to_string(home.join(".claude/settings.json")).expect("settings");
    assert_eq!(settings, "{\"theme\":\"dark\"}\n");

    fs::remove_file(policy_file(&home)).expect("remove policy");
    let mut scan_command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut scan_command, &home);
    let scan = scan_command
        .args(["scan", "--format", "text"])
        .env_remove("BALERX_POLICY")
        .current_dir(&work)
        .output()
        .expect("scan");
    let stderr = String::from_utf8_lossy(&scan.stderr);
    assert!(stderr.contains("No policy set yet. Run: balerx setup"));
    let mut quiet_command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut quiet_command, &home);
    let quiet = quiet_command
        .args(["scan", "--quiet"])
        .env_remove("BALERX_POLICY")
        .current_dir(&work)
        .output()
        .expect("quiet scan");
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains("No policy set yet"));

    let mut install_command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut install_command, &home);
    let install = install_command
        .args(["guard", "install", "cursor"])
        .env_remove("BALERX_POLICY")
        .current_dir(&work)
        .output()
        .expect("install");
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let install_out = String::from_utf8_lossy(&install.stdout);
    let install_err = String::from_utf8_lossy(&install.stderr);
    assert!(
        install_out.contains("No policy set yet. Run: balerx setup"),
        "setup hint should print first on stdout:\n{install_out}\n{install_err}"
    );
    assert!(
        !install_err.contains("No policy set yet"),
        "setup hint should not look like an install error:\n{install_err}"
    );
    let _ = fs::remove_dir_all(home);
    let _ = fs::remove_dir_all(work);
}

fn rule<'a>(policy: &'a Policy, id: &str) -> &'a PolicyRule {
    policy
        .rules
        .iter()
        .find(|rule| rule.id == id)
        .unwrap_or_else(|| panic!("missing {id}"))
}

#[cfg(unix)]
const PTY_DRIVER: &str = r#"
import errno, os, pty, select, sys, time

cmd = sys.argv[1:-1]
keys = bytes.fromhex(sys.argv[-1])
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
start = time.time()
buf = bytearray()
while time.time() - start < 5:
    ready, _, _ = select.select([fd], [], [], 0.05)
    if fd in ready:
        try:
            chunk = os.read(fd, 8192)
        except OSError as err:
            if err.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
    if time.time() - start > 0.15:
        try:
            os.write(fd, keys)
        except OSError:
            pass
else:
    os.kill(pid, 9)
    sys.stderr.write("timeout waiting for balerx to exit\n")
    sys.exit(124)
_wpid, status = os.waitpid(pid, 0)
sys.stdout.buffer.write(bytes(buf))
sys.exit(os.waitstatus_to_exitcode(status))
"#;

#[cfg(unix)]
fn python3() -> Option<&'static str> {
    ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
}

#[cfg(unix)]
fn run_pty(home: &Path, args: &[&str], keys_hex: &str) -> std::process::Output {
    let python = python3().expect("python3 for pty tests");
    let mut command = Command::new(python);
    common::isolate_agent_discovery(&mut command, home);
    command
        .args(["-c", PTY_DRIVER, env!("CARGO_BIN_EXE_balerx")])
        .args(args)
        .arg(keys_hex)
        .env_remove("BALERX_POLICY")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(home)
        .output()
        .expect("python pty driver")
}

#[cfg(unix)]
#[test]
fn setup_ctrl_d_exits_without_hanging() {
    let home = temp_dir("eof-setup");
    let started = std::time::Instant::now();
    let output = run_pty(&home, &["setup"], "04");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "setup hung on Ctrl-D: {:?}",
        started.elapsed()
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(
        output.status.code(),
        Some(124),
        "pty timeout:\n{stderr}\n{stdout}"
    );
    assert!(
        output.status.success(),
        "setup Ctrl-D should exit 0: {stderr}\n{stdout}"
    );
    assert!(
        stdout.contains("Setup cancelled. No policy was written."),
        "missing setup cancel text:\n{stdout}\n{stderr}"
    );
    assert!(
        !policy_file(&home).is_file(),
        "setup wrote a policy after Ctrl-D"
    );
    let _ = fs::remove_dir_all(home);
}

#[cfg(unix)]
#[test]
fn policy_edit_ctrl_d_uses_edit_cancel_text() {
    let home = temp_dir("eof-edit");
    fs::create_dir_all(home.join(".balerx")).expect("dir");
    let path = policy_file(&home);
    let original = "version: \"1.0.0\"\nrules: []\n";
    fs::write(&path, original).expect("seed");
    let started = std::time::Instant::now();
    let output = run_pty(&home, &["policy", "edit"], "04");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "policy edit hung on Ctrl-D: {:?}",
        started.elapsed()
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(
        output.status.code(),
        Some(124),
        "pty timeout:\n{stderr}\n{stdout}"
    );
    assert!(
        output.status.success(),
        "policy edit Ctrl-D should exit 0: {stderr}\n{stdout}"
    );
    assert!(
        stdout.contains("Policy edit cancelled. The existing file was not changed."),
        "missing policy edit cancel text:\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("--yes") && !stderr.contains("--yes") && !stderr.contains("--replace"),
        "policy edit cancel used the setup replace message:\n{stdout}\n{stderr}"
    );
    assert_eq!(fs::read_to_string(&path).expect("unchanged"), original);
    let _ = fs::remove_dir_all(home);
}
