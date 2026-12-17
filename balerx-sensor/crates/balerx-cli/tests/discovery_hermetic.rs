mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-hermetic-scan-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

struct Decoy {
    home: PathBuf,
    blank: PathBuf,
    appdata: PathBuf,
    local_appdata: PathBuf,
    xdg: PathBuf,
    install: PathBuf,
    program_data: PathBuf,
    path_dir: PathBuf,
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, body).expect("write");
}

fn plant_decoy() -> Decoy {
    let root = temp_dir("decoy");
    let decoy = Decoy {
        home: root.join("home"),
        blank: root.join("blank"),
        appdata: root.join("appdata"),
        local_appdata: root.join("local"),
        xdg: root.join("xdg"),
        install: root.join("install"),
        program_data: root.join("programdata"),
        path_dir: root.join("path"),
    };
    write_file(
        &decoy.home.join(".cursor/mcp.json"),
        "{\"mcpServers\":{}}\n",
    );
    write_file(&decoy.home.join(".claude.json"), "{\"mcpServers\":{}}\n");
    write_file(
        &decoy.home.join(".continue/config.json"),
        "{\"mcpServers\":{}}\n",
    );
    write_file(
        &decoy.home.join(".config/goose/config.yaml"),
        "model: fixture\n",
    );
    write_file(
        &decoy.home.join(".config/Claude/claude_desktop_config.json"),
        "{\"mcpServers\":{}}\n",
    );
    write_file(
        &decoy
            .home
            .join("Library/Application Support/Claude/claude_desktop_config.json"),
        "{\"mcpServers\":{}}\n",
    );
    write_file(
        &decoy
            .home
            .join(".vscode/extensions/rooveterinaryinc.roo-cline-1/mcp_settings.json"),
        "{\"mcpServers\":{}}\n",
    );
    write_file(
        &decoy.appdata.join("Claude/claude_desktop_config.json"),
        "{\"mcpServers\":{}}\n",
    );
    write_file(&decoy.appdata.join("Zed/settings.json"), "{}\n");
    write_file(
        &decoy.appdata.join(
            "Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        ),
        "{\"mcpServers\":{}}\n",
    );
    write_file(
        &decoy.appdata.join("Code/User/mcp.json"),
        "{\"servers\":{}}\n",
    );
    write_file(&decoy.install.join("Cursor/Cursor.exe"), "");
    fs::create_dir_all(decoy.install.join("Cursor.app")).expect("app bundle");
    write_file(&decoy.local_appdata.join("Programs/cursor/Cursor.exe"), "");
    write_file(&decoy.program_data.join("Cursor/Cursor.exe"), "");
    fs::create_dir_all(&decoy.blank).expect("blank home");
    fs::create_dir_all(&decoy.path_dir).expect("path dir");
    for name in [
        "cursor",
        "code",
        "claude",
        "cursor.exe",
        "code.exe",
        "claude.exe",
    ] {
        let path = decoy.path_dir.join(name);
        fs::write(&path, "#!/bin/sh\nexit 0\n").expect("path binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&path).expect("meta").permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).expect("chmod");
        }
    }
    decoy
}

fn point_legacy_at_decoy(command: &mut Command, decoy: &Decoy) {
    command
        .env("HOME", &decoy.home)
        .env("USERPROFILE", &decoy.home)
        .env("APPDATA", &decoy.appdata)
        .env("LOCALAPPDATA", &decoy.local_appdata)
        .env("XDG_CONFIG_HOME", &decoy.xdg)
        .env("ProgramFiles", &decoy.install)
        .env("ProgramFiles(x86)", &decoy.install)
        .env("ProgramW6432", &decoy.install)
        .env("ProgramData", &decoy.program_data)
        .env("CommonProgramFiles", &decoy.install)
        .env("CommonProgramFiles(x86)", &decoy.install)
        .env("PATH", &decoy.path_dir);
    #[cfg(windows)]
    point_windows_home_drive(command, &decoy.home);
}

#[cfg(windows)]
fn point_windows_home_drive(command: &mut Command, home: &Path) {
    let text = home.to_string_lossy();
    let Some((drive, rest)) = text.split_once(':') else {
        return;
    };
    command
        .env("HOMEDRIVE", format!("{drive}:"))
        .env("HOMEPATH", if rest.is_empty() { "\\" } else { rest });
}

fn scan_json(
    home: &Path,
    work: &Path,
    fail_on_info: bool,
    edit: impl FnOnce(&mut Command),
) -> serde_json::Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, home);
    edit(&mut command);
    command
        .current_dir(work)
        .arg("scan")
        .args(["--quiet", "--format", "json"]);
    if fail_on_info {
        command.args(["--fail-on", "info"]);
    }
    let output = command.output().expect("scan");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "scan failed:\n{stdout}\n{stderr}");
    serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("json {err}:\n{stdout}\n{stderr}"))
}

fn definition_ids(report: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> = report["agents"]
        .as_array()
        .expect("agents")
        .iter()
        .map(|agent| {
            agent["definition_id"]
                .as_str()
                .expect("definition_id")
                .to_string()
        })
        .collect();
    ids.sort();
    ids
}

#[test]
fn override_home_discovers_the_decoy_profile() {
    let home = temp_dir("control-home");
    let work = temp_dir("control-work");
    let decoy = plant_decoy();
    let report = scan_json(&home, &work, false, |command| {
        command
            .env("BALERX_HOME", &decoy.home)
            .env("BALERX_APPDATA", &decoy.appdata)
            .env("HOME", &decoy.blank)
            .env("USERPROFILE", &decoy.blank);
    });
    let ids = definition_ids(&report);
    for id in [
        "claude-code",
        "claude-desktop",
        "continue",
        "cursor",
        "goose",
    ] {
        assert!(
            ids.iter().any(|found| found == id),
            "missing {id} in {ids:?}"
        );
    }
}

/// Linux agent definitions have no install-location pattern. The directory
/// walk itself is covered on every OS by `installed_binary_search_stays_inside_one_root`.
#[test]
#[cfg(any(windows, target_os = "macos"))]
fn override_install_root_discovers_the_decoy_binary() {
    let home = temp_dir("install-home");
    let work = temp_dir("install-work");
    let decoy = plant_decoy();
    let report = scan_json(&home, &work, false, |command| {
        command
            .env("BALERX_INSTALL_ROOT", &decoy.install)
            .env("BALERX_HOME", &home)
            .env("HOME", &decoy.blank)
            .env("USERPROFILE", &decoy.blank);
    });
    let ids = definition_ids(&report);
    assert!(ids.iter().any(|id| id == "cursor"), "{ids:?}");
    assert!(!ids.iter().any(|id| id == "claude-code"), "{ids:?}");
}

#[test]
fn polluted_machine_paths_do_not_add_agents() {
    let home = temp_dir("fixture-home");
    let work = temp_dir("fixture-work");
    let vscode = work.join(".vscode/mcp.json");
    write_file(&vscode, "{\"servers\": {}}\n");
    write_file(&home.join(".codex/config.toml"), "model = \"gpt-5\"\n");
    let decoy = plant_decoy();
    let report = scan_json(&home, &work, true, |command| {
        point_legacy_at_decoy(command, &decoy);
    });
    assert_eq!(report["summary"]["findings_count"], 0);
    assert_eq!(report["summary"]["info_count"], 0);
    assert_eq!(report["summary"]["risk_score"], 0);
    assert_eq!(report["findings"].as_array().expect("findings").len(), 0);
    assert_eq!(
        definition_ids(&report),
        vec!["codex-cli".to_string(), "vscode-copilot".to_string()]
    );
}
