//! Profile isolation for CLI tests that spawn `balerx`.
//!
//! `HOME` and `USERPROFILE` do not move the Windows Known Folder profile, and
//! `%APPDATA%` / `Program Files` still point at the developer machine when they
//! are left alone. A non-empty `BALERX_HOME`, `BALERX_APPDATA`, or
//! `BALERX_INSTALL_ROOT` is the directory scan uses instead. An empty value is
//! ignored. `PATH` is only the empty `bin` directory in the fixture, so a
//! `cursor` or `code` binary on the machine `PATH` is not visible.
//! `BALERX_DISABLE_PROCESS_DISCOVERY=1` skips the live process snapshot.
//! Guard and policy do not read that variable.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// Empty directory for a spawn that has no profile of its own.
///
/// Some integration-test crates compile this module and never call it.
#[allow(dead_code)]
pub fn fixture_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "balerx-hermetic-{label}-{}-{id}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("hermetic fixture");
    dir
}

pub fn isolate_agent_discovery(command: &mut Command, home: &Path) {
    let appdata = home.join("AppData").join("Roaming");
    let local_appdata = home.join("AppData").join("Local");
    let xdg_config = home.join(".config");
    let program_files = home.join("Program Files");
    let program_files_x86 = home.join("Program Files (x86)");
    let install_root = home.join("install-root");
    let program_data = home.join("ProgramData");
    let common_files = home.join("Common Files");
    let bin_dir = home.join("bin");
    for dir in [
        &appdata,
        &local_appdata,
        &xdg_config,
        &program_files,
        &program_files_x86,
        &install_root,
        &program_data,
        &common_files,
        &bin_dir,
    ] {
        fs::create_dir_all(dir).expect("hermetic discovery dir");
    }
    command
        .env("BALERX_HOME", home)
        .env("BALERX_APPDATA", &appdata)
        .env("BALERX_INSTALL_ROOT", &install_root)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", &appdata)
        .env("LOCALAPPDATA", &local_appdata)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("ProgramFiles", &program_files)
        .env("ProgramFiles(x86)", &program_files_x86)
        .env("ProgramW6432", &program_files)
        .env("ProgramData", &program_data)
        .env("CommonProgramFiles", &common_files)
        .env("CommonProgramFiles(x86)", &common_files)
        .env("PATH", &bin_dir)
        .env("BALERX_DISABLE_PROCESS_DISCOVERY", "1");
    #[cfg(windows)]
    set_windows_home_drive(command, home);
}

/// `HOMEDRIVE` and `HOMEPATH` are not discovery inputs. Tests still point them
/// at the fixture so a later reader of those variables stays inside it.
#[cfg(windows)]
fn set_windows_home_drive(command: &mut Command, home: &Path) {
    let text = home.to_string_lossy();
    let Some((drive, rest)) = text.split_once(':') else {
        return;
    };
    let drive = format!("{drive}:");
    let path = if rest.is_empty() {
        "\\".to_string()
    } else {
        rest.to_string()
    };
    command.env("HOMEDRIVE", drive).env("HOMEPATH", path);
}
