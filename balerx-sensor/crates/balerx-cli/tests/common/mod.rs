//! Profile isolation for CLI tests that spawn `balerx scan`.
//!
//! `HOME` and `USERPROFILE` alone still leave Windows `%APPDATA%` and
//! `%LOCALAPPDATA%` on the developer profile. An empty `mcp.json` there is an
//! info finding. After those variables point at an empty directory, Windows
//! install detection still walks `Program Files` for `Cursor.exe`. Tests point
//! that tree at an empty directory too. `BALERX_DISABLE_PROCESS_DISCOVERY=1`
//! skips the live process snapshot so an editor that is open is not part of
//! discovery. Guard and policy do not read it.

use std::fs;
use std::path::Path;
use std::process::Command;

pub fn isolate_agent_discovery(command: &mut Command, home: &Path) {
    let appdata = home.join("AppData").join("Roaming");
    let local_appdata = home.join("AppData").join("Local");
    let xdg_config = home.join(".config");
    let program_files = home.join("Program Files");
    let program_files_x86 = home.join("Program Files (x86)");
    for dir in [
        &appdata,
        &local_appdata,
        &xdg_config,
        &program_files,
        &program_files_x86,
    ] {
        fs::create_dir_all(dir).expect("hermetic discovery dir");
    }
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", &appdata)
        .env("LOCALAPPDATA", &local_appdata)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("ProgramFiles", &program_files)
        .env("ProgramFiles(x86)", &program_files_x86)
        .env("BALERX_DISABLE_PROCESS_DISCOVERY", "1");
}
