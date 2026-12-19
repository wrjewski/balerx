use anyhow::{Context, Result};
use balerx_core::{
    canary::{CanaryManager, CanaryType},
    config::ConfigIssue,
    config::IssueType,
    discovery::{config_file_key, AgentDiscovery, ConfigScanner},
    finding::{Confidence, Finding, FindingSeverity, ScanResult},
    guard::{AgentType, HookInstaller},
    hook_input::{
        decide_invalid_policy, decide_oversized, decide_payload, decide_timeout, decide_unreadable,
        is_fail_open_allow, MAX_HOOK_INPUT_BYTES,
    },
    lockfile::{DriftType, Lockfile},
    log::{events_to_jsonl, format_activity_timestamp, ActivityEvent, ActivityLog},
    output::{terminal, write_html, write_json, write_sarif},
    poison::PoisonDetector,
    policy::{Policy, PolicyFile},
    process::ProcessCollector,
    rules::RuleId,
};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::aot::{generate, Bash, Fish, PowerShell, Zsh};
use std::collections::HashSet;
use std::io::{self, BufRead, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tracing::info;

mod banner;
mod pager;
mod progress;
mod setup;
mod uninstall;
mod update_check;

#[derive(Parser)]
#[command(name = "balerx")]
#[command(about = "Balerx Gate - Security scanner for AI coding agents", long_about = None)]
#[command(version)]
#[command(after_help = "Common commands:
  balerx scan
  balerx setup
  balerx guard install claude-code
  balerx guard install cursor
  balerx guard status
  balerx uninstall
  balerx doctor
  balerx self-update --check

Docs: https://balerxgate.com/docs/cli
Guard is a guardrail, not a sandbox.")]
struct Cli {
    /// Disable color. Same as setting `NO_COLOR`.
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan the system for AI agents and security issues
    Scan {
        /// Project directory or a single config file to scan
        path: Option<PathBuf>,

        /// Write the report to stdout as json, sarif, or text
        #[arg(long, value_enum)]
        format: Option<OutputFormat>,

        /// Exit 1 when a finding is at or above this severity
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<FailOn>,

        /// Exit 1 when a config file could not be read
        #[arg(long)]
        fail_on_unreadable: bool,

        /// Output JSON to file
        #[arg(long, value_name = "FILE")]
        json: Option<PathBuf>,

        /// Output SARIF to file
        #[arg(long, value_name = "FILE")]
        sarif: Option<PathBuf>,

        /// Output HTML report to file
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,

        /// Quiet mode - only output files, no terminal
        #[arg(short, long)]
        quiet: bool,

        /// Print the full text report and skip live progress
        #[arg(long)]
        plain: bool,

        /// Show every finding. On a terminal, a long report opens a pager
        #[arg(long)]
        details: bool,

        /// Print findings instead of opening a pager
        #[arg(long)]
        no_pager: bool,

        /// Skip findings under this path or glob (`**/.cursor/**`). Repeat the flag to skip more than one.
        #[arg(long, value_name = "PATH")]
        exclude: Vec<PathBuf>,

        /// JSON file of findings to hide. `rule_id` is the SARIF code (`MCP-REMOTE-001`); the old Rust name still matches. Shape: `{"ignore":[{"rule_id":"...","resource":"..."}]}`
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,

        /// Write current findings as a baseline JSON file. `rule_id` is the SARIF code
        #[arg(long, value_name = "FILE")]
        write_baseline: Option<PathBuf>,

        /// Replace hostname and OS version with [REDACTED] and clear device id to null. Platform and the scanner version stay
        #[arg(long, visible_alias = "no-device")]
        redact_device: bool,

        /// Raise HOOK-GAP-001 on a project or file scan. Default and home-directory scans already raise it
        #[arg(long)]
        include_hook_gap: bool,
    },

    /// Generate or update agent lockfile
    Lock {
        /// Output lockfile path
        #[arg(short, long, default_value = "balerx.lock")]
        output: PathBuf,
    },

    /// Show diff between current state and lockfile
    Diff {
        /// Lockfile to compare against
        #[arg(short, long, default_value = "balerx.lock")]
        lockfile: PathBuf,

        /// Exit 1 when a drift is at or above this severity
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<FailOn>,
    },

    /// Guard hooks management
    Guard {
        #[command(subcommand)]
        command: GuardCommands,
    },

    /// Remove Guard hooks for Claude Code and Cursor. Offline.
    ///
    /// Deletes only Balerx hook commands from Claude Code and Cursor. A command matches when it contains `balerx` and `hook` and a token names `balerx` or `balerx.exe` with a separate `hook` argument. Other hooks stay. Empty hook lists left by those commands are removed.
    /// Without `--purge`, policy files and the activity log stay, and the command says so.
    /// `--purge` deletes known files only: `policy.yaml`, `policy.yaml.bak` copies, planted canary files in `~/.balerx/canaries`, `canaries.json`, and `logs/activity.jsonl`. Unknown files stay. A directory is removed only when it is empty afterward and its name is `.balerx` or `balerx`. A custom data directory is never removed wholesale.
    /// The command prints every path and asks before it changes anything.
    /// `--yes` skips the question. When stdin is not a terminal and `--yes` is absent, nothing is removed.
    /// Purge stops without deleting anything when the home directory or the data directory is not an absolute path.
    /// On macOS and Linux, `$HOME/.local/bin/balerx` is removed only when that file is the running binary.
    /// On Windows, purge deletes known data files and does not delete `balerx.exe`. The command prints the PowerShell that deletes `%LOCALAPPDATA%\balerx` and that folder's user Path entry.
    Uninstall(uninstall::UninstallArgs),

    /// Hook handler (called by agent hooks)
    ///
    /// Reads at most 1 MB of stdin. A larger body returns ask.
    /// A missing policy file uses the built-in default. An empty or unreadable
    /// policy file fails closed with ask. The `timeout_ms` wait starts when the
    /// evaluation thread is spawned after stdin is read, not at process start.
    /// A timeout asks. A stdin that never closes can still hang. A completed
    /// deny or ask is kept even after that budget. An evaluation that does not
    /// finish asks, regardless of `fail_open`.
    /// `fail_open` chooses allow or deny only after invalid JSON or an internal
    /// error, and that allow is written to the activity log and stderr.
    Hook {
        /// Event type
        #[arg(long)]
        event_type: String,
    },

    /// Activity log management
    Log {
        #[command(subcommand)]
        command: LogCommands,
    },

    /// Canary credential management
    Canary {
        #[command(subcommand)]
        command: CanaryCommands,
    },

    /// Upload scan results or Guard activity-log metadata to a Monitor project
    ///
    /// `--scan` needs the `scan:upload` scope. `--activity-log` needs `activity:write`.
    Upload {
        /// API base URL from your Balerx Gate dashboard onboarding.
        /// No host is compiled in. Overrides `BALERX_API_URL` when set.
        #[arg(long)]
        api_url: Option<String>,

        /// Project ingest API key (hashed at rest on the server).
        /// Pass "-" to read from stdin, or set `BALERX_API_KEY`.
        /// A literal value is rejected for security.
        #[arg(long)]
        api_key: Option<String>,

        /// Findings v1 JSON produced by `balerx scan --json`
        #[arg(long)]
        scan: Option<PathBuf>,

        /// Guard activity log (JSONL). Tool arguments are dropped before upload.
        #[arg(long)]
        activity_log: Option<PathBuf>,

        /// Lockfile to diff. Drift is attached to the scan upload.
        #[arg(long)]
        lockfile: Option<PathBuf>,

        /// Allow plain `http://` to a non-loopback host. Sends the ingest key in the clear.
        /// Loopback HTTP (`localhost`, `127.0.0.0/8`, `::1`) is already allowed.
        #[arg(long)]
        allow_insecure: bool,
    },

    /// Choose a local Guard policy and write ~/.balerx/policy.yaml. Offline.
    ///
    /// A terminal shows a checklist. The first row is a preset (`strict`, `balanced`, or `minimal`).
    /// Arrow keys move, left/right on the preset row applies it, space toggles a rule, and enter confirms.
    /// Esc, Ctrl-C, or Ctrl-D cancels and restores the cursor. All rules off prints a warning.
    /// `--yes` writes the balanced preset. `--preset strict|balanced|minimal` writes that preset.
    /// A new strict or balanced file sets `timeout_ms` to 250. Strict also sets `fail_open: false`. Existing files keep their values; a kept timeout below 250 prints a warning.
    /// When stdin is not a terminal, the balanced preset is written and this command does not prompt.
    /// `--yes` and `--preset` leave an existing file in place. Pass `--replace` to copy it to `policy.yaml.bak` and write a new file.
    /// A checklist confirms before it replaces an existing file. The previous file is copied to `policy.yaml.bak`.
    Setup(setup::SetupArgs),

    /// Manage the local Guard policy. Offline unless you explicitly pull.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },

    /// Show version, data directory, Guard hooks, and policy. Parses the policy file. Empty or invalid YAML exits 1. Does not use the network.
    Doctor,

    /// Print a shell completion script
    ///
    /// Writes a clap-generated script for bash, zsh, fish, or powershell.
    /// The script completes nested subcommands and flags, including
    /// `scan --sarif` and `guard install`. Save it to your shell's completion
    /// directory, or source it in the current session. Offline.
    Completions {
        /// bash, zsh, fish, or powershell
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Print this version.
    ///
    /// `--check` makes a single request to the public GitHub releases API.
    /// Every other command stays offline except `upload` and `policy pull`.
    /// `balerx --version` and `-V` stay offline and do not accept `--check`.
    Version {
        /// Check GitHub for a newer release. Opt-in: nothing is checked unless you ask.
        ///
        /// Makes a single request to the public GitHub releases API.
        /// Every other command stays offline except `upload` and `policy pull`.
        /// A timeout, rate limit, or missing network prints a message and exits 0.
        #[arg(long)]
        check: bool,

        /// Print JSON. With `--check`, include the release comparison. Without it, print this version only.
        #[arg(long)]
        json: bool,
    },

    /// Print the install command for this OS.
    ///
    /// Without `--check`, this prints the install command and does not download or replace the binary.
    /// Windows prints the PowerShell installer saved under `$env:TEMP`, with `-ExecutionPolicy Bypass` for that one process.
    /// A new file name is used each run, and the installer runs only after the download succeeds.
    /// macOS and Linux print curl and sh. The script is saved with `mktemp`, not in the current directory.
    /// `--check` makes a single request to the public GitHub releases API.
    /// Every other command stays offline except `upload` and `policy pull`.
    SelfUpdate {
        /// Check GitHub for a newer release. Opt-in: nothing is checked unless you ask.
        ///
        /// Makes a single request to the public GitHub releases API.
        /// Every other command stays offline except `upload` and `policy pull`.
        /// A timeout, rate limit, or missing network prints a message and exits 0.
        #[arg(long)]
        check: bool,

        /// Print the check result as JSON. Requires `--check`.
        #[arg(long, requires = "check")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Same as `balerx setup`.
    Init(setup::SetupArgs),

    /// Print the active policy. The built-in policy is shown when no file exists.
    Show,

    /// Open the checklist again, pre-filled from the current policy file.
    ///
    /// The checklist includes the same preset row as setup. Cancel prints
    /// `Policy edit cancelled. The existing file was not changed.` rather than the setup `--yes` / `--replace` message.
    /// `--preset` or `--yes` rewrites the file without a terminal. The previous file is copied to `policy.yaml.bak`.
    /// `global.fail_open` and `global.timeout_ms` are kept from the current file. A kept timeout below 250 prints a warning.
    Edit(setup::SetupArgs),

    /// Fetch the organization policy with an ingest key and write it locally.
    ///
    /// Needs the `policy:read` scope. Does not contact the network unless `--api-url`
    /// and `BALERX_API_KEY` are set, or `--api-key -` is passed to read from stdin.
    Pull {
        /// API base URL from your Balerx Gate dashboard onboarding.
        /// No host is compiled in. Overrides `BALERX_API_URL` when set.
        #[arg(long)]
        api_url: Option<String>,

        /// Project ingest or enrollment API key.
        /// Pass "-" to read from stdin, or set `BALERX_API_KEY`.
        /// A literal value is rejected for security.
        #[arg(long)]
        api_key: Option<String>,

        /// Destination. Defaults to `~/.balerx/policy.yaml`.
        #[arg(long)]
        output: Option<PathBuf>,

        /// Write the server YAML bytes without re-serializing.
        /// Invalid YAML is still rejected. Default pull parses and rewrites the document.
        #[arg(long)]
        raw: bool,

        /// Allow plain `http://` to a non-loopback host. Sends the ingest key in the clear.
        /// Loopback HTTP (`localhost`, `127.0.0.0/8`, `::1`) is already allowed.
        #[arg(long)]
        allow_insecure: bool,
    },
}

#[derive(Subcommand)]
enum GuardCommands {
    /// Install guard hooks for an agent
    Install {
        /// Agent type to install hooks for
        #[arg(value_enum, ignore_case = true)]
        agent: CliAgentType,
    },

    /// Uninstall guard hooks for an agent
    Uninstall {
        /// Agent type to uninstall hooks for
        #[arg(value_enum, ignore_case = true)]
        agent: CliAgentType,
    },

    /// Show whether Guard hooks are installed
    Status {
        /// Exit 1 when no hook is installed
        #[arg(long, visible_alias = "check")]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum LogCommands {
    /// View recent activity. The newest entries are last.
    View {
        /// Number of entries to show. The newest entries are last.
        #[arg(short = 'n', long, visible_short_alias = 'l', default_value = "50")]
        limit: usize,

        /// Filter by agent name
        #[arg(short, long)]
        agent: Option<String>,

        /// Filter by event type
        #[arg(short = 't', long)]
        event_type: Option<String>,

        /// Print the selected entries as JSON. Timestamps stay RFC3339.
        #[arg(long)]
        json: bool,

        /// Write the selected entries as JSON lines. The log file on disk stays
        #[arg(long, value_name = "FILE")]
        json_out: Option<PathBuf>,

        /// Replace hostname, OS user, and working directory with [REDACTED] in --json and --json-out. The text view does not print those fields. The log file on disk stays. OS family stays
        #[arg(long, visible_alias = "no-device")]
        redact_device: bool,
    },
}

#[derive(Subcommand)]
enum CanaryCommands {
    /// Plant a canary credential. Refuses to overwrite an existing file unless --force is passed. Symbolic links and symlinked parent directories are always refused, even with --force
    Plant {
        /// Type of canary to plant
        #[arg(value_enum)]
        canary_type: CliCanaryType,

        /// Location to plant the canary
        #[arg(short, long)]
        location: Option<PathBuf>,

        /// Overwrite existing file if it exists. Symbolic links and symlinked parent directories are always refused, even with --force
        #[arg(short, long)]
        force: bool,
    },

    /// Remove a canary credential
    Remove {
        /// Canary ID to remove
        canary_id: String,
    },

    /// List all planted canaries
    List,

    /// Check if a path is a canary
    Check {
        /// Path to check
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAgentType {
    #[value(alias = "claude_code")]
    ClaudeCode,
    Cursor,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Json,
    Sarif,
    Text,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCanaryType {
    Aws,
    Env,
    Ssh,
    Generic,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

fn lists_agent_values_on_extra_word(error: &clap::Error) -> bool {
    if error.kind() != clap::error::ErrorKind::UnknownArgument {
        return false;
    }
    let mut saw_guard = false;
    let mut saw_action = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "guard" => saw_guard = true,
            "install" | "uninstall" => saw_action = true,
            _ => {}
        }
    }
    saw_guard && saw_action
}

#[allow(clippy::struct_excessive_bools)]
struct ScanOptions {
    path: Option<PathBuf>,
    format: Option<OutputFormat>,
    fail_on: Option<FailOn>,
    fail_on_unreadable: bool,
    json: Option<PathBuf>,
    sarif: Option<PathBuf>,
    html: Option<PathBuf>,
    quiet: bool,
    plain: bool,
    details: bool,
    no_pager: bool,
    exclude: Vec<PathBuf>,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    redact_device: bool,
    include_hook_gap: bool,
}

/// Operator/usage errors. Distinct from finding severities (0/1/2).
const USAGE_EXIT: i32 = 64;

fn parse_cli() -> Cli {
    match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if lists_agent_values_on_extra_word(&error) {
                let rendered = error.to_string();
                eprint!("{rendered}");
                if !rendered.to_ascii_lowercase().contains("possible values") {
                    eprintln!("  [possible values: claude-code, cursor]");
                }
                std::process::exit(USAGE_EXIT);
            }
            let code = error.exit_code();
            let _ = error.print();
            std::process::exit(if code == 2 { USAGE_EXIT } else { code });
        }
    }
}

fn exit_usage(error: impl std::fmt::Display) -> ! {
    eprintln!("{error}");
    std::process::exit(USAGE_EXIT);
}

fn main() -> Result<()> {
    let cli = parse_cli();
    let quiet = std::env::args().any(|arg| arg == "-q" || arg == "--quiet");
    let no_color = cli.no_color || terminal::no_color();
    let interactive = command_is_interactive(&cli, no_color);
    let filter = tracing_filter(quiet, interactive);
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_level(true)
        .with_writer(std::io::stderr)
        .with_ansi(!no_color && std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    dispatch_command(cli.command, no_color)
}

fn dispatch_command(command: Commands, no_color: bool) -> Result<()> {
    match command {
        Commands::Scan {
            path,
            format,
            fail_on,
            fail_on_unreadable,
            json,
            sarif,
            html,
            quiet,
            plain,
            details,
            no_pager,
            exclude,
            baseline,
            write_baseline,
            redact_device,
            include_hook_gap,
        } => {
            run_scan(ScanOptions {
                path,
                format,
                fail_on,
                fail_on_unreadable,
                json,
                sarif,
                html,
                quiet,
                plain,
                details,
                no_pager,
                exclude,
                baseline,
                write_baseline,
                redact_device,
                include_hook_gap,
            })?;
        }
        Commands::Lock { output } => {
            run_lock(&output)?;
        }
        Commands::Diff { lockfile, fail_on } => {
            run_diff(&lockfile, fail_on)?;
        }
        Commands::Guard { command } => {
            run_guard(&command)?;
        }
        Commands::Uninstall(args) => {
            uninstall::run(&args, no_color)?;
        }
        Commands::Hook { event_type } => {
            run_hook(&event_type)?;
        }
        Commands::Log { command } => {
            run_log(command)?;
        }
        Commands::Canary { command } => {
            run_canary(command)?;
        }
        Commands::Upload {
            api_url,
            api_key,
            scan,
            activity_log,
            lockfile,
            allow_insecure,
        } => {
            run_upload(
                api_url,
                api_key,
                scan.as_ref(),
                activity_log,
                lockfile.as_ref(),
                allow_insecure,
            )?;
        }
        Commands::Setup(args) => {
            setup::run(&args, no_color, setup::Mode::Create)?;
        }
        Commands::Policy { command } => {
            dispatch_policy(command, no_color)?;
        }
        Commands::Doctor => {
            run_doctor()?;
        }
        Commands::Completions { shell } => {
            print_completions(shell);
        }
        Commands::Version { check, json } => update_check::run_version(check, json),
        Commands::SelfUpdate { check, json } => update_check::run_self_update(check, json),
    }

    Ok(())
}

fn dispatch_policy(command: PolicyCommands, no_color: bool) -> Result<()> {
    match command {
        PolicyCommands::Init(args) => setup::run(&args, no_color, setup::Mode::Create),
        PolicyCommands::Show => setup::show(),
        PolicyCommands::Edit(args) => setup::run(&args, no_color, setup::Mode::Edit),
        PolicyCommands::Pull {
            api_url,
            api_key,
            output,
            allow_insecure,
            raw,
        } => run_policy_pull(api_url, api_key, output, allow_insecure, raw),
    }
}

// Main scan orchestration: length is acceptable for sequential workflow
#[allow(clippy::too_many_lines)]
fn run_scan(options: ScanOptions) -> Result<()> {
    let ScanOptions {
        path: scan_path,
        format,
        fail_on,
        fail_on_unreadable,
        json: json_path,
        sarif: sarif_path,
        html: html_path,
        quiet,
        plain,
        details,
        no_pager,
        exclude,
        baseline,
        write_baseline,
        redact_device,
        include_hook_gap,
    } = options;
    let scan_path = scan_path.as_deref();
    let mode = scan_presentation(
        format,
        quiet,
        plain,
        details,
        no_pager,
        terminal::no_color(),
    );
    let mut progress = match mode {
        terminal::ScanPresentation::Interactive { color, .. } => progress::Progress::live(color),
        _ => progress::Progress::off(),
    };
    info!("Starting Balerx Gate security scan");

    let mut result = ScanResult::new();

    let discovery = AgentDiscovery::new();
    let file_scan = scan_path.is_some_and(Path::is_file);
    if !file_scan {
        progress.begin("Discovering agents");
    }
    let agents = if file_scan {
        Vec::new()
    } else {
        let agents = discovery.discover_in(scan_path.filter(|path| path.is_dir()));
        info!("Discovered {} agents", agents.len());
        agents
    };
    if !file_scan {
        progress.finish(
            false,
            &terminal::count_phrase(agents.len(), "agent", "agents"),
        );
    }

    for agent in agents {
        result.add_agent(agent);
    }

    let config_scanner = ConfigScanner::new()?;

    let mut seen_configs = HashSet::new();
    let mut agent_configs = Vec::new();
    for agent in &result.agents {
        for path in &agent.config_paths {
            if seen_configs.insert(config_file_key(path)) {
                agent_configs.push((agent.name.clone(), path.clone()));
            }
        }
    }

    if let Some(path) = &scan_path {
        if path.is_file() {
            if seen_configs.insert(config_file_key(path)) {
                agent_configs.push(("path".to_string(), path.to_path_buf()));
            }
        } else if path.is_dir() {
            for relative in [
                ".mcp.json",
                ".cursor/mcp.json",
                ".vscode/mcp.json",
                ".claude/settings.json",
                ".claude.json",
                ".kiro/settings/mcp.json",
                "opencode.json",
            ] {
                let candidate = path.join(relative);
                if candidate.is_file() && seen_configs.insert(config_file_key(&candidate)) {
                    agent_configs.push((relative.to_string(), candidate));
                }
            }
        } else {
            anyhow::bail!("Scan path not found: {}", path.display());
        }
    }

    let scan_root = scan_path.filter(|path| path.is_dir());
    let phase = ConfigPhase {
        scanner: &config_scanner,
        scan_root,
    };
    let discovered = result.agents.clone();
    let mut cursor = 0;
    for agent in &discovered {
        finish_config_phase(
            &mut progress,
            &mut result,
            &phase,
            &agent_configs,
            &mut cursor,
            &agent.name,
            &agent.name,
        );
    }
    while cursor < agent_configs.len() {
        let name = agent_configs[cursor].0.clone();
        let label = phase_label(&name, &agent_configs[cursor].1);
        finish_config_phase(
            &mut progress,
            &mut result,
            &phase,
            &agent_configs,
            &mut cursor,
            &name,
            &label,
        );
    }

    progress.begin("Processes");
    let mut process_collector = ProcessCollector::new();
    let all_process_names: Vec<String> = result
        .agents
        .iter()
        .flat_map(|a| vec![a.name.clone(), a.definition_id.clone()])
        .collect();

    let running_processes = process_collector.find_agent_processes(&all_process_names);

    for process in &running_processes {
        info!(
            "Found running agent process: {} (PID: {})",
            process.name, process.pid
        );
        for agent in &mut result.agents {
            let names = [
                agent.name.to_ascii_lowercase(),
                agent.definition_id.to_ascii_lowercase(),
            ];
            if names
                .iter()
                .any(|name| balerx_core::process::process_name_matches(&process.name, name))
            {
                agent.process_id = Some(process.pid);
                agent.status = balerx_core::AgentStatus::Running;
            }
        }
    }
    let running = running_processes.len();
    let process_detail = if running == 0 {
        "none running".to_string()
    } else {
        terminal::count_phrase(running, "running", "running")
    };
    progress.finish(false, &process_detail);

    progress.begin("Guard hooks");
    let guard_before = result.findings.len();
    if balerx_core::agent::hook_gap_applies_to_target(
        scan_path,
        balerx_core::agent::home_dir().as_deref(),
        include_hook_gap,
    ) {
        for agent in result.agents.clone() {
            if matches!(agent.definition_id.as_str(), "claude-code" | "cursor")
                && !agent.config_paths.is_empty()
                && !agent.config_paths.iter().any(|path| {
                    std::fs::read_to_string(path).is_ok_and(|text| {
                        text.to_ascii_lowercase().contains("balerx")
                            && text.to_ascii_lowercase().contains("hook")
                    })
                })
            {
                if let Some(fix) = balerx_core::rules::hook_gap_install_fix(&agent.definition_id) {
                    result.add_finding(
                        Finding::new(
                            RuleId::HookGapNoGuard,
                            FindingSeverity::Medium,
                            format!("Guard hooks are not installed for {}", agent.name),
                            "This agent has a config file and no Balerx hook entry".to_string(),
                        )
                        .with_agent(&agent.name)
                        .with_resource(
                            agent
                                .config_paths
                                .first()
                                .map(|path| config_resource(path))
                                .unwrap_or_default(),
                        )
                        .with_fix(fix),
                    );
                }
            }
        }
    }
    progress.finish(
        false,
        &terminal::phase_detail(result.findings.len() - guard_before, 0),
    );

    progress.begin("Instruction files");
    let instruction_before = result.findings.len();
    let instruction_skipped = result.summary.skipped;
    let mut instruction_warning = false;
    let poison_detector = PoisonDetector::new()?;
    let poison_root = scan_path
        .filter(|path| path.is_dir())
        .map(std::path::Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok());
    if let Some(current_dir) = poison_root {
        match poison_detector.scan_directory(&current_dir) {
            Ok(poison_scan) => {
                for poison in poison_scan.matches {
                    let rule = if poison.pattern_name == "Data Exfiltration" {
                        RuleId::ToolPoisonExfiltration
                    } else {
                        RuleId::ToolPoisonHiddenInstructions
                    };
                    let mut finding = Finding::new(
                        rule,
                        match poison.severity {
                            balerx_core::poison::PoisonSeverity::Critical => {
                                FindingSeverity::Critical
                            }
                            balerx_core::poison::PoisonSeverity::High => FindingSeverity::High,
                            balerx_core::poison::PoisonSeverity::Medium => FindingSeverity::Medium,
                        },
                        format!("Suspicious instruction detected: {}", poison.pattern_name),
                        "Found potentially malicious pattern in agent configuration file"
                            .to_string(),
                    )
                    .with_resource(config_resource(Path::new(&poison.location)))
                    .with_evidence(&serde_json::json!({
                        "pattern": poison.pattern_name,
                        "context": poison.context
                    }))
                    .with_fix(
                        "Review this instruction and remove it if it was not intentionally added",
                    )
                    .with_confidence(Confidence::Medium)
                    .with_line(poison.line);
                    if let Some(agent) = balerx_core::poison::agent_for_path(&poison.location) {
                        finding = finding.with_agent(agent);
                    }

                    result.add_finding(finding);
                }
                for skip in poison_scan.skipped {
                    record_skipped_read(&mut result, "", &skip.path, skip.reason);
                }
            }
            Err(_) => instruction_warning = true,
        }
    }
    progress.finish(
        instruction_warning,
        &terminal::phase_detail(
            result.findings.len() - instruction_before,
            result.summary.skipped - instruction_skipped,
        ),
    );

    apply_scan_filters(
        &mut result,
        &exclude,
        baseline.as_deref(),
        write_baseline.as_deref(),
        quiet,
    );
    relativize_agent_paths(&mut result);
    if redact_device {
        result.redact_device();
    }

    if json_path.is_some() || sarif_path.is_some() || html_path.is_some() {
        if let Some(path) = json_path {
            write_json(&result, &path)?;
            if !quiet {
                println!("JSON output written to: {}", path.display());
            }
        }

        if let Some(path) = sarif_path {
            write_sarif(&result, &path)?;
            if !quiet {
                println!("SARIF output written to: {}", path.display());
            }
        }

        if let Some(path) = &html_path {
            write_html(&result, path)?;
            if !quiet {
                println!("HTML report written to: {}", path.display());
            }
        }
    }

    present_scan(&result, mode, html_path.as_deref())?;

    info!("Scan complete");

    if !quiet && setup::policy_missing() {
        eprintln!("{}", setup::POLICY_HINT);
    }

    let code = exit_code(&result, fail_on, fail_on_unreadable);
    if code != 0 {
        std::process::exit(code);
    }

    Ok(())
}

fn tracing_filter(quiet: bool, interactive: bool) -> tracing_subscriber::EnvFilter {
    if quiet {
        return tracing_subscriber::EnvFilter::new("off");
    }
    if interactive && std::env::var_os("RUST_LOG").is_none() {
        // Keep the live line readable. `RUST_LOG` still wins. A pipe stays at info.
        return tracing_subscriber::EnvFilter::new("error");
    }
    tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
}

fn command_is_interactive(cli: &Cli, no_color: bool) -> bool {
    let Commands::Scan {
        format,
        quiet,
        plain,
        details,
        no_pager,
        ..
    } = &cli.command
    else {
        return false;
    };
    matches!(
        scan_presentation(*format, *quiet, *plain, *details, *no_pager, no_color),
        terminal::ScanPresentation::Interactive { .. }
    )
}

#[allow(clippy::fn_params_excessive_bools)]
fn scan_presentation(
    format: Option<OutputFormat>,
    quiet: bool,
    plain: bool,
    details: bool,
    no_pager: bool,
    no_color: bool,
) -> terminal::ScanPresentation {
    let term = std::env::var("TERM").ok();
    let pager = std::env::var("PAGER").ok();
    terminal::presentation(&terminal::PresentationInput {
        stdout_is_tty: io::IsTerminal::is_terminal(&io::stdout()),
        term: term.as_deref(),
        no_color: no_color || terminal::no_color(),
        plain,
        details,
        no_pager,
        quiet,
        format: format.map(requested_format),
        pager_env: pager.as_deref(),
    })
}

fn requested_format(format: OutputFormat) -> terminal::RequestedFormat {
    match format {
        OutputFormat::Json => terminal::RequestedFormat::Json,
        OutputFormat::Sarif => terminal::RequestedFormat::Sarif,
        OutputFormat::Text => terminal::RequestedFormat::Text,
    }
}

fn present_scan(
    result: &ScanResult,
    mode: terminal::ScanPresentation,
    html_path: Option<&Path>,
) -> Result<()> {
    match mode {
        terminal::ScanPresentation::Quiet => {}
        terminal::ScanPresentation::Json => {
            println!("{}", serde_json::to_string_pretty(result)?);
        }
        terminal::ScanPresentation::Sarif => {
            println!(
                "{}",
                serde_json::to_string_pretty(&balerx_core::output::sarif::to_sarif(result))?
            );
        }
        terminal::ScanPresentation::Classic { color } => {
            print!("{}", terminal::render_classic_report(result, color));
        }
        terminal::ScanPresentation::Interactive {
            color,
            pager,
            details,
        } => present_interactive(result, color, pager, details, html_path),
    }
    Ok(())
}

fn present_interactive(
    result: &ScanResult,
    color: bool,
    pager: bool,
    details: bool,
    html_path: Option<&Path>,
) {
    let mut opened_pager = false;
    if details {
        let full = terminal::render_classic_report(result, color);
        let size = console::Term::stdout().size_checked();
        let cols = size.map_or(80, |(_, cols)| usize::from(cols));
        let height = terminal::visual_height(&full, cols);
        let stdin_tty = io::IsTerminal::is_terminal(&io::stdin());
        if let Some((rows, _)) = size {
            let rows = usize::from(rows);
            if terminal::should_page(height, rows, pager, stdin_tty) {
                pager::show(&full, rows);
                opened_pager = true;
            } else {
                print!("{full}");
            }
        } else {
            print!("{full}");
        }
    }
    let summary = terminal::render_compact_summary(
        result,
        &terminal::SummaryView {
            color,
            suggest_details: !details || opened_pager,
            html_path: html_path.map(|path| path.display().to_string()),
        },
    );
    print!("{summary}");
}

struct ConfigPhase<'a> {
    scanner: &'a ConfigScanner,
    scan_root: Option<&'a Path>,
}

fn finish_config_phase(
    progress: &mut progress::Progress,
    result: &mut ScanResult,
    phase: &ConfigPhase<'_>,
    agent_configs: &[(String, PathBuf)],
    cursor: &mut usize,
    group: &str,
    label: &str,
) {
    progress.begin(label);
    let before = result.findings.len();
    let skipped_before = result.summary.skipped;
    let mut warning = false;
    while *cursor < agent_configs.len() && agent_configs[*cursor].0 == group {
        let path = agent_configs[*cursor].1.clone();
        if scan_one_config(result, phase, group, &path) {
            warning = true;
        }
        *cursor += 1;
    }
    let skipped = result.summary.skipped - skipped_before;
    progress.finish(
        warning,
        &terminal::phase_detail(result.findings.len() - before, skipped),
    );
}

fn phase_label(name: &str, path: &Path) -> String {
    if name == "path" {
        path.file_name().map_or_else(
            || name.to_string(),
            |file| file.to_string_lossy().into_owned(),
        )
    } else {
        name.to_string()
    }
}

fn scan_one_config(
    result: &mut ScanResult,
    phase: &ConfigPhase<'_>,
    agent_name: &str,
    config_path: &Path,
) -> bool {
    info!("Scanning config: {:?}", config_path);

    match phase.scanner.scan_config_in(config_path, phase.scan_root) {
        Ok(scan_result) if scan_result.skip.is_some() => {
            record_skipped_read(
                result,
                agent_name,
                config_path,
                scan_result.skip.expect("skip"),
            );
            false
        }
        Ok(scan_result) => {
            for secret in scan_result.secrets_found {
                let mut finding = Finding::new(
                secret_rule(&secret.location),
                match secret.severity {
                    balerx_core::secret::SecretSeverity::Critical => FindingSeverity::Critical,
                    balerx_core::secret::SecretSeverity::High => FindingSeverity::High,
                    balerx_core::secret::SecretSeverity::Medium => FindingSeverity::Medium,
                },
                format!("Secret found: {}", secret.pattern_name),
                format!("Found {} in configuration file", secret.pattern_name),
            )
            .with_agent(agent_name)
            .with_resource(config_resource(config_path))
            .with_evidence(&serde_json::json!({
                "redacted_value": secret.redacted_value,
                "location": secret.location
            }))
            .with_fix("Move this secret to a secure credential store (OS keychain, environment variable, or vault)");
                if let Some(line) = secret.line {
                    finding = finding.with_line(line);
                }

                result.add_finding(finding);
            }

            for issue in scan_result.issues {
                let (severity, rule_id, fix) = map_config_issue(&issue, config_path);

                let mut finding = Finding::new(
                    rule_id,
                    severity,
                    issue.description.clone(),
                    mcp_issue_description(&issue, config_path),
                )
                .with_agent(agent_name)
                .with_resource(config_resource(config_path))
                .with_evidence(&serde_json::json!({
                    "server_name": issue.server_name,
                    "resource": issue.resource
                }))
                .with_fix(fix)
                .with_confidence(Confidence::High);
                if let Some(line) = issue.line {
                    finding = finding.with_line(line);
                }

                result.add_finding(finding);
            }
            false
        }
        Err(_) => {
            tracing::warn!("Could not read config {}", config_path.display());
            record_unreadable_config(result, agent_name, config_path);
            true
        }
    }
}

fn exit_code(result: &ScanResult, fail_on: Option<FailOn>, fail_on_unreadable: bool) -> i32 {
    let code = if let Some(level) = fail_on {
        i32::from(
            result
                .findings
                .iter()
                .any(|finding| severity_rank(finding.severity) >= fail_rank(level)),
        )
    } else if result.summary.critical_count > 0 {
        2
    } else {
        i32::from(result.summary.high_count > 0)
    };
    if fail_on_unreadable && result.summary.skipped > 0 && code == 0 {
        1
    } else {
        code
    }
}

fn record_unreadable_config(result: &mut ScanResult, agent_name: &str, config_path: &Path) {
    result.add_finding(
        Finding::new(
            RuleId::ConfigUnreadable,
            FindingSeverity::Info,
            "Configuration file could not be read",
            "The scanner could not read this file, so it was not checked.",
        )
        .with_agent(agent_name)
        .with_resource(config_resource(config_path))
        .with_fix("Give the scanner read access to this file, then run balerx scan again."),
    );
}

fn config_resource(path: &Path) -> String {
    let shown = if path
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        path.to_path_buf()
    } else {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    };
    portable_display(&shown)
}

fn portable_display(path: &Path) -> String {
    let cwd = std::env::current_dir().ok();
    balerx_core::lockfile::portable_uri(
        &path.to_string_lossy(),
        cwd.as_deref(),
        balerx_core::agent::home_dir().as_deref(),
    )
}

fn relativize_agent_paths(result: &mut ScanResult) {
    for agent in &mut result.agents {
        for path in &mut agent.config_paths {
            *path = PathBuf::from(portable_display(path));
        }
    }
}

fn record_skipped_read(
    result: &mut ScanResult,
    agent_name: &str,
    config_path: &Path,
    reason: balerx_core::read_limit::ReadSkip,
) {
    let (title, description, fix) = match reason {
        balerx_core::read_limit::ReadSkip::TooLarge => (
            "Configuration file is larger than 1 MiB",
            "The scanner skipped this file because it is larger than 1 MiB.",
            "Split or remove the file, then run balerx scan again.",
        ),
        balerx_core::read_limit::ReadSkip::SymlinkEscapes => (
            "Configuration file is a symlink outside the scan root",
            "The scanner skipped this path because a directory between the scan root and the file is a symlink, or the file target leaves the scan root.",
            "Replace the symlink with a file inside the scan root, then run balerx scan again.",
        ),
    };
    let mut finding = Finding::new(
        RuleId::ConfigUnreadable,
        FindingSeverity::Info,
        title,
        description,
    )
    .with_resource(portable_display(config_path))
    .with_fix(fix);
    let agent = if agent_name.is_empty() {
        balerx_core::poison::agent_for_path(&config_path.to_string_lossy()).unwrap_or("")
    } else {
        agent_name
    };
    if !agent.is_empty() {
        finding = finding.with_agent(agent);
    }
    result.add_finding(finding);
}

fn severity_rank(severity: FindingSeverity) -> u8 {
    match severity {
        FindingSeverity::Critical => 5,
        FindingSeverity::High => 4,
        FindingSeverity::Medium => 3,
        FindingSeverity::Low => 2,
        FindingSeverity::Info => 1,
    }
}

fn fail_rank(level: FailOn) -> u8 {
    match level {
        FailOn::Critical => 5,
        FailOn::High => 4,
        FailOn::Medium => 3,
        FailOn::Low => 2,
        FailOn::Info => 1,
    }
}

fn secret_rule(location: &str) -> RuleId {
    let parts: Vec<&str> = location.split(['.', '[', ']']).collect();
    if parts
        .iter()
        .any(|part| part.eq_ignore_ascii_case("env") || part.eq_ignore_ascii_case("environment"))
    {
        RuleId::SecretInEnv
    } else if parts
        .iter()
        .any(|part| part.eq_ignore_ascii_case("args") || part.eq_ignore_ascii_case("arguments"))
    {
        RuleId::SecretInArgs
    } else {
        RuleId::SecretInConfig
    }
}

fn map_config_issue(issue: &ConfigIssue, config_path: &Path) -> (FindingSeverity, RuleId, String) {
    match issue.issue_type {
        IssueType::UnpinnedPackage => (
            FindingSeverity::Medium,
            RuleId::McpSupplyUnpinned,
            "Pin the package to a specific version, for example package@1.2.3".to_string(),
        ),
        IssueType::LatestTag => (
            FindingSeverity::Medium,
            RuleId::McpSupplyLatest,
            "Replace @latest with a specific version number".to_string(),
        ),
        IssueType::PlainHttp => (
            FindingSeverity::High,
            RuleId::McpRemotePlainHttp,
            "Use HTTPS instead of plain HTTP for remote connections".to_string(),
        ),
        IssueType::BroadFilesystem => (
            FindingSeverity::High,
            RuleId::McpPermBroadFilesystem,
            "Restrict filesystem access to specific directories needed by the tool".to_string(),
        ),
        IssueType::NoAuth => (
            FindingSeverity::Medium,
            RuleId::McpRemoteNoAuth,
            "Add authentication credentials for remote MCP server connections".to_string(),
        ),
        IssueType::BrokenConfig => (
            FindingSeverity::High,
            RuleId::ConfigInvalid,
            "Fix the JSON or TOML syntax so the scanner can read the file".to_string(),
        ),
        IssueType::EmptyConfig => (
            FindingSeverity::Info,
            RuleId::ConfigInvalid,
            empty_config_fix(config_path),
        ),
        IssueType::DockerPrivileged | IssueType::RootMount => (
            FindingSeverity::High,
            RuleId::McpPermDocker,
            "Drop --privileged and host root mounts from the container command".to_string(),
        ),
        IssueType::AutoApprove => (
            FindingSeverity::High,
            RuleId::AgentAutonomyAutoApprove,
            "Turn off approval_policy never, autoApprove ['*'], alwaysAllow, or an equivalent auto-approve setting".to_string(),
        ),
        IssueType::DangerousPermissions => (
            FindingSeverity::High,
            RuleId::AgentAutonomyDangerousPermissions,
            "Remove bypassPermissions, acceptEdits, Bash(*), skipDangerousModePermissionPrompt, or enableAllProjectMcpServers".to_string(),
        ),
        IssueType::ShellExec => (
            FindingSeverity::High,
            RuleId::McpPermShellExec,
            "Replace the shell command with the specific tool binary".to_string(),
        ),
        IssueType::DatabaseAccess => (
            FindingSeverity::Medium,
            RuleId::McpPermDatabase,
            "Use a read-only role and a database that is not production".to_string(),
        ),
    }
}

fn mcp_issue_description(issue: &ConfigIssue, config_path: &Path) -> String {
    let file = config_resource(config_path);
    let server = issue.server_name.trim();
    if server.is_empty() {
        format!("In {file}")
    } else if issue.resource.is_empty() || issue.resource == file {
        format!("MCP server '{server}' in {file}")
    } else {
        format!("MCP server '{server}' in {file} ({})", issue.resource)
    }
}

fn empty_config_fix(path: &Path) -> String {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let body = if extension_is(path, "toml") {
        "Delete the file or add a [mcp_servers.<name>] entry. An empty table is [mcp_servers]."
    } else if extension_is(path, "yml") || extension_is(path, "yaml") {
        yaml_empty_fix(&norm)
    } else if name == "mcp.json" && vscode_mcp_path(&norm) {
        r#"Delete the file or add valid contents, for example { "servers": {} } for VS Code mcp.json."#
    } else if name == "settings.json" && vscode_user_settings(&norm) {
        "Delete the file or add a VS Code settings object, for example {}."
    } else if name == "hooks.json" && norm.contains(".cursor/") {
        r#"Delete the file or add a Cursor hooks file, for example { "version": 1, "hooks": {} }."#
    } else if name == "settings.json" && norm.contains(".claude/settings.json") {
        "Delete the file or add a Claude Code settings object, for example {}."
    } else if name == "settings.json" && norm.contains("zed/settings.json") {
        r#"Delete the file or add a Zed settings object, for example { "context_servers": {} }."#
    } else if name == "config.json" && norm.contains("continue") {
        r#"Delete the file or add a Continue config, for example { "mcpServers": {} }."#
    } else {
        r#"Delete the file or add valid contents, for example { "mcpServers": {} } for Cursor, Claude, Windsurf, Cline, Roo, Gemini, or another JSON MCP config."#
    };
    format!("{body} Nothing was scanned from this file.")
}

fn extension_is(path: &Path, ext: &str) -> bool {
    path.extension()
        .is_some_and(|value| value.eq_ignore_ascii_case(ext))
}

fn yaml_empty_fix(norm: &str) -> &'static str {
    if norm.contains("aider") {
        "Delete the file or add an Aider YAML config. Aider does not use a JSON mcpServers object."
    } else if norm.contains("goose") {
        "Delete the file or add a Goose YAML config. Goose extensions are YAML, not a JSON mcpServers object."
    } else if norm.contains("continue") {
        "Delete the file or add a Continue YAML config. An MCP server list, when used, is mcpServers:."
    } else {
        "Delete the file or add valid YAML. This file is not a JSON mcpServers object."
    }
}

fn vscode_mcp_path(norm: &str) -> bool {
    norm.contains(".vscode/mcp.json") || norm.contains("code/user/mcp.json")
}

fn vscode_user_settings(norm: &str) -> bool {
    norm.contains("code/user/settings.json")
        && !norm.contains("globalstorage")
        && !norm.contains("roo-cline")
}

fn discovered_lockfile() -> Lockfile {
    let discovery = AgentDiscovery::new();
    Lockfile::capture(&discovery.discover_all())
}

fn run_lock(output: &PathBuf) -> Result<()> {
    info!("Generating agent lockfile");

    let lockfile = discovered_lockfile();

    lockfile.to_file(output)?;

    println!("✓ Lockfile generated: {}", output.display());
    println!("  Agents locked: {}", lockfile.agents.len());
    println!("  MCP servers locked: {}", lockfile.mcp_servers.len());
    println!("\nCommit this file to track agent configuration changes.");

    Ok(())
}

fn run_diff(lockfile_path: &PathBuf, fail_on: Option<FailOn>) -> Result<()> {
    info!("Checking for drift");

    if !lockfile_path.exists() {
        anyhow::bail!(
            "Lockfile not found: {}. Run 'balerx lock' first.",
            lockfile_path.display()
        );
    }

    let old_lockfile = Lockfile::from_file(lockfile_path)?;
    let new_lockfile = discovered_lockfile();
    let drifts = old_lockfile.diff(&new_lockfile);

    if drifts.is_empty() {
        println!("✓ No drift detected - configuration matches lockfile");
        return Ok(());
    }

    println!(
        "⚠ Configuration drift detected ({} {}):\n",
        drifts.len(),
        drift_change_noun(drifts.len())
    );

    for drift in &drifts {
        let severity_marker = match drift.severity() {
            balerx_core::lockfile::DriftSeverity::High => "🔴 HIGH",
            balerx_core::lockfile::DriftSeverity::Medium => "🟡 MEDIUM",
            balerx_core::lockfile::DriftSeverity::Low => "🔵 LOW",
            balerx_core::lockfile::DriftSeverity::Info => "ℹ INFO",
        };
        println!(
            "{} {}: {}",
            severity_marker,
            drift.rule_id(),
            drift.message()
        );
    }

    println!("\nRun 'balerx lock' to update the lockfile with current state.");

    let trip = match fail_on {
        None => true,
        Some(level) => drifts
            .iter()
            .any(|drift| drift_rank(drift.severity()) >= fail_rank(level)),
    };
    if trip {
        std::process::exit(1);
    }
    Ok(())
}

fn drift_change_noun(count: usize) -> &'static str {
    if count == 1 {
        "change"
    } else {
        "changes"
    }
}

fn drift_rank(severity: balerx_core::lockfile::DriftSeverity) -> u8 {
    match severity {
        balerx_core::lockfile::DriftSeverity::High => 4,
        balerx_core::lockfile::DriftSeverity::Medium => 3,
        balerx_core::lockfile::DriftSeverity::Low => 2,
        balerx_core::lockfile::DriftSeverity::Info => 1,
    }
}

#[allow(clippy::too_many_lines)]
fn run_guard(command: &GuardCommands) -> Result<()> {
    let installer = HookInstaller::new();

    match command {
        GuardCommands::Install { agent } => {
            let agent_type = match agent {
                CliAgentType::ClaudeCode => AgentType::ClaudeCode,
                CliAgentType::Cursor => AgentType::Cursor,
            };

            if setup::policy_missing() {
                println!("{}", setup::POLICY_HINT);
            }
            println!("Installing Guard hooks for {agent_type:?}...");
            let written = installer.install(agent_type)?;
            println!("✓ Guard hooks installed successfully");
            for path in &written {
                println!("  • {}", path.display());
            }
            println!("\nThe hooks will intercept:");
            match agent_type {
                AgentType::ClaudeCode => {
                    println!("  • PreToolUse - before each tool execution");
                    println!("  • PostToolUse - after each tool execution");
                }
                AgentType::Cursor => {
                    println!("  • beforeShellExecution - before shell commands");
                    println!("  • beforeMCPExecution - before MCP tool calls");
                    println!("  • beforeReadFile - before file reads");
                }
            }
            println!("\nPolicy file: ~/.balerx/policy.yaml");
            println!(
                "Activity log: {}",
                ActivityLog::default_log().path().display()
            );
        }
        GuardCommands::Uninstall { agent } => {
            let agent_type = match agent {
                CliAgentType::ClaudeCode => AgentType::ClaudeCode,
                CliAgentType::Cursor => AgentType::Cursor,
            };

            println!("Uninstalling Guard hooks for {agent_type:?}...");
            installer.uninstall(agent_type)?;
            println!("✓ Guard hooks uninstalled successfully");
        }
        GuardCommands::Status { strict } => {
            let status = installer.status();
            println!(
                "Claude Code user hooks: {} ({})",
                if status.claude_user {
                    "installed"
                } else {
                    "not installed"
                },
                status.claude_settings.display()
            );
            match status.claude_project_settings {
                Some(path) => println!(
                    "Claude Code project hooks: {} ({})",
                    if status.claude_project {
                        "installed"
                    } else {
                        "not installed"
                    },
                    path.display()
                ),
                None => println!(
                    "Claude Code project hooks: not installed (working directory is the user home)"
                ),
            }
            println!(
                "Cursor hooks: {} ({})",
                if status.cursor_user {
                    "installed"
                } else {
                    "not installed"
                },
                status.cursor_hooks.display()
            );
            print_guard_policy_status();
            println!(
                "Activity log: {}",
                ActivityLog::default_log().path().display()
            );
            if !status.claude_user && !status.claude_project && !status.cursor_user {
                println!("Not installed — run: balerx guard install claude-code");
                println!("Not installed — run: balerx guard install cursor");
                if *strict {
                    std::process::exit(1);
                }
            }
            let home = balerx_core::agent::home_dir().unwrap_or_else(|| PathBuf::from("."));
            let issues = balerx_core::guard::hook_binary_issues(&home);
            if !issues.is_empty() {
                for issue in &issues {
                    eprintln!("{issue}");
                }
                anyhow::bail!(
                    "Guard hook binary is missing or not executable. Reinstall with: balerx guard install claude-code or balerx guard install cursor"
                );
            }
        }
    }

    Ok(())
}

fn print_guard_policy_status() {
    let policy_path = policy_path_from_env();
    match &policy_path {
        Some(path) => println!("Policy: {}", path.display()),
        None => println!("Policy: {}", balerx_core::agent::HOME_REQUIRED),
    }
    match Policy::inspect_file(policy_path.as_deref()) {
        PolicyFile::Loaded(policy) => println!(
            "  fail_open={} timeout_ms={}",
            policy.global.fail_open, policy.global.timeout_ms
        ),
        PolicyFile::Missing => {
            let policy = Policy::default_policy();
            println!(
                "  fail_open={} timeout_ms={} (built-in default)",
                policy.global.fail_open, policy.global.timeout_ms
            );
        }
        PolicyFile::Empty { .. } => println!("  policy file is empty; hook fails closed"),
        PolicyFile::Invalid { message, .. } => {
            println!("  policy file is invalid; hook fails closed ({message})");
        }
    }
}

fn hook_policy() -> (Policy, Option<String>) {
    let policy_file = Policy::inspect_file(policy_path_from_env().as_deref());
    match &policy_file {
        PolicyFile::Missing | PolicyFile::Loaded(_) => (loaded_or_default(&policy_file), None),
        PolicyFile::Empty { path } => {
            let reason = format!(
                "Policy file is empty: {}. Failing closed with ask",
                path.display()
            );
            eprintln!("warning: {reason}");
            (Policy::default_policy(), Some(reason))
        }
        PolicyFile::Invalid { path, message } => {
            let reason = format!(
                "Policy file is invalid ({}): {message}. Failing closed with ask",
                path.display()
            );
            eprintln!("warning: {reason}");
            (Policy::default_policy(), Some(reason))
        }
    }
}

fn apply_canary_override(
    outcome: &mut balerx_core::hook_input::HookOutcome,
    input: &serde_json::Value,
    event_type: &str,
) -> Result<()> {
    let canary_manager = CanaryManager::new()?;
    let canary_path = outcome
        .event
        .resource
        .clone()
        .or_else(|| outcome.event.command.clone());
    let Some(resource) = canary_path else {
        return Ok(());
    };
    let Some(canary) = canary_manager.is_canary(&resource) else {
        return Ok(());
    };
    let reason = "Access to a planted canary credential".to_string();
    let post = event_type == "post_tool_use";
    if !post {
        outcome.decision.action = balerx_core::policy::PolicyAction::Deny;
        outcome.decision.reason.clone_from(&reason);
        outcome.body = match outcome.kind {
            balerx_core::hook_input::HookAgentKind::ClaudeCode => serde_json::json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                }
            })
            .to_string(),
            balerx_core::hook_input::HookAgentKind::Cursor => serde_json::json!({
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason
            })
            .to_string(),
        };
        outcome.exit_code = match outcome.kind {
            balerx_core::hook_input::HookAgentKind::ClaudeCode => 2,
            balerx_core::hook_input::HookAgentKind::Cursor => 0,
        };
    }
    let _ = ActivityLog::default_log().append(
        ActivityEvent::new("canary_access", &outcome.event.agent, "denied")
            .with_resource(activity_resource(&resource))
            .with_decision("deny")
            .with_metadata(guard_activity_metadata(
                input,
                &serde_json::json!({
                    "canary_id": canary.id,
                    "canary_type": format!("{:?}", canary.canary_type)
                }),
            )),
    );
    Ok(())
}

fn record_hook_activity(
    event_type: &str,
    outcome: &balerx_core::hook_input::HookOutcome,
    input: &serde_json::Value,
    elapsed: u64,
) {
    let resource = activity_resource(
        outcome
            .event
            .resource
            .clone()
            .or(outcome.event.command.clone())
            .as_deref()
            .unwrap_or_default(),
    );
    let post = event_type == "post_tool_use";
    let fail_open_allow = !post && is_fail_open_allow(&outcome.decision);
    if fail_open_allow {
        eprintln!("fail_open: {}", outcome.decision.reason);
    }
    let mut extra = serde_json::json!({
        "phase": event_type,
        "elapsed_ms": elapsed,
        "reason": activity_resource(&outcome.decision.reason),
        "fail_open": fail_open_allow
    });
    if !post {
        extra["matched_rule"] = serde_json::json!(outcome.decision.matched_rule);
    }
    if let Some(tool_use_id) = json_string(input, &["tool_use_id", "toolUseId", "tool_call_id"]) {
        extra["tool_use_id"] = serde_json::Value::String(tool_use_id);
    }
    let mut event = ActivityEvent::new(
        event_type,
        &outcome.event.agent,
        if post { "logged" } else { "evaluated" },
    )
    .with_resource(resource)
    .with_metadata(guard_activity_metadata(input, &extra));
    if !post {
        event = event.with_decision(format!("{:?}", outcome.decision.action));
    }
    let _ = ActivityLog::default_log().append(event);
}

fn run_hook(event_type: &str) -> Result<()> {
    let start = Instant::now();
    let (policy, policy_block) = hook_policy();
    let input_bytes = read_hook_stdin()?;
    let mut outcome = if let Some(reason) = policy_block {
        decide_invalid_policy(event_type, &reason)
    } else if input_bytes.oversized {
        decide_oversized(event_type)
    } else {
        evaluate_hook_with_timeout(event_type, &input_bytes.raw, &policy, start)
    };
    let input = serde_json::from_str::<serde_json::Value>(&input_bytes.raw)
        .unwrap_or(serde_json::Value::Null);
    apply_canary_override(&mut outcome, &input, event_type)?;
    record_hook_activity(event_type, &outcome, &input, elapsed_ms(start));

    println!("{}", outcome.body);
    if outcome.exit_code != 0 {
        eprintln!("{}", outcome.decision.reason);
    }
    // Exit here so a timed-out evaluation thread cannot keep the hook process
    // alive after the wall-clock decision has already been written.
    std::process::exit(outcome.exit_code);
}

fn write_activity_jsonl(path: &Path, events: &[ActivityEvent]) -> Result<()> {
    let body = events_to_jsonl(events, false)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty() && !parent.exists())
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Could not create directory {}", parent.display()))?;
    }
    std::fs::write(path, body)
        .with_context(|| format!("Could not write JSON {}", path.display()))?;
    Ok(())
}

fn run_log(command: LogCommands) -> Result<()> {
    let log = ActivityLog::default_log();

    match command {
        LogCommands::View {
            limit,
            agent,
            event_type,
            json,
            json_out,
            redact_device,
        } => {
            let mut events = log.filter(agent.as_deref(), event_type.as_deref(), limit)?;
            if redact_device {
                for event in &mut events {
                    balerx_core::log::redact_device_metadata(&mut event.metadata);
                }
            }
            if let Some(path) = json_out {
                write_activity_jsonl(&path, &events)?;
                let notice = format!("JSON output written to: {}", path.display());
                if json {
                    eprintln!("{notice}");
                } else {
                    println!("{notice}");
                }
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
                return Ok(());
            }

            if events.is_empty() {
                println!("No activity logged yet.");
                return Ok(());
            }

            println!("Recent activity (showing {} entries):\n", events.len());

            for event in events {
                let timestamp = format_activity_timestamp(&event.timestamp);
                println!("┌─ {timestamp} [{}]", event.event_type);
                println!("│  Agent: {}", event.agent);
                println!("│  Action: {}", event.action);
                if let Some(resource) = &event.resource {
                    let resource = activity_resource(resource);
                    println!("│  Resource: {resource}");
                }
                if let Some(decision) = &event.decision {
                    println!("│  Decision: {decision}");
                }
                println!("└─ ID: {}\n", event.event_id);
            }
        }
    }

    Ok(())
}

fn run_canary(command: CanaryCommands) -> Result<()> {
    let mut manager = CanaryManager::new()?;

    match command {
        CanaryCommands::Plant {
            canary_type,
            location,
            force,
        } => {
            let canary_type = match canary_type {
                CliCanaryType::Aws => CanaryType::AwsCredentials,
                CliCanaryType::Env => CanaryType::EnvFile,
                CliCanaryType::Ssh => CanaryType::SshKey,
                CliCanaryType::Generic => CanaryType::GenericSecret,
            };

            let location = if let Some(location) = location {
                location
            } else {
                let home = balerx_core::agent::absolute_home_dir()
                    .context(balerx_core::agent::HOME_REQUIRED)?;
                home.join(".balerx")
                    .join("canaries")
                    .join(canary_type.default_filename())
            };

            let canary = manager.plant(canary_type, &location, force)?;
            println!("\n✓ Canary ID: {}", canary.id);
            println!("\nWARNING: This is a FAKE credential for detection only.");
            println!(
                "If an AI agent reads this file, Guard records that access in the local activity log."
            );
            println!("This command does not send an alert.");
        }
        CanaryCommands::Remove { canary_id } => {
            manager.remove(&canary_id)?;
            println!("✓ Canary removed successfully");
        }
        CanaryCommands::List => {
            let canaries = manager.list();

            if canaries.is_empty() {
                println!("No canaries planted yet.");
                println!("\nPlant a canary with: balerx canary plant <type>");
                return Ok(());
            }

            println!("Planted canaries:\n");
            for canary in canaries {
                println!("┌─ {} [{}]", canary.id, canary.canary_type.name());
                println!("│  Location: {}", canary.location.display());
                println!("│  Created: {}", canary.created_at);
                println!("└─ {}\n", canary.description);
            }
        }
        CanaryCommands::Check { path } => {
            if !path.exists() {
                eprintln!("Cannot check {}: file not found", path.display());
                std::process::exit(1);
            }
            if let Some(canary) = manager.is_canary(&path) {
                println!("This path is a planted canary");
                println!("ID: {}", canary.id);
                println!("Type: {}", canary.canary_type.name());
                println!("Created: {}", canary.created_at);
                std::process::exit(2);
            }
            println!("Not a planted canary");
        }
    }

    Ok(())
}

fn default_policy_path() -> Result<PathBuf> {
    let home =
        balerx_core::agent::absolute_home_dir().context(balerx_core::agent::HOME_REQUIRED)?;
    Ok(home.join(".balerx").join("policy.yaml"))
}

fn policy_path_from_env() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("BALERX_POLICY") {
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    default_policy_path().ok()
}

const INGEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const INGEST_READ_TIMEOUT: Duration = Duration::from_secs(20);
const INGEST_GLOBAL_TIMEOUT: Duration = Duration::from_secs(30);

fn require_remote_credentials(
    api_url: Option<String>,
    api_key: Option<String>,
    allow_insecure: bool,
) -> Result<(String, String)> {
    let api_url = api_url
        .or_else(|| std::env::var("BALERX_API_URL").ok())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Pass --api-url or set BALERX_API_URL. The CLI stays offline until you opt in."
            )
        })?;
    require_secure_api_url(&api_url, allow_insecure)?;
    let api_key = resolve_api_key(api_key)?;
    Ok((api_url, api_key))
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(|ch| ch == '[' || ch == ']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
        Err(_) => false,
    }
}

fn require_secure_api_url(api_url: &str, allow_insecure: bool) -> Result<()> {
    let uri: ureq::http::Uri = api_url.parse().map_err(|_| {
        anyhow::anyhow!("Could not parse --api-url. Use an https:// URL from Settings.")
    })?;
    let scheme = uri.scheme_str().unwrap_or("");
    let host = uri.host().unwrap_or("");
    if host.is_empty() {
        anyhow::bail!("Could not parse --api-url. Use an https:// URL from Settings.");
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("http") {
        if is_loopback_host(host) || allow_insecure {
            return Ok(());
        }
        anyhow::bail!(
            "Refusing plain HTTP to {host}. That would send the ingest key in the clear. Use https://, a loopback host, or pass --allow-insecure."
        );
    }
    anyhow::bail!(
        "API URL must start with https:// or http://. Use an https:// URL from Settings."
    );
}

fn plain_http_exception(api_url: &str, allow_insecure: bool) -> bool {
    let Ok(uri) = api_url.parse::<ureq::http::Uri>() else {
        return false;
    };
    uri.scheme_str().unwrap_or("").eq_ignore_ascii_case("http")
        && (allow_insecure || is_loopback_host(uri.host().unwrap_or("")))
}

fn ingest_agent(request_url: &str, allow_insecure: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(!plain_http_exception(request_url, allow_insecure))
        .max_redirects(0)
        .timeout_global(Some(INGEST_GLOBAL_TIMEOUT))
        .timeout_connect(Some(INGEST_CONNECT_TIMEOUT))
        .timeout_recv_response(Some(INGEST_READ_TIMEOUT))
        .timeout_recv_body(Some(INGEST_READ_TIMEOUT))
        .http_status_as_error(false)
        .build()
        .into()
}

const MAX_INGEST_REDIRECTS: u32 = 5;

/// Follow a redirect only when the next URL is still an allowed API target.
/// A loopback `http://` request must not be sent on to a public plain-HTTP host.
fn resolve_redirect(current: &str, location: &str, allow_insecure: bool) -> Result<String> {
    let location = location.trim();
    if location.is_empty() || location.contains(['\n', '\r']) {
        anyhow::bail!("Refusing an empty or broken redirect.");
    }
    let next = if starts_with_ignore_ascii_case(location, "https://")
        || starts_with_ignore_ascii_case(location, "http://")
    {
        location.to_string()
    } else {
        let base: ureq::http::Uri = current.parse().map_err(|_| {
            anyhow::anyhow!("Could not parse --api-url. Use an https:// URL from Settings.")
        })?;
        let scheme = base.scheme_str().unwrap_or("");
        let authority = base
            .authority()
            .map_or("", ureq::http::uri::Authority::as_str);
        if authority.is_empty() || scheme.is_empty() {
            anyhow::bail!("Could not parse --api-url. Use an https:// URL from Settings.");
        }
        if let Some(rest) = location.strip_prefix("//") {
            format!("{scheme}://{rest}")
        } else if let Some(path) = location.strip_prefix('/') {
            format!("{scheme}://{authority}/{path}")
        } else {
            let path = base.path();
            let dir = path.rsplit_once('/').map_or("", |(parent, _)| parent);
            format!("{scheme}://{authority}{dir}/{location}")
        }
    };
    require_secure_api_url(&next, allow_insecure)?;
    Ok(next)
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn call_ingest(
    url: &str,
    api_key: &str,
    payload: Option<&serde_json::Value>,
    allow_insecure: bool,
) -> Result<ureq::http::Response<ureq::Body>> {
    let mut current = url.to_string();
    let mut body = payload.cloned();
    for _ in 0..=MAX_INGEST_REDIRECTS {
        let agent = ingest_agent(&current, allow_insecure);
        let authorization = format!("Bearer {api_key}");
        let result = if let Some(payload) = &body {
            agent
                .post(&current)
                .header("Authorization", &authorization)
                .send_json(payload)
        } else {
            agent
                .get(&current)
                .header("Authorization", &authorization)
                .call()
        };
        let mut response = result.map_err(|error| anyhow::anyhow!("Request failed: {error}"))?;
        let status = response.status().as_u16();
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Ok(response);
        }
        let location = response
            .headers()
            .get(ureq::http::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let _ = read_capped_text(&mut response);
        let next = resolve_redirect(&current, &location, allow_insecure)?;
        if matches!(status, 301..=303) {
            body = None;
        }
        current = next;
    }
    anyhow::bail!("Too many redirects.")
}

const RESPONSE_BODY_LIMIT: u64 = 1024 * 1024;

fn read_capped_text(response: &mut ureq::http::Response<ureq::Body>) -> Result<String> {
    let mut body = String::new();
    response
        .body_mut()
        .as_reader()
        .take(RESPONSE_BODY_LIMIT + 1)
        .read_to_string(&mut body)
        .context("Failed to read response body")?;
    if u64::try_from(body.len()).unwrap_or(u64::MAX) > RESPONSE_BODY_LIMIT {
        anyhow::bail!("Response body is larger than 1 MiB");
    }
    Ok(body)
}

fn activity_resource(value: &str) -> String {
    let redacted = balerx_core::redaction::redact_uploaded_text(value);
    balerx_core::lockfile::home_relative(Path::new(&redacted))
}

fn resolve_api_key(api_key: Option<String>) -> Result<String> {
    if let Some(value) = api_key {
        if value == "-" {
            let mut line = String::new();
            let mut stdin = io::stdin().lock();
            stdin.read_line(&mut line)?;
            let key = line.trim().to_string();
            if key.is_empty() {
                anyhow::bail!("No API key was provided on stdin");
            }
            return Ok(key);
        }
        anyhow::bail!(
            "--api-key VALUE is not accepted. It would show up in the process list and shell history.\n\
             Use one of these secure forms instead:\n\
             \n\
             bash/zsh:\n\
               export BALERX_API_KEY=\"<key>\"\n\
               balerx upload --api-url \"<URL>\" --scan scan.json\n\
             \n\
             Or read from stdin:\n\
               printf '%s' \"$BALERX_API_KEY\" | balerx upload --api-url \"<URL>\" --api-key - --scan scan.json\n\
             \n\
             PowerShell:\n\
               $env:BALERX_API_KEY = \"<key>\"\n\
               balerx upload --api-url \"<URL>\" --scan scan.json\n\
             \n\
             Or:\n\
               \"$env:BALERX_API_KEY\" | balerx upload --api-url \"<URL>\" --api-key - --scan scan.json\n\
             \n\
             cmd:\n\
               set \"BALERX_API_KEY=<key>\"\n\
               balerx upload --api-url \"<URL>\" --scan scan.json"
        );
    }
    std::env::var("BALERX_API_KEY")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Set BALERX_API_KEY, or pass --api-key - to read the key from stdin. The CLI stays offline until you opt in."
            )
        })
}

fn apply_scan_filters(
    result: &mut ScanResult,
    exclude: &[PathBuf],
    baseline: Option<&std::path::Path>,
    write_baseline: Option<&std::path::Path>,
    quiet: bool,
) {
    if !exclude.is_empty() {
        result.retain_findings(|finding| !resource_excluded(&finding.affected_resource, exclude));
    }
    if let Some(path) = write_baseline {
        write_baseline_file(path, &result.findings, quiet);
    }
    let Some(baseline_path) = baseline else {
        return;
    };
    let ignored = load_baseline(baseline_path);
    for item in &ignored {
        if !result
            .findings
            .iter()
            .any(|finding| baseline_item_matches(finding, item))
        {
            eprintln!(
                "Baseline entry did not match a finding: {} {}",
                item.rule_id, item.resource
            );
        }
    }
    if ignored.is_empty() {
        return;
    }
    result.retain_findings(|finding| !baseline_matches(finding, &ignored));
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BaselineFile {
    #[serde(default)]
    ignore: Vec<BaselineItem>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BaselineItem {
    rule_id: String,
    resource: String,
}

fn load_baseline(path: &std::path::Path) -> Vec<BaselineItem> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| {
        exit_usage(format!("Could not read file: {}: {error}", path.display()))
    });
    let parsed: BaselineFile = serde_json::from_str(&text).unwrap_or_else(|error| {
        exit_usage(format!(
            "Could not parse baseline {}: {error}. Expected {{\"ignore\":[{{\"rule_id\":\"MCP-REMOTE-001\",\"resource\":\".cursor/mcp.json\"}}]}}",
            path.display()
        ))
    });
    for item in &parsed.ignore {
        if item.resource.trim().is_empty() {
            exit_usage(format!(
                "Could not parse baseline {}: each ignore entry needs a non-empty resource field",
                path.display()
            ));
        }
        if item.rule_id.trim().is_empty() {
            exit_usage(format!(
                "Could not parse baseline {}: each ignore entry needs a non-empty rule_id field",
                path.display()
            ));
        }
    }
    parsed.ignore
}

fn write_baseline_file(path: &std::path::Path, findings: &[Finding], quiet: bool) {
    let mut ignore: Vec<BaselineItem> = findings
        .iter()
        .map(|finding| BaselineItem {
            rule_id: finding.rule_id.code().to_string(),
            resource: finding.affected_resource.clone(),
        })
        .collect();
    ignore.sort_by(|left, right| {
        left.rule_id
            .cmp(&right.rule_id)
            .then_with(|| left.resource.cmp(&right.resource))
    });
    ignore.dedup_by(|left, right| left.rule_id == right.rule_id && left.resource == right.resource);
    let body = serde_json::to_string_pretty(&BaselineFile { ignore })
        .unwrap_or_else(|error| exit_usage(format!("Could not write baseline: {error}")));
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| {
                exit_usage(format!(
                    "Could not write baseline {}: {error}",
                    path.display()
                ))
            });
        }
    }
    std::fs::write(path, body).unwrap_or_else(|error| {
        exit_usage(format!(
            "Could not write baseline {}: {error}",
            path.display()
        ))
    });
    if !quiet {
        println!("Baseline written to: {}", path.display());
    }
}

fn baseline_matches(finding: &Finding, ignored: &[BaselineItem]) -> bool {
    ignored
        .iter()
        .any(|item| baseline_item_matches(finding, item))
}

fn baseline_item_matches(finding: &Finding, item: &BaselineItem) -> bool {
    let rule_ok = RuleId::parse(&item.rule_id) == Some(finding.rule_id);
    if !rule_ok {
        return false;
    }
    let resource = finding.affected_resource.replace('\\', "/");
    let home = balerx_core::lockfile::home_relative(std::path::Path::new(&resource));
    let pattern = item.resource.replace('\\', "/");
    paths_same(&resource, &home, &pattern)
}

fn paths_same(resource: &str, home: &str, pattern: &str) -> bool {
    resource == pattern
        || home == pattern
        || resource.ends_with(&format!("/{pattern}"))
        || home.ends_with(&format!("/{pattern}"))
}

fn resource_excluded(resource: &str, excludes: &[PathBuf]) -> bool {
    let resource = resource.replace('\\', "/");
    let home =
        balerx_core::lockfile::home_relative(std::path::Path::new(&resource)).replace('\\', "/");
    let cwd = std::env::current_dir().ok();
    excludes.iter().any(|exclude| {
        let raw = exclude.to_string_lossy().replace('\\', "/");
        let raw = raw.trim_end_matches('/').to_string();
        if raw.is_empty() {
            return false;
        }
        if is_glob_pattern(&raw) {
            return glob_excludes(&raw, &resource) || glob_excludes(&raw, &home);
        }
        if path_has_prefix(&resource, &raw)
            || path_has_prefix(&home, &raw)
            || resource.ends_with(&format!("/{raw}"))
            || home.ends_with(&format!("/{raw}"))
        {
            return true;
        }
        let Some(cwd) = &cwd else {
            return false;
        };
        let absolute = if exclude.is_absolute() {
            exclude.clone()
        } else {
            cwd.join(exclude)
        };
        let absolute = absolute.to_string_lossy().replace('\\', "/");
        let absolute = absolute.trim_end_matches('/').to_string();
        if path_has_prefix(&resource, &absolute) {
            return true;
        }
        std::path::Path::new(&absolute)
            .canonicalize()
            .is_ok_and(|canon| {
                path_has_prefix(
                    &resource,
                    canon
                        .to_string_lossy()
                        .replace('\\', "/")
                        .trim_end_matches('/'),
                )
            })
    })
}

fn is_glob_pattern(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

fn glob_excludes(pattern: &str, path: &str) -> bool {
    let options = glob::MatchOptions {
        case_sensitive: !cfg!(windows),
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    let Ok(compiled) = glob::Pattern::new(pattern) else {
        return false;
    };
    let trimmed = path.trim_start_matches("./");
    compiled.matches_with(path, options)
        || compiled.matches_with(trimmed, options)
        || compiled.matches_with(trimmed.trim_start_matches('/'), options)
}

fn path_has_prefix(path: &str, prefix: &str) -> bool {
    let path = normalize_compare_path(path);
    let prefix = normalize_compare_path(prefix);
    if prefix.is_empty() {
        return false;
    }
    if cfg!(windows) {
        path.eq_ignore_ascii_case(&prefix)
            || path
                .to_ascii_lowercase()
                .starts_with(&format!("{}/", prefix.to_ascii_lowercase()))
    } else {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    }
}

/// `canonicalize` on Windows keeps the `\\?\` prefix and the original drive
/// letter case. Compare both sides after the same cleanup.
fn normalize_compare_path(value: &str) -> String {
    let slashed = value.replace('\\', "/");
    let stripped = slashed.strip_prefix("//?/").unwrap_or(&slashed);
    let text = if let Some(rest) = stripped.strip_prefix("UNC/") {
        format!("//{rest}")
    } else {
        stripped.to_string()
    };
    let text = text.trim_end_matches('/').to_string();
    let mut chars: Vec<char> = text.chars().collect();
    if chars.len() >= 2 && chars[1] == ':' {
        chars[0] = chars[0].to_ascii_lowercase();
    }
    chars.into_iter().collect()
}

fn run_doctor() -> Result<()> {
    println!("balerx {}", env!("CARGO_PKG_VERSION"));
    let log_path = ActivityLog::default_log().path().to_path_buf();
    let data_dir = log_path
        .parent()
        .and_then(|path| path.parent())
        .map_or_else(|| log_path.clone(), std::path::Path::to_path_buf);
    let writable = std::fs::create_dir_all(&data_dir).is_ok();
    println!(
        "data directory: {} ({})",
        data_dir.display(),
        if writable { "writable" } else { "not writable" }
    );
    let policy_path = policy_path_from_env();
    let mut policy_failed = false;
    match Policy::inspect_file(policy_path.as_deref()) {
        PolicyFile::Missing => match &policy_path {
            Some(path) => println!("policy: {} (built-in default)", path.display()),
            None => println!(
                "policy: {} (built-in default)",
                balerx_core::agent::HOME_REQUIRED
            ),
        },
        PolicyFile::Loaded(policy) => {
            let path = policy_path.as_ref().map_or_else(
                || balerx_core::agent::HOME_REQUIRED.to_string(),
                |path| path.display().to_string(),
            );
            println!("policy: {path} (valid)");
            println!(
                "  fail_open={} timeout_ms={} (effective)",
                policy.global.fail_open, policy.global.timeout_ms
            );
        }
        PolicyFile::Empty { path } => {
            println!("policy: {} (empty)", path.display());
            eprintln!("warning: policy file is empty");
            policy_failed = true;
        }
        PolicyFile::Invalid { path, message } => {
            println!("policy: {} (invalid)", path.display());
            eprintln!("warning: policy file is invalid: {message}");
            policy_failed = true;
        }
    }
    let status = HookInstaller::new().status();
    println!(
        "guard hooks: claude_user={} claude_project={} cursor={}",
        status.claude_user, status.claude_project, status.cursor_user
    );
    println!(
        "activity log: {}",
        ActivityLog::default_log().path().display()
    );
    println!("offline: doctor does not contact the network");
    if !writable {
        anyhow::bail!("The data directory is not writable");
    }
    let home = balerx_core::agent::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let issues = balerx_core::guard::hook_binary_issues(&home);
    if !issues.is_empty() {
        for issue in &issues {
            eprintln!("{issue}");
        }
        anyhow::bail!(
            "Guard hook binary is missing or not executable. Reinstall with: balerx guard install claude-code or balerx guard install cursor"
        );
    }
    if policy_failed {
        anyhow::bail!("Policy file is empty or invalid");
    }
    Ok(())
}

fn loaded_or_default(file: &PolicyFile) -> Policy {
    match file {
        PolicyFile::Loaded(policy) => policy.clone(),
        _ => Policy::default_policy(),
    }
}

struct HookStdin {
    raw: String,
    oversized: bool,
}

fn read_hook_stdin() -> Result<HookStdin> {
    let mut buf = Vec::new();
    let read = io::stdin()
        .take(MAX_HOOK_INPUT_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    let oversized = u64::try_from(read).unwrap_or(u64::MAX) > MAX_HOOK_INPUT_BYTES;
    let raw = if oversized {
        String::new()
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };
    Ok(HookStdin { raw, oversized })
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn evaluate_hook_with_timeout(
    event_type: &str,
    raw: &str,
    policy: &Policy,
    start: Instant,
) -> balerx_core::hook_input::HookOutcome {
    let budget = Duration::from_millis(policy.global.timeout_ms);
    // Wait only the configured budget. Path matching is cached and capped so a
    // normal action finishes in time. An evaluation that does not finish asks,
    // regardless of fail_open.
    let wait = budget.max(Duration::from_millis(25));
    let parsed = serde_json::from_str::<serde_json::Value>(raw);
    let event_owned = event_type.to_string();
    let policy_owned = policy.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let elapsed = elapsed_ms(start);
        let outcome = match parsed {
            Ok(value) => decide_payload(&event_owned, &value, &policy_owned, elapsed),
            Err(_) => decide_unreadable(&event_owned, &policy_owned),
        };
        let _ = tx.send(outcome);
    });
    match rx.recv_timeout(wait) {
        Ok(outcome) => outcome,
        Err(_) => decide_timeout(event_type, policy),
    }
}

fn print_completions(shell: Shell) {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    let mut out = io::stdout();
    match shell {
        Shell::Bash => generate(Bash, &mut cmd, &name, &mut out),
        Shell::Zsh => generate(Zsh, &mut cmd, &name, &mut out),
        Shell::Fish => generate(Fish, &mut cmd, &name, &mut out),
        Shell::Powershell => generate(PowerShell, &mut cmd, &name, &mut out),
    }
}

fn guard_hooks_installed(home: &std::path::Path) -> bool {
    [
        home.join(".cursor").join("hooks.json"),
        home.join(".claude").join("settings.json"),
    ]
    .into_iter()
    .any(|path| std::fs::read_to_string(path).is_ok_and(|text| text.contains("balerx")))
}

fn drift_json(drift: &DriftType) -> serde_json::Value {
    let (kind, server, agent) = match drift {
        DriftType::NewAgent(_) => ("new_agent", None, None),
        DriftType::RemovedAgent(_) => ("removed_agent", None, None),
        DriftType::AgentVersionChanged { .. } => ("agent_version_changed", None, None),
        DriftType::NewMcpServer { server, agent } => (
            "new_mcp_server",
            Some(server.as_str()),
            Some(agent.as_str()),
        ),
        DriftType::RemovedMcpServer { server, agent } => (
            "removed_mcp_server",
            Some(server.as_str()),
            Some(agent.as_str()),
        ),
        DriftType::McpVersionChanged { server, .. } => {
            ("mcp_version_changed", Some(server.as_str()), None)
        }
        DriftType::McpCommandChanged { server, .. } => {
            ("mcp_command_changed", Some(server.as_str()), None)
        }
        DriftType::McpArgsChanged { server } => ("mcp_args_changed", Some(server.as_str()), None),
        DriftType::McpUrlChanged { server, .. } => ("mcp_url_changed", Some(server.as_str()), None),
        DriftType::McpAuthChanged { server } => ("mcp_auth_changed", Some(server.as_str()), None),
        DriftType::ConfigHashChanged { agent } => {
            ("config_hash_changed", None, Some(agent.as_str()))
        }
        DriftType::AutoApproveChanged { agent, .. } => {
            ("auto_approve_changed", None, Some(agent.as_str()))
        }
        DriftType::HooksDisabled { agent } => ("hooks_disabled", None, Some(agent.as_str())),
    };
    serde_json::json!({
        "kind": kind,
        "rule_id": drift.rule_id(),
        "message": drift.message(),
        "server": server,
        "agent": agent,
    })
}

fn install_policy_yaml(yaml: &str, path: &std::path::Path, raw: bool) -> Result<()> {
    let policy = Policy::from_yaml_str(yaml)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if raw {
        std::fs::write(path, yaml)
            .with_context(|| format!("Failed to write policy file: {}", path.display()))
    } else {
        policy.to_file(path)
    }
}

fn run_policy_pull(
    api_url: Option<String>,
    api_key: Option<String>,
    output: Option<PathBuf>,
    allow_insecure: bool,
    raw: bool,
) -> Result<()> {
    let (api_url, api_key) = require_remote_credentials(api_url, api_key, allow_insecure)?;
    let base = api_url.trim_end_matches('/');
    let policy_url = format!("{base}/v1/ingest/policy");
    let mut response = call_ingest(&policy_url, &api_key, None, allow_insecure)
        .map_err(|error| anyhow::anyhow!("Policy pull failed: {error}"))?;
    finish_ingest_response("Policy pull", &mut response)?;
    let yaml = read_capped_text(&mut response).context("Failed to read organization policy")?;
    let path = match output {
        Some(path) => path,
        None => default_policy_path()?,
    };
    install_policy_yaml(&yaml, &path, raw)?;
    println!("Wrote organization policy to {}", path.display());
    Ok(())
}

fn nonempty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

fn json_string(input: &serde_json::Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        input
            .get(*key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    })
}

fn machine_name() -> String {
    if let Ok(name) = hostname::get() {
        if let Ok(text) = name.into_string() {
            if !text.is_empty() {
                return text;
            }
        }
    }
    nonempty_env("HOSTNAME")
        .or_else(|| nonempty_env("COMPUTERNAME"))
        .unwrap_or_else(|| "unknown".to_string())
}

fn guard_activity_metadata(
    input: &serde_json::Value,
    extra: &serde_json::Value,
) -> serde_json::Value {
    let mut context = serde_json::Map::new();
    context.insert("machine".to_string(), serde_json::json!(machine_name()));
    context.insert("os".to_string(), serde_json::json!(std::env::consts::OS));
    if let Some(user) = json_string(input, &["user", "username"])
        .or_else(|| nonempty_env("USER"))
        .or_else(|| nonempty_env("USERNAME"))
    {
        context.insert("user".to_string(), serde_json::Value::String(user));
    }
    let cwd = json_string(input, &["cwd", "working_directory", "workingDirectory"]).or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok())
    });
    if let Some(cwd) = cwd {
        context.insert(
            "cwd".to_string(),
            serde_json::Value::String(activity_resource(&cwd)),
        );
    }
    if let Some(object) = extra.as_object() {
        for (key, value) in object {
            context.insert(key.clone(), value.clone());
        }
    }
    serde_json::Value::Object(context)
}

fn hostname_label() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn chrono_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis())
}

fn attach_fleet(payload: &mut serde_json::Value, lockfile: Option<&PathBuf>) -> Result<()> {
    let home = balerx_core::agent::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let mut drift = Vec::new();
    let mut mcp_servers = Vec::new();
    if let Some(path) = lockfile {
        let saved = Lockfile::from_file(path)?;
        let current = discovered_lockfile();
        for item in saved.diff(&current) {
            if let DriftType::NewMcpServer { server, .. } = &item {
                mcp_servers.push(server.clone());
            }
            drift.push(drift_json(&item));
        }
        for server in current.mcp_servers {
            mcp_servers.push(server.name);
        }
    }
    if let Some(object) = payload.as_object_mut() {
        object.insert(
            "fleet".to_string(),
            serde_json::json!({
                "drift": drift,
                "guard_hooks_installed": guard_hooks_installed(&home),
                "mcp_servers": mcp_servers,
            }),
        );
    }
    Ok(())
}

fn run_upload(
    api_url: Option<String>,
    api_key: Option<String>,
    scan: Option<&PathBuf>,
    activity_log: Option<PathBuf>,
    lockfile: Option<&PathBuf>,
    allow_insecure: bool,
) -> Result<()> {
    let (api_url, api_key) = require_remote_credentials(api_url, api_key, allow_insecure)?;

    if scan.is_none() && activity_log.is_none() && lockfile.is_none() {
        anyhow::bail!("Provide --scan, --activity-log, and/or --lockfile");
    }

    let base = api_url.trim_end_matches('/');
    if scan.is_some() || lockfile.is_some() {
        let mut payload = if let Some(path) = &scan {
            let text = read_user_file(path)?;
            serde_json::from_str(&text)
                .with_context(|| format!("Could not parse JSON in {}", path.display()))?
        } else {
            serde_json::json!({
                "scan_id": format!("drift-{}", chrono_millis()),
                "device": { "hostname": hostname_label() },
                "summary": {},
                "agents": [],
                "findings": []
            })
        };
        attach_fleet(&mut payload, lockfile)?;
        let redacted_payload = balerx_core::redaction::redact_evidence_value(&payload);
        post_json(
            &format!("{base}/v1/ingest/scans"),
            &api_key,
            &redacted_payload,
            allow_insecure,
        )?;
        if let Some(path) = &scan {
            println!("Uploaded scan {}", path.display());
        } else {
            println!("Uploaded lockfile drift");
        }
    }

    if let Some(path) = activity_log {
        let events = metadata_activity_events(&read_user_file(&path)?)?;
        let chunks = chunk_activity_events(&events)?;
        let url = format!("{base}/v1/ingest/activity");
        for chunk in &chunks {
            post_json(&url, &api_key, chunk, allow_insecure)?;
        }
        println!(
            "Uploaded {} activity events from {} in {} request{}",
            events.len(),
            path.display(),
            chunks.len(),
            if chunks.len() == 1 { "" } else { "s" }
        );
    }

    Ok(())
}

/// Monitor ingest JSON/protobuf cap. Keep activity chunks strictly at or under this size.
const INGEST_BODY_LIMIT_BYTES: usize = 5 * 1024 * 1024;
const ACTIVITY_CHUNK_MAX_EVENTS: usize = 512;
const ACTIVITY_PAYLOAD_PREFIX_LEN: usize = "{\"events\":[".len();
const ACTIVITY_PAYLOAD_SUFFIX_LEN: usize = "]}".len();

fn chunk_activity_events(events: &[serde_json::Value]) -> Result<Vec<serde_json::Value>> {
    if events.is_empty() {
        return Ok(vec![serde_json::json!({ "events": [] })]);
    }
    let encoded = events
        .iter()
        .map(serde_json::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let wrapper = ACTIVITY_PAYLOAD_PREFIX_LEN + ACTIVITY_PAYLOAD_SUFFIX_LEN;
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < encoded.len() {
        if wrapper + encoded[start].len() > INGEST_BODY_LIMIT_BYTES {
            anyhow::bail!(
                "An activity event is larger than the 5 MB ingest limit. Shorten that event and retry."
            );
        }
        let mut bytes = wrapper + encoded[start].len();
        let mut end = start + 1;
        while end < encoded.len()
            && end - start < ACTIVITY_CHUNK_MAX_EVENTS
            && bytes + 1 + encoded[end].len() <= INGEST_BODY_LIMIT_BYTES
        {
            bytes += 1 + encoded[end].len();
            end += 1;
        }
        chunks.push(serde_json::json!({ "events": events[start..end] }));
        start = end;
    }
    Ok(chunks)
}

fn metadata_activity_events(contents: &str) -> Result<Vec<serde_json::Value>> {
    let mut events = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut event: serde_json::Value = serde_json::from_str(line)?;
        if let Some(object) = event.as_object_mut() {
            object.remove("tool_args");
            if let Some(text) = object.get("resource").and_then(serde_json::Value::as_str) {
                let shown = activity_resource(text);
                object.insert("resource".to_string(), serde_json::Value::String(shown));
            }
            if let Some(metadata) = object
                .get_mut("metadata")
                .and_then(|value| value.as_object_mut())
            {
                if let Some(cwd) = metadata.get("cwd").and_then(serde_json::Value::as_str) {
                    let shown = activity_resource(cwd);
                    metadata.insert("cwd".to_string(), serde_json::Value::String(shown));
                }
            }
        }
        events.push(balerx_core::redaction::redact_evidence_value(&event));
    }
    Ok(events)
}

fn read_user_file(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path)
        .with_context(|| format!("Could not read file: {}", path.display()))
}

fn missing_ingest_scope(body: &str) -> Option<String> {
    let json: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    json.get("scope")?
        .as_str()
        .filter(|scope| !scope.is_empty())
        .map(str::to_string)
}

fn ingest_http_failure(action: &str, status: u16, body: &str) -> anyhow::Error {
    if status == 401 {
        return anyhow::anyhow!(
            "{action} failed: the server rejected the API key (HTTP 401). Check BALERX_API_KEY."
        );
    }
    if status == 403 {
        if let Some(scope) = missing_ingest_scope(body) {
            return anyhow::anyhow!(
                "{action} failed: This key is missing the {scope} permission. Create a key with it in Settings."
            );
        }
        return anyhow::anyhow!(
            "{action} failed: this API key is missing a required permission (HTTP 403). Check the key scopes in Settings."
        );
    }
    anyhow::anyhow!("{action} failed: http status: {status}")
}

fn finish_ingest_response(
    action: &str,
    response: &mut ureq::http::Response<ureq::Body>,
) -> Result<()> {
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(());
    }
    let body = read_capped_text(response).unwrap_or_default();
    Err(ingest_http_failure(action, status, &body))
}

fn post_json(
    url: &str,
    api_key: &str,
    payload: &serde_json::Value,
    allow_insecure: bool,
) -> Result<()> {
    let mut response = call_ingest(url, api_key, Some(payload), allow_insecure)
        .map_err(|error| anyhow::anyhow!("Upload failed: {error}"))?;
    finish_ingest_response("Upload", &mut response)
}

#[cfg(test)]
mod upload_tests {
    use super::{
        activity_resource, call_ingest, chunk_activity_events, guard_activity_metadata,
        guard_hooks_installed, ingest_http_failure, install_policy_yaml, is_loopback_host,
        metadata_activity_events, path_has_prefix, plain_http_exception, require_secure_api_url,
        resolve_redirect, ACTIVITY_CHUNK_MAX_EVENTS, INGEST_BODY_LIMIT_BYTES,
        INGEST_CONNECT_TIMEOUT, INGEST_GLOBAL_TIMEOUT, INGEST_READ_TIMEOUT,
    };
    use std::fs;
    use std::time::Duration;

    #[test]
    fn activity_metadata_keeps_endpoint_context() {
        let input = serde_json::json!({
            "cwd": "/Users/demo/acme",
            "user": "demo",
            "command": "pwd"
        });
        let metadata = guard_activity_metadata(
            &input,
            &serde_json::json!({ "matched_rule": "deny_env_files" }),
        );
        let expected_cwd =
            balerx_core::lockfile::home_relative(std::path::Path::new("/Users/demo/acme"));
        assert_eq!(metadata["cwd"], expected_cwd);
        assert_eq!(metadata["user"], "demo");
        assert_eq!(metadata["os"], std::env::consts::OS);
        assert_eq!(metadata["matched_rule"], "deny_env_files");
        assert!(metadata["machine"]
            .as_str()
            .is_some_and(|name| !name.is_empty()));
    }

    #[test]
    fn missing_scope_403_prints_a_plain_message() {
        let error = ingest_http_failure(
            "Upload",
            403,
            r#"{"statusCode":403,"message":"This key cannot upload scans. It needs the scan:upload scope.","scope":"scan:upload","id":"must-not-leak"}"#,
        );
        let text = error.to_string();
        assert_eq!(
            text,
            "Upload failed: This key is missing the scan:upload permission. Create a key with it in Settings."
        );
        assert!(!text.contains("must-not-leak"));
        assert!(!text.contains('{'));
    }

    #[test]
    fn unknown_key_401_does_not_print_the_response_body() {
        let text = ingest_http_failure(
            "Upload",
            401,
            r#"{"statusCode":401,"message":"Invalid ingest API key.","scope":"scan:upload"}"#,
        )
        .to_string();
        assert!(text.contains("the server rejected the API key (HTTP 401)"));
        assert!(!text.contains("scan:upload"));
        assert!(!text.contains('{'));
    }

    #[test]
    fn drops_tool_arguments_before_upload() {
        let input = r#"{"event_type":"tool","action":"read","tool_args":{"secret":"x"}}
{"event_type":"decision","decision":"allow"}
"#;
        let events = metadata_activity_events(input).expect("parse activity log");
        assert_eq!(events.len(), 2);
        assert!(events[0].get("tool_args").is_none());
        assert_eq!(events[0]["action"], "read");
        assert_eq!(events[1]["decision"], "allow");
    }

    #[test]
    fn activity_upload_redacts_urls_assignments_and_home_paths() {
        let marker = "fake-password-1234";
        let home = balerx_core::agent::home_dir().expect("home");
        let file = home.join("notes.txt");
        let url = format!("postgres://app:{marker}@db.example/app");
        let line = serde_json::json!({
            "resource": url,
            "tool_args": {"command": format!("TOKEN={marker}")},
            "metadata": {"cwd": file.to_string_lossy()}
        });
        let events = metadata_activity_events(&line.to_string()).expect("events");
        let encoded = events[0].to_string();
        assert!(events[0].get("tool_args").is_none());
        assert!(!encoded.contains(marker), "{encoded}");
        assert!(encoded.contains("postgres://db.example/app"), "{encoded}");
        let cwd = events[0]["metadata"]["cwd"].as_str().expect("cwd");
        assert!(cwd.starts_with("~/"), "{cwd}");
        assert!(!cwd.contains(&home.to_string_lossy().to_string()));
    }

    #[test]
    fn activity_resource_redacts_a_shell_assignment() {
        let shown = activity_resource("bash -c TOKEN=fake-password-1234");
        assert!(!shown.contains("fake-password-1234"), "{shown}");
        assert!(shown.contains("[REDACTED]"));
    }

    #[test]
    fn plain_http_is_only_for_loopback_or_the_insecure_flag() {
        assert!(!plain_http_exception("https://example.test/v1", false));
        assert!(!plain_http_exception("http://example.test/v1", false));
        assert!(plain_http_exception("http://example.test/v1", true));
        assert!(plain_http_exception("http://127.0.0.1:9/v1", false));
        assert!(plain_http_exception("http://localhost/v1", false));
    }

    #[test]
    fn loopback_redirect_to_non_loopback_http_is_refused() {
        let error = resolve_redirect(
            "http://127.0.0.1:9/v1/ingest/policy",
            "http://example.test/v1/ingest/policy",
            false,
        )
        .expect_err("public http");
        assert!(error.to_string().contains("Refusing plain HTTP"), "{error}");
        let https = resolve_redirect("http://127.0.0.1:9/v1", "https://balerxgate.com/v1", false)
            .expect("https redirect");
        assert_eq!(https, "https://balerxgate.com/v1");
        let stay = resolve_redirect("http://127.0.0.1:9/v1", "http://localhost:9/v1/next", false)
            .expect("loopback redirect");
        assert!(stay.starts_with("http://localhost:9/"), "{stay}");
    }

    #[test]
    fn ingest_stops_before_following_a_public_http_redirect() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(false).expect("blocking");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 1024];
            let _ = socket.read(&mut buf);
            let body = b"HTTP/1.1 302 Found\r\nLocation: http://example.test/v1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            socket.write_all(body).expect("write");
        });
        let url = format!("http://127.0.0.1:{port}/v1/ingest/policy");
        let error = call_ingest(&url, "test-key", None, false).expect_err("redirect");
        assert!(error.to_string().contains("Refusing plain HTTP"), "{error}");
        server.join().expect("server");
    }

    #[test]
    fn exclude_match_strips_the_windows_verbatim_prefix() {
        assert!(path_has_prefix(
            r"C:\proj\.cursor\mcp.json",
            r"\\?\C:\proj\.cursor"
        ));
        assert!(path_has_prefix(
            r"\\?\C:\proj\.cursor\mcp.json",
            r"c:\proj\.cursor"
        ));
        assert!(!path_has_prefix(
            r"C:\proj\other\mcp.json",
            r"\\?\C:\proj\.cursor"
        ));
    }

    #[test]
    fn oversized_policy_is_rejected_before_it_is_written() {
        let path = std::env::temp_dir().join(format!("balerx-policy-huge-{}", std::process::id()));
        let yaml = format!("version: {}\n", "x".repeat(1024 * 1024));
        let error = install_policy_yaml(&yaml, &path, false).expect_err("size");
        assert!(error.to_string().contains("1 MiB"), "{error}");
        assert!(!path.exists());
        let raw_error = install_policy_yaml(&yaml, &path, true).expect_err("raw size");
        assert!(raw_error.to_string().contains("1 MiB"), "{raw_error}");
        assert!(!path.exists());
    }

    #[test]
    fn config_resource_under_home_drops_the_account_name() {
        let home = balerx_core::agent::home_dir().expect("home");
        let path = home.join(format!("balerx-scan-resource-{}.json", std::process::id()));
        fs::write(&path, "{}\n").expect("write");
        let shown = super::config_resource(&path);
        assert!(
            shown.starts_with("~/") || shown.starts_with(".cursor"),
            "{shown}"
        );
        assert!(
            !shown.contains(&home.to_string_lossy().to_string()),
            "{shown}"
        );
        fs::remove_file(&path).ok();
    }

    #[test]
    fn invalid_policy_yaml_is_not_written() {
        let path =
            std::env::temp_dir().join(format!("balerx-policy-invalid-{}", std::process::id()));
        let error = install_policy_yaml("version: [\n", &path, false);
        assert!(error.is_err());
        assert!(!path.exists());
        let raw_error = install_policy_yaml("version: [\n", &path, true);
        assert!(raw_error.is_err());
        assert!(!path.exists());
    }

    #[test]
    fn writes_a_valid_organization_policy() {
        let path = std::env::temp_dir().join(format!("balerx-policy-valid-{}", std::process::id()));
        let yaml = r#"
version: "1.0.0"
global:
  fail_open: true
  timeout_ms: 50
rules: []
"#;
        install_policy_yaml(yaml, &path, false).expect("write policy");
        let saved = fs::read_to_string(&path).expect("read policy");
        assert!(saved.contains("version"));
        fs::remove_file(path).expect("remove policy");
    }

    #[test]
    fn raw_policy_keeps_server_bytes_and_default_reserializes() {
        let dir = std::env::temp_dir().join(format!(
            "balerx-policy-raw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let yaml = "\
# keep this comment
version: \"1.0.0\"
global:
  fail_open: true
  timeout_ms: 50
rules:
  - id: deny_env_files
    description: Deny reading .env files
    enabled: true
    action: deny
    conditions:
      - type: path_pattern
        pattern: '**/.env'
";
        let rewritten = dir.join("rewritten.yaml");
        let raw = dir.join("raw.yaml");
        install_policy_yaml(yaml, &rewritten, false).expect("rewrite");
        install_policy_yaml(yaml, &raw, true).expect("raw");
        let rewritten_body = fs::read_to_string(&rewritten).expect("read rewritten");
        let raw_body = fs::read_to_string(&raw).expect("read raw");
        assert_ne!(rewritten_body, yaml, "default pull must re-serialize");
        assert!(
            !rewritten_body.contains("keep this comment"),
            "re-serialization drops comments: {rewritten_body}"
        );
        assert_eq!(raw_body, yaml);
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn guard_hook_marker_is_local_only() {
        let dir = std::env::temp_dir().join(format!("balerx-hooks-{}", std::process::id()));
        fs::create_dir_all(dir.join(".cursor")).expect("mkdir");
        fs::write(
            dir.join(".cursor").join("hooks.json"),
            r#"{"command":"other"}"#,
        )
        .expect("write hooks");
        assert!(!guard_hooks_installed(&dir));
        fs::write(
            dir.join(".cursor").join("hooks.json"),
            r#"{"command":"balerx"}"#,
        )
        .expect("write balerx hooks");
        assert!(guard_hooks_installed(&dir));
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn activity_chunks_split_by_count() {
        let events: Vec<_> = (0..=ACTIVITY_CHUNK_MAX_EVENTS)
            .map(|i| serde_json::json!({ "i": i }))
            .collect();
        let chunks = chunk_activity_events(&events).expect("chunk");
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            chunks[0]["events"].as_array().expect("events").len(),
            ACTIVITY_CHUNK_MAX_EVENTS
        );
        assert_eq!(chunks[1]["events"].as_array().expect("events").len(), 1);
        for chunk in &chunks {
            let bytes = serde_json::to_vec(chunk).expect("serialize");
            assert!(bytes.len() <= INGEST_BODY_LIMIT_BYTES);
        }
    }

    #[test]
    fn activity_chunks_split_by_serialized_bytes() {
        let blob = "x".repeat(INGEST_BODY_LIMIT_BYTES / 2);
        let events = vec![
            serde_json::json!({ "blob": blob }),
            serde_json::json!({ "blob": blob }),
            serde_json::json!({ "blob": blob }),
        ];
        let chunks = chunk_activity_events(&events).expect("chunk");
        assert!(chunks.len() >= 2);
        for chunk in &chunks {
            let bytes = serde_json::to_vec(chunk).expect("serialize");
            assert!(bytes.len() <= INGEST_BODY_LIMIT_BYTES);
        }
    }

    #[test]
    fn a_single_oversize_activity_event_fails() {
        let event = serde_json::json!({ "blob": "x".repeat(INGEST_BODY_LIMIT_BYTES) });
        let error = chunk_activity_events(&[event]).expect_err("oversize");
        assert!(error.to_string().contains("5 MB ingest limit"));
    }

    #[test]
    fn loopback_hosts_include_localhost_and_loopback_ips() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("::ffff:127.0.0.1"));
        assert!(!is_loopback_host("192.0.2.1"));
        assert!(!is_loopback_host("example.com"));
        assert!(!is_loopback_host("0.0.0.0"));
    }

    #[test]
    fn remote_http_api_url_is_refused_unless_allow_insecure() {
        let error = require_secure_api_url("http://192.0.2.1", false).expect_err("remote http");
        let text = error.to_string();
        assert!(text.contains("Refusing plain HTTP to 192.0.2.1"));
        assert!(text.contains("--allow-insecure"));
        require_secure_api_url("http://192.0.2.1", true).expect("allow-insecure");
        require_secure_api_url("http://127.0.0.1:9", false).expect("loopback http");
        require_secure_api_url("http://localhost", false).expect("localhost http");
        require_secure_api_url("https://192.0.2.1", false).expect("https remote");
        require_secure_api_url("https://example.invalid", false).expect("https host");
    }

    #[test]
    fn ingest_timeouts_keep_unreachable_hosts_under_thirty_seconds() {
        assert_eq!(INGEST_CONNECT_TIMEOUT, Duration::from_secs(10));
        assert_eq!(INGEST_READ_TIMEOUT, Duration::from_secs(20));
        assert_eq!(INGEST_GLOBAL_TIMEOUT, Duration::from_secs(30));
        assert!(INGEST_CONNECT_TIMEOUT <= INGEST_GLOBAL_TIMEOUT);
        assert!(INGEST_READ_TIMEOUT <= INGEST_GLOBAL_TIMEOUT);
    }
}

#[cfg(test)]
mod diff_tests {
    use super::drift_change_noun;

    #[test]
    fn one_drift_uses_singular_change() {
        assert_eq!(drift_change_noun(1), "change");
        assert_eq!(drift_change_noun(2), "changes");
    }
}
