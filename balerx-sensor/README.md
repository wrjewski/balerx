# Balerx Gate scanner

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/wrjewski/balerx/blob/main/LICENSE)
[![Release](https://img.shields.io/github/v/release/wrjewski/balerx)](https://github.com/wrjewski/balerx/releases)

This file is the `balerx-sensor` crate README. The same user guide is the root README of https://github.com/wrjewski/balerx.

Balerx Gate's scanner is a local, metadata-only check for AI coding agents. `balerx` looks on your machine for known agents and for risky settings in their config: unpinned MCP packages (including `pipx`, `bunx`, `pnpm dlx`, and `deno run https`), plain HTTP endpoints, remote servers with no credentials (URL userinfo counts as credentials), broad filesystem access, and secrets sitting in those files. It is Apache-2.0. An optional hosted dashboard can receive a scan or a Guard activity log only after you pass an API URL and an ingest key from that dashboard.

The scanner does not start MCP servers. It does not read your prompts. A normal scan never leaves the machine.

## Privacy

`balerx scan` reads agent config files it can open, plus the current directory when it looks for suspicious instruction text. Findings store a redacted secret (a short prefix and `REDACTED`) rather than the secret itself. Credentials in MCP server URLs, meaning userinfo and sensitive query parameters, are redacted in terminal, JSON, SARIF, HTML, the lockfile, and upload. Userinfo is taken from the `@` in the authority only, so a path such as `/pkg@latest` stays. A `/` inside what looks like userinfo ends the authority, so that value is a path and is not redacted. Values that appear only in a URL path are not redacted.

Prompt text is not collected. Tool-argument capture is off. The activity log is metadata: time, agent, action, a resource (a file path or a URL), and the allow or deny decision. Each line's `metadata` also records `machine` (hostname), `user` (the OS user), `os` (the OS family), and `cwd` (the working directory, home-relative as `~/...`). Shell commands are redacted before they are stored, before `balerx log` prints them, and again before upload. Paths under the home directory are stored home-relative (`~/...`). `balerx upload` deletes `tool_args` from each log line and redacts secrets in the remaining fields. An opt-in activity upload still sends `metadata.machine`, `metadata.user`, `metadata.os`, and `metadata.cwd`. This version has no flag that turns prompt or tool-argument capture on.

A scan JSON `device` object records `hostname`, `platform` (OS family: `linux`, `macos`, or `windows`), `os_version`, `id` (null in this version), and `balerx_version`. `balerx scan --redact-device` (alias `--no-device`) replaces `hostname` and `os_version` with `[REDACTED]` and clears `id` in that run's terminal report, JSON (`--json` and `--format json`), and HTML. `platform` and `balerx_version` stay. `balerx log view --json` prints the newest window as a JSON array. `balerx log view --json-out FILE` writes that window as JSON lines. `--redact-device` replaces `machine`, `user`, and `cwd` with `[REDACTED]` in both. The text view does not print those fields. `os` stays. The activity log on disk is not changed. `balerx upload --scan` sends the device fields in the file you pass: `hostname`, `platform`, `os_version`, `id` when set, and `balerx_version`. It does not put a hostname back into a file written with `--redact-device`. A lockfile-only upload sends `device.hostname` from this machine. `balerx upload --activity-log` sends `metadata.machine`, `metadata.user`, `metadata.os`, and `metadata.cwd`.

Nothing is uploaded unless you run `balerx upload` or `balerx policy pull` with an API URL and an API key. `balerx version --check` and `balerx self-update --check` are the only other network commands. Each sends one HTTPS GET to the public GitHub releases API and includes no account or machine data. They do not run unless you pass `--check`.

## Install

Supported platforms are Windows, macOS, and Linux x86_64 / aarch64. The commands are the same on each. Prebuilt binaries are GitHub Releases. The current scanner version is 0.2.1.

Linux prebuilt archives are GNU (`*-unknown-linux-gnu`) and need **glibc 2.38 or newer**. That matches Ubuntu 24.04, Debian 13, Fedora 39, and newer. Ubuntu 22.04, Debian 12, RHEL / Rocky / AlmaLinux 9, Amazon Linux 2023, and Alpine (musl) cannot run the GNU binary; use a static musl build (not published) or build from source. `install.sh` checks this before it downloads and stops with that list when the C library is too old or is musl.

### Prebuilt binary

The scripts download only from `https://github.com/wrjewski/balerx/releases/`. `BALERX_REPO`, `BALERX_GITHUB_REPO`, and `BALERX_RELEASE_BASE_URL` are ignored; the installer prints a warning if any of them is set. `BALERX_RELEASE_BASE_URL` cannot retarget downloads. Set `BALERX_VERSION` to any `vX.Y.Z` release tag (the leading `v` is optional) to pin a release; anything else is rejected. The Installed screen banner shows that tag. The script checks `SHA256SUMS` from that same GitHub release before it copies the binary. A missing tag (HTTP 404), a network failure, and a checksum mismatch or a missing checksum line each print their own error and stop. When `cosign` is on `PATH`, it verifies `SHA256SUMS.bundle` against the wrjewski/balerx release workflow for that exact tag. When `cosign` is missing and `gh` can verify artifact attestations, the script uses `gh attestation verify` with the release workflow and the same tag. When `cosign` is missing, the script also prints the `cosign verify-blob` command. The checksum check still has to match. `install.sh` refuses to download when `HOME` is unset. Git Bash (MINGW, MSYS, and Cygwin) installs `balerx.exe`. After install, the script runs `balerx --version`.

Linux or macOS, into `$HOME/.local/bin`. The script is saved outside the current directory. This is the same command `balerx self-update` prints:

```bash
f="$(mktemp "${TMPDIR:-/tmp}/balerx-install.XXXXXX")" && curl -fsSL https://raw.githubusercontent.com/wrjewski/balerx/main/install.sh -o "$f" && sh "$f"
balerx --version
```

Pin the installer itself to a git tag (the script in that tree). Replace `v0.2.0` with the release you want:

```bash
f="$(mktemp "${TMPDIR:-/tmp}/balerx-install.XXXXXX")" && curl -fsSL https://raw.githubusercontent.com/wrjewski/balerx/v0.2.0/install.sh -o "$f" && sh "$f"
```

https://balerxgate.com/install.sh is the same script as the GitHub copy (cached about five minutes). Prefer a tag URL when you need a pinned script.

Check the installer script against `SHA256SUMS` from that same release. Current published releases hash the platform archives only. Starting with the next scanner tag, `SHA256SUMS` also lists `install.sh` and `install.ps1`, and those files are attached to the GitHub Release:

```bash
TAG=v0.2.0
curl -fsSL "https://raw.githubusercontent.com/wrjewski/balerx/${TAG}/install.sh" -o install.sh
# After a release that includes install.sh in SHA256SUMS:
# curl -fsSL "https://github.com/wrjewski/balerx/releases/download/${TAG}/SHA256SUMS" -o SHA256SUMS
# grep ' install.sh$' SHA256SUMS | sha256sum -c
sha256sum install.sh
```

Windows, into `%LOCALAPPDATA%\balerx` (`balerx.exe`).

The simplest command works from any directory, including an elevated PowerShell started in `C:\Windows\System32`:

```powershell
irm -UseBasicParsing https://balerxgate.com/install.ps1 | iex
balerx --version
```

https://balerxgate.com/install.ps1 is the same script as the GitHub copy. `irm ... | iex` adds `balerx` to this window.

`balerx self-update` prints this command. It saves a new file under `$env:TEMP` and does not write `install.ps1` into the current directory. `if ($?)` runs the installer only when the download succeeds:

```powershell
$f = Join-Path $env:TEMP ("balerx-install-" + [guid]::NewGuid() + ".ps1"); Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/wrjewski/balerx/main/install.ps1" -OutFile $f -ErrorAction Stop; if ($?) { powershell -ExecutionPolicy Bypass -File $f }
```

`-ExecutionPolicy Bypass` applies only to that one installer process. That process updates its own `PATH`. This window does not, so open a new terminal afterward, or use `irm ... | iex`.

The archive names are `balerx-x86_64-unknown-linux-gnu.tar.gz`, `balerx-aarch64-unknown-linux-gnu.tar.gz`, `balerx-x86_64-apple-darwin.tar.gz`, `balerx-aarch64-apple-darwin.tar.gz`, `balerx-x86_64-pc-windows-msvc.zip`, and `balerx-aarch64-pc-windows-msvc.zip`. The Windows executable is not Authenticode-signed. `SHA256SUMS` is signed with keyless Sigstore (`SHA256SUMS.bundle` on the same GitHub Release). See Troubleshooting for SmartScreen.

### Verify a release with cosign

Every GitHub Release attaches `SHA256SUMS` and `SHA256SUMS.bundle`. Cosign is optional: the installer checks the sums always, and verifies the bundle only when `cosign` is on `PATH`. To verify by hand (this is the command the installer prints; `v0.2.0` is a published tag — use the tag you downloaded):

```bash
curl -fsSL https://github.com/wrjewski/balerx/releases/download/v0.2.0/SHA256SUMS -o SHA256SUMS
curl -fsSL https://github.com/wrjewski/balerx/releases/download/v0.2.0/SHA256SUMS.bundle -o SHA256SUMS.bundle
cosign verify-blob --bundle SHA256SUMS.bundle --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github.com/wrjewski/balerx/\.github/workflows/release\.yml@refs/tags/v0\.2\.0$' SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

This command needs **cosign v3** (for example 3.1.4). Cosign v2 (for example 2.4.1) fails with `bundle does not contain cert`.

The identity regexp is the release workflow at that exact tag. Later tags use the same files and the same issuer; replace `v0.2.0` / `v0\.2\.0` with that tag. If `cosign` is missing, `gh attestation verify` of the archive with `--repo wrjewski/balerx --signer-workflow wrjewski/balerx/.github/workflows/release.yml --source-ref refs/tags/v0.2.0` is the fallback the installer uses.

### Build from source

Install [rustup](https://rustup.rs/). The `balerx-sensor/rust-toolchain.toml` file selects Rust 1.95.0, which `rustup` installs when you build inside that directory.

From any directory:

```bash
cargo install --git https://github.com/wrjewski/balerx.git --path balerx-sensor/crates/balerx-cli
```

If you already have the repository, build in this directory (`balerx-sensor`):

```bash
cargo build --locked --release
./target/release/balerx --version
```

On Windows, from `balerx-sensor`:

```powershell
cargo build --locked --release
.\target\release\balerx.exe --version
```

`balerx 0.2.1` is the expected first line. Add `target/release` to your `PATH`, or copy the binary to a directory already on `PATH`.

`balerx setup` and `balerx policy init` print a banner before the checklist. A color terminal at least 70 columns wide shows the dragon mark and a BALERX GATE wordmark. A narrower terminal prints one line. `NO_COLOR`, `--no-color`, and a pipe print this plain text. `balerx scan`, `balerx hook`, `--help`, and `--version` leave the banner out. The installers print the same banner on the Installed screen.

```text
Balerx Gate
Security for AI agents
v0.2.1
```

## Quick start

Run the scan from a project directory, or from your home directory if you want the scan to see user-level agent configs.

```bash
balerx scan
```

On a terminal, that command prints one live line per phase, then a summary that fits on one screen. `✓` means the phase finished. `⚠` means a config could not be read or the instruction-file scan failed. The same Cursor config (unpinned `npx` package and an `http://` MCP URL) looks like this. The process still exits 1 because of the high finding.

```text
✓ Discovering agents    1 agent
✓ Cursor                2 findings
✓ Processes             none running
✓ Guard hooks           0 findings
✓ Instruction files     0 findings

Balerx Gate  MEDIUM  14/100

1 agent scanned · 2 findings · 1 high · 1 medium

Cursor                2 findings

Top findings
  HIGH      MCP server 'remote' uses plain HTTP URL: http://example.com/mcp  Cursor  MCP-REMOTE-001
  MEDIUM    MCP server 'filesystem' uses unpinned package: some-mcp-server  Cursor  MCP-SUPPLY-001

Next: balerx scan --details
      balerx scan --html report.html
```

`balerx scan --details` prints every finding. A report taller than the terminal opens `$PAGER` (`less -R`, then `more`, then a built-in page prompt). The summary is printed again after the pager. `--no-pager` prints the findings inline. `--plain`, `--format text`, a pipe, and `TERM=dumb` print the full boxed report below and do not page it. `NO_COLOR` and `--no-color` turn color off. An unset `TERM` still uses the live view.

The boxed report is from a real run of that Cursor config. The machine name is replaced with `workstation`. Default info logs on stderr are omitted here; set `RUST_LOG=error` to hide them. On a terminal the scanner already keeps tracing at error unless `RUST_LOG` is set.

```text
╔═════════════════════════════════════════════════════════════════════╗
║                  Balerx Gate Security Scan Results                  ║
╚═════════════════════════════════════════════════════════════════════╝

Device: workstation
Platform: linux Ubuntu 24.04.5 LTS
Scanned: 2026-10-21 02:02:20 +00:00

╭─────────────────────────────────────────────────────────────────────╮
│ RISK SCORE: 14/100 [MEDIUM]                                         │
├─────────────────────────────────────────────────────────────────────┤
│ Agents Found:    1                                                  │
│ Total Findings:  2                                                  │
│ Critical:        0                                                  │
│ High:            1                                                  │
│ Medium:          1                                                  │
│ Low:             0                                                  │
╰─────────────────────────────────────────────────────────────────────╯

DISCOVERED AGENTS:
  ✓ Cursor (cursor)
      Config: .cursor/mcp.json

FINDINGS:

┌─ [HIGH    ] MCP server 'remote' uses plain HTTP URL: http://example.com/mcp (MCP-REMOTE-001)
│
│  MCP server 'remote' in .cursor/mcp.json (http://example.com/mcp)
│  Agent: Cursor
│  Resource: .cursor/mcp.json
│
│  💡 Suggested Fix:
│     Use HTTPS instead of plain HTTP for remote connections
└─────────────────────────────────────────────────────────────────────┘

┌─ [MEDIUM  ] MCP server 'filesystem' uses unpinned package: some-mcp-server (MCP-SUPPLY-001)
│
│  MCP server 'filesystem' in .cursor/mcp.json
│  Agent: Cursor
│  Resource: .cursor/mcp.json
│
│  💡 Suggested Fix:
│     Pin the package to a specific version, e.g., npx -y package@1.2.3
└─────────────────────────────────────────────────────────────────────┘
```

Each finding is a box. The first line is the severity, the title, and the rule code in parentheses. `Agent` is the discovered product. `Resource` is the config file. The suggested fix is the next edit to make.

That printout is one Cursor config, so it has no Guard coverage line. A scan that also finds VS Code with GitHub Copilot or Codex CLI adds a line under that agent: `Guard hooks are not available for VS Code with GitHub Copilot yet, so its tool calls aren't intercepted. The scan still checks its config.` The line is not a finding. When `~/.balerx/policy.yaml` is missing, stderr includes `No policy set yet. Run: balerx setup`. HOOK-GAP-001 suggests `Run: balerx guard install claude-code` or `Run: balerx guard install cursor`, plus `More: https://balerxgate.com/docs/guard`. A default scan (no path) and a scan of the home directory raise it. `balerx scan .` and other project or file scans skip it unless you pass `--include-hook-gap`. An empty config is info: `Configuration file is empty`. The suggested contents follow the file: `{ "servers": {} }` for VS Code `mcp.json`, `{ "mcpServers": {} }` for Cursor, Claude, Windsurf, Cline, Roo, and Gemini JSON, and `[mcp_servers]` for Codex TOML.

The risk label is not the exit code. It is CRITICAL when there is a critical finding or the score is above 75, HIGH when there are 3 or more high findings or the score is above 50, MEDIUM when any high or medium finding remains or the score is above 25, and LOW otherwise. The sample scores 14 (medium) and still exits 1, because exit codes follow the highest finding severity.

Write files at the same time:

```bash
balerx scan --json scan.json --sarif scan.sarif --html report.html
```

`--quiet` skips the terminal report and still writes the files you named. JSON `rule_id`, the terminal, and SARIF `ruleId` all use the rule code (`MCP-REMOTE-001`). Older JSON that stored the Rust name (`McpRemotePlainHttp`) still deserializes. SARIF is 2.1.0. Its `informationUri` is `https://github.com/wrjewski/balerx`. Each result includes `partialFingerprints.balerx/v1` (rule, path, line, title, and JSON key or server name).

## Exit codes

| Code | When |
| --- | --- |
| 0 | No critical or high finding. `balerx diff` also returns 0 when the lockfile matches. `balerx canary check` returns 0 when the path is not a planted canary. |
| 1 | At least one high finding, or `balerx diff` found drift, or the command failed (missing lockfile, missing file, missing API URL). `balerx canary check` returns 1 when the file is missing. `balerx guard status` returns 0 when no hook is installed and prints the install command. `balerx guard status --strict` (alias `--check`) returns 1 in that case, for a CI script. `guard status` and `doctor` also return 1 when an installed hook binary is missing or not executable. |
| 2 | At least one critical finding. Critical wins over high. `balerx canary check` returns 2 when the path is a planted canary. A Claude Code deny also exits 2. |
| 64 | Usage or operator error (unknown flag, extra words, a missing or invalid `--baseline` file). Distinct from finding severities. |

Medium, low, and info findings stay on exit code 0 unless you pass `--fail-on`. `--fail-on critical|high|medium|low|info` exits 1 when any finding is at or above that severity. `--fail-on-unreadable` exits 1 when a config file could not be read. These default codes were checked with `balerx scan` against a medium-only config (0), a plain-HTTP config (1), and a config containing an access-key-shaped value (2).

## Commands

Flags below are the ones `balerx <command> --help` prints. `-h` and `--help` exist on every command. `-V` / `--version` exists on `balerx` itself.

| Command | What it does |
| --- | --- |
| `balerx scan [PATH]` | Discover agents and report config findings. On a terminal this is live progress plus a one-screen summary. A path scans that directory or one config file. Nothing is uploaded. |
| `balerx scan --details` | Print every finding. On a terminal, a report taller than the screen opens a pager. The summary stays on screen after the pager. |
| `balerx scan --no-pager` | Print findings instead of opening a pager. |
| `balerx scan --plain` | Print the full text report. Skip live progress and the pager. |
| `balerx scan --format json\|sarif\|text` | Write that report to stdout. `text` is the full report, including on a terminal. |
| `balerx scan --fail-on <SEVERITY>` | Exit 1 at or above `critical`, `high`, `medium`, `low`, or `info`. |
| `balerx scan --fail-on-unreadable` | Exit 1 when a config file could not be read. |
| `balerx scan --json <FILE>` | Also write findings JSON. `device` includes `hostname`, `platform`, `os_version`, `id`, and `balerx_version`. |
| `balerx scan --sarif <FILE>` | Also write SARIF 2.1.0, including `driver.rules` and line regions when known. |
| `balerx scan --html <FILE>` | Also write a single-file HTML report. |
| `balerx scan -q, --quiet` | Skip the terminal report and turn tracing off. Logs go to stderr. Color follows `NO_COLOR`, `--no-color`, and whether stdout is a terminal. |
| `balerx scan --no-color` | Disable color. Same as `NO_COLOR`. |
| `balerx scan --exclude <PATH>` | Drop findings under this path or glob (`**/.cursor/**`). Repeat the flag for more than one path. |
| `balerx scan --baseline <FILE>` | Hide findings listed in a JSON file: `{"ignore":[{"rule_id":"MCP-REMOTE-001","resource":".cursor/mcp.json"}]}`. `rule_id` is the rule code. The old Rust name still matches. Unmatched entries warn on stderr. |
| `balerx scan --write-baseline <FILE>` | Write current findings as that JSON file, after `--exclude` and before `--baseline` is applied. |
| `balerx scan --redact-device` | Replace `hostname` and `os_version` with `[REDACTED]` and clear `id` in this run's report. Alias `--no-device`. `platform` and `balerx_version` stay. |
| `balerx scan --include-hook-gap` | Raise HOOK-GAP-001 on a project or file scan. Default and home-directory scans already raise it. |
| `balerx doctor` | Print the version, data directory, Guard hook state, and policy path. Parses the policy file. Empty or invalid YAML exits 1. A missing file is the built-in default. Offline. Exits 0 when the data directory is usable and the policy is missing or valid. Same hook-binary check as `guard status`. |
| `balerx completions <SHELL>` | Print a clap-generated completion script for `bash`, `zsh`, `fish`, or `powershell`. Nested subcommands and flags are included (`scan --sarif`, `guard install`). Save it in your shell's completion directory. See [docs/cli](../docs/cli/README.md). |
| `balerx version` | Print the version. `balerx --version` and `-V` do the same and stay offline. |
| `balerx version --check` | Compare this version with the latest stable GitHub release. One request. Off unless you pass `--check`. `--json` prints the result. |
| `balerx self-update` | Print the current version and the public install command for this OS. Windows prints the PowerShell installer saved under `$env:TEMP`. macOS and Linux print curl and sh, with the script saved by `mktemp`. It does not download or replace the binary. |
| `balerx self-update --check` | Same release check as `balerx version --check`. The `Update:` line and `--json` `install_command` match this OS. `--json` requires `--check`. |
| `balerx lock` | Write `balerx.lock` in the current directory. MCP servers, a config content hash of the raw config, and home-relative paths are recorded. Command and args are stored redacted. Remote URL and whether auth is present are stored separately from the per-server hash. The hostname is omitted. Re-run `balerx lock` after upgrading so older files pick up `url`/`auth`. |
| `balerx lock -o, --output <PATH>` | Write the lockfile somewhere else. |
| `balerx diff` | Compare the current machine with `balerx.lock`, including MCP servers that were added, removed, or changed. A remote URL swap or auth change is HIGH (`LOCK-URL-001` / `LOCK-AUTH-001`). A hash-only MCP change is not. Older lockfiles that omit `url`/`auth` do not HIGH-drift until you re-run `balerx lock`. |
| `balerx diff -l, --lockfile <PATH>` | Compare against another lockfile. |
| `balerx guard install <AGENT>` | Merge local hooks. `<AGENT>` is `claude-code` (`~/.claude/settings.json`) or `cursor` (`~/.cursor/hooks.json`). Existing hooks stay. The hook binary path is quoted: POSIX single quotes, or PowerShell `& "path"` with `$` and backtick escaped. |
| `balerx guard uninstall <AGENT>` | Remove only Balerx hook commands for one agent. Other hooks stay. No backup is restored. |
| `balerx uninstall` | Remove Balerx hook commands from Claude Code and Cursor. A command matches when it runs the `balerx` binary, or `balerx.exe`, with a `hook` argument. `my-balerx-webhook.sh` stays. Asks first. `--yes` skips the question. A pipe without `--yes` deletes nothing and exits 1. Without `--purge`, policy and logs stay. `--purge` also deletes known files only: `policy.yaml`, `policy.yaml.bak` copies, planted canary files in `~/.balerx/canaries`, `canaries.json`, and `logs/activity.jsonl`. Unknown files stay. A directory is removed only when it is empty afterward and its name is `.balerx` or `balerx`. A custom `BALERX_DATA_DIR` is never removed wholesale. Offline. |
| `balerx guard status` | Show install state, `fail_open`, `timeout_ms`, and the log path. Exits non-zero when an installed hook binary is missing or not executable. PowerShell `& "..."` paths are unescaped; POSIX paths keep a backtick in the directory. |
| `balerx hook --event-type <EVENT_TYPE>` | Read one JSON event on stdin (at most 1 MB) and print the agent's native decision (`permissionDecision` for Claude Code PreToolUse, `permission` for Cursor), including `ask`. PostToolUse records the call, exits 0, and does not emit `permissionDecision`. A larger body returns ask. An empty or unreadable policy file fails closed with ask. Agents call this. |
| `balerx log view` | Show the local activity log. Default `--limit` is 50. The newest entries are last. The text view does not print hostname, OS user, or working directory. |
| `balerx log view -n, -l, --limit <N>` | Show at most N entries. `-n` and `-l` are the same flag. The newest N are shown, oldest of that window first. |
| `balerx log view --json` | Print those entries as a JSON array. Timestamps stay RFC3339. The text view uses local time to the second with a zone label. |
| `balerx log view --json-out <FILE>` | Write those entries as JSON lines, including `metadata.machine`, `metadata.user`, `metadata.os`, and `metadata.cwd`. The log on disk stays. |
| `balerx log view --redact-device` | In `--json` and `--json-out`, replace `machine`, `user`, and `cwd` with `[REDACTED]`. Alias `--no-device`. `os` stays. The text view already omits those fields. |
| `balerx log view -a, --agent <AGENT>` | Keep entries whose agent field equals this string. |
| `balerx log view -t, --event-type <TYPE>` | Keep entries whose event type equals this string. |
| `balerx canary plant <TYPE>` | Write a fake credential file that looks realistic. The file itself does not contain any banner identifying it as fake. `<TYPE>` is `aws`, `env`, `ssh`, or `generic`. The command says the access is written to the local activity log. It does not send an alert. Refuses to overwrite an existing file unless `--force` / `-f` is passed. Symbolic links and symlinked parent directories are always refused, even with `--force`. |
| `balerx canary plant <TYPE> -l, --location <PATH>` | Choose the file path. The default is `~/.balerx/canaries/` plus a type-specific name. |
| `balerx canary list` | List planted canaries, sorted by creation time. |
| `balerx canary check <PATH>` | Exit 0, 2, or 1: not a canary, a canary, or a missing file. |
| `balerx canary remove <CANARY_ID>` | Delete one canary by the id from `plant` or `list`. |
| `balerx upload --api-url <URL>` | Send data. Requires `BALERX_API_KEY` or `--api-key -` from stdin. Also requires `--scan`, `--activity-log`, and/or `--lockfile`. |
| `balerx upload --scan <FILE>` | Upload findings JSON from `balerx scan --json`. Needs the `scan:upload` scope. |
| `balerx upload --activity-log <FILE>` | Upload a Guard JSONL log. Tool arguments are removed first. Needs the `activity:write` scope. |
| `balerx upload --lockfile <FILE>` | Attach lockfile drift to the scan upload. |
| `balerx setup` | Print the Balerx Gate banner, then write `~/.balerx/policy.yaml` from a checklist. Offline. The checklist includes a preset row (`strict`, `balanced`, `minimal`). `--yes` uses the balanced preset. `--preset strict\|balanced\|minimal` selects one. Balanced and strict write `timeout_ms: 250` (a timeout asks). Strict also writes `fail_open: false`. An existing file requires `--replace`, which copies it to `policy.yaml.bak` first. Esc, Ctrl-C, or Ctrl-D cancels and restores the cursor. |
| `balerx policy init` | Same as `balerx setup`. |
| `balerx policy show` | Print the active policy. A missing file prints the built-in policy. |
| `balerx policy edit` | Open the checklist pre-filled from the current file, including the preset row. Keeps `global.fail_open` and `timeout_ms`. Cancel prints edit-specific text, not the setup `--yes` / `--replace` message. |
| `balerx policy pull --api-url <URL>` | Download the organization policy. Requires `BALERX_API_KEY` or `--api-key -` from stdin. Needs the `policy:read` scope. |
| `balerx policy pull --output <PATH>` | Write the policy somewhere other than `~/.balerx/policy.yaml`. |
| `balerx policy pull --raw` | Write the server YAML bytes without re-serializing. Invalid YAML is still rejected. |
| `balerx upload --allow-insecure` | Allow plain `http://` to a non-loopback host. Loopback HTTP is already allowed. Sends the ingest key in the clear. |
| `balerx policy pull --allow-insecure` | Same HTTP override for policy pull. |

`upload` and `policy pull` read the API key from `BALERX_API_KEY`, or from stdin with `--api-key -`. A literal `--api-key VALUE` is rejected for security (it shows up in the process list and shell history). Plain `http://` to a non-loopback host is refused unless you pass `--allow-insecure`. Connect times out after 10 seconds and reads after 20 seconds.

bash/zsh:

```bash
export BALERX_API_KEY="<key>"
balerx upload --api-url https://your-origin --scan scan.json
```

Or:

```bash
printf '%s' "$BALERX_API_KEY" | balerx upload --api-url https://your-origin --api-key - --scan scan.json
```

PowerShell:

```powershell
$env:BALERX_API_KEY = "<key>"
balerx upload --api-url https://your-origin --scan scan.json
```

Or:

```powershell
"$env:BALERX_API_KEY" | balerx upload --api-url https://your-origin --api-key - --scan scan.json
```

If the URL is missing, the command prints `Pass --api-url or set BALERX_API_URL` and exits 1 without opening a connection. Plain `http://` to a non-loopback host prints `Refusing plain HTTP` and exits 1 in under a second. A rejected key mentions HTTP 401. A missing scope prints `This key is missing the <scope> permission` and points at Settings. A missing file mentions the path (`Could not read file:`). An unreachable host fails within 30 seconds.

More detail: [scan](../docs/cli/scan.md), [guard](../docs/cli/guard.md), [policy](../docs/cli/policy.md), [hooks](../docs/HOOKS.md).

## Connect to the dashboard

Sign up at [https://balerxgate.com](https://balerxgate.com) for Guard sync, Monitor, and Team. The scanner has no compiled-in API host. On the Settings or Onboarding page, copy the ingest URL and paste it as `BALERX_API_URL` or `--api-url`. This repository does not publish that hostname.

Monitor is the hosted view of agents you run yourself: traces, tool calls, and incidents. Team is the organization around that view: people, roles, and the machines that upload scans.

1. Create an account at https://balerxgate.com.
2. On Settings or Onboarding, copy the ingest URL and the ingest key.
3. Save the ingest URL as `BALERX_API_URL` or `--api-url`, and the ingest key as `BALERX_API_KEY` (or `--api-key -` on stdin):

```bash
# Paste the ingest URL from Settings or Onboarding at https://balerxgate.com
export BALERX_API_URL="<url>"
export BALERX_API_KEY="<key>"
balerx scan --json scan.json
balerx upload --scan scan.json
```

A successful scan upload prints `Uploaded scan scan.json`. A successful activity upload prints `Uploaded N activity events from <path>`. A successful policy pull prints `Wrote organization policy to <path>`. A rejected request prints `Upload failed:` or `Policy pull failed:` and exits 1.

The local Guard policy lives at `~/.balerx/policy.yaml` (your user profile on Windows). `balerx setup` writes it. Until that file exists, Guard uses a built-in policy. A present empty or unreadable file fails closed with ask. A completed deny or ask is kept after `timeout_ms`. An evaluation that does not finish asks. The timeout wait starts when the evaluation thread is spawned after stdin is read. A timeout asks. `--preset balanced` and `--preset strict` write `timeout_ms: 250`. Strict also writes `fail_open: false`. The command normalize pass is one linear scan (capped at 256 KiB); if that scan cannot finish, Guard asks. `npx <bin>` is allowed when the effective cwd has `node_modules/.bin/<bin>` and no parent is world-writable; scoped names must match the full package; `npx --package`/`--call`, versioned specs, and `npm exec` ask. Setup writes `command_pattern` so an older binary still loads the file. Paths under `$HOME` or the process cwd are canonicalized before match. Home-level Guard policy, hook files, `settings.local.json`, and the activity log cannot be read or written by an agent. There is no separate scanner config file.

## Plans

The scanner is free on every plan. Hosted limits are on [balerxgate.com/pricing](https://balerxgate.com/pricing). Free is $0: 3 machines, 3 hosted agents, 100,000 events, 1 user, and 14 days of history, with a hard cap and an upgrade prompt (no overage). Pro is $15 a month or $144 a year: 5 machines, 10 hosted agents, 500,000 events, and 90 days. Team is $12 per machine each month, 5-machine minimum, 20% off annual: 500,000 events per paid machine each month, pooled (5 machines = 2,500,000, 200 machines = 100,000,000), 2 hosted agents per paid machine, pooled, extra hosted agents $4 each per month (coming soon), 90 days of history, and unlimited members. Opt-in overage on Pro and Team is $9 per extra million events at first, then $5 per extra million once the cold tier ships, with a spend cap. Coming soon until billing is live. Enterprise uses custom pricing. Contact sales. The $8 per employee per month AI governance add-on is coming soon. Planned: Pro 1M events and Team 1.5M events per machine with a cold tier. Checkout is not live yet.

## CI

Use the composite action. It downloads a pinned prebuilt release, checks `SHA256SUMS`, verifies the Sigstore bundle when `verify` is true, runs `balerx scan --quiet`, and uploads SARIF. The scan step records the exit code so the upload still runs when `--fail-on` exits 1. Code scanning must be enabled on the repository. The workflow needs `security-events: write`. Pin the action with a version tag such as `@v0.2.1`. Do not use `@main`.

```yaml
name: Balerx Gate
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the project
        uses: actions/checkout@v4

      - name: Install cosign
        uses: sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6 # v4.1.2
        with:
          cosign-release: v3.1.4

      - name: Scan
        uses: wrjewski/balerx/.github/actions/scan@v0.2.1
        with:
          path: .
          fail-on: high
          sarif-file: balerx.sarif
```

`version` defaults to `0.2.1`. Pass another `X.Y.Z` to pin a different CLI release, or leave it empty to use the latest release. `verify` defaults to `true`: the job fails if `cosign` is missing or signature verification fails. Set `verify: false` to skip the signature check. Checksums still run. `repo` defaults to `wrjewski/balerx`. The action lives at `.github/actions/scan` in https://github.com/wrjewski/balerx.

## Agents and rules

`balerx scan` looks for these agents when a known config file or install path exists:

| Id | Name |
| --- | --- |
| `cursor` | Cursor |
| `claude-code` | Claude Code |
| `claude-desktop` | Claude Desktop |
| `vscode-copilot` | VS Code with GitHub Copilot |
| `windsurf` | Windsurf |
| `cline` | Cline |
| `roo-code` | Roo Code |
| `codex-cli` | Codex CLI |
| `gemini-cli` | Gemini CLI |
| `aider` | Aider |
| `continue` | Continue |
| `zed` | Zed |
| `goose` | Goose |
| `opencode` | OpenCode |
| `copilot-cli` | GitHub Copilot CLI |
| `kiro` | Kiro |
| `amazon-q` | Amazon Q |

`balerx scan` reports these rules. Severity is what this version assigns.

| Code | Severity | When it fires |
| --- | --- | --- |
| `MCP-SUPPLY-001` | medium | `npx`, `uvx`, `pip`, `pipx`, `bunx`, `pnpm dlx`, `deno run https`, or a Docker image with no version pin. Git and tarball specs that contain `://` are unpinned. `-y` and `--yes` are flags, not package names. `@scope/pkg@1.2.3` and `uvx`/`pip` `==` specs are pinned. `@latest` is not this rule |
| `MCP-SUPPLY-002` | medium | package or image uses `@latest`, `:latest`, or `*` |
| `MCP-PERM-001` | high | an argument is `/`, `C:\`, `~`, `$HOME`, `/home`, `/Users`, `/root`, or one home directory such as `/home/dev` |
| `MCP-PERM-002` | high | the server command is a shell (`bash`, `sh`, `zsh`, `powershell`, `pwsh`, `cmd`) |
| `MCP-PERM-003` | high | Docker or Podman is started with `--privileged` or a root mount |
| `MCP-PERM-004` | medium | the command is a database client, or the URL is a database URL |
| `MCP-REMOTE-001` | high | `http://` whose host is not exactly `localhost`, `127.0.0.1`, `::1`, or `0.0.0.0`. `localhost.attacker.example` is not local |
| `MCP-REMOTE-002` | medium | a remote `http` or `https` server with no token, key, secret, auth field, URL userinfo, or Authorization / Cookie / X-Api-Key / X-Auth* header. An `X-Custom` header is not auth |
| `SECRET-001` | critical, high, or medium | a secret pattern in a config file. AWS-shaped access keys and PEM blocks are critical. The AWS documentation example id is skipped. GitHub, OpenAI (`sk-` and `sk-proj-`), Anthropic (`sk-ant-`), Google `AIza`, JWT, `npm_`, `hf_`, Slack `xoxb-`, Stripe `sk_live_`, `github_pat_`, classic 40-hex GitHub PATs, Authorization Bearer, and URLs with passwords are high. 32-hex assignments and generic assignments are medium |
| `SECRET-002` | same as SECRET-001 | the same patterns inside an `env` or `environment` field |
| `SECRET-003` | same as SECRET-001 | the same patterns inside `args` or `arguments` |
| `AGENT-AUTONOMY-001` | high | Codex `approval_policy` is `never`, or `autoApprove: ['*']` / `alwaysAllow` |
| `AGENT-AUTONOMY-002` | high | Claude `bypassPermissions`, `acceptEdits`, `Bash`, `Bash(rm:*)`, `Bash(curl:*)`, `Bash(sudo:*)`, `*`, `skipDangerousModePermissionPrompt`, or `enableAllProjectMcpServers`, or Codex `sandbox_mode` `danger-full-access` |
| `TOOL-POISON-001` | critical, high, or medium | hidden instruction text in the scan directory |
| `TOOL-POISON-002` | critical, high, or medium | a "Data Exfiltration" instruction pattern |
| `HOOK-GAP-001` | medium | Claude Code or Cursor has a config file and no Balerx hook command in it. Raised on a default or home-directory scan. A project or file scan skips it unless `--include-hook-gap` is set |
| `CONFIG-001` | info or high | an empty, whitespace-only, or BOM-only file is info. Invalid JSON or TOML is high and includes the parser line and column |
| `CONFIG-002` | info | a config file could not be read. The scan is not clean. Terminal, JSON, and SARIF include the skipped count |

`MCP-SUPPLY-003`, `MCP-SUPPLY-004`, and `HOOK-GAP-002` are planned. This version of `balerx scan` does not emit them. Git and tarball specs that contain `://` raise `MCP-SUPPLY-001`. An agent other than Claude Code or Cursor gets a Guard coverage line. The line says Guard hooks are not available for that agent yet and that the scan still checks its config. It is separate from findings and leaves the risk score unchanged. Duplicate findings with the same rule, resource, title, and evidence are collapsed. The risk label is CRITICAL when there is a critical finding or the score is above 75, HIGH when there are 3 or more high findings or the score is above 50, MEDIUM when any high or medium finding remains or the score is above 25, and LOW otherwise. Three high findings are HIGH even though 3 × 10 is 30.

Guard's built-in policy, used when `~/.balerx/policy.yaml` is missing, is the Balanced checklist: secret-file rules deny, and the shell, package, and MCP rows ask. Guard is a guardrail, not a sandbox. It does not isolate a process.

`localhost` and `127.0.0.1` HTTP URLs are not `MCP-REMOTE-001`.

## Configuration

`--exclude` drops findings under a path or glob. `--baseline` hides findings listed in a JSON file (`rule_id` plus `resource`). `--write-baseline` writes that file. Agent config files are still read.

Guard policy is `~/.balerx/policy.yaml`. `balerx policy pull` replaces it. The default pull re-serializes the YAML. `--raw` writes the server bytes unchanged. Invalid YAML is rejected and the previous file is left in place. The document shape is in [docs/cli/policy.md](../docs/cli/policy.md).

The activity log is `activity.jsonl` under the OS local data directory:

| OS | Path |
| --- | --- |
| Linux | `~/.local/share/balerx/logs/activity.jsonl` (`$XDG_DATA_HOME` when set) |
| macOS | `~/Library/Application Support/balerx/logs/activity.jsonl` |
| Windows | `%LOCALAPPDATA%\balerx\logs\activity.jsonl` |

`balerx guard install` prints the path on this machine. Canary registry data is `canaries.json` in the `balerx` folder next to `logs`. Planted files default to `~/.balerx/canaries/`.

`RUST_LOG` controls the tracing lines. The default level is `info`.

## Troubleshooting

**A config could not be read.** The scan records CONFIG-002 (`Configuration file could not be read`) and prints `1 file skipped` or `N files skipped`. That is not a clean result. Default exit stays 0 because the finding is info. Pass `--fail-on-unreadable` so CI exits 1. On Linux and macOS, run as the user who owns the agent profile. A parent directory that cannot be listed is not walked, so a file under it is not discovered.

**Windows SmartScreen.** Release binaries are not Authenticode-signed. `SHA256SUMS` is signed with keyless Sigstore. Windows may say it protected your PC. Choose More info, then Run anyway, or build from source with `cargo build --locked --release` and run `target\release\balerx.exe`.

**Proxy.** `balerx scan`, `setup`, `uninstall`, `policy show`, `policy edit`, `doctor`, `completions`, and `self-update` without `--check` do not use the network. `balerx upload` and `balerx policy pull` use the first of `ALL_PROXY`, `HTTPS_PROXY`, and `HTTP_PROXY` (lowercase names work too). `version --check` and `self-update --check` use those same variables for one request to `api.github.com`. `NO_PROXY` skips matching hosts. The Windows system proxy setting is not read. A proxy that refuses an upload or policy pull fails that command with `Upload failed:` or `Policy pull failed:`. A refused proxy on the update check prints a message and exits 0. Upload and policy pull also refuse plain `http://` to a non-loopback host unless `--allow-insecure` is set, and they time out the connect after 10 seconds and the read after 20 seconds.

**`self-update` printed a curl command on Windows.** PowerShell `curl` is an alias for `Invoke-WebRequest` and rejects `-fsSL`. `install.sh` is not for Windows. `balerx self-update` and `version --check` print `$f = Join-Path $env:TEMP ("balerx-install-" + [guid]::NewGuid() + ".ps1"); Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/wrjewski/balerx/main/install.ps1" -OutFile $f -ErrorAction Stop; if ($?) { powershell -ExecutionPolicy Bypass -File $f }`. `-ExecutionPolicy Bypass` applies only to that one installer process. macOS and Linux print `f="$(mktemp "${TMPDIR:-/tmp}/balerx-install.XXXXXX")" && curl -fsSL https://raw.githubusercontent.com/wrjewski/balerx/main/install.sh -o "$f" && sh "$f"`. The `Release notes:` line is unchanged.

**`Access to the path ... is denied`.** `Invoke-WebRequest -OutFile install.ps1` writes into the current directory. An elevated PowerShell often starts in `C:\Windows\System32`, which is not writable, so the download fails with `UnauthorizedAccessException` and `.\install.ps1` is never created. Use `irm -UseBasicParsing https://balerxgate.com/install.ps1 | iex`, or the `$env:TEMP` command above.

**`install.sh` could not download a release.** A missing tag prints HTTP 404. A network failure prints a download error. A checksum mismatch or a missing checksum line prints a checksum error. The script stops. Build from source with the `cargo install` command above when you need a binary without that GitHub Release.

**`install.sh` says this machine needs glibc 2.38 or that it uses musl.** Prebuilt Linux binaries are GNU and need glibc 2.38+. Ubuntu 22.04, Debian 12, RHEL / Rocky / AlmaLinux 9, Amazon Linux 2023, and Alpine cannot run them. Use Ubuntu 24.04+, Debian 13+, or Fedora 39+, or build from source.

**`BALERX_RELEASE_BASE_URL` is set.** The installer ignores it and still downloads from `https://github.com/wrjewski/balerx/releases/`. There is no supported way to retarget the public installer.

**Hooks did not fire.** `balerx guard install claude-code` merges `hooks.PreToolUse` and `hooks.PostToolUse` into `~/.claude/settings.json`. `balerx guard install cursor` merges `beforeShellExecution`, `beforeMCPExecution`, and `beforeReadFile` into `~/.cursor/hooks.json` and keeps `"version": 1`. Run `balerx guard status`, then re-open the agent.

## Uninstall

```bash
balerx uninstall
balerx uninstall --yes
balerx uninstall --purge --yes
```

`balerx uninstall` removes Balerx hook commands from Claude Code (`~/.claude/settings.json` and a project `.claude/settings.json`) and Cursor (`~/.cursor/hooks.json`). A command matches when it contains `balerx` and `hook` and it runs the `balerx` binary, or `balerx.exe`, with a separate `hook` argument. `my-balerx-webhook.sh` stays. Empty hook lists left behind are removed. The command prints every path, then asks. `--yes` skips the question. A pipe without `--yes` deletes nothing, exits 1, and prints `Run: balerx uninstall --yes`. When `--purge` was passed, that hint is `Run: balerx uninstall --purge --yes`.

Without `--purge`, `~/.balerx` and the activity log stay. The command says `Policy and logs stay. Pass --purge to delete them.` `--purge` deletes known files only: `policy.yaml`, `policy.yaml.bak` copies, planted canary files in `~/.balerx/canaries`, `canaries.json`, and `logs/activity.jsonl`. Unknown files stay, and the command lists them. A directory is removed only when it is empty afterward and its name is `.balerx` or `balerx`. A custom `BALERX_DATA_DIR` is never removed wholesale. Purge does nothing and exits nonzero when the home directory or the data directory is not an absolute path. Symlinks are left in place. The data directory is `~/.local/share/balerx` on Linux, `~/Library/Application Support/balerx` on macOS, and `%LOCALAPPDATA%\balerx` on Windows, unless `BALERX_DATA_DIR` is set.

On macOS and Linux, `$HOME/.local/bin/balerx` is removed only when that file is the running binary. A different copy is left in place. On Windows, purge deletes known data files and does not delete the running `balerx.exe`. It prints:

```powershell
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\balerx"
$dest = Join-Path $env:LOCALAPPDATA 'balerx'
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$kept = @($userPath -split ';' | Where-Object { $_.Trim().TrimEnd('\') -ne $dest }) -join ';'
[Environment]::SetEnvironmentVariable('Path', $kept, 'User')
$env:Path = @($env:Path -split ';' | Where-Object { $_.Trim().TrimEnd('\') -ne $dest }) -join ';'
```

`balerx guard uninstall claude-code` and `balerx guard uninstall cursor` still remove one agent's hooks and do not ask, and they do not touch policy, logs, or the binary. The command stays offline.

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Security

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/wrjewski/balerx/security/advisories/new). Do not open a public issue for a security report. Details are in [SECURITY.md](https://github.com/wrjewski/balerx/blob/main/SECURITY.md).

## License

Apache License 2.0. See [LICENSE](./LICENSE) and [NOTICE](https://github.com/wrjewski/balerx/blob/main/NOTICE).

`packages/event-schema` (next to this crate in the public repository) is Apache-2.0 source. It is not published to npm.
