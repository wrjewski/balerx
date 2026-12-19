# `balerx scan`

`balerx scan` discovers supported AI coding agents, reads their configuration, and reports risky MCP setups and secrets. It does not start those MCP servers. It does not send the scan anywhere unless you upload it yourself.

```bash
balerx scan
balerx scan .
balerx scan ./mcp.json
balerx scan --details
balerx scan --plain
balerx scan --details --no-pager
balerx scan --format json
balerx scan --format sarif
balerx scan --fail-on high
balerx scan --fail-on-unreadable
balerx scan --json scan.json --sarif scan.sarif --html report.html
balerx scan --json results.json --quiet
balerx scan --json scan.json --redact-device
balerx scan --write-baseline baseline.json
balerx scan --exclude '**/.cursor/**'
balerx scan . --include-hook-gap
```

`scan` accepts an optional path. A directory is the poison-scan root and the folder where the scanner looks for known project config names (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`, `.claude.json`, `.kiro/settings/mcp.json`, `opencode.json`). Nested copies of those files are not walked. Instruction-file checks still recurse in that directory. A file is scanned as one config. Logs and tracing go to stderr. `--quiet` (`-q`) turns tracing off and skips the terminal report. The timestamp is the local clock.

On an interactive terminal (stdout is a TTY, `TERM` is not `dumb`, and `--plain` is not set) the scan prints one live line per phase. A spinner resolves to `✓` or `⚠` and a count, for example `✓ Cursor                2 findings`. `⚠` means a config could not be read or the instruction-file scan failed. Findings themselves still use `✓`. The lines that follow are a one-screen summary: risk label, severity counts, agents, the top findings, and a next step (`balerx scan --details`, or the HTML file when `--html` was set). Progress counts are the findings from that phase, before `--exclude` and `--baseline`. The summary uses the filtered totals. Tracing stays at error unless `RUST_LOG` is set, so info logs do not cover the live line. A pipe still defaults to info.

`--details` prints the full text report after the live lines. When that report is taller than the terminal and stdin is a TTY, it opens `$PAGER`. An empty `PAGER` turns paging off. `less` is given `-R` unless it already has a raw flag. If `PAGER` is unset, the scanner tries `less -R`, then `more`, then a built-in page prompt (`-- More --`, `q` to quit), including on Windows when those programs are missing. The summary is printed after the pager, so it is what remains on screen. `--no-pager` prints the full report inline. `--plain` and `--format text` print the full text report with no live lines and no pager.

A pipe, CI, `TERM=dumb`, `--format json`, `--format sarif`, and `--quiet` keep the previous stdout bytes. `--details`, `--plain`, and `--no-pager` do not change those bytes. Color is off when `NO_COLOR` or `--no-color` is set, stdout is not a terminal, or `TERM=dumb`. An unset `TERM` (common in Windows Terminal) still uses the interactive view. The GitHub Action still passes `--quiet` and `--format sarif`.

When `~/.balerx/policy.yaml` is missing, stderr includes `No policy set yet. Run: balerx setup`. `--quiet` hides that line. The GitHub Action passes `--quiet`. The scan does not open the checklist.

HOOK-GAP-001's suggested fix is `Run: balerx guard install claude-code` or `Run: balerx guard install cursor`, plus `More: https://balerxgate.com/docs/guard`. A default scan (no path) and a scan of the user home directory raise it. A project, repo, or file scan such as `balerx scan .` does not, including in CI. Pass `--include-hook-gap` to raise it on those scans. An empty, whitespace-only, or BOM-only JSON, TOML, or YAML config is info and the message is `Configuration file is empty`. The suggested fix matches the file: `{ "servers": {} }` for a VS Code `mcp.json`, `{ "mcpServers": {} }` for Cursor, Claude, Windsurf, Cline, Roo, and Gemini JSON, and `[mcp_servers]` or `[mcp_servers.<name>]` for Codex TOML. Claude Code `settings.json` and VS Code `settings.json` suggest `{}`. Aider, Continue, and Goose suggest YAML. Malformed JSON or TOML stays high and includes the parser line and column.

`--exclude PATH` drops findings under that path or glob (`**/.cursor/**`, `.cursor`). Repeat it to skip more than one. `--baseline FILE` reads a JSON file shaped as `{"ignore":[{"rule_id":"MCP-REMOTE-001","resource":".cursor/mcp.json"}]}` and hides those findings. JSON `rule_id` is the same code as SARIF. The old Rust name still matches. Unmatched entries warn on stderr. `--write-baseline FILE` writes that JSON from the current findings, after `--exclude` and before `--baseline` is applied. A missing `resource` field, a bad baseline file, and a usage error (unknown flag) exit 64.

`--format json`, `--format sarif`, and `--format text` write that report to stdout. `--json`, `--sarif`, and `--html` still write files.

Exit codes without `--fail-on`:

| Code | Meaning |
| --- | --- |
| 0 | No critical or high finding |
| 1 | At least one high finding |
| 2 | At least one critical finding |
| 64 | Usage or operator error (unknown flag, missing or invalid `--baseline`) |

`--fail-on critical|high|medium|low|info` exits 1 when any finding is at or above that severity, and 0 otherwise. It replaces the default 2/1/0 codes. `--fail-on-unreadable` exits 1 when a config file could not be read. Readable files keep the same default codes. The summary prints `1 file skipped` or `N files skipped`. JSON `summary.skipped` and SARIF `runs[].properties.skipped` carry that count. The same file reached as `.` and as a canonical or symlink path is counted once. A parent directory that cannot be listed is not walked, so a file under it is not discovered and is not reported as CONFIG-002.

## Lockfile

```bash
balerx lock
balerx lock --output my-team.lock
balerx diff
balerx diff --lockfile my-team.lock
balerx diff --fail-on high
```

`balerx lock` writes `balerx.lock` in the current directory unless `--output` is set. The file records each MCP server and a SHA-256 of the raw config contents. Command, args, and package name and version are stored after URL redaction, so userinfo and sensitive query parameters do not remain when a git or tarball URL is the package spec. Command and args also redact credential-like long flags (`--` names containing token, secret, password, passwd, key, auth, credential, or cookie, including `--password` / `--user`, with a following value or `=value`), `-H` / `--header` values that carry Authorization, Cookie, X-Api-Key, or X-Auth*, and inline shell `-c` strings when the shell is `command` or an arg. Benign query parameters such as `authSource`, `sslmode`, and `mode` stay. Paths are home-relative (`~/...`). The hostname field is left empty. `balerx diff` reports servers that were added, removed, or changed (command, arguments, version, remote URL, or auth), plus the other drift kinds in the hosted lockfile guide. A remote URL swap is HIGH (`LOCK-URL-001`). Auth presence drift is HIGH (`LOCK-AUTH-001`). Auto-approve drift is HIGH. An args-only unpin is args drift, not a blank version line. The summary says `1 change` when there is one. `balerx diff --fail-on high` exits 1 when any HIGH drift is present. Command-change and version-change messages run through the same redactor, including scheme-less fragments such as a host path with a query string, so an older lockfile does not print raw userinfo or query credentials. Userinfo is taken from the `@` in the authority only, so a path such as `/pkg@latest` stays. A `/` inside what looks like userinfo ends the authority, so that value is a path and is not redacted. The per-server hash is name, command, args, and URL only (no auth value). Auth presence is compared separately. Lockfiles from before this version omit `url`/`auth` and do not HIGH-drift for those missing fields. Re-run `balerx lock` to start tracking them. Because the hash uses the raw command and URL, upgrading the scanner does not report command, args, or version drift for the same machine. A lockfile written by this version shows spurious command/args drift when read by an older scanner (v0.1.5 and earlier). Run `balerx lock` with the same version everywhere.

## Output

- Terminal: live progress and a one-screen summary. `--details` adds the full findings, in a pager when they are taller than the screen. `--plain`, `--format text`, a pipe, and `TERM=dumb` print the full text report (summary box, findings, and suggested fixes) with no pager.
- JSON: device, agents, and findings. `rule_id` is the rule code (the same value as SARIF `ruleId`). Secret values are redacted. `device` records `hostname`, `platform` (OS family: `linux`, `macos`, or `windows`), `os_version`, `id` (null in this version), and `balerx_version`. `--redact-device` (alias `--no-device`) replaces `hostname` and `os_version` with `[REDACTED]` and clears `id` in that run's terminal report, JSON (`--json` and `--format json`), and HTML. `platform` and `balerx_version` stay. SARIF has no hostname field. The flag does not change a JSON file you already wrote.
- SARIF 2.1.0: for code scanning. The report's `informationUri` is `https://github.com/wrjewski/balerx`. `driver.rules` lists each rule that fired, with that rule's summary, `name`, `helpUri`, and `security-severity` (the highest finding for that rule). Result locations use a path relative to the working directory when the file is under it. A file under the home directory and outside the working directory is `~/...` rather than an absolute path. `region.startLine` is set when the finding has a line. Each result includes `partialFingerprints.balerx/v1` (rule, path, line, title, and JSON key or server name). Path aliases of the same finding share that identity; two secrets in one file do not. Fingerprints never include a secret value.
- HTML: a single-file report.

Credentials in MCP server URLs, meaning userinfo and sensitive query parameters, are redacted in terminal, JSON, SARIF, HTML (including unpinned and latest-tag finding titles and evidence), the lockfile (command, args, and package name/version), and upload. Credential-like flags, Authorization / Cookie / X-Api-Key / X-Auth* headers, and inline shell `-c` strings are redacted in lockfile command and args. Benign query parameters stay. Userinfo is taken from the `@` in the authority only, so a path such as `/pkg@latest` stays. A `/` inside what looks like userinfo ends the authority, so that value is a path and is not redacted. Values that appear only in a URL path are not redacted. Upload runs the same redactor over the whole scan JSON and lockfile drift payload, so an older report file is scrubbed before it is posted.

## Upload

Upload is opt-in. There is no default API URL.

```bash
export BALERX_API_KEY="<key>"
balerx upload \
  --api-url "$BALERX_API_URL" \
  --scan scan.json
```

`--api-url` overrides `BALERX_API_URL`. The API key comes from `BALERX_API_KEY`. `--api-key -` reads one line from stdin. A literal `--api-key VALUE` is rejected, because that value shows up in the process list and shell history.

PowerShell:

```powershell
$env:BALERX_API_KEY = "<key>"
balerx upload --api-url "$env:BALERX_API_URL" --scan scan.json
```

Or read from stdin:

```bash
printf '%s' "$BALERX_API_KEY" | balerx upload --api-url "$BALERX_API_URL" --api-key - --scan scan.json
```

PowerShell stdin:

```powershell
"$env:BALERX_API_KEY" | balerx upload --api-url "$env:BALERX_API_URL" --api-key - --scan scan.json
```

The command stays offline until both a URL and a key are set. Sign up at https://balerxgate.com, then copy the ingest URL from Settings or Onboarding. This repository does not publish the API hostname.

`--scan` needs the `scan:upload` scope. `--activity-log` needs `activity:write`. A rejected key prints `Upload failed: the server rejected the API key (HTTP 401). Check BALERX_API_KEY.` A missing scope prints `This key is missing the scan:upload permission. Create a key with it in Settings.` (or `activity:write` for an activity-log upload). A missing upload file prints `Could not read file:` and the path.

`--scan` sends the device fields in that JSON file: `hostname`, `platform`, `os_version`, `id` when set, and `balerx_version`. Upload does not add a hostname that the file omitted. A file written with `--redact-device` uploads `[REDACTED]` for `hostname` and `os_version`. `--lockfile` without `--scan` sends `device.hostname` from this machine, plus drift. `--activity-log` removes tool arguments and still sends `metadata.machine` (hostname), `metadata.user` (OS user), `metadata.os` (OS family), and `metadata.cwd` (working directory, home-relative). `--lockfile` with `--scan` attaches drift to that scan upload.

## Presence check

`balerx scan` reports an agent when it finds a configuration file. It also reports an agent that has no configuration file when the editor is installed. On Windows that is a binary under `Program Files`, `Program Files (x86)`, or `%LOCALAPPDATA%`, walked three directories deep. On macOS, Cursor is a direct `Cursor.app` child of `/Applications`. For Cursor, `~/.cursor` counts as well. A snapshot of running processes then marks an already reported agent as running. The snapshot does not add an agent and does not create a finding.

`BALERX_DISABLE_PROCESS_DISCOVERY=1` skips that process snapshot. Any other value, including empty, leaves the snapshot on. Process names are not used to report an agent. Configuration files and installed binaries are still discovered, and files that are found are still scanned. Guard hooks and policy checks do not read this variable.

A non-empty `BALERX_HOME` is the profile directory. It wins over `HOME`, `USERPROFILE`, and the platform profile folder. On Windows that folder is the Known Folder profile, which ignores `HOME` and `USERPROFILE`. An empty `BALERX_HOME` is ignored. `~` paths, `~/.cursor`, and Linux and macOS config paths use this directory.

A non-empty `BALERX_APPDATA` replaces `%APPDATA%` in Windows config paths. An empty value is ignored, and then `APPDATA` is used. This does not change `~` paths.

A non-empty `BALERX_INSTALL_ROOT` is the only directory searched for an installed editor binary. On Windows the search is the same three-directory walk used for `Program Files`. On macOS it is a direct `Name.app` child, the same check used for `/Applications`. An empty value is ignored. When it is unset, Windows still searches `Program Files`, `Program Files (x86)`, and `%LOCALAPPDATA%`, and macOS still checks `/Applications`.

These variables do not hide a finding in a file that is still discovered. Tests set `BALERX_HOME`, `BALERX_APPDATA`, and `BALERX_INSTALL_ROOT` to a fixture directory, set `BALERX_DISABLE_PROCESS_DISCOVERY=1`, and set `PATH` to an empty `bin` directory in that fixture. They also point `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `XDG_CONFIG_HOME`, `ProgramFiles`, and `ProgramFiles(x86)` at the same fixture.

## What the rules cover

Rules are compiled into `balerx-core` (`RuleId` in `crates/balerx-core/src/rules.rs`). There is no separate downloadable rule pack in this repository yet.

| Family | Examples |
| --- | --- |
| `MCP-SUPPLY` | Unpinned packages, `@latest` or `:latest`, plus `pipx`, `bunx`, `pnpm dlx`, and `deno run https`. Git and tarball specs that contain `://` and an `@` raise MCP-SUPPLY-001 (v0.1.5 missed those). Specs that contain `://` and no `@` were already flagged. A dedicated git-commit rule (`MCP-SUPPLY-003`) and local scripts (`MCP-SUPPLY-004`) stay planned |
| `MCP-PERM` | Broad filesystem access, a shell command, privileged Docker, database clients |
| `MCP-REMOTE` | Plain HTTP, missing auth |
| `SECRET` | Keys and tokens in config, env, and args. Values are redacted in output. Credentials in MCP server URLs (userinfo and sensitive query parameters) are also redacted in terminal, JSON, SARIF, HTML (including unpinned and latest-tag finding titles), the lockfile (including package name/version), and upload. Credential-like flags and Authorization / Cookie / X-Api-Key / X-Auth* headers are redacted in lockfile command and args. Userinfo is taken from the `@` in the authority only, so a path such as `/pkg@latest` stays. A `/` inside what looks like userinfo ends the authority, so that value is a path and is not redacted. Values in a URL path are not |
| `AGENT-AUTONOMY` | `approval_policy: never`, `autoApprove: ['*']`, `alwaysAllow`, `bypassPermissions`, `acceptEdits`, `Bash`, `Bash(rm:*)`, `Bash(curl:*)`, `Bash(sudo:*)`, `*`, `skipDangerousModePermissionPrompt`, `enableAllProjectMcpServers`, `danger-full-access` |
| `TOOL-POISON` | Hidden instructions and exfiltration wording in the scan directory |
| `HOOK-GAP` | Claude Code or Cursor configured without a Balerx hook. Raised on a default or home-directory scan. A project or file scan skips it unless `--include-hook-gap` is set. Missing telemetry (`HOOK-GAP-002`) is planned and current scans do not raise it. Other discovered agents get a Guard coverage line in the agents section. That line is separate from findings, leaves the risk score unchanged, and does not trip `--fail-on` |
| `CONFIG` | An empty config file is info. A file that is not valid JSON or TOML is high (`CONFIG-001`). A file that could not be read is info (`CONFIG-002`) |
