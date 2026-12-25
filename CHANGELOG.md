# Changelog

## [Unreleased]

## [0.2.2] - 2026-12-25

- `install.sh` and `install.ps1` no longer pass `--cert-identity` together with `--signer-workflow` to `gh attestation verify`. The `gh` fallback runs only when `gh` is signed in. When `gh` is missing or not signed in, the installer warns that the release signature was not checked and continues. A signed-in `gh` still stops the install when attestation verification fails. `SHA256SUMS` must still match (#346).

- Build-from-source instructions use `cargo install --git https://github.com/wrjewski/balerx.git --locked balerx-cli`. Linux and macOS quick-install snippets include `export PATH="$HOME/.local/bin:$PATH"`, and versioned install examples name `v0.2.1` (#346).

- The README demo GIF is the scanner 0.2.1 recording (#117, #172).

- The scan GitHub Action defaults `version` to `0.2.2`, and docs pin the action at `@v0.2.2`.

## [0.2.1] - 2026-12-18

- A non-TTY `balerx uninstall` without `--yes` exits 1 and deletes nothing. The rerun hint includes `--purge` when that flag was passed (#114).

- Path glob docs state that `.env` and `.env.local` match `**/.env` / `**/.env.*` while `.environment-notes.md` does not. A leftover `**/.env*` glob is still limited to those `.env` names. `balerx policy pull --raw` writes the server bytes without re-serializing; invalid YAML is still rejected (#116).

- Interactive `balerx setup` and `balerx policy edit` include a preset row so `strict`, `balanced`, and `minimal` can be selected without `--preset`. Ctrl-C restores the cursor, Ctrl-D/EOF exits without hanging, all rules off prints a warning, and `policy edit` cancel text does not mention `--yes` or `--replace` (#100).

- Linux install docs list glibc 2.38+ and the supported distros (Ubuntu 24.04, Debian 13, Fedora 39). `install.sh` fails before download on musl/Alpine or glibc older than 2.38. Cosign verification is documented with commands that match `SHA256SUMS` / `SHA256SUMS.bundle` on the GitHub Release and needs cosign v3. A versioned installer URL is the git tag (`raw.githubusercontent.com/wrjewski/balerx/vX.Y.Z/install.sh`). The installer warns when `BALERX_RELEASE_BASE_URL` is set and still ignores it. The release workflow attaches `install.sh` and `install.ps1` to `SHA256SUMS` on the next scanner tag (#111, #146).

- `balerx completions` prints clap-generated scripts for bash, zsh, fish, and powershell that include nested subcommands and flags such as `scan --sarif` and `guard install` (#113).

- The scan GitHub Action defaults `version` to `0.2.1` and `verify` to `true`, so a missing or failed `cosign` check fails the job instead of skipping. `repo` is an input (default `wrjewski/balerx`). SARIF uploads only after the scan step records an exit code. Docs pin the action at `@v0.2.1` (#112).

- `balerx scan .` and other project or file scans skip HOOK-GAP-001 by default, so CI does not fail on a missing Guard install on the runner. A default scan (no path) and a scan of the home directory still raise it. Pass `--include-hook-gap` to raise it on a project scan (#105).

- Installers print the release tag on the banner. A missing tag (HTTP 404), a network failure, and a checksum mismatch or a missing checksum line each print their own error. `install.sh` checks `HOME` before downloading and installs `balerx.exe` for Git Bash. `install.ps1` checks `LOCALAPPDATA` before downloading. Both run `--version` after install and print the `cosign verify-blob` command when cosign is not installed. Checksum verification is unchanged (#110).

- `balerx log view` shows the newest entries last. `-n` and `-l` both set `--limit`. `--json` prints that window as a JSON array and keeps RFC3339 timestamps. The text view shows local time to the second with a zone label (#109).

- `balerx scan --redact-device` (alias `--no-device`) replaces hostname and OS version with `[REDACTED]` and clears device id to null in that run's report. `balerx log view --json` prints the activity window as a JSON array, and `--json-out FILE` writes it as JSON lines. The same flag replaces hostname, OS user, and working directory in both. The text view does not print those fields. Upload still sends the device fields in the file you pass: scan `hostname`, `platform`, `os_version`, `id`, and `balerx_version`; activity `metadata.machine`, `metadata.user`, `metadata.os`, and `metadata.cwd` (#118).

- Installers reject symlink, hardlink, and device archive entries, extract into a fresh temp directory, and require the installed `balerx` binary to be a regular file in that directory.

- `BALERX_VERSION` is accepted only as a full `X.Y.Z` or `vX.Y.Z` string. A newline or an extra path segment is rejected.

- Cosign checks `SHA256SUMS` against the exact release tag (`refs/tags/vX.Y.Z`). When cosign is missing, `gh attestation verify` uses the wrjewski/balerx release workflow, that tag as `--source-ref`, and the same certificate identity.

- Config reads refuse a symlink between the scan root and the file. Unix opens use `O_NOFOLLOW`.

- Redaction covers spaced assignments such as `NAME = value`.

- A loopback HTTP request that redirects to a non-loopback plain-HTTP URL is refused before the next request.

- `install.ps1` is BOM-free ASCII. Banner glyphs are expanded when the script prints them.

- Policy and config YAML use pinned `serde-saphyr` 3.1.0. `serde_yaml` and `unsafe-libyaml` are removed.

- `balerx scan` on a terminal prints live progress (one line per agent or phase) and a one-screen summary. `--details` shows the full report in a pager when it is taller than the screen. `--no-pager` prints it inline. `--plain`, a pipe, `TERM=dumb`, `--format json` / `sarif` / `text`, `--quiet`, exit codes, and `--fail-on` stay as they were.

- Windows install docs and `balerx self-update` save `install.ps1` under `$env:TEMP` with a new file name each run, and run that file only when the download succeeds, so an elevated PowerShell in `C:\Windows\System32` can install. `irm -UseBasicParsing https://balerxgate.com/install.ps1 | iex` is the one-line install. macOS and Linux save `install.sh` with `mktemp`.

## [0.2.0] - 2026-12-6

- Speed up Guard command analysis for long `git add` path lists (one-pass char/byte maps; skip pipe-only argv walks when nothing is piped) so `analyze_latency_stays_linear` stays under budget (#283).

- Update `serde_json` to 1.0.157 to address RUSTSEC-2026-0650 (stack overflow) and RUSTSEC-2026-0649 (validation bypass) (#283).

- Scan flags Google AIza, JWT, npm_ and hf_ prefixes, PEM blocks, 32-hex assignments, GitHub PAT shapes, Authorization Bearer headers, and unquoted 40-character AWS access values. `pipx`, `bunx`, `pnpm dlx`, and `deno run https` are unpinned. URL userinfo counts as credentials for REMOTE-002; `X-Custom` headers do not. Docker `--privileged` plus a root mount is one finding. Well-known AWS example ids are skipped. `autoApprove: ['*']` and `alwaysAllow` raise AGENT-AUTONOMY-001 (#107).

- Scan reads Claude project `mcpServers`, VS Code `mcp.servers`, Zed `context_servers`, Goose YAML extensions, OpenCode, Copilot CLI, Kiro, and Amazon Q MCP blocks. AGENT-AUTONOMY-002 also flags `acceptEdits`, `Bash`, `Bash(rm:*)`, `Bash(curl:*)`, `Bash(sudo:*)`, `*`, `skipDangerousModePermissionPrompt`, and `enableAllProjectMcpServers` (#106).

- JSON scan findings use the same rule codes as SARIF and the terminal (`MCP-REMOTE-001`). `--write-baseline` writes those codes with each finding's resource. `--baseline` still accepts the old Rust names. Unmatched baseline entries warn on stderr. A missing `resource` field, a bad baseline file, and a usage error exit 64 so they are not a high or critical finding. SARIF `partialFingerprints` are unchanged (#103).

- `--exclude` accepts globs such as `**/.cursor/**` and relative paths such as `.cursor`. Text and JSON MCP findings name the server and config file. SARIF rules include `name`, `helpUri`, and `security-severity` (critical 9.0, high 7.0) so GitHub can tell those levels apart. Rule-level `security-severity` is the highest finding for that rule, not the first. `partialFingerprints` are unchanged. Cline is labeled Cline, not Roo Code. The 0–100 risk score cap is unchanged (#104).

- `balerx diff` rates a remote MCP URL swap and an auth change as HIGH (`LOCK-URL-001` / `LOCK-AUTH-001`). Permission (auto-approve) drift is HIGH. An args-only unpin no longer prints a blank version change. The summary uses "1 change". `balerx diff --fail-on high` exits 1 on an evil-URL swap. The per-server hash is still name/command/args/url only (no auth value). Auth presence is compared on its own, so adding a header is HIGH even when that hash is unchanged. A hash-only MCP change is not a URL swap and does not fail `--fail-on high`. Lockfiles from before this version omit `url`/`auth`; those missing fields are not HIGH drift. Re-run `balerx lock` to start tracking them (#108).

- `balerx scan .` and `balerx scan /abs/path` report the same findings for the same project. Duplicate path aliases collapse before severity counts. SARIF `partialFingerprints` identify a finding by rule, path, line, title, and JSON key (or server name), so two same-pattern findings in one file stay separate alerts. The GitHub Action passes `--quiet` so the setup hint is not in CI logs. A directory scan reads known config names in that folder and does not walk nested copies (#102).

- Guard install keeps existing settings-file key order when it merges hooks. Status does not treat the user Claude Code file as a project hook when the working folder is HOME. Status also recognizes PowerShell-quoted hook commands stored in JSON. Install prints the setup hint first when the policy file is missing (#99).

- Guard PostToolUse records the call and exits 0 without a permission field. PreToolUse still decides. Each activity line tags the phase, so a call is one Pre and one Post with no false Deny (#98).

- Guard Balanced allows `git push --force-with-lease`, `id_*.pub`, and `.environment-notes.md`, while `.env.local` and private `id_ed25519` stay denied (#97).

- Scanner 0.1.5 changelog notes no longer say a GitHub Release attaches filled Homebrew and winget files. Public releases ship archives and SHA256SUMS; submitting those packages stays a later step (#79).

- Guard's compiled-in default uses the Balanced rule set (credential-file rules deny; destructive, download-pipe, packages, and MCP ask) with `fail_open: true` and `timeout_ms: 250` so those deny rows finish before the hook asks. Strict and the default now ask or deny the Audit #127 bypass cases, including `~/.ssh/config`, `authorized_keys`, `wget -O- | sh`, `curl -o f; sh f`, piped stdin credential uploads, shell rc writes, az CLI profile files, browser logins, and wallet files. Guard is still a guardrail, not a sandbox. The Cyrillic lookalike path still allows. (#127)

- `balerx upload` and `balerx policy pull` refuse plain `http://` to a non-loopback host. That would send the ingest key in the clear. Loopback HTTP is allowed. Pass `--allow-insecure` to override. Connect times out after 10 seconds and reads after 20 seconds; the whole request stays under 30 seconds (#132).

- `balerx upload` and `balerx policy pull` print a plain missing-scope message on HTTP 403. Help and scanner docs list the required scope for each command (#215).

- `balerx upload --activity-log` sends events in chunks under the ingest request cap.

- Upload examples set the ingest key in the environment, or pass it on stdin, then run `balerx upload`. Copy-paste shell placeholders are quoted. A literal key flag value is rejected.

- `balerx scan` records CONFIG-002 when a config file cannot be read, instead of printing a clean result. The summary shows `1 file skipped` or `N files skipped`. JSON `summary.skipped` and SARIF `runs[].properties.skipped` carry the count. `--fail-on-unreadable` exits 1. Default exit codes for readable files are unchanged. The same file reached by discovery and a project walk, including `.` and symlink aliases, is counted once.

- Guard matching is no longer skipped when stdin already consumed `timeout_ms`. A completed deny or ask is kept (deny-path fail-closed). An evaluation that does not finish asks, regardless of `fail_open`; `fail_open` applies only to invalid JSON and internal errors. A `command_pattern` regex is applied exactly as written. Setup writes `command_pattern` (not `command_shape`) so an older binary still loads the file; the current binary applies argv capabilities when that pattern is still the shipped default. A rule whose only conditions are unknown types is skipped with a warning; when known conditions match, the written action is kept. Shipped built-in patterns match argv classification or the fallback regex, except over the exact byte ranges of proven data. Regexes shipped on main are also evaluated over the raw command. One linear normalize pass parses the command (tabs as spaces, newlines as separators, `#` to end of line, heredoc bodies as data only for allowlisted pure-data sinks; an unquoted delimiter still expands command substitutions). Path rules also see every path-like word from the whole command, including a `cd`/`pushd` destination. That main-floor list is evaluated in full against path rules (analyzer extras stay capped). Path matchers are compiled once per event. Tool-input JSON collects every `file_path`/`path` (and the other keys main reads) with no cap; a string `prompt` is skipped and a prompt object is walked. A `command_pattern` that does not compile is logged and is not silently skipped. Then classification uses argv capabilities (protected-path read/archive/copy/upload including stdin redirects, env exposure, fetch-then-run, destructive, tamper, credential CLIs). Each built-in rule id owns its capability. Fallback `command_pattern` strings stay at least as strong as main. A `*` or `?` word is not treated as a protected path unless the glob can match a protected path. `echo`/`printf` skip only their own arguments; redirect targets are still checked. Quoted `git commit`/`tag`/`merge`/`stash` `-m`/`-am`/`--message` literal text is blanked at that span only; substitutions inside the message are still parsed. `-c`/`-e`/`-m` meaning is per program and later flags stay in play. Paths expand `~` / `$HOME` / `${HOME}`, collapse `..` and `//`, resolve existing home/cwd symlinks, and match case-insensitively, including zero-width and fullwidth evasions. An SSH identity-file flag is not treated as a key copy; a private key used as a transferred or read source still matches. `npx <bin>` and `npm exec <bin>` are allowed only when the effective cwd has that local bin and that project dir is not world-writable; scoped names must match the full package; `npx --package`/`--call` and versioned specs ask; flags after the bin are the program's. Relative PATH prepends are untrusted except `./node_modules/.bin`. Project build dirs and `find . -name` cache `-delete` inside the cwd are not destructive. Tightening a key mode is not a key read. PATH assignments honor `env PATH=`, `set`/`setx`, and `$env:PATH`; a temp `node_modules/.bin` is not trusted. Guard policy, home Claude/Cursor hook files, project hook settings writes, `settings.local.json`, and the activity log cannot be read or written by an agent. New `--preset balanced` and `--preset strict` write `timeout_ms: 250`. A timeout asks. The wait starts when the evaluation thread is spawned after stdin is read. Strict also writes `fail_open: false`. Existing files, omitted `global`, and minimal stay `fail_open: true` / `timeout_ms: 50`; setup and policy edit warn when the kept timeout is below 250. Guard is still a guardrail, not a sandbox.

- `install.ps1` distinguishes `irm ... | iex` (same PowerShell window) from `powershell -ExecutionPolicy Bypass -File` (that child process only). The installer still adds `%LOCALAPPDATA%\balerx` to the process that ran it.

- Windows install uses the GitHub `install.ps1` command that `balerx self-update` prints. `--purge` names every file it deletes. The risk label follows finding counts.

- `install.sh` and `install.ps1` tell you to install from source when the release checksum cannot be downloaded, instead of saying a release tag may not exist.

## [0.1.8] - 2026-10-25

- `balerx --version` prints `balerx 0.1.8`.
- `balerx setup` and `balerx policy init` print `v0.1.8` on the banner. `install.sh` and `install.ps1` print the same banner on the Installed screen.
- Homebrew and winget manifests name scanner 0.1.8. A `v0.1.8` tag does not need those checksums filled in git. The release workflow writes them after the archives exist.
- `balerx version --check` and `balerx self-update --check` print `balerx 0.1.8 is up to date` when this build matches the latest stable GitHub release. A local build newer than that release prints `balerx 0.1.8 is ahead of the latest release` and the published version in parentheses.

### Fixed

- `balerx self-update` and `balerx version --check` print an OS-specific install command: PowerShell on Windows, curl and sh on macOS and Linux. The Windows command is `Invoke-WebRequest "https://raw.githubusercontent.com/wrjewski/balerx/main/install.ps1" -OutFile install.ps1; powershell -ExecutionPolicy Bypass -File .\install.ps1`. `-ExecutionPolicy Bypass` applies only to that one installer process.

## [0.1.7] - 2026-10-25

- `balerx --version` prints `balerx 0.1.7`.
- `balerx setup` and `balerx policy init` print `v0.1.7` on the banner. `install.sh` and `install.ps1` print the same banner on the Installed screen.
- Homebrew and winget manifests name scanner 0.1.7. A `v0.1.7` tag does not need those checksums filled in git. The release workflow writes them after the archives exist.
- `balerx version --check` and `balerx self-update --check` print `balerx 0.1.7 is up to date` when this build matches the latest stable GitHub release. A local build newer than that release prints `balerx 0.1.7 is ahead of the latest release` and the published version in parentheses.

### Fixed

- Guard hook fail-safe: an empty or unreadable `policy.yaml` no longer falls back to the built-in fail-open default. The hook returns ask and writes a warning to stderr. A missing file still uses the built-in default. Omitting `global`, or writing `global: {}`, uses fail_open true and timeout_ms 50. Comment-only or YAML-null files are empty and fail closed. `timeout_ms` starts at process start and is checked after stdin closes; a stdin that never closes can still hang. A slow evaluation returns the configured fail-open or fail-closed decision. Stdin larger than 1 MB returns ask. When fail_open allows after a timeout or unreadable JSON, that allow is written to the activity log and stderr. `balerx doctor` parses the policy file, prints the effective fail_open and timeout_ms, and exits 1 when the file is empty or invalid. `balerx policy edit` keeps `global.fail_open` and `timeout_ms`. A policy with no rules still allows every action.

## [0.1.6] - 2026-10-24

- `balerx --version` prints `balerx 0.1.6`.
- `balerx setup` and `balerx policy init` print `v0.1.6` on the banner. `install.sh` and `install.ps1` print the same banner on the Installed screen.
- Homebrew and winget manifests name scanner 0.1.6. A `v0.1.6` tag does not need those checksums filled in git. The release workflow writes them after the archives exist.
- `balerx version --check` and `balerx self-update --check` print `balerx 0.1.6 is up to date` when this build matches the latest stable GitHub release. A local build newer than that release prints `balerx 0.1.6 is ahead of the latest release` and the published version in parentheses.

### Security

- **FIX (S-01):** Userinfo and sensitive query parameters in MCP server URLs are stripped from finding titles, descriptions, evidence (including unpinned and latest-tag package specs), lockfile command/args and package name/version, drift messages, and the upload payload (terminal, JSON, SARIF, HTML). Lockfile command and args also redact long flags whose names look credential-like (a following value or `=value`), `-H` / `--header` values that carry Authorization, Cookie, or X-Auth* headers, and inline shell `-c` strings whether the shell is `command` or an arg. Version-change messages also redact sensitive query parameters when the stored version has no URL scheme. Benign query parameters stay. Userinfo is split at the `@` in the authority (before the first `/` or `?`), so a path such as `/pkg@latest` stays after the userinfo is stripped. A URL with userinfo before the host loses it, and the `/pkg@latest` path after the host stays. A `/` inside what looks like userinfo ends the authority, so that value is a path and stays. Values that appear only in a URL path are left as-is. An older lockfile of the same config does not report command, args, or version drift. A lockfile written by this version shows spurious command/args drift when read by an older scanner (v0.1.5 and earlier); run `balerx lock` with the same version everywhere.
- **FIX (A2-1):** Guard hook paths are quoted with POSIX single quotes or PowerShell `& "path"`. PowerShell always uses the call operator for the quoted path, including a plain drive-letter path, and escapes `$` and backtick. `guard status` and `doctor` unescape PowerShell backticks only on the `& "..."` form. A POSIX hook command whose binary directory contains a backtick is checked as stored. Those commands exit non-zero when an installed hook binary is missing or not executable. Reinstall stays idempotent for paths with spaces or quotes.

### Fixed

- Documentation, onboarding page, installers, and CLI help text now show only secure forms for passing the ingest key: environment variables or stdin. The insecure form with a literal value on the command line, which the CLI already rejects, is removed from all surfaces. The error message when a literal key is passed now shows copy-pasteable examples for bash/zsh, PowerShell, and cmd.

### Changed

- **BREAKING**: `balerx canary plant` now refuses to overwrite an existing file unless `--force` / `-f` is passed. This prevents accidental data loss when planting a canary onto a path that already contains a real credential file. Symbolic links, dangling symlinks, and symlinked parent directories are always refused, even with `--force`, to prevent writing through links outside the intended directory. Planting twice with `--force` onto the same path now creates exactly one registry entry for that path instead of duplicating entries. The registry is written before the canary file. On any failure (registry save, file open, or file write), the registry is rolled back and any partial file is removed, ensuring no partial state is left behind. When using `--force` to replace an existing canary, the old registry entry is preserved if the replacement fails. Error messages now include context about which operation failed. `balerx canary list` output is now sorted by creation time.
- MCP-SUPPLY-001 now flags specs that contain `://` and an `@` as unpinned. v0.1.5 already flagged `://` specs with no `@` and did not raise this finding for specs that contain both.

## [0.1.5]

- `balerx --version` prints `balerx 0.1.5`.
- Windows `install.ps1` adds `%LOCALAPPDATA%\balerx` to the current process `Path`, so `irm ... | iex` can run `balerx` in that window. The message is `balerx is ready to use in this window. New terminals will pick it up automatically.` On macOS and Linux, `install.sh` prints `export PATH="$HOME/.local/bin:$PATH"` when that directory is not already on `PATH`.
- HOOK-GAP-001 names the command: `Run: balerx guard install claude-code` or `Run: balerx guard install cursor`, plus `More: https://balerxgate.com/docs/guard`.
- CONFIG-001 treats an empty, whitespace-only, or BOM-only JSON, TOML, or YAML file as info. The message is `Configuration file is empty`. The suggested contents follow the file: `{ "servers": {} }` for VS Code `mcp.json`, `{ "mcpServers": {} }` for Cursor, Claude, Windsurf, Cline, Roo, and Gemini JSON, `[mcp_servers]` for Codex TOML, `{}` for Claude Code settings and VS Code `settings.json`, and YAML text for Aider, Continue, and Goose. Malformed JSON and TOML stay high and include the parser line and column.
- `balerx guard status` exits 0 on a fresh install and prints `Not installed — run: balerx guard install claude-code` and `balerx guard install cursor`. `--strict` and `--check` exit 1 when no hook is installed, which is the exit code a CI script can use.
- `balerx version --check` and `balerx self-update --check` compare this build with the latest stable GitHub release. The check is one HTTPS GET and runs only when `--check` is set. A matching release prints `balerx 0.1.5 is up to date`. A local build newer than that release prints `balerx 0.1.5 is ahead of the latest release (0.1.4)`. `doctor`, `completions`, `balerx --version`, `-V`, and `self-update` without `--check` stay offline. A timeout, rate limit, or missing network prints a message and exits 0.
- `balerx --help` lists `version` and `self-update` with short one-line descriptions. `--check` stays on `version --help` and `self-update --help`. The footer lists the common commands, including `balerx setup` and `balerx self-update --check`.
- A discovered agent other than Claude Code or Cursor gets a Guard coverage line. The line says Guard hooks are not available for that agent yet and that the scan still checks its config. It is separate from findings, leaves the risk score unchanged, and does not trip `--fail-on`. `HOOK-GAP-002` stays planned.
- `balerx guard install claude-code` lists each settings file once, including a Windows `\\?\` path. A second install does not add another hook.
- `balerx setup` and `balerx policy init` print a Balerx Gate banner before the checklist. A color terminal at least 70 columns wide shows the dragon mark and a BALERX GATE wordmark with the tagline `Security for AI agents` and `v0.1.5`. Narrower terminals print one line. Width comes from `COLUMNS`, then the terminal size. On Windows, the block glyphs are used for Windows Terminal, VS Code, and ConEmu. `NO_COLOR`, `--no-color`, and a pipe print plain text. `scan`, `hook`, `--help`, `--version`, and machine-readable output leave the banner out. `install.sh` and `install.ps1` print the same banner on the Installed screen.
- A `v0.1.5` tag does not need Homebrew or winget checksums filled in git. The release workflow writes them after the archives exist. Submitting the tap and winget-pkgs stays a step after that release.
- `balerx uninstall` removes Balerx hook commands from Claude Code and Cursor and leaves every other hook. A command matches when it contains `balerx` and `hook` and it runs the `balerx` binary, or `balerx.exe`, with a separate `hook` argument. `my-balerx-webhook.sh` stays. Empty hook lists left behind are removed. It prints each path and asks before changing anything. `--yes` skips the question. A pipe without `--yes` changes nothing and prints `Run: balerx uninstall --yes`. Without `--purge`, policy files and the activity log stay, and the command says `Policy and logs stay. Pass --purge to delete them.` `--purge` deletes known files only: `policy.yaml`, `policy.yaml.bak` copies, planted canary files in `~/.balerx/canaries`, `canaries.json`, and `logs/activity.jsonl`. Unknown files stay. A directory is removed only when it is empty afterward and its name is `.balerx` or `balerx`. A custom `BALERX_DATA_DIR` is never removed wholesale. Purge does nothing and exits nonzero when the home directory or the data directory is not an absolute path. Symlinks are left in place. On macOS and Linux it removes `$HOME/.local/bin/balerx` only when that file is the running binary. On Windows it deletes known data files and does not delete `balerx.exe`. It prints `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\balerx"` and the PowerShell that drops that folder from the user Path. The command stays offline.
- `balerx setup` writes `~/.balerx/policy.yaml`. `balerx policy init` is the same command. `--yes` and a missing terminal write the balanced preset. `--preset strict|balanced|minimal` selects a preset. `--yes` and `--preset` leave an existing file in place and say that `--replace` is required. A checklist confirms before it replaces an existing file. The previous file is copied to `policy.yaml.bak`. The notes for rules that are not in the checklist print only in that interactive checklist. `balerx policy show` and `balerx policy edit` read that file. The command stays offline. Scan and `guard install` print `No policy set yet. Run: balerx setup` when the file is missing.

## [0.1.4]

- Lockfile package names are the package, not the flag string, and the same config file is recorded once.
- Cursor is reported when `~/.cursor` exists. Process names match exactly. Instruction files deeper than three directories are scanned, with an agent name when the path implies one.
- Terminal report borders share one width. The scan clock is local.
- SARIF paths outside the working directory and under home are `~/...`.
- `scan` accepts `--exclude`, `--no-color`, and `--baseline`. `doctor`, `completions`, and `self-update` are offline. Passing the ingest key as a literal flag value is rejected.
- Release checksums are signed with keyless Sigstore. Installers verify that bundle when cosign is installed. A composite GitHub Action runs a prebuilt `balerx scan` and uploads SARIF.

## [0.1.3]

- Claude Code hooks use the documented matcher and command list. Cursor hooks keep version 1 and event arrays.
- Deny and ask follow each agent's own decision. `timeout_ms` and `fail_open` are honored.
- `balerx diff` reports MCP servers that were added, removed, or changed.
- Detection covers package pins, VS Code, Codex, Windsurf, Cline, and Roo, and the risk label matches the score.
- SARIF includes rules and locations. Missing files and HTTP 401 name the problem. The ingest key can be read from stdin.

## [0.1.2]

- The `v0.1.1` release binary still reported `0.1.0`. This version makes the tag and `balerx --version` agree: both are 0.1.2.

## [0.1.1]

- Scanner version matches the published `v0.1.1` release. `balerx --version` prints `balerx 0.1.1`.
- Windows release archives pass POSIX paths to `bsdtar`. Release notes say the binaries are unsigned.

## [0.1.0]

- Cross-platform `balerx` scanner, Guard hooks, lockfile drift, and optional upload.
- GitHub Release workflow for Windows, macOS, and Linux binaries with checksums, a CycloneDX SBOM, and artifact attestations.
- Install scripts for macOS, Linux, and Windows.

