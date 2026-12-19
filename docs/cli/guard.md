# `balerx guard`

Guard installs a local hook that evaluates `~/.balerx/policy.yaml` before Claude Code or Cursor runs a tool. The decision is also appended to the on-machine activity log.

`balerx setup` (the same command as `balerx policy init`) writes `~/.balerx/policy.yaml`. `balerx setup --yes` writes the balanced preset. `--preset strict|balanced|minimal` writes that preset. The interactive checklist has a preset row so those same presets, including `strict`, can be chosen without a flag. Esc, Ctrl-C, or Ctrl-D cancels and restores the cursor. All rules off prints a warning. A missing terminal writes the balanced preset and does not prompt. `--yes` and `--preset` do not replace an existing file. Pass `--replace` to copy it to `policy.yaml.bak` and write a new one. A checklist confirms before it replaces an existing file. `balerx policy show` prints the active policy. `balerx policy edit` opens the checklist again and cancels with edit-specific text. None of these commands use the network. The interactive checklist prints the rules that are not offered. `--yes`, `--preset`, and a missing terminal do not.

```bash
balerx setup
balerx guard install claude-code
balerx guard install cursor
balerx guard uninstall claude-code
balerx guard uninstall cursor
balerx guard status
```

Guard hooks exist for Claude Code and Cursor. A scan of another agent, such as VS Code with GitHub Copilot or Codex CLI, still reads that agent's config. The agents section then includes a Guard coverage line, for example `Guard hooks are not available for VS Code with GitHub Copilot yet, so its tool calls aren't intercepted. The scan still checks its config.` That line is separate from findings. The finding count and the risk score stay the same, and `--fail-on` ignores it. `HOOK-GAP-002` stays planned. Current scans do not raise it.

Claude Code entries are merged into `~/.claude/settings.json` as `{matcher, hooks:[{type, command}]}` groups. An existing project `.claude/settings.json` is updated the same way when it is a different file. The same path is written once, including when Windows reports it with a `\\?\` prefix. Cursor entries are merged into `~/.cursor/hooks.json` under `hooks`, with `"version": 1` when the file has no version. The hook binary path is quoted: POSIX shells use single quotes (`'\''` for an embedded quote). PowerShell always uses `& "path"`, including a plain drive-letter path, and escapes `$` and backtick. `guard status` and `doctor` unescape those PowerShell escapes only on the `& "..."` form. A POSIX hook command whose binary directory contains a backtick is checked as stored. Uninstall removes only commands that run the `balerx` binary, or `balerx.exe`, with a `hook` argument. It does not restore an old copy of the file. Empty hook lists left behind are removed. Running install again does not add a second Balerx hook and keeps unrelated keys in their original order. When the policy file is missing, install prints `No policy set yet. Run: balerx setup` first, then writes the hooks.

`balerx uninstall` removes Balerx hook commands from both Claude Code and Cursor, then asks before it writes. A command matches when it contains `balerx` and `hook` and it runs the `balerx` binary, or `balerx.exe`, with a separate `hook` argument. `my-balerx-webhook.sh` stays. Empty hook lists left behind are removed. `--yes` skips the question. A pipe without `--yes` deletes nothing, exits 1, and prints `Run: balerx uninstall --yes`. When `--purge` was passed, that hint is `Run: balerx uninstall --purge --yes`. Without `--purge`, policy and logs stay. `--purge` also deletes known files only: `policy.yaml`, `policy.yaml.bak` copies, planted canary files in `~/.balerx/canaries`, `canaries.json`, and `logs/activity.jsonl`. Unknown files stay. A directory is removed only when it is empty afterward and its name is `.balerx` or `balerx`. A custom `BALERX_DATA_DIR` is never removed wholesale. Purge exits nonzero when the home directory or the data directory is not an absolute path. `balerx guard uninstall <agent>` still removes one agent and does not ask.

`balerx guard status` prints whether those files contain a Balerx hook, the policy `fail_open` and `timeout_ms`, and the activity log path. User and project Claude Code hooks are labeled separately. When the working folder is HOME, the user settings file is not reported as a project hook. On a fresh install it exits 0 and prints `Not installed — run: balerx guard install claude-code` and `Not installed — run: balerx guard install cursor`. `--strict` and `--check` exit 1 when no hook is installed. That is the exit code for a CI script. A machine that already has a Claude Code or Cursor hook exits 0, unless the recorded hook binary is missing or not executable: then `guard status` and `doctor` exit non-zero and say so.

Hook payload shapes and the native allow, deny, and ask decisions are in [HOOKS.md](../HOOKS.md). The policy fields are in [policy.md](policy.md). `timeout_ms` is a wall-clock budget. The wait starts when the evaluation thread is spawned after stdin is read, not at process start. The hook waits only that budget (minimum 25ms). A timeout asks. A stdin that never closes can still hang. A completed deny or ask is kept even after that budget. An evaluation that does not finish asks, regardless of `fail_open`. `fail_open` chooses allow or deny only for invalid JSON or an internal error. An allow from `fail_open` is written to the activity log and stderr. An empty, comment-only, or unreadable policy file fails closed with `ask`. Stdin larger than 1 MB also returns `ask`. The command normalize pass is one linear scan (capped at 256 KiB); if that scan cannot finish, Guard asks. Omitting `global` or writing `global: {}` uses `fail_open: true` and `timeout_ms: 50`. A new `--preset balanced` or `--preset strict` file writes `timeout_ms: 250`. Strict also writes `fail_open: false`. Paths are canonicalized before match when they are under `$HOME` or the process cwd. Home-level Guard policy, hook config, `settings.local.json`, and the activity log cannot be read or written by an agent. Guard is a guardrail, not a sandbox. It does not isolate a process. `npx <bin>` is allowed when the effective cwd has `node_modules/.bin/<bin>` and no parent is world-writable; scoped names must match the full package; `npx --package`/`--call` and versioned specs ask; `npm exec <bin>` uses the same local-bin rule as `npx`. Setup writes `command_pattern` so an older binary still loads the file. A rule that contains an unknown condition type asks when its known conditions match, or when it has only unknown conditions.

## Activity log

```bash
balerx log view
balerx log view -n 5
balerx log view -l 5
balerx log view --json
balerx log view --limit 100
balerx log view --agent cursor
balerx log view --event-type pre_tool_use
balerx log view --json-out activity.jsonl
balerx log view --json --redact-device
balerx log view --json-out activity.jsonl --redact-device
```

The log file is `activity.jsonl` under the OS local data directory: `~/.local/share/balerx/logs/` on Linux, `~/Library/Application Support/balerx/logs/` on macOS, and `%LOCALAPPDATA%\balerx\logs\` on Windows. `balerx guard install` prints the path on this machine. Tool arguments are not written. Each line's `metadata` records `machine` (hostname), `user` (the OS user), `os` (the OS family), and `cwd` (the working directory, home-relative as `~/...`), plus `phase` and `tool_use_id` when the hook sent them. `balerx log view` shows the newest entries last. `-n` and `-l` both set `--limit` (default 50). The text view shows local time to the second, with a zone label, and prints time, agent, action, resource, and decision. It does not print hostname, OS user, or working directory. `--json` prints that window as a JSON array and keeps RFC3339 timestamps. `--json-out FILE` writes the same window as JSON lines, including `machine`, `user`, `os`, and `cwd`. `--redact-device` (alias `--no-device`) replaces `machine`, `user`, and `cwd` with `[REDACTED]` in `--json` and `--json-out`. `os` stays. The log on disk is not changed.

The file stays on the machine unless you pass it to `balerx upload`, which drops tool arguments and still sends `metadata.machine`, `metadata.user`, `metadata.os`, and `metadata.cwd`. Upload of a JSONL file written with `--json-out --redact-device` sends `[REDACTED]` for the fields that flag replaced.

## Canaries

`balerx canary plant` writes a file that looks like a normal credential. The planted material is not a working credential. The file itself does not contain any banner identifying it as fake; it looks realistic. The command itself prints a warning that the material is fake. Guard denies the read when a hooked agent opens that path.

By default, `plant` refuses to overwrite an existing file. Pass `--force` or `-f` to replace an existing file. Symbolic links, dangling symlinks, and symlinked parent directories are always refused, even with `--force`, to prevent writing through a link to an unintended location. Planting twice with `--force` onto the same path replaces the previous canary and creates exactly one registry entry for that path.

```bash
balerx canary plant env
balerx canary plant aws --location ~/.balerx/canaries/credentials
balerx canary plant env --location /tmp/test-canary.env --force
balerx canary list
balerx canary check ~/.balerx/canaries/.env
balerx canary remove <canary-id>
```

`balerx canary check` exits 0 when the path is not a planted canary, 2 when it is, and 1 when the file is missing. `balerx canary list` shows planted canaries sorted by creation time.

## Hook process

`balerx hook --event-type <name>` reads one JSON event on stdin (at most 1 MB) and writes an allow, deny, or ask decision on stdout. Agents invoke this. You can also pipe a fixture in by hand, as [HOOKS.md](../HOOKS.md) shows.
