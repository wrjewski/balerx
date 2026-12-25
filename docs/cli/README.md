# Balerx Gate scanner

These pages describe the open-source `balerx` command. `balerx setup` prints a Balerx Gate banner before the checklist. The scanner runs on your machine. It does not call a hosted API unless you set an API URL yourself. `balerx version --check` and `balerx self-update --check` are the other network commands: one public GitHub release lookup, and only when you pass `--check`.

| Topic | Page |
| --- | --- |
| Scan, lockfile, output formats | [scan.md](scan.md) |
| Guard hooks and the local activity log | [guard.md](guard.md) |
| Policy file | [policy.md](policy.md) |
| Hook payload shapes | [../HOOKS.md](../HOOKS.md) |

`balerx upload` and `balerx policy pull` accept `--api-url` or `BALERX_API_URL`, and `--api-key -` to read the key from stdin or `BALERX_API_KEY` from the environment. A literal `--api-key VALUE` is rejected for security. Plain `http://` is refused unless the host is loopback or you pass `--allow-insecure`. Connect times out after 10 seconds and reads after 20 seconds. No API host is compiled into the binary. Sign up at https://balerxgate.com and copy the ingest URL from Settings or Onboarding.

## Other commands

The current scanner version is 0.2.2. `balerx --version` and `balerx version` print it. `balerx doctor` prints the version, data directory, Guard hook status, and policy. It parses the policy file, reports empty or invalid YAML, and exits 1 in those cases. A missing file is the built-in default and exits 0. It does not use the network.

`balerx completions bash`, `balerx completions zsh`, `balerx completions fish`, and `balerx completions powershell` print a clap-generated completion script. The script completes every subcommand and flag from this CLI, including nested commands such as `guard install` and `policy pull`, and flags such as `scan --sarif`. It stays offline.

Save the script in your shell's completion directory, or source it in the current session:

```bash
# bash (user install; bash-completion 2)
mkdir -p ~/.local/share/bash-completion/completions
balerx completions bash > ~/.local/share/bash-completion/completions/balerx

# zsh (add ~/.zsh/completions to fpath before compinit)
mkdir -p ~/.zsh/completions
balerx completions zsh > ~/.zsh/completions/_balerx

# fish
mkdir -p ~/.config/fish/completions
balerx completions fish > ~/.config/fish/completions/balerx.fish
```

```powershell
# PowerShell: add to your profile, then restart the session
balerx completions powershell | Out-String | Add-Content $PROFILE
```

`balerx uninstall` removes Balerx hook commands from Claude Code and Cursor. A command matches when it contains `balerx` and `hook` and it runs the `balerx` binary, or `balerx.exe`, with a separate `hook` argument. `my-balerx-webhook.sh` stays. Empty hook lists left behind are removed. It prints each path and asks before it changes anything. `--yes` skips the question. A pipe without `--yes` deletes nothing, exits 1, and prints `Run: balerx uninstall --yes`. When `--purge` was passed, that hint is `Run: balerx uninstall --purge --yes`. Without `--purge`, policy files and the activity log stay, and the command says `Policy and logs stay. Pass --purge to delete them.` `--purge` also deletes known files only: `policy.yaml`, `policy.yaml.bak` copies, planted canary files in `~/.balerx/canaries`, `canaries.json`, and `logs/activity.jsonl`. Unknown files stay. A directory is removed only when it is empty afterward and its name is `.balerx` or `balerx`. A custom `BALERX_DATA_DIR` is never removed wholesale. Purge exits nonzero when the home directory or the data directory is not an absolute path. On macOS and Linux, `$HOME/.local/bin/balerx` is removed only when that file is the running binary. On Windows the command prints `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\balerx"` and the PowerShell that drops that folder from the user Path. It does not delete the running `balerx.exe`. The command stays offline.

`balerx self-update` prints the install command for this OS and does not download a binary. Windows prints the PowerShell installer saved under `$env:TEMP` (`Invoke-WebRequest -UseBasicParsing` and `install.ps1`, a new file name each run, `if ($?)` so the installer runs only after the download succeeds, and `-ExecutionPolicy Bypass` for that one process). macOS and Linux print curl and `install.sh`, with the script saved by `mktemp` rather than in the current directory. `balerx version --check` and `balerx self-update --check` compare this build with the latest stable GitHub release and reuse that same command on the `Update:` line. They stay offline unless you pass `--check`. A matching release prints `balerx 0.2.2 is up to date`. A local build newer than that release prints `balerx 0.2.2 is ahead of the latest release (0.2.0)`. A newer release also prints `Release notes:` and the GitHub release URL. `--json` `install_command` matches this OS.

`balerx help` and `balerx --help` print the command list. The footer is:

```text
Common commands:
  balerx scan
  balerx setup
  balerx guard install claude-code
  balerx guard install cursor
  balerx guard status
  balerx uninstall
  balerx doctor
  balerx self-update --check

Docs: https://balerxgate.com/docs/cli
Guard is a guardrail, not a sandbox.
```
