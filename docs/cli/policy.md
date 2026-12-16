# Guard policy reference

The policy file is YAML. `balerx guard` and `balerx hook` load `~/.balerx/policy.yaml`. If that file is missing, the built-in default policy is used: Balanced rules with `fail_open: true` and `timeout_ms: 250`. If the file is present but empty, comment-only, or unreadable, the hook fails closed and returns `ask`. It does not fall back to the built-in fail-open default. Omitting `global` or writing `global: {}` uses `fail_open: true` and `timeout_ms: 50`. `balerx doctor` parses the file, prints those effective values, and exits 1 when it is empty or invalid.

`balerx setup` prints a Balerx Gate banner, then writes that file from a checklist. `balerx policy init` does the same. `balerx policy edit` does not print the banner. The command stays offline. `balerx setup --yes` writes the balanced preset. `--preset strict` denies the shell, package, and MCP rows that balanced asks about, and writes `fail_open: false` with `timeout_ms: 250`. `--preset minimal` enables only the secret-file rules. When `~/.balerx/policy.yaml` already exists, `--yes` and `--preset` leave it in place and exit with an error. Pass `--replace` to copy the current file to `policy.yaml.bak` and write a new one. `balerx policy show` prints the file, or the built-in policy when the file is missing. `balerx policy edit` opens the checklist pre-filled from the file and keeps `global.fail_open` and `global.timeout_ms`.

The checklist offers rules the hook engine can match:

| Row | Balanced | Strict | Minimal |
| --- | --- | --- | --- |
| Block reading secret files (`.env`, SSH keys, PEM, cloud and CLI credential files, and Guard's own files) | deny | deny | deny |
| `rm -rf`, `git push --force`, and `drop database` or `drop table` | ask | deny | off |
| `curl` or `wget` piped to a shell, plus decode pipes and process substitution | ask | deny | off |
| Package install commands (`npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `cargo`, `go get`). `npx <bin>` and `npm exec <bin>` are allowed when the effective cwd has `node_modules/.bin/<bin>` and no parent is world-writable; scoped names must match the full package; `npx --package`/`--call` and versioned specs ask | ask | deny | off |
| Every MCP server call | ask | deny | off |

These are not offered. The hook engine cannot enforce them:

- Block writing outside the project folder. A hook does not compare a write with the project directory.
- Block unknown or unpinned MCP servers. A hook sees the server name, not a package pin.
- A switch for the activity log. Each hook call is appended to the log while hooks are installed.

A new balanced file from `setup` or `policy init` writes `fail_open: true` and `timeout_ms: 250`. A new minimal file writes `fail_open: true` and `timeout_ms: 50`. A new strict file writes `fail_open: false` and `timeout_ms: 250`. A timeout asks. `policy edit` keeps the values already in the file. Existing files are not rewritten. `balerx setup` and `balerx policy edit` warn when the kept `timeout_ms` is below 250: a padded command over 256 KiB can still time out under load at 50ms.

`balerx policy pull` can replace the local file. It needs the `policy:read` scope. It does not run unless you pass `--api-url` and set `BALERX_API_KEY`, or pass `--api-key -` to read from stdin. Invalid YAML is rejected and the previous file is left in place. `--output` chooses a path other than `~/.balerx/policy.yaml`. A missing scope prints `This key is missing the policy:read permission. Create a key with it in Settings.` Plain `http://` is refused unless the host is loopback or you pass `--allow-insecure`. Connect times out after 10 seconds and reads after 20 seconds.

No API host is compiled in. Use the API URL shown in your Balerx Gate dashboard's onboarding. The client calls `GET {api-url}/v1/ingest/policy` with `Authorization: Bearer <api-key>`. That route uses the shared ingest limiter: HTTP 429 includes `Retry-After` as whole seconds (at least 1). Wait that long and retry.

## Document

```yaml
version: "1.0.0"
global:
  fail_open: true
  timeout_ms: 50
rules:
  - id: deny_ssh_keys
    description: Deny reading files under .ssh
    enabled: true
    action: deny
    conditions:
      - type: path_pattern
        pattern: "**/.ssh/**"
```

| Field | Meaning |
| --- | --- |
| `version` | Document version. Default `1.0.0`. |
| `global.fail_open` | When stdin is not JSON or an internal error occurs, true allows the action and false denies it. An evaluation that does not finish within `timeout_ms` asks, regardless of this flag. A completed deny or ask is kept. An empty, comment-only, or unreadable policy file is always `ask`. A fail-open allow is written to the activity log and stderr. Default `true`, including when `global` is omitted or `{}`. |
| `global.timeout_ms` | Wall-clock hook budget in milliseconds. The wait starts when the evaluation thread is spawned after stdin is read, not at process start. The hook waits only this budget (minimum 25ms). A timeout asks. A stdin that never closes can still hang. Default `50`, including when `global` is omitted or `{}`. New `--preset balanced` and `--preset strict` write `250`. Setup and policy edit warn when a kept value is below 250; a padded command over 256 KiB can still time out under load at 50ms. |
| `rules[].id` | Stable rule name. |
| `rules[].enabled` | Skip the rule when false. |
| `rules[].action` | `allow`, `deny`, or `ask`. |
| `rules[].conditions` | All conditions are evaluated with the rule. `type` selects the condition. |

### Condition types

| `type` | Fields | Match |
| --- | --- | --- |
| `path_pattern` | `pattern` | Path glob, such as `**/.env` / `**/.env.*` or `**/*.pem`. `.env` and `.env.local` match those globs. `.environment-notes.md` does not. A leftover `**/.env*` glob is still limited to `.env` and `.env.*` names. The resource is canonicalized first (`~`, `$HOME`, `..`, existing symlinks, case). Paths also come from every path-like word of the whole command (including a `cd`/`pushd` destination), so a heredoc or commit-message blank cannot hide a protected path. That main-floor list is evaluated in full (capped at 256 KiB). Tool-input JSON collects every `file_path`/`filePath`/`path`/`target`/`filename`/`resource` with no cap; a string `prompt` is skipped and a prompt object is walked. If that scan cannot finish, Guard asks. A `*` or `?` word is not a protected path unless the glob can match one. |
| `command_pattern` | `pattern` | Regular expression against the shell command. Applied exactly as written. Setup writes this type so an older binary still loads the file. When the pattern equals the shipped default for that rule id, the current binary matches on argv classification or the fallback regex, except over the exact byte ranges of proven data. Regexes shipped on main are also evaluated over the raw command. |
| `command_shape` | `shape` | Built-in command classification (`env_dump`, `path_drop`, `path_writable_prepend`, `ssh_private_read`, `destructive_rm`, `download_pipe`, `download_then_exec`, `package_runner`, `secret_printenv`, `secret_upload`). Accepted for already-written YAML. New setup files do not write this type. |
| *(unknown)* | | An unrecognized `type` still loads. A rule whose only conditions are unknown is skipped with a warning. When known conditions match, the written action is kept (a deny stays deny). |
| `server_allowlist` | `servers` | MCP server name is in the list. |
| `server_denylist` | `servers` | MCP server name is in the list. `*` matches any server. |
| `resource_type` | `types` | Resource type is in the list. |

## Default rules

A missing policy file uses the Balanced checklist: secret-file rules deny, and the shell, package, and MCP rows ask. `--preset strict` denies those rows. Guard is a guardrail, not a sandbox. It does not isolate a process.
