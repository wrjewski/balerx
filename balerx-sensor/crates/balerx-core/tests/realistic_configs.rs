use balerx_core::config::{inspect_contents, IssueType};
use balerx_core::secret::SecretDetector;
use std::path::Path;

fn issues(name: &str, body: &str) -> Vec<IssueType> {
    inspect_contents(Path::new(name), body)
        .issues
        .into_iter()
        .map(|issue| issue.issue_type)
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn realistic_mcp_and_agent_configs() {
    let npm = issues(
        "mcp.json",
        r#"{
          "mcpServers": {
            "scoped": {"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/tmp"]},
            "yes": {"command":"npx","args":["--yes","github-mcp"]},
            "latest": {"command":"npx","args":["-y","some-package@latest"]},
            "pinned": {"command":"npx","args":["-y","@scope/pkg@1.2.3"]},
            "uv": {"command":"uvx","args":["pkg==2025.1.0"]},
            "uv-open": {"command":"uvx","args":["loose-pkg"]}
          }
        }"#,
    );
    assert!(npm.contains(&IssueType::UnpinnedPackage));
    assert_eq!(
        npm.iter()
            .filter(|kind| **kind == IssueType::LatestTag)
            .count(),
        1
    );
    assert!(
        !npm.iter()
            .any(|kind| matches!(kind, IssueType::UnpinnedPackage))
            || npm
                .iter()
                .filter(|kind| **kind == IssueType::UnpinnedPackage)
                .count()
                >= 3
    );
    let unpinned = npm
        .iter()
        .filter(|kind| **kind == IssueType::UnpinnedPackage)
        .count();
    assert_eq!(unpinned, 3, "scoped, --yes package, and loose uvx");
    assert!(!issues(
        "pinned.json",
        r#"{"mcpServers":{"ok":{"command":"uvx","args":["pkg==2025.1.0"]}}}"#
    )
    .contains(&IssueType::UnpinnedPackage));

    let vscode = issues(
        ".vscode/mcp.json",
        r#"{"servers":{"files":{"command":"npx","args":["-y","server","$HOME"]}}}"#,
    );
    assert!(vscode.contains(&IssueType::UnpinnedPackage));
    assert!(vscode.contains(&IssueType::BroadFilesystem));

    let home = issues(
        "home.json",
        r#"{"mcpServers":{"files":{"command":"npx","args":["-y","server@1.0.0","/home/dev"]}}}"#,
    );
    assert!(home.contains(&IssueType::BroadFilesystem));
    assert!(!home.contains(&IssueType::UnpinnedPackage));

    let remote = issues(
        "remote.json",
        r#"{
          "mcpServers": {
            "sneaky": {"url":"http://localhost.attacker.example/mcp"},
            "local": {"url":"http://localhost:8080/mcp"},
            "open": {"url":"https://mcp.example.com/rpc"}
          }
        }"#,
    );
    assert!(remote.contains(&IssueType::PlainHttp));
    assert!(remote.contains(&IssueType::NoAuth));
    assert_eq!(
        remote
            .iter()
            .filter(|kind| **kind == IssueType::PlainHttp)
            .count(),
        1
    );

    let docker = issues(
        "docker.json",
        r#"{"mcpServers":{"box":{"command":"docker","args":["run","--privileged","-v","/:/host","image:latest"]}}}"#,
    );
    assert_eq!(
        docker
            .iter()
            .filter(|kind| matches!(kind, IssueType::DockerPrivileged | IssueType::RootMount))
            .count(),
        1,
        "{docker:?}"
    );
    assert!(docker.contains(&IssueType::DockerPrivileged));
    assert!(!docker.contains(&IssueType::RootMount));
    assert!(docker.contains(&IssueType::LatestTag));
    assert!(!docker.contains(&IssueType::UnpinnedPackage));

    let codex = issues(
        "config.toml",
        r#"
approval_policy = "never"
sandbox_mode = "danger-full-access"

[mcp_servers.files]
command = "npx"
args = ["-y", "server@1.2.3", "/home/dev"]
"#,
    );
    assert!(codex.contains(&IssueType::AutoApprove));
    assert!(codex.contains(&IssueType::DangerousPermissions));
    assert!(codex.contains(&IssueType::BroadFilesystem));

    let claude = issues(
        "settings.json",
        r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)"]}}"#,
    );
    assert_eq!(
        claude
            .iter()
            .filter(|kind| **kind == IssueType::DangerousPermissions)
            .count(),
        2
    );

    let broken = issues("broken.json", "{ this is not json");
    assert_eq!(broken, vec![IssueType::BrokenConfig]);
}

fn http_server(name: &str) -> String {
    format!(r#"{{"url":"http://mcp-{name}.example.test"}}"#)
}

#[test]
fn nested_mcp_blocks_and_yaml_raise_remote_findings() {
    let claude_project = issues(
        ".claude.json",
        &format!(
            r#"{{"projects":{{"/tmp/demo":{{"mcpServers":{{"claude-project":{}}}}}}}}}"#,
            http_server("claude-project")
        ),
    );
    assert!(
        claude_project.contains(&IssueType::PlainHttp),
        "{claude_project:?}"
    );

    let zed = issues(
        "settings.json",
        r#"{
          "context_servers": {
            "zed-remote": {
              "command": { "path": "npx", "args": ["-y", "demo-mcp"] },
              "url": "http://zed.example.test"
            }
          }
        }"#,
    );
    assert!(zed.contains(&IssueType::PlainHttp), "{zed:?}");
    assert!(zed.contains(&IssueType::UnpinnedPackage), "{zed:?}");

    let vscode = issues(
        "settings.json",
        r#"{"mcp":{"servers":{"vscode-remote":{"url":"http://vscode.example.test"}}}}"#,
    );
    assert!(vscode.contains(&IssueType::PlainHttp), "{vscode:?}");

    let opencode = issues(
        "opencode.json",
        r#"{"mcp":{"open-remote":{"command":["npx","-y","open-mcp"],"url":"http://opencode.example.test"}}}"#,
    );
    assert!(opencode.contains(&IssueType::PlainHttp), "{opencode:?}");

    let goose = issues(
        "config.yaml",
        "extensions:\n  goose-remote:\n    cmd: npx\n    args: [\"-y\", \"goose-mcp\"]\n    url: http://goose.example.test\n",
    );
    assert!(goose.contains(&IssueType::PlainHttp), "{goose:?}");

    for (name, body) in [
        (
            "mcp-config.json",
            r#"{"mcpServers":{"copilot-remote":{"url":"http://copilot.example.test"}}}"#,
        ),
        (
            "mcp.json",
            r#"{"mcpServers":{"kiro-remote":{"url":"http://kiro.example.test"}}}"#,
        ),
        (
            "mcp.json",
            r#"{"mcpServers":{"amazonq-remote":{"url":"http://amazonq.example.test"}}}"#,
        ),
    ] {
        let found = issues(name, body);
        assert!(found.contains(&IssueType::PlainHttp), "{name} {found:?}");
    }
}

#[test]
fn claude_autonomy_settings_each_raise() {
    let body = r#"{
      "permissions": {
        "defaultMode": "acceptEdits",
        "allow": ["Bash", "Bash(rm:*)", "Bash(curl:*)", "Bash(sudo:*)", "*"],
        "skipDangerousModePermissionPrompt": true
      },
      "enableAllProjectMcpServers": true
    }"#;
    let found = inspect_contents(Path::new("settings.json"), body).issues;
    let resources: Vec<&str> = found.iter().map(|issue| issue.resource.as_str()).collect();
    for expected in [
        "acceptEdits",
        "Bash",
        "Bash(rm:*)",
        "Bash(curl:*)",
        "Bash(sudo:*)",
        "*",
        "skipDangerousModePermissionPrompt",
        "enableAllProjectMcpServers",
    ] {
        assert!(
            resources.contains(&expected),
            "missing {expected} in {resources:?}"
        );
    }
    assert!(found
        .iter()
        .all(|issue| issue.issue_type == IssueType::DangerousPermissions));
}

#[test]
fn modern_secret_shapes_are_found_once() {
    let detector = SecretDetector::new().expect("detector");
    let text = [
        ["OPENAI=", "sk-proj-", "abcDEF1234567890_xyz"].concat(),
        ["ANTHROPIC=", "sk-ant-", "api03-abc_def-1234567890"].concat(),
        ["SLACK=", "xoxb-", "1234567890-abcdefghij"].concat(),
        ["STRIPE=", "sk_live_", "abcDEF1234567890"].concat(),
        ["GH=", "github_pat_", "11AAAAAAA0bbbbbbbbbbbbbbbbbbbb"].concat(),
        [
            "DB=postgresql://app:",
            "s3cr3t-pass",
            "@db.internal:5432/app",
        ]
        .concat(),
        "GENERIC_API_KEY=abcdefghijklmnopqrstuv".to_string(),
    ]
    .join("\n");
    let matches = detector.scan_text(&text, "fixture");
    for name in [
        "OpenAI Project Key",
        "Anthropic API Key",
        "Slack Bot Token",
        "Stripe Secret Key",
        "GitHub Fine-Grained PAT",
        "URL Password",
        "Generic API Key",
    ] {
        let count = matches
            .iter()
            .filter(|item| item.pattern_name == name)
            .count();
        assert_eq!(count, 1, "{name} count");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn audit_107_secret_supply_and_remote_matrix() {
    let detector = SecretDetector::new().expect("detector");
    let aws_secret = format!("AWS_SECRET_ACCESS_KEY={}", "A".repeat(40));
    let hex32 = format!("API_KEY={}", "a".repeat(32));
    let github_classic = format!("GITHUB_TOKEN={}", "ab".repeat(20));
    let google = format!("AIza{}", "A".repeat(35));
    let jwt = format!(
        "eyJ{}.{}.{}",
        "a".repeat(20),
        "b".repeat(20),
        "c".repeat(20)
    );
    let npm = format!("npm_{}", "A".repeat(36));
    let hf = format!("hf_{}", "A".repeat(34));
    let pem = format!(
        "-----BEGIN {}-----\nMIIFake\n-----END {}-----",
        "PRIVATE KEY", "PRIVATE KEY"
    );
    let bearer = format!("Authorization=Bearer {}", "Z".repeat(24));
    let text = [
        aws_secret,
        hex32,
        github_classic,
        google,
        jwt,
        npm,
        hf,
        pem,
        bearer,
    ]
    .join("\n");
    let matches = detector.scan_text(&text, "fixture");
    for name in [
        "AWS Secret Key",
        "Hex Token",
        "GitHub Classic PAT",
        "Google API Key",
        "JSON Web Token",
        "npm Access Token",
        "Hugging Face Token",
        "PEM Private Key",
        "Authorization Bearer",
    ] {
        let count = matches
            .iter()
            .filter(|item| item.pattern_name == name)
            .count();
        assert_eq!(count, 1, "{name} count in {:?}", names(&matches));
    }
    let example = detector.scan_text(
        &format!(
            "AWS_ACCESS_KEY_ID={}",
            balerx_core::canary::synthetic_aws_example_access_key()
        ),
        "example",
    );
    assert!(
        example
            .iter()
            .all(|item| item.pattern_name != "AWS Access Key"),
        "{example:?}"
    );

    let runners = issues(
        "mcp.json",
        r#"{
          "mcpServers": {
            "pipx": {"command":"pipx","args":["run","loose-pkg"]},
            "bunx": {"command":"bunx","args":["loose-mcp"]},
            "pnpm": {"command":"pnpm","args":["dlx","loose-mcp"]},
            "deno": {"command":"deno","args":["run","https://deno.example.test/mod.ts"]}
          }
        }"#,
    );
    assert_eq!(
        runners
            .iter()
            .filter(|kind| **kind == IssueType::UnpinnedPackage)
            .count(),
        4,
        "{runners:?}"
    );

    let userinfo = issues(
        "remote.json",
        &format!(
            r#"{{"mcpServers":{{"cred":{{"url":"{}"}}}}}}"#,
            ["https://user:", "s3cr3t-pass", "@mcp.example.test"].concat()
        ),
    );
    assert!(!userinfo.contains(&IssueType::NoAuth), "{userinfo:?}");

    let custom = issues(
        "remote.json",
        r#"{"mcpServers":{"open":{"url":"https://mcp.example.test","headers":{"X-Custom":"nope"}}}}"#,
    );
    assert!(custom.contains(&IssueType::NoAuth), "{custom:?}");

    let bearer_header = issues(
        "remote.json",
        r#"{"mcpServers":{"auth":{"url":"https://mcp.example.test","headers":{"Authorization":"Bearer abcdefghijklmnopqr"}}}}"#,
    );
    assert!(
        !bearer_header.contains(&IssueType::NoAuth),
        "{bearer_header:?}"
    );

    let autonomy = issues(
        "settings.json",
        r#"{"autoApprove":["*"],"alwaysAllow":true}"#,
    );
    assert_eq!(
        autonomy
            .iter()
            .filter(|kind| **kind == IssueType::AutoApprove)
            .count(),
        2,
        "{autonomy:?}"
    );
}

fn names(matches: &[balerx_core::secret::SecretMatch]) -> Vec<&str> {
    matches
        .iter()
        .map(|item| item.pattern_name.as_str())
        .collect()
}
