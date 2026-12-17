use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDefinition {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub description: String,
    pub config_paths: Vec<ConfigPath>,
    pub binary_patterns: Vec<BinaryPattern>,
    pub process_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigPath {
    pub path: String,
    pub platforms: Vec<Platform>,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryPattern {
    pub path_pattern: String,
    pub platforms: Vec<Platform>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Windows,
    Macos,
    Linux,
}

impl Platform {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::Macos
        } else {
            Platform::Linux
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub definition_id: String,
    pub name: String,
    pub version: Option<String>,
    pub path: Option<PathBuf>,
    pub config_paths: Vec<PathBuf>,
    pub status: AgentStatus,
    pub process_id: Option<u32>,
    /// Set when Guard cannot intercept this agent's tool calls.
    /// Absent for Claude Code and Cursor. This is not a finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_coverage: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    Discovered,
    Running,
    Configured,
    NotConfigured,
}

/// Printed when install, policy, or uninstall cannot use the profile directory.
pub const HOME_REQUIRED: &str = "Home directory is not an absolute path. Set BALERX_HOME, HOME, or USERPROFILE to an absolute path.";

/// Profile directory.
///
/// A non-empty `BALERX_HOME` wins, then a non-empty `HOME`, then a non-empty
/// `USERPROFILE`. An empty value is ignored. The platform folder is the
/// fallback. On Windows that folder is the Known Folder profile, which ignores
/// `HOME` and `USERPROFILE`. Install, policy, and uninstall all use this function.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    home_dir_from(
        std::env::var_os("BALERX_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
        dirs::home_dir(),
    )
}

/// Same order as [`home_dir`], with the platform folder passed in.
#[must_use]
pub fn home_dir_from(
    balerx_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    user_profile: Option<std::ffi::OsString>,
    fallback: Option<PathBuf>,
) -> Option<PathBuf> {
    for value in [balerx_home, home, user_profile].into_iter().flatten() {
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    fallback.filter(|path| !path.as_os_str().is_empty())
}

/// [`home_dir`] when the path is absolute. Relative values and a missing profile are `None`.
#[must_use]
pub fn absolute_home_dir() -> Option<PathBuf> {
    home_dir().filter(|path| path.is_absolute())
}

impl AgentDefinition {
    #[must_use]
    pub fn builtin_definitions() -> Vec<Self> {
        vec![
            Self::cursor(),
            Self::claude_code(),
            Self::claude_desktop(),
            Self::vscode_copilot(),
            Self::windsurf(),
            Self::cline(),
            Self::roo_code(),
            Self::codex_cli(),
            Self::gemini_cli(),
            Self::aider(),
            Self::continue_dev(),
            Self::zed(),
            Self::goose(),
            Self::opencode(),
            Self::copilot_cli(),
            Self::kiro(),
            Self::amazon_q(),
        ]
    }

    fn cursor() -> Self {
        Self {
            id: "cursor".to_string(),
            name: "Cursor".to_string(),
            vendor: "Anysphere".to_string(),
            description: "AI-first code editor".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.cursor/mcp.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: ".cursor/mcp.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: ".cursor/hooks.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![
                BinaryPattern {
                    path_pattern: "**/Cursor.app/Contents/MacOS/Cursor".to_string(),
                    platforms: vec![Platform::Macos],
                },
                BinaryPattern {
                    path_pattern: "**/Cursor.exe".to_string(),
                    platforms: vec![Platform::Windows],
                },
            ],
            process_names: vec!["Cursor".to_string(), "cursor".to_string()],
        }
    }

    fn claude_code() -> Self {
        Self {
            id: "claude-code".to_string(),
            name: "Claude Code".to_string(),
            vendor: "Anthropic".to_string(),
            description: "AI coding agent with MCP support".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.claude.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.claude/settings.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: ".mcp.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: ".claude/settings.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["claude-code".to_string(), "claude".to_string()],
        }
    }

    fn claude_desktop() -> Self {
        Self {
            id: "claude-desktop".to_string(),
            name: "Claude Desktop".to_string(),
            vendor: "Anthropic".to_string(),
            description: "Desktop application for Claude AI".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/Library/Application Support/Claude/claude_desktop_config.json"
                        .to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
                ConfigPath {
                    path: "%APPDATA%/Claude/claude_desktop_config.json".to_string(),
                    platforms: vec![Platform::Windows],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/Claude/claude_desktop_config.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["Claude".to_string()],
        }
    }

    fn vscode_copilot() -> Self {
        Self {
            id: "vscode-copilot".to_string(),
            name: "VS Code with GitHub Copilot".to_string(),
            vendor: "Microsoft / GitHub".to_string(),
            description: "Visual Studio Code with Copilot extension".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: ".vscode/mcp.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/Code/User/mcp.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Code/User/mcp.json".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
                ConfigPath {
                    path: "%APPDATA%/Code/User/mcp.json".to_string(),
                    platforms: vec![Platform::Windows],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Code/User/settings.json".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
                ConfigPath {
                    path: "%APPDATA%/Code/User/settings.json".to_string(),
                    platforms: vec![Platform::Windows],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/Code/User/settings.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["code".to_string(), "Code".to_string()],
        }
    }

    fn windsurf() -> Self {
        Self {
            id: "windsurf".to_string(),
            name: "Windsurf".to_string(),
            vendor: "Codeium".to_string(),
            description: "AI-powered development environment".to_string(),
            config_paths: vec![ConfigPath {
                path: "~/.codeium/windsurf/mcp_config.json".to_string(),
                platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                required: false,
            }],
            binary_patterns: vec![],
            process_names: vec!["windsurf".to_string(), "Windsurf".to_string()],
        }
    }

    fn cline() -> Self {
        Self {
            id: "cline".to_string(),
            name: "Cline".to_string(),
            vendor: "Cline".to_string(),
            description: "VS Code extension for AI coding".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
                ConfigPath {
                    path: "%APPDATA%/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json".to_string(),
                    platforms: vec![Platform::Windows],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec![],
        }
    }

    fn aider() -> Self {
        Self {
            id: "aider".to_string(),
            name: "Aider".to_string(),
            vendor: "Aider".to_string(),
            description: "AI pair programming in terminal".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: ".aider.conf.yml".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.aider.conf.yml".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["aider".to_string()],
        }
    }

    fn continue_dev() -> Self {
        Self {
            id: "continue".to_string(),
            name: "Continue".to_string(),
            vendor: "Continue".to_string(),
            description: "Open-source AI code assistant".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.continue/config.yaml".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.continue/config.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec![],
        }
    }

    fn zed() -> Self {
        Self {
            id: "zed".to_string(),
            name: "Zed".to_string(),
            vendor: "Zed Industries".to_string(),
            description: "Collaborative code editor with AI".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.config/zed/settings.json".to_string(),
                    platforms: vec![Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Zed/settings.json".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
                ConfigPath {
                    path: "%APPDATA%/Zed/settings.json".to_string(),
                    platforms: vec![Platform::Windows],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["zed".to_string(), "Zed".to_string()],
        }
    }

    fn goose() -> Self {
        Self {
            id: "goose".to_string(),
            name: "Goose".to_string(),
            vendor: "Block".to_string(),
            description: "AI coding agent".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.config/goose/config.yaml".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Goose/config.yaml".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["goose".to_string()],
        }
    }

    fn opencode() -> Self {
        Self {
            id: "opencode".to_string(),
            name: "OpenCode".to_string(),
            vendor: "OpenCode".to_string(),
            description: "Open-source coding agent".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.config/opencode/opencode.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "opencode.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["opencode".to_string()],
        }
    }

    fn copilot_cli() -> Self {
        Self {
            id: "copilot-cli".to_string(),
            name: "GitHub Copilot CLI".to_string(),
            vendor: "GitHub".to_string(),
            description: "GitHub Copilot command-line agent".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.copilot/mcp-config.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/copilot/mcp-config.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["copilot".to_string()],
        }
    }

    fn kiro() -> Self {
        Self {
            id: "kiro".to_string(),
            name: "Kiro".to_string(),
            vendor: "Amazon".to_string(),
            description: "Amazon Kiro coding agent".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.kiro/settings/mcp.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: ".kiro/settings/mcp.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["kiro".to_string()],
        }
    }

    fn amazon_q() -> Self {
        Self {
            id: "amazon-q".to_string(),
            name: "Amazon Q".to_string(),
            vendor: "Amazon".to_string(),
            description: "Amazon Q Developer agent".to_string(),
            config_paths: vec![ConfigPath {
                path: "~/.aws/amazonq/mcp.json".to_string(),
                platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                required: false,
            }],
            binary_patterns: vec![],
            process_names: vec!["q".to_string(), "amazon-q".to_string()],
        }
    }

    fn roo_code() -> Self {
        Self {
            id: "roo-code".to_string(),
            name: "Roo Code".to_string(),
            vendor: "Roo Code".to_string(),
            description: "AI coding assistant VS Code extension".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.vscode/extensions/rooveterinaryinc.roo-cline-*/mcp_settings.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings.json".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
                ConfigPath {
                    path: "%APPDATA%/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings.json".to_string(),
                    platforms: vec![Platform::Windows],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["code".to_string()],
        }
    }

    fn codex_cli() -> Self {
        Self {
            id: "codex-cli".to_string(),
            name: "Codex CLI".to_string(),
            vendor: "OpenAI / GitHub".to_string(),
            description: "Command-line interface for OpenAI Codex".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.codex/config.toml".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/codex/config.toml".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["codex".to_string()],
        }
    }

    fn gemini_cli() -> Self {
        Self {
            id: "gemini-cli".to_string(),
            name: "Gemini CLI".to_string(),
            vendor: "Google".to_string(),
            description: "Command-line interface for Google Gemini".to_string(),
            config_paths: vec![
                ConfigPath {
                    path: "~/.gemini/settings.json".to_string(),
                    platforms: vec![Platform::Windows, Platform::Macos, Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/.config/gemini/settings.json".to_string(),
                    platforms: vec![Platform::Linux],
                    required: false,
                },
                ConfigPath {
                    path: "~/Library/Application Support/Gemini/settings.json".to_string(),
                    platforms: vec![Platform::Macos],
                    required: false,
                },
            ],
            binary_patterns: vec![],
            process_names: vec!["gemini".to_string()],
        }
    }

    #[must_use]
    pub fn expand_path(&self, path_str: &str) -> Option<PathBuf> {
        let path_str = if path_str.starts_with('~') {
            {
                let home = home_dir()?;
                path_str.replacen('~', &home.to_string_lossy(), 1)
            }
        } else if cfg!(windows) && path_str.contains("%APPDATA%") {
            let appdata = appdata_dir()?;
            path_str.replace("%APPDATA%", &appdata)
        } else {
            path_str.to_string()
        };

        Some(PathBuf::from(path_str))
    }

    #[must_use]
    pub fn expand_config_paths(&self, path_str: &str) -> Vec<PathBuf> {
        self.expand_config_paths_in(path_str, None)
    }

    /// Same as [`Self::expand_config_paths`], with project-relative names
    /// resolved against `project` instead of the process working directory.
    #[must_use]
    pub fn expand_config_paths_in(&self, path_str: &str, project: Option<&Path>) -> Vec<PathBuf> {
        let Some(expanded) = self.expand_path(path_str) else {
            return Vec::new();
        };
        let expanded = match project {
            Some(root) if expanded.is_relative() => root.join(expanded),
            _ => expanded,
        };
        let text = expanded.to_string_lossy();
        if text.contains('*') {
            return glob::glob(&text)
                .ok()
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter(|path| path.is_file())
                        .collect()
                })
                .unwrap_or_default();
        }
        vec![expanded]
    }
}

/// `%APPDATA%` replacement. A non-empty `BALERX_APPDATA` wins. An empty value is ignored.
fn appdata_dir() -> Option<String> {
    for key in ["BALERX_APPDATA", "APPDATA"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod home_tests {
    use super::*;

    #[test]
    fn home_dir_prefers_balerx_home_then_home_then_userprofile_then_fallback() {
        let fallback = PathBuf::from("/passwd");
        assert_eq!(
            home_dir_from(
                Some("/from-balerx".into()),
                Some("/from-home".into()),
                Some("/from-profile".into()),
                Some(fallback.clone())
            ),
            Some(PathBuf::from("/from-balerx"))
        );
        assert_eq!(
            home_dir_from(
                Some("".into()),
                Some("/from-home".into()),
                Some("/from-profile".into()),
                Some(fallback.clone())
            ),
            Some(PathBuf::from("/from-home"))
        );
        assert_eq!(
            home_dir_from(
                None,
                None,
                Some("/from-profile".into()),
                Some(fallback.clone())
            ),
            Some(PathBuf::from("/from-profile"))
        );
        assert_eq!(
            home_dir_from(
                None,
                Some("".into()),
                Some("".into()),
                Some(fallback.clone())
            ),
            Some(PathBuf::from("/passwd"))
        );
        assert_eq!(
            home_dir_from(None, Some("relative".into()), None, Some(fallback)),
            Some(PathBuf::from("relative"))
        );
        assert!(home_dir_from(None, None, None, None).is_none());
    }

    #[test]
    fn project_relative_config_paths_join_the_scan_directory() {
        let def = AgentDefinition::builtin_definitions()
            .into_iter()
            .find(|definition| definition.id == "cursor")
            .expect("cursor");
        let project = std::env::temp_dir().join(format!(
            "balerx-scan-project-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let relative = def.expand_config_paths_in(".cursor/mcp.json", Some(&project));
        assert_eq!(relative, vec![project.join(".cursor/mcp.json")]);
        let home = def.expand_config_paths_in("~/.cursor/mcp.json", Some(&project));
        assert!(
            home.iter()
                .all(|path| path.is_absolute() && !path.starts_with(&project)),
            "home configs stay under HOME, not the scan directory: {home:?}"
        );
    }
}
