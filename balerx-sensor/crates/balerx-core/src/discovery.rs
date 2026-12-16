use crate::agent::{Agent, AgentDefinition, AgentStatus, Platform};
use crate::config::{self, McpConfig};
use crate::secret::SecretDetector;
use std::path::{Component, Path, PathBuf};
use tracing::{debug, info};

/// Stable identity for one config file across relative, absolute, and symlink aliases.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConfigFileKey(ConfigFileKeyKind);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ConfigFileKeyKind {
    #[cfg(unix)]
    Unix {
        dev: u64,
        ino: u64,
    },
    Path(String),
}

/// Identity used to scan each file once when discovery and a walk name the same file.
#[must_use]
pub fn config_file_key(path: &Path) -> ConfigFileKey {
    if let Some(key) = os_file_key(path) {
        return key;
    }
    ConfigFileKey(ConfigFileKeyKind::Path(path_key(path)))
}

pub struct AgentDiscovery {
    definitions: Vec<AgentDefinition>,
    current_platform: Platform,
}

impl AgentDiscovery {
    #[must_use]
    pub fn new() -> Self {
        Self {
            definitions: AgentDefinition::builtin_definitions(),
            current_platform: Platform::current(),
        }
    }

    pub fn discover_all(&self) -> Vec<Agent> {
        let discovered = self.discover_in(None);
        info!("Discovered {} agents", discovered.len());
        discovered
    }

    /// Same result as [`discover_all`], without the info log.
    #[must_use]
    pub fn discover_quiet(&self) -> Vec<Agent> {
        self.discover_in(None)
    }

    /// Discover agents, resolving project-relative config names against `project`.
    #[must_use]
    pub fn discover_in(&self, project: Option<&Path>) -> Vec<Agent> {
        let mut discovered = Vec::new();

        for def in &self.definitions {
            if let Some(agent) = self.discover_agent(def, project) {
                discovered.push(agent);
            }
        }

        discovered
    }

    fn discover_agent(&self, def: &AgentDefinition, project: Option<&Path>) -> Option<Agent> {
        let mut config_paths = Vec::new();
        let mut found_any = false;

        for config in &def.config_paths {
            if !config.platforms.contains(&self.current_platform) {
                continue;
            }

            for expanded in def.expand_config_paths_in(&config.path, project) {
                if expanded.is_file() {
                    debug!("Found config for {}: {:?}", def.name, expanded);
                    remember_config(&mut config_paths, expanded);
                    found_any = true;
                }
            }
        }

        if !found_any && !self.is_agent_likely_installed(def) {
            return None;
        }

        let status = if config_paths.is_empty() {
            AgentStatus::Discovered
        } else {
            AgentStatus::Configured
        };

        Some(Agent {
            definition_id: def.id.clone(),
            name: def.name.clone(),
            version: None,
            path: None,
            config_paths,
            status,
            process_id: None,
            guard_coverage: crate::rules::guard_coverage_note(&def.id, &def.name),
        })
    }

    fn is_agent_likely_installed(&self, def: &AgentDefinition) -> bool {
        if def.id == "cursor" {
            if let Some(home) = crate::agent::home_dir() {
                if home.join(".cursor").is_dir() {
                    return true;
                }
            }
        }

        // Process names do not add an agent. `BALERX_DISABLE_PROCESS_DISCOVERY=1`
        // drops them from this probe. The live snapshot is `ProcessCollector`,
        // which honors the same variable and only marks an agent that was
        // already discovered. Installed binaries are still found below.
        // Guard and policy do not call this function.
        let ignore_process_names = crate::process::process_discovery_disabled();
        if def.binary_patterns.is_empty() && (ignore_process_names || def.process_names.is_empty())
        {
            return false;
        }

        for pattern in &def.binary_patterns {
            if !pattern.platforms.contains(&self.current_platform) {
                continue;
            }

            if let Some(binary_path) = Self::find_binary(&pattern.path_pattern) {
                debug!("Found binary for {}: {:?}", def.name, binary_path);
                return true;
            }
        }

        false
    }

    // macOS .app extension is case-sensitive by convention
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    fn find_binary(pattern: &str) -> Option<PathBuf> {
        if cfg!(target_os = "macos") && pattern.contains(".app") {
            let applications = PathBuf::from("/Applications");
            if let Some(app_name) = pattern.split('/').find(|s| s.ends_with(".app")) {
                let app_path = applications.join(app_name);
                if app_path.exists() {
                    return Some(app_path);
                }
            }
        } else if cfg!(target_os = "windows") && pattern.contains(".exe") {
            let program_files = std::env::var("ProgramFiles").ok()?;
            let program_files_x86 = std::env::var("ProgramFiles(x86)").ok();
            let local_app_data = std::env::var("LOCALAPPDATA").ok();

            let search_paths = vec![Some(program_files), program_files_x86, local_app_data];

            for base in search_paths.into_iter().flatten() {
                let base_path = PathBuf::from(base);
                if let Some(exe_name) = pattern.split("**").last() {
                    let exe_name = exe_name.trim_start_matches('/').trim_start_matches('\\');
                    if let Some(entry) = walkdir::WalkDir::new(&base_path)
                        .max_depth(3)
                        .into_iter()
                        .filter_map(Result::ok)
                        .find(|e| e.file_name().to_string_lossy() == exe_name)
                    {
                        return Some(entry.path().to_path_buf());
                    }
                }
            }
        }

        None
    }
}

fn remember_config(paths: &mut Vec<PathBuf>, expanded: PathBuf) {
    let key = config_file_key(&expanded);
    if paths
        .iter()
        .any(|existing| config_file_key(existing) == key)
    {
        return;
    }
    paths.push(expanded.canonicalize().unwrap_or(expanded));
}

fn os_file_key(path: &Path) -> Option<ConfigFileKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).ok()?;
        unix_file_key(meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Unix identity is device+inode. A zero inode is not unique (some remote
/// filesystems report 0 for every file), so those paths fall back to `path_key`.
#[cfg(unix)]
fn unix_file_key(dev: u64, ino: u64) -> Option<ConfigFileKey> {
    if ino == 0 {
        None
    } else {
        Some(ConfigFileKey(ConfigFileKeyKind::Unix { dev, ino }))
    }
}

fn path_key(path: &Path) -> String {
    let resolved = path
        .canonicalize()
        .unwrap_or_else(|_| lexical_absolute(path));
    let mut text = resolved.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = text.strip_prefix("//?/") {
        text = stripped.to_string();
    }
    #[cfg(windows)]
    {
        text.make_ascii_lowercase();
    }
    text
}

fn lexical_absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        joined
    } else {
        out
    }
}

impl Default for AgentDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ConfigScanner {
    secret_detector: SecretDetector,
}

impl ConfigScanner {
    /// Create a new config scanner
    ///
    /// # Errors
    /// Returns an error if the secret detector cannot be initialized
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            secret_detector: SecretDetector::new()?,
        })
    }

    /// Scan a configuration file for issues
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or parsed
    pub fn scan_config(&self, path: &PathBuf) -> anyhow::Result<ScanConfigResult> {
        let mut result = ScanConfigResult {
            path: path.clone(),
            mcp_config: None,
            secrets_found: Vec::new(),
            issues: Vec::new(),
        };

        let content = std::fs::read_to_string(path)?;
        let content = config::strip_utf8_bom(&content);
        let inspected = config::inspect_contents(path, content);
        result.issues = inspected.issues;
        result.mcp_config = inspected.mcp;
        let location = path.to_string_lossy();
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(content) {
            result.secrets_found =
                self.secret_detector
                    .scan_json_with_source(&json, "", Some(content));
        } else {
            result.secrets_found = self.secret_detector.scan_text(content, &location);
        }

        Ok(result)
    }
}

impl Default for ConfigScanner {
    fn default() -> Self {
        Self::new().expect("Failed to create config scanner")
    }
}

#[derive(Debug)]
pub struct ScanConfigResult {
    pub path: PathBuf,
    #[allow(dead_code)]
    pub mcp_config: Option<McpConfig>,
    pub secrets_found: Vec<crate::secret::SecretMatch>,
    pub issues: Vec<crate::config::ConfigIssue>,
}

#[cfg(test)]
mod tests {
    use super::{config_file_key, path_key, remember_config};
    use std::fs;
    use std::path::Path;
    use std::path::PathBuf;

    fn unique_root(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "balerx-dedupe-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("dir");
        root
    }

    #[test]
    fn the_same_config_file_is_recorded_once() {
        let root = unique_root("dot");
        let file = root.join("mcp.json");
        fs::write(&file, "{}").expect("file");
        let dotted = PathBuf::from(format!("{}/./mcp.json", root.display()));
        assert_ne!(file.as_os_str(), dotted.as_os_str());
        assert_eq!(config_file_key(&file), config_file_key(&dotted));
        let mut paths = Vec::new();
        remember_config(&mut paths, file.clone());
        remember_config(&mut paths, dotted);
        assert_eq!(paths.len(), 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn distinct_files_keep_distinct_identities() {
        let root = unique_root("two");
        let first = root.join("a.json");
        let second = root.join("b.json");
        fs::write(&first, "{}").expect("first");
        fs::write(&second, "{}").expect("second");
        assert_ne!(config_file_key(&first), config_file_key(&second));
        let mut paths = Vec::new();
        remember_config(&mut paths, first);
        remember_config(&mut paths, second);
        assert_eq!(paths.len(), 2);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn path_key_collapses_dot_segments_when_canonicalize_cannot() {
        let missing = Path::new("/balerx-missing-config-root/./mcp.json");
        let clean = Path::new("/balerx-missing-config-root/mcp.json");
        assert_eq!(path_key(missing), path_key(clean));
        assert_ne!(
            path_key(Path::new("/balerx-missing-config-root/a.json")),
            path_key(Path::new("/balerx-missing-config-root/b.json"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn path_key_matches_verbatim_and_dotted_windows_aliases() {
        assert_eq!(
            path_key(Path::new(r"\\?\C:\Work\.mcp.json")),
            path_key(Path::new(r"c:\work\.mcp.json"))
        );
        assert_eq!(
            path_key(Path::new(r"C:\Work\.\.mcp.json")),
            path_key(Path::new(r"C:\Work\.mcp.json"))
        );
        assert_ne!(
            path_key(Path::new(r"C:\Work\a.json")),
            path_key(Path::new(r"C:\Work\b.json"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn zero_inode_is_not_a_shared_identity() {
        use super::unix_file_key;
        assert!(unix_file_key(0, 0).is_none());
        assert!(unix_file_key(8, 0).is_none());
        let first = unix_file_key(8, 1).expect("first");
        let second = unix_file_key(8, 2).expect("second");
        assert_ne!(first, second);
        assert_eq!(first, unix_file_key(8, 1).expect("again"));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_and_unreadable_aliases_share_one_identity() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = unique_root("alias");
        let file = root.join("mcp.json");
        fs::write(&file, "{}").expect("file");
        let link = root.join("linked.json");
        symlink(&file, &link).expect("symlink");
        let mut perms = fs::metadata(&file).expect("metadata").permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&file, perms).expect("chmod");
        assert_eq!(config_file_key(&file), config_file_key(&link));
        assert_eq!(
            config_file_key(&file),
            config_file_key(&root.join(".").join("mcp.json"))
        );
        let mut paths = Vec::new();
        remember_config(&mut paths, file);
        remember_config(&mut paths, link);
        assert_eq!(paths.len(), 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn scan_config_returns_err_for_a_directory_and_a_missing_file() {
        let scanner = super::ConfigScanner::new().expect("scanner");
        let root = std::env::temp_dir().join(format!(
            "balerx-unreadable-io-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("dir");
        let missing = root.join("missing.json");
        assert!(scanner.scan_config(&root).is_err());
        assert!(scanner.scan_config(&missing).is_err());
        fs::remove_dir_all(&root).ok();
    }
}
