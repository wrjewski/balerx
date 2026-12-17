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

    fn find_binary(pattern: &str) -> Option<PathBuf> {
        // A non-empty `BALERX_INSTALL_ROOT` is the only install tree. An empty
        // value is ignored. Unset keeps the production roots below.
        if let Some(root) = nonempty_env_path("BALERX_INSTALL_ROOT") {
            return binary_in(&root, pattern);
        }
        if cfg!(target_os = "macos") && pattern.contains(".app") {
            return binary_in(Path::new("/Applications"), pattern);
        }
        if cfg!(target_os = "windows") && pattern.contains(".exe") {
            let program_files = std::env::var("ProgramFiles").ok()?;
            if let Some(found) = binary_in(Path::new(&program_files), pattern) {
                return Some(found);
            }
            for key in ["ProgramFiles(x86)", "LOCALAPPDATA"] {
                if let Ok(extra) = std::env::var(key) {
                    if let Some(found) = binary_in(Path::new(&extra), pattern) {
                        return Some(found);
                    }
                }
            }
        }
        None
    }
}

fn nonempty_env_path(key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

// macOS .app extension is case-sensitive by convention.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn binary_in(root: &Path, pattern: &str) -> Option<PathBuf> {
    if pattern.contains(".app") {
        let app_name = pattern.split('/').find(|part| part.ends_with(".app"))?;
        let app_path = root.join(app_name);
        return app_path.exists().then_some(app_path);
    }
    if pattern.contains(".exe") {
        let exe_name = pattern.split("**").last()?;
        let exe_name = exe_name.trim_start_matches(['/', '\\']);
        if exe_name.is_empty() {
            return None;
        }
        return walkdir::WalkDir::new(root)
            .max_depth(3)
            .into_iter()
            .filter_map(Result::ok)
            .find(|entry| entry.file_name().to_string_lossy() == exe_name)
            .map(walkdir::DirEntry::into_path);
    }
    None
}

fn remember_config(paths: &mut Vec<PathBuf>, expanded: PathBuf) {
    let key = config_file_key(&expanded);
    if paths
        .iter()
        .any(|existing| config_file_key(existing) == key)
    {
        return;
    }
    // Keep the path discovery found. Canonicalizing here would hide a symlink
    // between the scan root and the file, and would also turn a symlink scan
    // root into a path that no longer sits under that root.
    paths.push(expanded);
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
    pub fn scan_config(&self, path: &Path) -> anyhow::Result<ScanConfigResult> {
        self.scan_config_in(path, None)
    }

    /// Scan `path` using the path that was discovered, before it is canonicalized.
    ///
    /// A directory symlink between the project root and the file is refused.
    /// A path that is already outside the project and the home directory is refused.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read.
    pub fn scan_config_in(
        &self,
        path: &Path,
        scan_root: Option<&Path>,
    ) -> anyhow::Result<ScanConfigResult> {
        let mut result = ScanConfigResult {
            path: path.to_path_buf(),
            mcp_config: None,
            secrets_found: Vec::new(),
            issues: Vec::new(),
            skip: None,
        };

        let content = match crate::read_limit::confinement_for(path, scan_root) {
            crate::read_limit::Confinement::Refuse => {
                result.skip = Some(crate::read_limit::ReadSkip::SymlinkEscapes);
                return Ok(result);
            }
            crate::read_limit::Confinement::Strict(root) => {
                crate::read_limit::read_untrusted(path, &root)
            }
            crate::read_limit::Confinement::Within(root) => {
                crate::read_limit::read_within(path, &root)
            }
        };
        let content = match content {
            crate::read_limit::UntrustedRead::Text(content) => content,
            crate::read_limit::UntrustedRead::Skip(reason) => {
                result.skip = Some(reason);
                return Ok(result);
            }
            crate::read_limit::UntrustedRead::Io(error) => return Err(error.into()),
        };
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
    pub skip: Option<crate::read_limit::ReadSkip>,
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

    #[test]
    fn installed_binary_search_stays_inside_one_root() {
        let root = unique_root("install-root");
        let outside = unique_root("install-outside");
        fs::create_dir_all(outside.join("Cursor")).expect("outside dir");
        fs::write(outside.join("Cursor").join("Cursor.exe"), b"").expect("outside exe");
        fs::create_dir_all(outside.join("Cursor.app")).expect("outside app");
        assert!(super::binary_in(&root, "**/Cursor.exe").is_none());
        assert!(super::binary_in(&root, "**/Cursor.app/Contents/MacOS/Cursor").is_none());

        let too_deep = unique_root("install-deep");
        let deep = too_deep.join("a").join("b").join("c");
        fs::create_dir_all(&deep).expect("deep dir");
        fs::write(deep.join("Cursor.exe"), b"").expect("deep exe");
        assert!(super::binary_in(&too_deep, "**/Cursor.exe").is_none());

        fs::create_dir_all(root.join("Apps").join("Cursor.app")).expect("nested app");
        assert!(super::binary_in(&root, "**/Cursor.app/Contents/MacOS/Cursor").is_none());
        fs::create_dir_all(root.join("Cursor.app")).expect("app");
        assert_eq!(
            super::binary_in(&root, "**/Cursor.app/Contents/MacOS/Cursor"),
            Some(root.join("Cursor.app"))
        );

        let exe = root.join("Programs").join("cursor").join("Cursor.exe");
        fs::create_dir_all(exe.parent().expect("parent")).expect("programs");
        fs::write(&exe, b"").expect("exe");
        assert_eq!(super::binary_in(&root, "**/Cursor.exe"), Some(exe));

        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&outside).ok();
        fs::remove_dir_all(&too_deep).ok();
    }
}
