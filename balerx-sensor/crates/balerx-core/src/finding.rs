use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent::Agent;
use crate::discovery::config_file_key;
use crate::redaction::redact_evidence_value;
use crate::rules::RuleId;
use std::path::Path;

/// Replacement written over hostname, OS version, and other device identity.
pub const REDACTED_DEVICE_VALUE: &str = "[REDACTED]";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub schema_version: String,
    pub scan_id: String,
    pub scanned_at: DateTime<Utc>,
    pub device: DeviceInfo,
    pub summary: ScanSummary,
    pub agents: Vec<Agent>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: Option<String>,
    pub hostname: String,
    pub platform: String,
    pub os_version: String,
    pub balerx_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub agents_found: usize,
    pub findings_count: usize,
    pub risk_score: u8,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    #[serde(default)]
    pub skipped: usize,
}

impl ScanSummary {
    #[must_use]
    pub fn risk_label(&self) -> &'static str {
        if self.critical_count > 0 || self.risk_score > 75 {
            "CRITICAL"
        } else if self.high_count >= 3 || self.risk_score > 50 {
            "HIGH"
        } else if self.high_count > 0 || self.medium_count > 0 || self.risk_score > 25 {
            "MEDIUM"
        } else {
            "LOW"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: RuleId,
    pub severity: FindingSeverity,
    pub confidence: Confidence,
    pub category: String,
    pub title: String,
    pub description: String,
    pub affected_agent: Option<String>,
    pub affected_resource: String,
    pub evidence: serde_json::Value,
    pub suggested_fix: Option<String>,
    pub references: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl ScanResult {
    #[must_use]
    pub fn new() -> Self {
        let hostname = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "unknown".to_string());

        Self {
            schema_version: "1.0.0".to_string(),
            scan_id: Uuid::now_v7().to_string(),
            scanned_at: Utc::now(),
            device: DeviceInfo {
                id: None,
                hostname,
                platform: std::env::consts::OS.to_string(),
                os_version: os_version(),
                balerx_version: env!("CARGO_PKG_VERSION").to_string(),
            },
            summary: ScanSummary {
                agents_found: 0,
                findings_count: 0,
                risk_score: 0,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
                info_count: 0,
                skipped: 0,
            },
            agents: Vec::new(),
            findings: Vec::new(),
        }
    }

    /// Replace hostname, OS version, and device id. Platform and scanner version stay.
    pub fn redact_device(&mut self) {
        self.device.id = None;
        self.device.hostname = REDACTED_DEVICE_VALUE.to_string();
        self.device.os_version = REDACTED_DEVICE_VALUE.to_string();
    }

    pub fn add_agent(&mut self, agent: Agent) {
        self.agents.push(agent);
        self.summary.agents_found = self.agents.len();
    }

    pub fn add_finding(&mut self, finding: Finding) {
        let duplicate = self.findings.iter().any(|existing| {
            existing.rule_id == finding.rule_id
                && existing.title == finding.title
                && existing.line == finding.line
                && existing.evidence_locator() == finding.evidence_locator()
                && config_file_key(Path::new(&existing.affected_resource))
                    == config_file_key(Path::new(&finding.affected_resource))
        });
        if duplicate {
            return;
        }
        match finding.severity {
            FindingSeverity::Critical => self.summary.critical_count += 1,
            FindingSeverity::High => self.summary.high_count += 1,
            FindingSeverity::Medium => self.summary.medium_count += 1,
            FindingSeverity::Low => self.summary.low_count += 1,
            FindingSeverity::Info => self.summary.info_count += 1,
        }
        self.findings.push(finding);
        self.summary.findings_count = self.findings.len();
        self.recount_skipped();
        self.recalculate_risk_score();
    }

    // Risk score calculation: intentional casts from usize to u32
    #[allow(clippy::cast_possible_truncation)]
    fn recalculate_risk_score(&mut self) {
        let mut score = 0u32;

        score += self.summary.critical_count as u32 * 25;
        score += self.summary.high_count as u32 * 10;
        score += self.summary.medium_count as u32 * 4;
        score += self.summary.low_count as u32;

        self.summary.risk_score = score.min(100) as u8;
    }

    pub fn retain_findings(&mut self, mut keep: impl FnMut(&Finding) -> bool) {
        self.findings.retain(|finding| keep(finding));
        self.summary.critical_count = 0;
        self.summary.high_count = 0;
        self.summary.medium_count = 0;
        self.summary.low_count = 0;
        self.summary.info_count = 0;
        for finding in &self.findings {
            match finding.severity {
                FindingSeverity::Critical => self.summary.critical_count += 1,
                FindingSeverity::High => self.summary.high_count += 1,
                FindingSeverity::Medium => self.summary.medium_count += 1,
                FindingSeverity::Low => self.summary.low_count += 1,
                FindingSeverity::Info => self.summary.info_count += 1,
            }
        }
        self.summary.findings_count = self.findings.len();
        self.recount_skipped();
        self.recalculate_risk_score();
    }

    fn recount_skipped(&mut self) {
        self.summary.skipped = self
            .findings
            .iter()
            .filter(|finding| finding.rule_id == RuleId::ConfigUnreadable)
            .count();
    }
}

impl Default for ScanResult {
    fn default() -> Self {
        Self::new()
    }
}

impl Finding {
    pub fn new(
        rule_id: RuleId,
        severity: FindingSeverity,
        title: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::now_v7().to_string(),
            rule_id,
            severity,
            confidence: Confidence::High,
            category: rule_id.category().to_string(),
            title: title.into(),
            description: description.into(),
            affected_agent: None,
            affected_resource: String::new(),
            evidence: serde_json::json!({}),
            suggested_fix: None,
            references: vec![format!(
                "https://github.com/wrjewski/balerx#{}",
                rule_id.code()
            )],
            line: None,
        }
    }

    #[must_use]
    pub fn with_line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    /// Non-secret identity from evidence: JSON key path, or MCP server name.
    #[must_use]
    pub fn evidence_locator(&self) -> &str {
        self.evidence
            .get("location")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                self.evidence
                    .get("server_name")
                    .and_then(serde_json::Value::as_str)
            })
            .unwrap_or("")
    }

    #[must_use]
    pub fn with_agent(mut self, agent: impl Into<String>) -> Self {
        self.affected_agent = Some(agent.into());
        self
    }

    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.affected_resource = resource.into();
        self
    }

    #[must_use]
    pub fn with_evidence(mut self, evidence: &serde_json::Value) -> Self {
        self.evidence = redact_evidence_value(evidence);
        self
    }

    #[must_use]
    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        self.suggested_fix = Some(fix.into());
        self
    }

    #[must_use]
    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    #[must_use]
    pub fn with_reference(mut self, reference: impl Into<String>) -> Self {
        self.references.push(reference.into());
        self
    }
}

pub struct RiskScore;

impl RiskScore {
    #[must_use]
    pub fn calculate(findings: &[Finding]) -> u8 {
        let mut score = 0u32;

        for finding in findings {
            score += match finding.severity {
                FindingSeverity::Critical => 25,
                FindingSeverity::High => 10,
                FindingSeverity::Medium => 4,
                FindingSeverity::Low => 1,
                FindingSeverity::Info => 0,
            };
        }

        score.min(100) as u8
    }
}

fn os_version() -> String {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        Command::new("cmd")
            .args(["/C", "ver"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map_or_else(
                || "Windows (unknown version)".to_string(),
                |s| s.trim().to_string(),
            )
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map_or_else(
                || "macOS (unknown version)".to_string(),
                |s| s.trim().to_string(),
            )
    }

    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|content| {
                content
                    .lines()
                    .find(|line| line.starts_with("PRETTY_NAME="))
                    .map(|line| {
                        line.trim_start_matches("PRETTY_NAME=")
                            .trim_matches('"')
                            .to_string()
                    })
            })
            .unwrap_or_else(|| "Linux (unknown version)".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn unique_root(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "balerx-finding-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("dir");
        root
    }

    fn unread(resource: impl Into<String>) -> Finding {
        Finding::new(
            RuleId::ConfigUnreadable,
            FindingSeverity::Info,
            "Configuration file could not be read",
            "The scanner could not read this file, so it was not checked.",
        )
        .with_resource(resource)
    }

    #[test]
    fn path_aliases_of_the_same_file_count_as_one_finding() {
        let root = unique_root("alias");
        let file = root.join(".mcp.json");
        fs::write(&file, "{}").expect("file");
        let dotted = root.join(".").join(".mcp.json");
        let mut result = ScanResult::new();
        result.add_finding(unread(file.to_string_lossy().into_owned()));
        result.add_finding(unread(dotted.to_string_lossy().into_owned()));
        assert_eq!(result.summary.findings_count, 1);
        assert_eq!(result.summary.info_count, 1);
        assert_eq!(result.findings.len(), 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_duplicate_does_not_inflate_severity_counts() {
        let mut result = ScanResult::new();
        result.add_finding(unread("/tmp/balerx-one.json"));
        result.add_finding(unread("/tmp/balerx-one.json"));
        assert_eq!(result.summary.findings_count, 1);
        assert_eq!(result.summary.info_count, 1);
    }

    fn github_secret(resource: &str, line: u32, json_key: &str, rule: RuleId) -> Finding {
        Finding::new(
            rule,
            FindingSeverity::High,
            "Secret found: GitHub Token",
            "Found GitHub Token in configuration file",
        )
        .with_resource(resource)
        .with_line(line)
        .with_evidence(&serde_json::json!({
            "location": json_key,
            "redacted_value": "ghp_***REDACTED***"
        }))
    }

    #[test]
    fn findings_that_differ_only_by_file_line_rule_or_json_key_stay_distinct() {
        let file_a = "/tmp/balerx-finding-a/.mcp.json";
        let file_b = "/tmp/balerx-finding-b/.mcp.json";
        let mut result = ScanResult::new();
        result.add_finding(github_secret(file_a, 4, "env.TOKEN_A", RuleId::SecretInEnv));
        result.add_finding(github_secret(file_b, 4, "env.TOKEN_A", RuleId::SecretInEnv));
        result.add_finding(github_secret(file_a, 5, "env.TOKEN_A", RuleId::SecretInEnv));
        result.add_finding(github_secret(
            file_a,
            4,
            "env.TOKEN_A",
            RuleId::SecretInConfig,
        ));
        result.add_finding(github_secret(file_a, 4, "env.TOKEN_B", RuleId::SecretInEnv));
        assert_eq!(result.summary.findings_count, 5);
        assert_eq!(result.findings.len(), 5);
    }

    #[test]
    fn path_alias_of_the_same_secret_still_collapses() {
        let root = unique_root("secret-alias");
        let file = root.join(".mcp.json");
        fs::write(&file, "{}").expect("file");
        let dotted = root.join(".").join(".mcp.json");
        let mut result = ScanResult::new();
        result.add_finding(github_secret(
            &file.to_string_lossy(),
            4,
            "env.TOKEN_A",
            RuleId::SecretInEnv,
        ));
        result.add_finding(github_secret(
            &dotted.to_string_lossy(),
            4,
            "env.TOKEN_A",
            RuleId::SecretInEnv,
        ));
        assert_eq!(result.summary.findings_count, 1);
        assert_eq!(result.findings.len(), 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn redact_device_clears_hostname_os_version_and_id() {
        let mut result = ScanResult::new();
        result.device.id = Some("device-synth".to_string());
        result.device.hostname = "synth-host".to_string();
        result.device.os_version = "SynthOS 1.2".to_string();
        result.device.platform = "linux".to_string();
        let version = result.device.balerx_version.clone();
        result.redact_device();
        assert_eq!(result.device.hostname, REDACTED_DEVICE_VALUE);
        assert_eq!(result.device.os_version, REDACTED_DEVICE_VALUE);
        assert!(result.device.id.is_none());
        assert_eq!(result.device.platform, "linux");
        assert_eq!(result.device.balerx_version, version);
        let json = serde_json::to_string(&result).expect("json");
        assert!(!json.contains("synth-host"), "{json}");
        assert!(!json.contains("SynthOS"), "{json}");
        assert!(!json.contains("device-synth"), "{json}");
    }
}
