use crate::finding::{Finding, FindingSeverity, ScanResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifReport {
    pub version: String,
    #[serde(rename = "$schema")]
    pub schema: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
    /// Coverage notes for agents Guard cannot hook. Not SARIF results, so they are not alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<SarifProperties>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifProperties {
    #[serde(
        rename = "guardCoverage",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub guard_coverage: Vec<String>,
    pub skipped: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri")]
    pub information_uri: String,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    pub help: SarifMessage,
    #[serde(rename = "helpUri")]
    pub help_uri: String,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRuleProperties {
    #[serde(rename = "security-severity")]
    pub security_severity: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    /// Stable identity for GitHub code scanning. Values never include secret material.
    #[serde(
        rename = "partialFingerprints",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub partial_fingerprints: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    pub start_line: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[must_use]
pub fn to_sarif(result: &ScanResult) -> SarifReport {
    let mut max_severity = std::collections::BTreeMap::new();
    for finding in &result.findings {
        max_severity
            .entry(finding.rule_id.to_string())
            .and_modify(|current| {
                if severity_rank(finding.severity) > severity_rank(*current) {
                    *current = finding.severity;
                }
            })
            .or_insert(finding.severity);
    }

    let mut rules = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for finding in &result.findings {
        let id = finding.rule_id.to_string();
        if seen.insert(id.clone()) {
            let severity = max_severity.get(&id).copied().unwrap_or(finding.severity);
            rules.push(SarifRule {
                id: id.clone(),
                name: finding.rule_id.summary().trim_end_matches('.').to_string(),
                short_description: SarifMessage {
                    text: finding.rule_id.summary().to_string(),
                },
                help: SarifMessage {
                    text: finding.rule_id.summary().to_string(),
                },
                help_uri: format!("https://balerxgate.com/docs/scan/rules/{id}"),
                properties: SarifRuleProperties {
                    security_severity: security_severity(severity).to_string(),
                    tags: vec!["security".to_string()],
                },
            });
        }
    }

    let results: Vec<SarifResult> = result
        .findings
        .iter()
        .map(|finding| SarifResult {
            rule_id: finding.rule_id.to_string(),
            level: severity_to_sarif_level(finding.severity),
            message: SarifMessage {
                text: sarif_message(finding),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: relative_uri(&finding.affected_resource),
                    },
                    region: finding.line.map(|start_line| SarifRegion { start_line }),
                },
            }],
            partial_fingerprints: partial_fingerprints(finding),
        })
        .collect();

    let coverage: Vec<String> = result
        .agents
        .iter()
        .filter_map(|agent| agent.guard_coverage.clone())
        .collect();
    let properties = Some(SarifProperties {
        guard_coverage: coverage,
        skipped: result.summary.skipped,
    });

    SarifReport {
        version: "2.1.0".to_string(),
        schema: "https://json.schemastore.org/sarif-2.1.0.json".to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Balerx Gate".to_string(),
                    version: result.device.balerx_version.clone(),
                    information_uri: "https://github.com/wrjewski/balerx".to_string(),
                    rules,
                },
            },
            results,
            properties,
        }],
    }
}

fn sarif_message(finding: &crate::finding::Finding) -> String {
    match finding.suggested_fix.as_deref() {
        Some(fix) if !fix.is_empty() => {
            format!("{}: {}\n{fix}", finding.title, finding.description)
        }
        _ => format!("{}: {}", finding.title, finding.description),
    }
}

fn partial_fingerprints(finding: &Finding) -> BTreeMap<String, String> {
    let uri = relative_uri(&finding.affected_resource);
    let line = finding
        .line
        .map(|start_line| start_line.to_string())
        .unwrap_or_default();
    let locator = finding.evidence_locator();
    let identity = format!(
        "{}|{uri}|{line}|{}|{locator}",
        finding.rule_id, finding.title
    );
    BTreeMap::from([("balerx/v1".to_string(), identity)])
}

fn relative_uri(path: &str) -> String {
    let cwd = std::env::current_dir().ok();
    crate::lockfile::portable_uri(path, cwd.as_deref(), crate::agent::home_dir().as_deref())
}

fn severity_to_sarif_level(severity: FindingSeverity) -> String {
    match severity {
        FindingSeverity::Critical | FindingSeverity::High => "error".to_string(),
        FindingSeverity::Medium => "warning".to_string(),
        FindingSeverity::Low | FindingSeverity::Info => "note".to_string(),
    }
}

fn security_severity(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Critical => "9.0",
        FindingSeverity::High => "7.0",
        FindingSeverity::Medium => "4.0",
        FindingSeverity::Low => "2.0",
        FindingSeverity::Info => "0.0",
    }
}

fn severity_rank(severity: FindingSeverity) -> u8 {
    match severity {
        FindingSeverity::Critical => 5,
        FindingSeverity::High => 4,
        FindingSeverity::Medium => 3,
        FindingSeverity::Low => 2,
        FindingSeverity::Info => 1,
    }
}
