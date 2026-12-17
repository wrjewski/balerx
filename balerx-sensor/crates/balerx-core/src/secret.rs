use fancy_regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretPattern {
    pub name: String,
    pub pattern: String,
    pub severity: SecretSeverity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretSeverity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMatch {
    pub pattern_name: String,
    pub redacted_value: String,
    pub location: String,
    pub severity: SecretSeverity,
    pub line: Option<u32>,
}

static SECRET_PATTERNS: LazyLock<Vec<SecretPattern>> = LazyLock::new(|| {
    vec![
        SecretPattern {
            name: "AWS Access Key".to_string(),
            pattern: r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"
                .to_string(),
            severity: SecretSeverity::Critical,
        },
        SecretPattern {
            name: "AWS Secret Key".to_string(),
            pattern: r#"(?i)aws[_-]?secret[_-]?access[_-]?key['"\s]*[:=]['"\s]*[A-Za-z0-9/+=]{40}"#
                .to_string(),
            severity: SecretSeverity::Critical,
        },
        SecretPattern {
            name: "Google API Key".to_string(),
            pattern: r"AIza[0-9A-Za-z\-_]{35}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "JSON Web Token".to_string(),
            pattern: r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "npm Access Token".to_string(),
            pattern: r"npm_[A-Za-z0-9]{36}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "Hugging Face Token".to_string(),
            pattern: r"hf_[A-Za-z0-9]{32,}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "PEM Private Key".to_string(),
            pattern: r"-----BEGIN [A-Z ]*PRIVATE KEY-----".to_string(),
            severity: SecretSeverity::Critical,
        },
        SecretPattern {
            name: "Hex Token".to_string(),
            pattern: r"(?i)(?:api[_-]?key|token|secret)\s*[=:]\s*[0-9a-f]{32}\b".to_string(),
            severity: SecretSeverity::Medium,
        },
        SecretPattern {
            name: "GitHub Classic PAT".to_string(),
            pattern: r"(?i)(?:github|gh_token|ghp|pat)\w*\s*[=:]\s*[0-9a-f]{40}\b".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "Authorization Bearer".to_string(),
            pattern: r"(?i)(?:authorization\s*[=:]\s*)?bearer\s+[A-Za-z0-9._\-+/=]{16,}"
                .to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "GitHub Token".to_string(),
            pattern: r"gh[pousr]_[0-9a-zA-Z]{36}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "OpenAI Project Key".to_string(),
            pattern: r"sk-proj-[A-Za-z0-9_-]{20,}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "OpenAI API Key".to_string(),
            pattern: r"sk-[a-zA-Z0-9]{48}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "Anthropic API Key".to_string(),
            pattern: r"sk-ant-[A-Za-z0-9_-]{20,}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "Slack Bot Token".to_string(),
            pattern: r"xox[baprs]-[A-Za-z0-9-]{10,}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "Stripe Secret Key".to_string(),
            pattern: r"sk_(?:live|test)_[A-Za-z0-9]{10,}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "GitHub Fine-Grained PAT".to_string(),
            pattern: r"github_pat_[A-Za-z0-9_]{20,}".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "URL Password".to_string(),
            pattern: r"(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{8,}@[^\s]+".to_string(),
            severity: SecretSeverity::High,
        },
        SecretPattern {
            name: "Generic API Key".to_string(),
            pattern: r#"(?i)(api[_\-]?key|apikey)['"\s]*[:=]['"\s]*[a-zA-Z0-9\-_]{20,}"#
                .to_string(),
            severity: SecretSeverity::Medium,
        },
        SecretPattern {
            name: "Generic Secret".to_string(),
            pattern:
                r#"(?i)(secret|password|passwd|pwd)['"\s]*[:=]['"\s]*[a-zA-Z0-9\-_!@#$%^&*()]{8,}"#
                    .to_string(),
            severity: SecretSeverity::Medium,
        },
    ]
});

pub struct SecretDetector {
    patterns: Vec<(String, Regex, SecretSeverity)>,
}

impl SecretDetector {
    /// Create a new secret detector
    ///
    /// # Errors
    /// Returns an error if regex patterns cannot be compiled
    pub fn new() -> anyhow::Result<Self> {
        let mut patterns = Vec::new();

        for pattern_def in SECRET_PATTERNS.iter() {
            let regex = Regex::new(&pattern_def.pattern)?;
            patterns.push((pattern_def.name.clone(), regex, pattern_def.severity));
        }

        Ok(Self { patterns })
    }

    #[must_use]
    pub fn scan_text(&self, text: &str, location: &str) -> Vec<SecretMatch> {
        let mut matches = Vec::new();
        let mut specific_spans = Vec::new();

        for (name, regex, severity) in &self.patterns {
            for mat in regex.find_iter(text).flatten() {
                if mat.as_str().is_empty() {
                    continue;
                }
                if specific_spans
                    .iter()
                    .any(|(start, end)| mat.start() < *end && mat.end() > *start)
                    && (is_generic(name) || name == "Authorization Bearer" || name == "Hex Token")
                {
                    continue;
                }
                if !is_generic(name) {
                    specific_spans.push((mat.start(), mat.end()));
                }
                let matched_text = mat.as_str();
                if is_documentation_example(matched_text) {
                    continue;
                }
                let redacted = redact_secret(matched_text);
                let line = u32::try_from(
                    text[..mat.start()]
                        .bytes()
                        .filter(|byte| *byte == b'\n')
                        .count()
                        + 1,
                )
                .ok();

                matches.push(SecretMatch {
                    pattern_name: name.clone(),
                    redacted_value: redacted,
                    location: location.to_string(),
                    severity: *severity,
                    line,
                });
            }
        }

        matches
    }

    #[must_use]
    pub fn scan_json(&self, json: &serde_json::Value, location: &str) -> Vec<SecretMatch> {
        self.scan_json_with_source(json, location, None)
    }

    /// Same as [`Self::scan_json`], using `source` to set the original file line of each JSON key.
    #[must_use]
    pub fn scan_json_with_source(
        &self,
        json: &serde_json::Value,
        location: &str,
        source: Option<&str>,
    ) -> Vec<SecretMatch> {
        let mut matches = Vec::new();

        match json {
            serde_json::Value::String(s) => {
                matches.extend(self.scan_text(s, location));
            }
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    let nested_location = json_child_path(location, key);
                    if let serde_json::Value::String(text) = value {
                        let mut found = self.scan_text(&format!("{key}={text}"), &nested_location);
                        if let Some(source) = source {
                            if let Some(line) = line_of_json_key(source, key) {
                                for item in &mut found {
                                    item.line = Some(line);
                                }
                            }
                        }
                        matches.extend(found);
                    } else {
                        matches.extend(self.scan_json_with_source(value, &nested_location, source));
                    }
                }
            }
            serde_json::Value::Array(arr) => {
                for (idx, value) in arr.iter().enumerate() {
                    let nested_location = format!("{location}[{idx}]");
                    matches.extend(self.scan_json_with_source(value, &nested_location, source));
                }
            }
            _ => {}
        }

        matches
    }
}

impl Default for SecretDetector {
    fn default() -> Self {
        Self::new().expect("Failed to compile secret patterns")
    }
}

fn json_child_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

fn line_of_json_key(source: &str, key: &str) -> Option<u32> {
    let quoted = serde_json::to_string(key).ok()?;
    let mut offset = 0;
    while offset < source.len() {
        let rest = source.get(offset..)?;
        let rel = rest.find(&quoted)?;
        let idx = offset + rel;
        let after = source.get(idx + quoted.len()..)?;
        if after.trim_start().starts_with(':') {
            return u32::try_from(source[..idx].bytes().filter(|byte| *byte == b'\n').count() + 1)
                .ok();
        }
        offset = idx + quoted.len();
        if offset <= idx {
            return None;
        }
    }
    None
}

fn is_generic(name: &str) -> bool {
    name.starts_with("Generic ")
}

fn is_documentation_example(value: &str) -> bool {
    let access = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let secret = ["wJalrXUtnFEMI", "/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"].concat();
    value.contains(&access) || value.contains(&secret)
}

fn redact_secret(value: &str) -> String {
    let mut chars = value.chars();
    let prefix: String = chars.by_ref().take(4).collect();
    if chars.next().is_none() && prefix.chars().count() <= 8 {
        return "***REDACTED***".to_string();
    }
    if value.chars().count() <= 8 {
        "***REDACTED***".to_string()
    } else {
        format!("{prefix}***REDACTED***")
    }
}

/// Replace every secret-pattern match. Used before a value is stored or uploaded.
#[must_use]
pub fn redact_known_secrets(text: &str) -> String {
    let detector = shared_detector();
    let mut spans = Vec::new();
    for (_, regex, _) in &detector.patterns {
        for mat in regex.find_iter(text).flatten() {
            if mat.as_str().is_empty() || is_documentation_example(mat.as_str()) {
                continue;
            }
            spans.push((mat.start(), mat.end()));
        }
    }
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_by_key(|span| span.0);
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut out = String::new();
    let mut cursor = 0;
    for (start, end) in merged {
        if start < cursor || start > text.len() || end > text.len() || !text.is_char_boundary(start)
        {
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str("[REDACTED]");
        cursor = end;
    }
    if cursor <= text.len() && text.is_char_boundary(cursor) {
        out.push_str(&text[cursor..]);
    }
    out
}

fn shared_detector() -> &'static SecretDetector {
    static DETECTOR: LazyLock<SecretDetector> =
        LazyLock::new(|| SecretDetector::new().expect("secret patterns"));
    &DETECTOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aws_key_detection() {
        let detector = SecretDetector::new().unwrap();
        let key = crate::canary::synthetic_aws_canary_access_key();
        let text = format!("AWS_ACCESS_KEY_ID={key}");
        let matches = detector.scan_text(&text, "test");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].pattern_name, "AWS Access Key");
    }

    #[test]
    fn test_redaction() {
        let secret = crate::canary::synthetic_aws_canary_access_key();
        let redacted = redact_secret(&secret);
        assert!(redacted.starts_with("AKIA"));
        assert!(redacted.contains("REDACTED"));
        assert!(!redacted.contains(&secret[4..]));
    }

    fn github_token(fill: char) -> String {
        format!("ghp_{}", fill.to_string().repeat(36))
    }

    #[test]
    fn two_github_tokens_in_one_json_object_keep_key_paths_and_source_lines() {
        let token_a = github_token('A');
        let token_b = github_token('B');
        let source = format!(
            "{{\n  \"env\": {{\n    \"TOKEN_A\": \"{token_a}\",\n    \"TOKEN_B\": \"{token_b}\"\n  }}\n}}\n"
        );
        let json: serde_json::Value = serde_json::from_str(&source).expect("json");
        let detector = SecretDetector::new().unwrap();
        let matches = detector.scan_json_with_source(&json, ".mcp.json", Some(&source));
        let github: Vec<_> = matches
            .iter()
            .filter(|item| item.pattern_name == "GitHub Token")
            .collect();
        assert_eq!(github.len(), 2, "{matches:?}");
        let loc_a = github
            .iter()
            .find(|item| item.location.ends_with(".TOKEN_A"))
            .expect("TOKEN_A");
        let loc_b = github
            .iter()
            .find(|item| item.location.ends_with(".TOKEN_B"))
            .expect("TOKEN_B");
        assert_eq!(loc_a.line, Some(3));
        assert_eq!(loc_b.line, Some(4));
        assert_ne!(loc_a.location, loc_b.location);
        assert!(!loc_a.redacted_value.contains(&token_a[4..]));
        assert!(!loc_b.redacted_value.contains(&token_b[4..]));
    }

    #[test]
    fn every_match_in_one_string_is_reported() {
        let token_a = github_token('a');
        let token_b = github_token('b');
        let text = format!("{token_a} and {token_b}");
        let detector = SecretDetector::new().unwrap();
        let github: Vec<_> = detector
            .scan_text(&text, "inline")
            .into_iter()
            .filter(|item| item.pattern_name == "GitHub Token")
            .collect();
        assert_eq!(github.len(), 2, "{github:?}");
        assert!(!github[0].redacted_value.contains(&token_a[4..]));
        assert!(!github[1].redacted_value.contains(&token_b[4..]));
    }

    #[test]
    fn redact_secret_keeps_a_char_boundary_on_multibyte_text() {
        let value = format!("{}{}", "é".repeat(3), "A".repeat(20));
        let redacted = redact_secret(&value);
        assert!(redacted.contains("REDACTED"));
        assert!(redacted.chars().count() < value.chars().count());
    }
}
