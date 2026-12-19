use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub timestamp: String,
    pub event_id: String,
    pub event_type: String,
    pub agent: String,
    pub action: String,
    pub resource: Option<String>,
    pub decision: Option<String>,
    pub metadata: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_args: Option<serde_json::Value>,
}

#[derive(Debug)]
pub struct ActivityLog {
    log_path: PathBuf,
    metadata_only: bool,
}

impl ActivityLog {
    pub fn new(log_path: impl Into<PathBuf>, metadata_only: bool) -> Self {
        Self {
            log_path: log_path.into(),
            metadata_only,
        }
    }

    #[must_use]
    pub fn default_log() -> Self {
        let log_dir = crate::canary::data_root().join("logs");

        let log_path = log_dir.join("activity.jsonl");

        Self {
            log_path,
            metadata_only: true,
        }
    }

    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.log_path
    }

    /// Appends an event to the activity log.
    ///
    /// # Errors
    ///
    /// Returns an error if the log file cannot be created, opened, or written to.
    pub fn append(&self, mut event: ActivityEvent) -> Result<()> {
        if self.metadata_only {
            event.tool_args = None;
        }

        if let Some(parent) = self.log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .with_context(|| format!("Failed to open log file: {}", self.log_path.display()))?;

        let mut writer = BufWriter::new(file);
        let line = serde_json::to_string(&event).context("Failed to serialize activity event")?;

        writeln!(writer, "{line}").context("Failed to write to log file")?;

        writer.flush().context("Failed to flush log file")?;

        Ok(())
    }

    /// Reads the newest events from the log.
    ///
    /// Results are chronological: the newest entry is last. Selection uses the
    /// timestamp, so a later line with an older timestamp does not hide a newer one.
    ///
    /// # Errors
    ///
    /// Returns an error if the log file cannot be read.
    pub fn read_recent(&self, limit: usize) -> Result<Vec<ActivityEvent>> {
        self.filter(None, None, limit)
    }

    /// Filters events by agent and/or event type, then keeps the newest `limit`.
    ///
    /// Results are chronological: the newest entry is last.
    ///
    /// # Errors
    ///
    /// Returns an error if the log file cannot be read.
    pub fn filter(
        &self,
        agent: Option<&str>,
        event_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ActivityEvent>> {
        if !self.log_path.exists() {
            return Ok(Vec::new());
        }

        let content = std::fs::read_to_string(&self.log_path)?;
        let events: Vec<ActivityEvent> = content
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|event: &ActivityEvent| {
                let agent_match = agent.is_none_or(|a| event.agent == a);
                let type_match = event_type.is_none_or(|t| event.event_type == t);
                agent_match && type_match
            })
            .collect();

        Ok(take_newest(events, limit))
    }
}

/// Keeps the newest `limit` events and returns them oldest-first.
fn take_newest(events: Vec<ActivityEvent>, limit: usize) -> Vec<ActivityEvent> {
    if limit == 0 || events.is_empty() {
        return Vec::new();
    }

    let mut indexed: Vec<(usize, ActivityEvent)> = events.into_iter().enumerate().collect();
    indexed.sort_by(|left, right| {
        event_time_key(&left.1.timestamp)
            .cmp(&event_time_key(&right.1.timestamp))
            .then(left.0.cmp(&right.0))
    });
    let start = indexed.len().saturating_sub(limit);
    indexed
        .split_off(start)
        .into_iter()
        .map(|(_, event)| event)
        .collect()
}

/// Parsed RFC3339 instants sort by time. A value that does not parse sorts first.
fn event_time_key(timestamp: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(timestamp)
        .ok()
        .map(|parsed| parsed.with_timezone(&chrono::Utc))
}

/// Local clock time for a stored activity timestamp.
///
/// The text view uses this. Fractional seconds are omitted. The label is the
/// local zone name when the platform provides one, otherwise `UTC` for a zero
/// offset or the numeric offset. `--json` keeps the original RFC3339 string.
/// A value that is not RFC3339 is returned unchanged.
#[must_use]
pub fn format_activity_timestamp(timestamp: &str) -> String {
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(timestamp) else {
        return timestamp.to_string();
    };
    let local = parsed.with_timezone(&chrono::Local);
    let clock = local.format("%Y-%m-%d %H:%M:%S");
    let zone = local.format("%Z").to_string();
    let offset = local.format("%:z").to_string();
    if zone_label_is_name(&zone, &offset) {
        format!("{clock} {zone}")
    } else if offset == "+00:00" || offset == "-00:00" {
        format!("{clock} UTC")
    } else {
        format!("{clock} {offset}")
    }
}

fn zone_label_is_name(zone: &str, offset: &str) -> bool {
    if zone.is_empty() || zone == offset {
        return false;
    }
    !zone
        .chars()
        .all(|ch| ch.is_ascii_digit() || matches!(ch, '+' | '-' | ':'))
}

impl ActivityEvent {
    #[must_use]
    pub fn new(
        event_type: impl Into<String>,
        agent: impl Into<String>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_id: uuid::Uuid::new_v4().to_string(),
            event_type: event_type.into(),
            agent: agent.into(),
            action: action.into(),
            resource: None,
            decision: None,
            metadata: serde_json::json!({}),
            tool_args: None,
        }
    }

    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    #[must_use]
    pub fn with_decision(mut self, decision: impl Into<String>) -> Self {
        self.decision = Some(decision.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }

    #[must_use]
    pub fn with_tool_args(mut self, args: serde_json::Value) -> Self {
        self.tool_args = Some(args);
        self
    }
}

const DEVICE_METADATA_KEYS: &[&str] = &[
    "machine",
    "hostname",
    "user",
    "username",
    "cwd",
    "working_directory",
    "workingDirectory",
];

/// Replace hostname, OS user, and working directory in activity metadata.
///
/// OS family (`os`) and other keys stay. Missing keys are not inserted.
pub fn redact_device_metadata(metadata: &mut serde_json::Value) {
    let Some(object) = metadata.as_object_mut() else {
        return;
    };
    for key in DEVICE_METADATA_KEYS {
        if object.contains_key(*key) {
            object.insert(
                (*key).to_string(),
                serde_json::Value::String(crate::finding::REDACTED_DEVICE_VALUE.to_string()),
            );
        }
    }
}

/// Serialize events as JSONL. `redact_device` applies [`redact_device_metadata`].
///
/// # Errors
///
/// Returns an error if an event cannot be serialized.
pub fn events_to_jsonl(events: &[ActivityEvent], redact_device: bool) -> Result<String> {
    let mut out = String::new();
    for event in events {
        let mut value =
            serde_json::to_value(event).context("Failed to serialize activity event")?;
        if redact_device {
            if let Some(metadata) = value.get_mut("metadata") {
                redact_device_metadata(metadata);
            }
        }
        let line = serde_json::to_string(&value).context("Failed to serialize activity event")?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Redact sensitive values from tool arguments
pub fn redact_secrets(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                let key_lower = key.to_lowercase();
                if key_lower.contains("password")
                    || key_lower.contains("secret")
                    || key_lower.contains("token")
                    || key_lower.contains("key")
                    || key_lower.contains("auth")
                {
                    *val = serde_json::Value::String("[REDACTED]".to_string());
                } else {
                    redact_secrets(val);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_secrets(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activity_event_creation() {
        let event = ActivityEvent::new("tool_call", "cursor", "file_read")
            .with_resource("/path/to/file")
            .with_decision("allow");

        assert_eq!(event.event_type, "tool_call");
        assert_eq!(event.agent, "cursor");
        assert_eq!(event.resource, Some("/path/to/file".to_string()));
    }

    #[test]
    fn test_secret_redaction() {
        let mut value = serde_json::json!({
            "username": "alice",
            "password": "secret123",
            "api_key": "sk-1234",
            "data": {
                "token": "abc",
                "value": "safe"
            }
        });

        redact_secrets(&mut value);

        assert_eq!(value["username"], "alice");
        assert_eq!(value["password"], "[REDACTED]");
        assert_eq!(value["api_key"], "[REDACTED]");
        assert_eq!(value["data"]["token"], "[REDACTED]");
        assert_eq!(value["data"]["value"], "safe");
    }

    #[test]
    fn test_log_serialization() {
        let event = ActivityEvent::new("test", "cursor", "action");
        let json = serde_json::to_string(&event).unwrap();
        let parsed: ActivityEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(event.event_type, parsed.event_type);
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn test_windows_default_log_uses_local_appdata() {
        let log = ActivityLog::default_log();
        let log_path = &log.log_path;

        if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
            let expected_prefix = std::path::PathBuf::from(local_appdata);
            assert!(
                log_path.starts_with(&expected_prefix),
                "Log path {log_path:?} should start with %LOCALAPPDATA% {expected_prefix:?}"
            );
        }

        assert!(log_path.to_string_lossy().contains("balerx"));
        assert!(log_path.to_string_lossy().contains("logs"));
        assert!(log_path.to_string_lossy().ends_with("activity.jsonl"));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_macos_default_log_uses_app_support() {
        let log = ActivityLog::default_log();
        let log_path = &log.log_path;

        let expected_segment = "Library/Application Support";
        assert!(
            log_path.to_string_lossy().contains(expected_segment),
            "Log path {log_path:?} should contain '{expected_segment}'"
        );

        assert!(log_path.to_string_lossy().contains("balerx"));
        assert!(log_path.to_string_lossy().contains("logs"));
        assert!(log_path.to_string_lossy().ends_with("activity.jsonl"));
    }

    #[test]
    fn redact_device_metadata_replaces_identity_and_keeps_os() {
        let mut metadata = serde_json::json!({
            "machine": "synth-host",
            "user": "synth-user",
            "username": "synth-user",
            "cwd": "~/proj",
            "os": "linux",
            "matched_rule": "deny_env_files"
        });
        redact_device_metadata(&mut metadata);
        assert_eq!(metadata["machine"], "[REDACTED]");
        assert_eq!(metadata["user"], "[REDACTED]");
        assert_eq!(metadata["username"], "[REDACTED]");
        assert_eq!(metadata["cwd"], "[REDACTED]");
        assert_eq!(metadata["os"], "linux");
        assert_eq!(metadata["matched_rule"], "deny_env_files");
        assert!(metadata.get("hostname").is_none());
    }

    #[test]
    fn events_to_jsonl_redacts_device_fields_only_when_asked() {
        let metadata = serde_json::json!({
            "machine": "synth-host",
            "user": "synth-user",
            "os": "linux",
            "cwd": "~/proj"
        });
        let plain =
            events_to_jsonl(
                &[ActivityEvent::new("pre_tool_use", "cursor", "read")
                    .with_metadata(metadata.clone())],
                false,
            )
            .expect("jsonl");
        assert!(plain.contains("synth-host"), "{plain}");
        assert!(plain.contains("synth-user"), "{plain}");
        assert!(plain.contains("~/proj"), "{plain}");
        let redacted = events_to_jsonl(
            &[ActivityEvent::new("pre_tool_use", "cursor", "read").with_metadata(metadata)],
            true,
        )
        .expect("jsonl");
        assert!(!redacted.contains("synth-host"), "{redacted}");
        assert!(!redacted.contains("synth-user"), "{redacted}");
        assert!(!redacted.contains("~/proj"), "{redacted}");
        assert!(redacted.contains("\"os\":\"linux\""), "{redacted}");
    }

    fn sample_event(id: &str, timestamp: &str, agent: &str) -> ActivityEvent {
        let mut event = ActivityEvent::new("pre_tool_use", agent, "file_read");
        event.timestamp = timestamp.to_string();
        event.event_id = id.to_string();
        event
    }

    fn append_all(log: &ActivityLog, events: &[ActivityEvent]) {
        for event in events {
            log.append(event.clone()).expect("append");
        }
    }

    #[test]
    fn filter_and_read_recent_keep_the_newest_five_of_twenty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = ActivityLog::new(dir.path().join("activity.jsonl"), true);
        let events: Vec<ActivityEvent> = (0..20)
            .map(|index| {
                sample_event(
                    &format!("id-{index}"),
                    &format!("2026-06-01T12:00:{index:02}.000000{index:03}Z"),
                    "cursor",
                )
            })
            .collect();
        append_all(&log, &events);

        let recent = log.filter(None, None, 5).expect("filter");
        let ids: Vec<_> = recent.iter().map(|event| event.event_id.as_str()).collect();
        assert_eq!(ids, ["id-15", "id-16", "id-17", "id-18", "id-19"]);
        let again = log.read_recent(5).expect("recent");
        assert_eq!(again.len(), 5, "read_recent uses the same newest window");
        assert_eq!(again.last().expect("last").event_id, "id-19");
    }

    #[test]
    fn filter_orders_by_timestamp_when_the_file_is_not_chronological() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = ActivityLog::new(dir.path().join("activity.jsonl"), true);
        let events: Vec<ActivityEvent> = (0..20)
            .map(|index| {
                let second = (index * 7) % 20;
                sample_event(
                    &format!("id-{index}"),
                    &format!("2026-06-01T12:00:{second:02}Z"),
                    "cursor",
                )
            })
            .collect();
        append_all(&log, &events);

        let recent = log.filter(None, None, 5).expect("filter");
        let ids: Vec<_> = recent.iter().map(|event| event.event_id.as_str()).collect();
        assert_eq!(ids, ["id-5", "id-8", "id-11", "id-14", "id-17"]);
    }

    #[test]
    fn filter_tails_within_one_agent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = ActivityLog::new(dir.path().join("activity.jsonl"), true);
        for index in 0..10 {
            let agent = if index % 2 == 0 {
                "cursor"
            } else {
                "claude-code"
            };
            log.append(sample_event(
                &format!("id-{index}"),
                &format!("2026-06-01T12:00:{index:02}Z"),
                agent,
            ))
            .expect("append");
        }

        let recent = log.filter(Some("cursor"), None, 2).expect("filter");
        let ids: Vec<_> = recent.iter().map(|event| event.event_id.as_str()).collect();
        assert_eq!(ids, ["id-6", "id-8"]);
    }

    #[test]
    fn format_activity_timestamp_drops_nanos_and_labels_the_zone() {
        let raw = "2026-06-01T12:00:15.123456789Z";
        let formatted = format_activity_timestamp(raw);
        assert!(!formatted.contains("123456789"), "{formatted}");
        assert!(!formatted.contains('.'), "{formatted}");

        let parsed = chrono::DateTime::parse_from_rfc3339(raw).expect("rfc3339");
        let local = parsed.with_timezone(&chrono::Local);
        let clock = local.format("%Y-%m-%d %H:%M:%S").to_string();
        assert!(formatted.starts_with(&clock), "{formatted}");
        let zone = local.format("%Z").to_string();
        let offset = local.format("%:z").to_string();
        if zone_label_is_name(&zone, &offset) {
            assert!(formatted.ends_with(&format!(" {zone}")), "{formatted}");
        } else if offset == "+00:00" || offset == "-00:00" {
            assert!(formatted.ends_with(" UTC"), "{formatted}");
        } else {
            assert!(formatted.ends_with(&format!(" {offset}")), "{formatted}");
        }

        assert_eq!(
            format_activity_timestamp("not-a-timestamp"),
            "not-a-timestamp"
        );
    }
}
