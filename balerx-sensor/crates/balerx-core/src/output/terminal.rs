use std::time::Duration;

use crate::agent::AgentStatus;
use crate::finding::{Finding, FindingSeverity, ScanResult};

/// Shortest time a spinner glyph stays up. Charged against [`MAX_SPINNER_DELAY`].
pub const MIN_SPINNER_FRAME: Duration = Duration::from_millis(16);
/// Cap on sleeps added only so a spinner frame can be seen. The scan itself is not paced.
pub const MAX_SPINNER_DELAY: Duration = Duration::from_millis(48);

fn color_enabled() -> bool {
    if no_color() {
        return false;
    }
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}

/// True when color should be off. `--no-color` is the same switch as `NO_COLOR`.
#[must_use]
pub fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some() || std::env::args().any(|arg| arg == "--no-color")
}

const INNER: usize = 69;
const LABEL_WIDTH: usize = 20;
const TOP_FINDINGS: usize = 5;
const SUMMARY_AGENTS: usize = 8;

fn bar(left: char, fill: char, right: char) -> String {
    format!("{left}{}{right}", fill.to_string().repeat(INNER))
}

fn paint(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("{code}{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn row(text: &str) -> String {
    let width = INNER.saturating_sub(2);
    format!("│ {text:<width$} │")
}

fn skipped_summary(count: usize) -> String {
    if count == 1 {
        "1 file skipped".to_string()
    } else {
        format!("{count} files skipped")
    }
}

fn push_line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

/// How many milliseconds to sleep so the current spinner frame was actually visible.
///
/// Returns zero once the phase already lasted a frame, or once the scan has spent
/// [`MAX_SPINNER_DELAY`] on these holds.
#[must_use]
pub fn spinner_hold(elapsed: Duration, added: Duration) -> Duration {
    if elapsed >= MIN_SPINNER_FRAME {
        return Duration::ZERO;
    }
    let want = MIN_SPINNER_FRAME.saturating_sub(elapsed);
    let room = MAX_SPINNER_DELAY.saturating_sub(added);
    want.min(room)
}

/// `TERM=dumb` cannot move the cursor. An unset `TERM` is not dumb (Windows Terminal often has none).
#[must_use]
pub fn term_is_dumb(term: Option<&str>) -> bool {
    matches!(term, Some(value) if value.eq_ignore_ascii_case("dumb"))
}

/// Stdout report the caller asked for. `None` is the default human report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedFormat {
    Json,
    Sarif,
    Text,
}

/// What `balerx scan` should write. Machine formats never become the interactive view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPresentation {
    Quiet,
    Json,
    Sarif,
    Classic {
        color: bool,
    },
    Interactive {
        color: bool,
        pager: bool,
        details: bool,
    },
}

/// Inputs for [`presentation`]. Every field is explicit so tests do not read the process environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PresentationInput<'a> {
    pub stdout_is_tty: bool,
    pub term: Option<&'a str>,
    pub no_color: bool,
    pub plain: bool,
    pub details: bool,
    pub no_pager: bool,
    pub quiet: bool,
    pub format: Option<RequestedFormat>,
    /// `PAGER` when set, including an empty value. `None` means unset.
    pub pager_env: Option<&'a str>,
}

/// Choose the scan report. A pipe, `TERM=dumb`, `--plain`, `--quiet`, and `--format` stay off the live view.
#[must_use]
pub fn presentation(input: &PresentationInput<'_>) -> ScanPresentation {
    let color = input.stdout_is_tty && !input.no_color && !term_is_dumb(input.term);
    if matches!(input.format, Some(RequestedFormat::Json)) {
        return ScanPresentation::Json;
    }
    if matches!(input.format, Some(RequestedFormat::Sarif)) {
        return ScanPresentation::Sarif;
    }
    if input.format.is_none() && input.quiet {
        return ScanPresentation::Quiet;
    }
    if input.format.is_none() && interactive_terminal(input) {
        return ScanPresentation::Interactive {
            color,
            pager: pager_enabled(input.no_pager, input.pager_env),
            details: input.details,
        };
    }
    ScanPresentation::Classic { color }
}

fn interactive_terminal(input: &PresentationInput<'_>) -> bool {
    input.stdout_is_tty && !input.plain && !term_is_dumb(input.term)
}

/// `PAGER` set to empty disables paging, matching `git`. The flag does the same.
#[must_use]
pub fn pager_enabled(no_pager_flag: bool, pager_env: Option<&str>) -> bool {
    if no_pager_flag {
        return false;
    }
    !matches!(pager_env, Some(value) if value.trim().is_empty())
}

/// Page only when a person can dismiss the pager and the text is taller than the screen.
#[must_use]
pub fn should_page(
    content_rows: usize,
    term_rows: usize,
    pager_enabled: bool,
    stdin_is_tty: bool,
) -> bool {
    pager_enabled && stdin_is_tty && term_rows > 0 && content_rows > term_rows
}

/// Wrapped row count. Width is in characters. A zero width counts one row per line.
#[must_use]
pub fn visual_height(text: &str, width: usize) -> usize {
    if text.is_empty() {
        return 0;
    }
    text.lines()
        .map(|line| {
            let len = line.chars().count().max(1);
            if width == 0 {
                1
            } else {
                len.div_ceil(width)
            }
        })
        .sum()
}

/// `1 finding` / `2 findings`.
#[must_use]
pub fn count_phrase(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Finding count for a finished phase, plus a skipped-file note when this phase could not read one.
#[must_use]
pub fn phase_detail(findings: usize, skipped: usize) -> String {
    let mut text = count_phrase(findings, "finding", "findings");
    if skipped > 0 {
        text.push_str(", ");
        text.push_str(&skipped_summary(skipped));
    }
    text
}

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Glyph on the live line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressMark {
    /// `frame` selects a spinner glyph.
    Spinner(usize),
    /// Phase finished. `warning` is a read failure, not the presence of findings.
    Done { warning: bool },
}

fn pad_label(label: &str, width: usize) -> String {
    let len = label.chars().count();
    if len >= width {
        format!("{label}  ")
    } else {
        format!("{label}{}", " ".repeat(width - len))
    }
}

/// One progress row, without a trailing newline. The live printer adds the newline when the phase ends.
#[must_use]
pub fn render_progress_line(mark: ProgressMark, label: &str, detail: &str, color: bool) -> String {
    let (glyph, code) = match mark {
        ProgressMark::Spinner(frame) => {
            let index = frame % SPINNER_FRAMES.len();
            (SPINNER_FRAMES[index], "\x1b[36m")
        }
        ProgressMark::Done { warning: false } => ("✓", "\x1b[32m"),
        ProgressMark::Done { warning: true } => ("⚠", "\x1b[33m"),
    };
    let painted = paint(glyph, code, color);
    let padded = pad_label(label, LABEL_WIDTH);
    if detail.is_empty() {
        format!("{painted} {padded}")
    } else {
        format!("{painted} {padded}  {detail}")
    }
}

/// Options for the one-screen summary printed after progress (and after a pager, when one was used).
#[derive(Debug, Clone)]
pub struct SummaryView {
    pub color: bool,
    /// Include `balerx scan --details` when the full finding list is not still on screen.
    pub suggest_details: bool,
    /// HTML file written this run, when `--html` was set.
    pub html_path: Option<String>,
}

/// Compact summary. Meant to fit on a 24-row terminal.
#[must_use]
pub fn render_compact_summary(result: &ScanResult, view: &SummaryView) -> String {
    let mut out = String::new();
    push_line(&mut out, "");
    let label = result.summary.risk_label();
    let score = result.summary.risk_score;
    let painted = paint(label, risk_color(label), view.color);
    push_line(&mut out, &format!("Balerx Gate  {painted}  {score}/100"));
    push_line(&mut out, "");
    push_line(&mut out, &summary_counts(result));
    if !result.agents.is_empty() {
        push_line(&mut out, "");
        let shown = result.agents.len().min(SUMMARY_AGENTS);
        for agent in result.agents.iter().take(shown) {
            let count = findings_for(&result.findings, &agent.name);
            push_line(
                &mut out,
                &format!(
                    "{:<LABEL_WIDTH$}  {}",
                    agent.name,
                    count_phrase(count, "finding", "findings")
                ),
            );
        }
        if result.agents.len() > shown {
            let rest = result.agents.len() - shown;
            push_line(
                &mut out,
                &format!("… and {}", count_phrase(rest, "more agent", "more agents")),
            );
        }
    }
    if !result.findings.is_empty() {
        push_line(&mut out, "");
        push_line(&mut out, "Top findings");
        for finding in top_findings(result) {
            push_line(&mut out, &top_finding_line(finding, view.color));
        }
        let extra = result.findings.len().saturating_sub(TOP_FINDINGS);
        if extra > 0 {
            push_line(
                &mut out,
                &format!(
                    "  … and {}",
                    count_phrase(extra, "more finding", "more findings")
                ),
            );
        }
    }
    let hints = next_hints(view.suggest_details && !result.findings.is_empty(), view);
    if !hints.is_empty() {
        push_line(&mut out, "");
        for hint in hints {
            push_line(&mut out, &hint);
        }
    }
    out
}

fn summary_counts(result: &ScanResult) -> String {
    let summary = &result.summary;
    let mut parts = Vec::new();
    if summary.agents_found > 0 {
        parts.push(count_phrase(
            summary.agents_found,
            "agent scanned",
            "agents scanned",
        ));
    }
    if summary.findings_count == 0 {
        parts.push("no findings".to_string());
    } else {
        parts.push(count_phrase(summary.findings_count, "finding", "findings"));
    }
    push_bucket(&mut parts, summary.critical_count, "critical");
    push_bucket(&mut parts, summary.high_count, "high");
    push_bucket(&mut parts, summary.medium_count, "medium");
    push_bucket(&mut parts, summary.low_count, "low");
    push_bucket(&mut parts, summary.info_count, "info");
    if summary.skipped > 0 {
        parts.push(skipped_summary(summary.skipped));
    }
    parts.join(" · ")
}

fn push_bucket(parts: &mut Vec<String>, count: usize, name: &str) {
    if count > 0 {
        parts.push(format!("{count} {name}"));
    }
}

fn findings_for(findings: &[Finding], agent: &str) -> usize {
    findings
        .iter()
        .filter(|finding| finding.affected_agent.as_deref() == Some(agent))
        .count()
}

fn top_findings(result: &ScanResult) -> Vec<&Finding> {
    let mut indexed: Vec<(usize, &Finding)> = result.findings.iter().enumerate().collect();
    indexed.sort_by(|left, right| {
        severity_rank(right.1.severity)
            .cmp(&severity_rank(left.1.severity))
            .then(left.0.cmp(&right.0))
    });
    indexed
        .into_iter()
        .take(TOP_FINDINGS)
        .map(|(_, finding)| finding)
        .collect()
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

fn top_finding_line(finding: &Finding, color: bool) -> String {
    let (word, code) = severity_style(finding.severity);
    let painted = paint(&format!("{word:<8}"), code, color);
    let title = shorten(&finding.title, 64);
    match finding.affected_agent.as_deref() {
        Some(agent) if !agent.is_empty() => {
            format!("  {painted}  {title}  {agent}  {}", finding.rule_id)
        }
        _ => format!("  {painted}  {title}  {}", finding.rule_id),
    }
}

fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let take = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(take).collect();
    out.push('…');
    out
}

fn next_hints(suggest_details: bool, view: &SummaryView) -> Vec<String> {
    let mut lines = Vec::new();
    if suggest_details {
        lines.push("Next: balerx scan --details".to_string());
    }
    if let Some(path) = view.html_path.as_deref() {
        if lines.is_empty() {
            lines.push(format!("Next: open {path}"));
        } else {
            lines.push(format!("      open {path}"));
        }
    } else if suggest_details {
        lines.push("      balerx scan --html report.html".to_string());
    }
    lines
}

fn risk_color(label: &str) -> &'static str {
    match label {
        "CRITICAL" => "\x1b[91m",
        "HIGH" => "\x1b[31m",
        "MEDIUM" => "\x1b[33m",
        "LOW" => "\x1b[32m",
        _ => "\x1b[0m",
    }
}

fn severity_style(severity: FindingSeverity) -> (&'static str, &'static str) {
    match severity {
        FindingSeverity::Critical => ("CRITICAL", "\x1b[91m"),
        FindingSeverity::High => ("HIGH", "\x1b[31m"),
        FindingSeverity::Medium => ("MEDIUM", "\x1b[33m"),
        FindingSeverity::Low => ("LOW", "\x1b[36m"),
        FindingSeverity::Info => ("INFO", "\x1b[34m"),
    }
}

pub fn print_scan_result(result: &ScanResult) {
    print!("{}", render_classic_report(result, color_enabled()));
}

/// Full text report. Same bytes `print_scan_result` writes when `color` matches the terminal.
#[must_use]
pub fn render_classic_report(result: &ScanResult, color: bool) -> String {
    let mut out = String::new();
    push_classic_header(&mut out, result);
    push_classic_agents(&mut out, result);

    if result.findings.is_empty() {
        push_line(&mut out, "✓ No security findings detected.");
        push_line(&mut out, "");
    } else {
        push_line(&mut out, "FINDINGS:");
        push_line(&mut out, "");
        for finding in &result.findings {
            push_finding(&mut out, finding, color);
        }
    }
    out
}

fn push_classic_header(out: &mut String, result: &ScanResult) {
    let title = "Balerx Gate Security Scan Results";
    let pad = INNER.saturating_sub(title.len());
    let left = pad / 2;
    let right = pad - left;
    let mut heading = String::from("║");
    heading.push_str(&" ".repeat(left));
    heading.push_str(title);
    heading.push_str(&" ".repeat(right));
    heading.push('║');

    push_line(out, "");
    push_line(out, &bar('╔', '═', '╗'));
    push_line(out, &heading);
    push_line(out, &bar('╚', '═', '╝'));
    push_line(out, "");
    push_line(out, &format!("Device: {}", result.device.hostname));
    push_line(
        out,
        &format!(
            "Platform: {} {}",
            result.device.platform, result.device.os_version
        ),
    );
    let local = result.scanned_at.with_timezone(&chrono::Local);
    push_line(
        out,
        &format!("Scanned: {}", local.format("%Y-%m-%d %H:%M:%S %:z")),
    );
    push_line(out, "");

    let risk_indicator = result.summary.risk_label();
    push_line(out, &bar('╭', '─', '╮'));
    push_line(
        out,
        &row(&format!(
            "RISK SCORE: {}/100 [{risk_indicator}]",
            result.summary.risk_score
        )),
    );
    push_line(out, &bar('├', '─', '┤'));
    push_line(
        out,
        &row(&format!("Agents Found:    {}", result.summary.agents_found)),
    );
    push_line(
        out,
        &row(&format!(
            "Total Findings:  {}",
            result.summary.findings_count
        )),
    );
    push_line(
        out,
        &row(&format!(
            "Critical:        {}",
            result.summary.critical_count
        )),
    );
    push_line(
        out,
        &row(&format!("High:            {}", result.summary.high_count)),
    );
    push_line(
        out,
        &row(&format!("Medium:          {}", result.summary.medium_count)),
    );
    push_line(
        out,
        &row(&format!("Low:             {}", result.summary.low_count)),
    );
    if result.summary.skipped > 0 {
        push_line(out, &row(&skipped_summary(result.summary.skipped)));
    }
    push_line(out, &bar('╰', '─', '╯'));
    push_line(out, "");
}

fn push_classic_agents(out: &mut String, result: &ScanResult) {
    if result.agents.is_empty() {
        return;
    }
    push_line(out, "DISCOVERED AGENTS:");
    for agent in &result.agents {
        let status_indicator = match agent.status {
            AgentStatus::Configured => "✓",
            AgentStatus::Running => "▶",
            _ => "·",
        };
        push_line(
            out,
            &format!(
                "  {} {} ({})",
                status_indicator, agent.name, agent.definition_id
            ),
        );
        if !agent.config_paths.is_empty() {
            for path in &agent.config_paths {
                push_line(out, &format!("      Config: {}", path.display()));
            }
        }
        if let Some(note) = &agent.guard_coverage {
            push_line(out, &format!("      Guard coverage: {note}"));
        }
    }
    push_line(out, "");
}

fn push_finding(out: &mut String, finding: &Finding, color: bool) {
    let (severity_label, severity_color) = match finding.severity {
        FindingSeverity::Critical => ("CRITICAL", "\x1b[91m"),
        FindingSeverity::High => ("HIGH    ", "\x1b[31m"),
        FindingSeverity::Medium => ("MEDIUM  ", "\x1b[33m"),
        FindingSeverity::Low => ("LOW     ", "\x1b[36m"),
        FindingSeverity::Info => ("INFO    ", "\x1b[34m"),
    };
    let label = paint(&format!("[{severity_label}]"), severity_color, color);
    push_line(
        out,
        &format!("┌─ {label} {} ({})", finding.title, finding.rule_id),
    );
    push_line(out, "│");
    push_line(out, &format!("│  {}", finding.description));
    if let Some(agent) = &finding.affected_agent {
        push_line(out, &format!("│  Agent: {agent}"));
    }
    push_line(out, &format!("│  Resource: {}", finding.affected_resource));
    if let Some(fix) = &finding.suggested_fix {
        push_line(out, "│");
        push_line(out, "│  💡 Suggested Fix:");
        for line in fix.lines() {
            push_line(out, &format!("│     {line}"));
        }
    }
    push_line(out, &bar('└', '─', '┘'));
    push_line(out, "");
}

#[cfg(test)]
mod tests {
    use super::{
        bar, count_phrase, pager_enabled, phase_detail, presentation, render_classic_report,
        render_compact_summary, render_progress_line, row, should_page, skipped_summary,
        spinner_hold, term_is_dumb, visual_height, PresentationInput, ProgressMark,
        RequestedFormat, ScanPresentation, SummaryView, MAX_SPINNER_DELAY, MIN_SPINNER_FRAME,
    };
    use crate::agent::{Agent, AgentStatus};
    use crate::finding::{Finding, FindingSeverity, ScanResult};
    use crate::rules::RuleId;
    use std::time::Duration;

    #[test]
    fn report_borders_share_one_width() {
        let top = bar('╔', '═', '╗');
        let risk = bar('╭', '─', '╮');
        let foot = bar('└', '─', '┘');
        let line = row("RISK SCORE: 14/100 [LOW]");
        assert_eq!(top.chars().count(), risk.chars().count());
        assert_eq!(risk.chars().count(), foot.chars().count());
        assert_eq!(foot.chars().count(), line.chars().count());
    }

    #[test]
    fn skipped_summary_uses_singular_for_one_file() {
        assert_eq!(skipped_summary(1), "1 file skipped");
        assert_eq!(skipped_summary(0), "0 files skipped");
        assert_eq!(skipped_summary(2), "2 files skipped");
    }

    #[test]
    fn spinner_hold_is_one_frame_until_the_budget_is_spent() {
        assert_eq!(
            spinner_hold(Duration::ZERO, Duration::ZERO),
            MIN_SPINNER_FRAME
        );
        assert_eq!(
            spinner_hold(MIN_SPINNER_FRAME, Duration::ZERO),
            Duration::ZERO
        );
        assert_eq!(
            spinner_hold(Duration::from_millis(1), MAX_SPINNER_DELAY),
            Duration::ZERO
        );
        let almost = MAX_SPINNER_DELAY.saturating_sub(Duration::from_millis(5));
        assert_eq!(
            spinner_hold(Duration::ZERO, almost),
            Duration::from_millis(5)
        );
    }

    #[test]
    fn term_dumb_is_case_insensitive_and_unset_is_not_dumb() {
        assert!(term_is_dumb(Some("dumb")));
        assert!(term_is_dumb(Some("Dumb")));
        assert!(!term_is_dumb(None));
        assert!(!term_is_dumb(Some("")));
        assert!(!term_is_dumb(Some("xterm-256color")));
    }

    fn input(
        tty: bool,
        term: Option<&str>,
        format: Option<RequestedFormat>,
    ) -> PresentationInput<'_> {
        PresentationInput {
            stdout_is_tty: tty,
            term,
            no_color: false,
            plain: false,
            details: false,
            no_pager: false,
            quiet: false,
            format,
            pager_env: None,
        }
    }

    #[test]
    fn presentation_keeps_pipes_and_machine_formats_off_the_live_view() {
        assert_eq!(
            presentation(&input(false, Some("xterm"), None)),
            ScanPresentation::Classic { color: false }
        );
        assert_eq!(
            presentation(&input(false, Some("dumb"), Some(RequestedFormat::Json))),
            ScanPresentation::Json
        );
        assert_eq!(
            presentation(&input(true, Some("xterm"), Some(RequestedFormat::Json))),
            ScanPresentation::Json
        );
        assert_eq!(
            presentation(&input(true, Some("xterm"), Some(RequestedFormat::Sarif))),
            ScanPresentation::Sarif
        );
        assert_eq!(
            presentation(&input(true, Some("xterm"), Some(RequestedFormat::Text))),
            ScanPresentation::Classic { color: true }
        );
        let mut quiet = input(true, Some("xterm"), None);
        quiet.quiet = true;
        assert_eq!(presentation(&quiet), ScanPresentation::Quiet);
        let mut quiet_json = input(true, Some("xterm"), Some(RequestedFormat::Json));
        quiet_json.quiet = true;
        quiet_json.plain = true;
        quiet_json.details = true;
        quiet_json.no_pager = true;
        assert_eq!(presentation(&quiet_json), ScanPresentation::Json);
    }

    #[test]
    fn presentation_falls_back_for_dumb_plain_and_no_color() {
        assert_eq!(
            presentation(&input(true, Some("dumb"), None)),
            ScanPresentation::Classic { color: false }
        );
        let mut plain = input(true, Some("xterm-256color"), None);
        plain.plain = true;
        assert_eq!(
            presentation(&plain),
            ScanPresentation::Classic { color: true }
        );
        let mut plain_dumb = plain;
        plain_dumb.term = Some("dumb");
        assert_eq!(
            presentation(&plain_dumb),
            ScanPresentation::Classic { color: false }
        );
        let mut no_color = input(true, None, None);
        no_color.no_color = true;
        assert_eq!(
            presentation(&no_color),
            ScanPresentation::Interactive {
                color: false,
                pager: true,
                details: false,
            }
        );
        let mut details = input(true, Some("xterm"), None);
        details.details = true;
        details.no_pager = true;
        assert_eq!(
            presentation(&details),
            ScanPresentation::Interactive {
                color: true,
                pager: false,
                details: true,
            }
        );
        let mut piped = input(false, Some("xterm"), None);
        piped.details = true;
        piped.plain = true;
        piped.no_pager = true;
        assert_eq!(
            presentation(&piped),
            ScanPresentation::Classic { color: false }
        );
        let mut empty_pager = input(true, Some("xterm"), None);
        empty_pager.pager_env = Some("");
        assert_eq!(
            presentation(&empty_pager),
            ScanPresentation::Interactive {
                color: true,
                pager: false,
                details: false,
            }
        );
    }

    #[test]
    fn empty_pager_and_the_flag_disable_paging() {
        assert!(!pager_enabled(true, None));
        assert!(!pager_enabled(false, Some("")));
        assert!(!pager_enabled(false, Some("   ")));
        assert!(pager_enabled(false, None));
        assert!(pager_enabled(false, Some("less -R")));
    }

    #[test]
    fn paging_requires_a_tty_stdin_and_a_tall_report() {
        assert!(should_page(40, 24, true, true));
        assert!(!should_page(24, 24, true, true));
        assert!(!should_page(40, 24, true, false));
        assert!(!should_page(40, 24, false, true));
        assert!(!should_page(40, 0, true, true));
    }

    #[test]
    fn visual_height_wraps_long_lines() {
        assert_eq!(visual_height("", 80), 0);
        assert_eq!(visual_height("abc\ndef", 80), 2);
        assert_eq!(visual_height("abcdefghij", 4), 3);
    }

    #[test]
    fn progress_line_resolves_to_a_check_and_a_finding_count() {
        let line = render_progress_line(
            ProgressMark::Done { warning: false },
            "Cursor",
            "2 findings",
            false,
        );
        assert!(line.starts_with("✓ Cursor"), "{line}");
        assert!(line.contains("2 findings"), "{line}");
        assert!(!line.contains('\u{1b}'), "{line}");
        let warning = render_progress_line(
            ProgressMark::Done { warning: true },
            "Cursor",
            "1 finding, 1 file skipped",
            false,
        );
        assert!(warning.starts_with('⚠'), "{warning}");
        let spinning = render_progress_line(ProgressMark::Spinner(0), "Cursor", "", true);
        assert!(spinning.contains('⠋'), "{spinning}");
        assert!(spinning.contains('\u{1b}'), "{spinning}");
    }

    #[test]
    fn phase_detail_uses_singular_finding() {
        assert_eq!(phase_detail(1, 0), "1 finding");
        assert_eq!(phase_detail(2, 0), "2 findings");
        assert_eq!(phase_detail(0, 1), "0 findings, 1 file skipped");
        assert_eq!(count_phrase(1, "agent", "agents"), "1 agent");
    }

    fn sample_result() -> ScanResult {
        let mut result = ScanResult::new();
        result.device.hostname = "workstation".to_string();
        result.device.platform = "linux".to_string();
        result.device.os_version = "test".to_string();
        result.add_agent(Agent {
            definition_id: "cursor".to_string(),
            name: "Cursor".to_string(),
            version: None,
            path: None,
            config_paths: vec![".cursor/mcp.json".into()],
            status: AgentStatus::Configured,
            process_id: None,
            guard_coverage: None,
        });
        result.add_finding(
            Finding::new(
                RuleId::McpRemotePlainHttp,
                FindingSeverity::High,
                "MCP server 'remote' uses plain HTTP URL: http://example.com/mcp",
                "MCP server 'remote' in .cursor/mcp.json (http://example.com/mcp)",
            )
            .with_agent("Cursor")
            .with_resource(".cursor/mcp.json")
            .with_fix("Use HTTPS instead of plain HTTP for remote connections"),
        );
        result.add_finding(
            Finding::new(
                RuleId::McpSupplyUnpinned,
                FindingSeverity::Medium,
                "MCP server 'filesystem' uses unpinned package: some-mcp-server",
                "MCP server 'filesystem' in .cursor/mcp.json",
            )
            .with_agent("Cursor")
            .with_resource(".cursor/mcp.json")
            .with_fix("Pin the package to a specific version, e.g., npx -y package@1.2.3"),
        );
        result
    }

    #[test]
    fn classic_report_keeps_the_boxed_layout_and_skips_the_interactive_hint() {
        let report = render_classic_report(&sample_result(), false);
        assert!(
            report.contains("Balerx Gate Security Scan Results"),
            "{report}"
        );
        assert!(report.contains("RISK SCORE: 14/100 [MEDIUM]"), "{report}");
        assert!(report.contains("DISCOVERED AGENTS:"), "{report}");
        assert!(report.contains("  ✓ Cursor (cursor)"), "{report}");
        assert!(
            report.contains("      Config: .cursor/mcp.json"),
            "{report}"
        );
        assert!(
            report.contains("┌─ [HIGH    ] MCP server 'remote' uses plain HTTP URL: http://example.com/mcp (MCP-REMOTE-001)"),
            "{report}"
        );
        assert!(report.contains("│  💡 Suggested Fix:"), "{report}");
        assert!(
            report.contains("│     Use HTTPS instead of plain HTTP for remote connections"),
            "{report}"
        );
        assert!(!report.contains("Next: balerx scan --details"), "{report}");
        assert!(!report.contains('\u{1b}'), "{report}");
        assert!(report.ends_with('\n'));
    }

    #[test]
    fn classic_color_only_paints_the_severity_label() {
        let report = render_classic_report(&sample_result(), true);
        assert!(report.contains("\x1b[31m[HIGH    ]\x1b[0m"), "{report}");
        assert!(report.contains("Balerx Gate Security Scan Results"));
        assert!(!report.contains("\x1b[31mBalerx"), "{report}");
    }

    #[test]
    fn compact_summary_fits_the_counts_and_names_the_next_step() {
        let summary = render_compact_summary(
            &sample_result(),
            &SummaryView {
                color: false,
                suggest_details: true,
                html_path: None,
            },
        );
        assert!(summary.contains("Balerx Gate  MEDIUM  14/100"), "{summary}");
        assert!(
            summary.contains("1 agent scanned · 2 findings · 1 high · 1 medium"),
            "{summary}"
        );
        assert!(summary.contains("Cursor"), "{summary}");
        assert!(summary.contains("2 findings"), "{summary}");
        assert!(summary.contains("HIGH"), "{summary}");
        assert!(summary.contains("MCP-REMOTE-001"), "{summary}");
        assert!(summary.contains("Next: balerx scan --details"), "{summary}");
        assert!(
            summary.contains("balerx scan --html report.html"),
            "{summary}"
        );
        assert!(!summary.contains("╔"), "{summary}");
        assert!(summary.lines().count() < 24, "{summary}");
        assert!(!summary.contains('\u{1b}'), "{summary}");
    }

    #[test]
    fn clean_summary_omits_the_details_hint() {
        let summary = render_compact_summary(
            &ScanResult::new(),
            &SummaryView {
                color: false,
                suggest_details: true,
                html_path: None,
            },
        );
        assert!(summary.contains("no findings"), "{summary}");
        assert!(!summary.contains("--details"), "{summary}");
    }
}
