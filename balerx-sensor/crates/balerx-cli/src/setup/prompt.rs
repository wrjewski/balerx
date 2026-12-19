//! Interactive Guard policy checklist.
//!
//! Owns the key loop so Ctrl-C restores the cursor and Ctrl-D/EOF exits
//! instead of hanging. dialoguer's `Term::read_key` raises SIGINT after
//! hiding the cursor, and treats Ctrl-D (`\x04`) as an ignored character.

use super::Mode;
use anyhow::Result;
use balerx_core::policy_setup::{self, preset_choices, ChecklistItem, ItemChoice, SetupPreset};
use console::{style, Key, Term};
use std::io::{self, ErrorKind};

pub const ZERO_RULES_WARNING: &str =
    "All rules are off. Guard will allow every action. Write this policy anyway?";

pub const SETUP_CANCELLED: &str = "Setup cancelled. No policy was written.";
pub const EDIT_CANCELLED: &str = "Policy edit cancelled. The existing file was not changed.";

pub const EXISTING_POLICY_BLOCKED_HINT: &str = "--yes and --preset do not replace it. --replace is required to copy the file to policy.yaml.bak and write a new one.";

const CHECKLIST_PROMPT: &str = "Guard policy. Space toggles a rule. Left/right on the preset row applies it. Enter confirms. Esc, Ctrl-C, or Ctrl-D cancels.";

#[must_use]
pub fn cancel_message(mode: Mode) -> &'static str {
    match mode {
        Mode::Create => SETUP_CANCELLED,
        Mode::Edit => EDIT_CANCELLED,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Up,
    Down,
    Left,
    Right,
    Toggle,
    Confirm,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Continue,
    Confirm,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome<T> {
    Value(T),
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetRow {
    Current,
    Named(SetupPreset),
    Custom,
}

#[derive(Debug, Clone)]
pub struct ChecklistSelection {
    pub choices: Vec<ItemChoice>,
    pub global_preset: SetupPreset,
}

#[derive(Debug, Clone)]
pub struct ChecklistState {
    choices: Vec<ItemChoice>,
    initial: Vec<ItemChoice>,
    cursor: usize,
    preset: PresetRow,
    last_named: SetupPreset,
    include_current: bool,
}

impl ChecklistState {
    #[must_use]
    pub fn new(choices: Vec<ItemChoice>, include_current: bool) -> Self {
        let initial = choices.clone();
        let last_named = matching_named_preset(&choices).unwrap_or(SetupPreset::Balanced);
        let preset = if include_current {
            PresetRow::Current
        } else {
            PresetRow::Named(last_named)
        };
        Self {
            choices,
            initial,
            cursor: 0,
            preset,
            last_named,
            include_current,
        }
    }

    #[must_use]
    pub fn choices(&self) -> &[ItemChoice] {
        &self.choices
    }

    #[cfg(test)]
    #[must_use]
    fn preset(&self) -> PresetRow {
        self.preset
    }

    #[must_use]
    fn cursor(&self) -> usize {
        self.cursor
    }

    #[must_use]
    pub fn selection(&self) -> ChecklistSelection {
        ChecklistSelection {
            choices: self.choices.clone(),
            global_preset: self.last_named,
        }
    }

    #[must_use]
    pub fn handle(&mut self, event: Event) -> Step {
        match event {
            Event::Cancel => Step::Cancel,
            Event::Confirm => Step::Confirm,
            Event::Up => {
                self.move_cursor(false);
                Step::Continue
            }
            Event::Down => {
                self.move_cursor(true);
                Step::Continue
            }
            Event::Left if self.cursor == 0 => {
                self.cycle_preset(true);
                Step::Continue
            }
            Event::Right | Event::Toggle if self.cursor == 0 => {
                self.cycle_preset(false);
                Step::Continue
            }
            Event::Toggle => {
                self.toggle_rule();
                Step::Continue
            }
            Event::Left | Event::Right => Step::Continue,
        }
    }

    fn row_count(&self) -> usize {
        self.choices.len().saturating_add(1)
    }

    fn move_cursor(&mut self, forward: bool) {
        let len = self.row_count();
        if len == 0 {
            return;
        }
        if forward {
            self.cursor = (self.cursor + 1) % len;
        } else if self.cursor == 0 {
            self.cursor = len - 1;
        } else {
            self.cursor -= 1;
        }
    }

    fn toggle_rule(&mut self) {
        let Some(index) = self.cursor.checked_sub(1) else {
            return;
        };
        if let Some(choice) = self.choices.get_mut(index) {
            choice.enabled = !choice.enabled;
        }
        self.refresh_preset();
    }

    fn cycle_preset(&mut self, reverse: bool) {
        let options = named_rows(self.include_current);
        if options.is_empty() {
            return;
        }
        let current = match self.preset {
            PresetRow::Custom => PresetRow::Named(self.last_named),
            other => other,
        };
        let idx = options.iter().position(|row| *row == current).unwrap_or(0);
        let next = if reverse {
            if idx == 0 {
                options.len() - 1
            } else {
                idx - 1
            }
        } else {
            (idx + 1) % options.len()
        };
        self.apply_row(options[next]);
    }

    fn apply_row(&mut self, row: PresetRow) {
        match row {
            PresetRow::Current => {
                self.choices.clone_from(&self.initial);
                self.preset = PresetRow::Current;
            }
            PresetRow::Named(preset) => {
                self.choices = preset_choices(preset);
                self.last_named = preset;
                self.preset = row;
            }
            PresetRow::Custom => {}
        }
    }

    fn refresh_preset(&mut self) {
        if self.include_current && self.choices == self.initial {
            self.preset = PresetRow::Current;
            return;
        }
        if let Some(preset) = matching_named_preset(&self.choices) {
            self.preset = PresetRow::Named(preset);
            self.last_named = preset;
            return;
        }
        self.preset = PresetRow::Custom;
    }
}

#[must_use]
pub fn all_rules_off(choices: &[ItemChoice]) -> bool {
    !choices.is_empty() && choices.iter().all(|choice| !choice.enabled)
}

#[must_use]
pub fn map_key(key: &Key) -> Option<Event> {
    match key {
        Key::ArrowUp | Key::Char('k') => Some(Event::Up),
        Key::ArrowDown | Key::Tab | Key::Char('j') => Some(Event::Down),
        Key::ArrowLeft | Key::Char('h') => Some(Event::Left),
        Key::ArrowRight | Key::Char('l') => Some(Event::Right),
        Key::Char(' ') => Some(Event::Toggle),
        Key::Enter => Some(Event::Confirm),
        Key::Escape | Key::CtrlC | Key::Char('q' | '\u{3}' | '\u{4}') => Some(Event::Cancel),
        _ => None,
    }
}

#[must_use]
pub fn is_cancel_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::Interrupted | ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe
    )
}

pub fn prompt_checklist(
    choices: Vec<ItemChoice>,
    include_current: bool,
    no_color: bool,
) -> Result<Outcome<ChecklistSelection>> {
    let term = Term::stderr();
    let mut state = ChecklistState::new(choices, include_current);
    let _cursor = CursorGuard::hide(&term)?;
    let mut drawn = 0usize;
    loop {
        redraw(&term, drawn)?;
        drawn = render_checklist(&term, &state, no_color)?;
        let Some(event) = read_event(&term)? else {
            continue;
        };
        match state.handle(event) {
            Step::Continue => {}
            Step::Cancel => {
                redraw(&term, drawn)?;
                return Ok(Outcome::Cancelled);
            }
            Step::Confirm => {
                if !all_rules_off(state.choices()) {
                    redraw(&term, drawn)?;
                    return Ok(Outcome::Value(state.selection()));
                }
                redraw(&term, drawn)?;
                drawn = 0;
                match prompt_confirm_on(&term, ZERO_RULES_WARNING, false, no_color)? {
                    Outcome::Value(true) => return Ok(Outcome::Value(state.selection())),
                    Outcome::Value(false) => {}
                    Outcome::Cancelled => return Ok(Outcome::Cancelled),
                }
            }
        }
    }
}

pub fn prompt_confirm(prompt: &str, default: bool, no_color: bool) -> Result<Outcome<bool>> {
    let term = Term::stderr();
    let _cursor = CursorGuard::hide(&term)?;
    prompt_confirm_on(&term, prompt, default, no_color)
}

fn prompt_confirm_on(
    term: &Term,
    prompt: &str,
    default: bool,
    no_color: bool,
) -> Result<Outcome<bool>> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    write_plain(term, &format!("{prompt} {hint}"), no_color)?;
    loop {
        match term.read_key_raw() {
            Ok(Key::Char('y' | 'Y')) => {
                let _ = term.clear_last_lines(1);
                return Ok(Outcome::Value(true));
            }
            Ok(Key::Char('n' | 'N')) => {
                let _ = term.clear_last_lines(1);
                return Ok(Outcome::Value(false));
            }
            Ok(Key::Enter) => {
                let _ = term.clear_last_lines(1);
                return Ok(Outcome::Value(default));
            }
            Ok(key) if map_key(&key) == Some(Event::Cancel) => {
                let _ = term.clear_last_lines(1);
                return Ok(Outcome::Cancelled);
            }
            Ok(_) => {}
            Err(err) if is_cancel_io(&err) => {
                let _ = term.clear_last_lines(1);
                return Ok(Outcome::Cancelled);
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn read_event(term: &Term) -> Result<Option<Event>> {
    match term.read_key_raw() {
        Ok(key) => Ok(map_key(&key)),
        Err(err) if is_cancel_io(&err) => Ok(Some(Event::Cancel)),
        Err(err) => Err(err.into()),
    }
}

fn render_checklist(term: &Term, state: &ChecklistState, no_color: bool) -> Result<usize> {
    write_plain(term, CHECKLIST_PROMPT, no_color)?;
    let mut lines = 1usize;
    write_styled(
        term,
        &preset_line(state.preset),
        state.cursor() == 0,
        no_color,
    )?;
    lines += 1;
    for (index, (item, choice)) in policy_setup::checklist()
        .iter()
        .zip(state.choices())
        .enumerate()
    {
        write_styled(
            term,
            &rule_line(item, *choice),
            state.cursor() == index + 1,
            no_color,
        )?;
        lines += 1;
    }
    term.flush()?;
    Ok(lines)
}

fn preset_line(preset: PresetRow) -> String {
    let name = match preset {
        PresetRow::Current => "current",
        PresetRow::Named(SetupPreset::Balanced) => "balanced",
        PresetRow::Named(SetupPreset::Strict) => "strict",
        PresetRow::Named(SetupPreset::Minimal) => "minimal",
        PresetRow::Custom => "custom",
    };
    format!("Preset: {name} (strict / balanced / minimal)")
}

fn rule_line(item: &ChecklistItem, choice: ItemChoice) -> String {
    let mark = if choice.enabled { "[x]" } else { "[ ]" };
    format!("{mark} {}: {}", item.title, item.detail)
}

fn write_plain(term: &Term, text: &str, no_color: bool) -> Result<()> {
    if no_color {
        term.write_line(text)?;
    } else {
        term.write_line(&style(text).bold().to_string())?;
    }
    Ok(())
}

fn write_styled(term: &Term, text: &str, active: bool, no_color: bool) -> Result<()> {
    let prefix = if active { "> " } else { "  " };
    if active && !no_color {
        term.write_line(&format!("{prefix}{}", style(text).cyan()))?;
    } else {
        term.write_line(&format!("{prefix}{text}"))?;
    }
    Ok(())
}

fn redraw(term: &Term, drawn: usize) -> Result<()> {
    if drawn > 0 {
        term.clear_last_lines(drawn)?;
    }
    Ok(())
}

fn matching_named_preset(choices: &[ItemChoice]) -> Option<SetupPreset> {
    [
        SetupPreset::Balanced,
        SetupPreset::Strict,
        SetupPreset::Minimal,
    ]
    .into_iter()
    .find(|&preset| choices == preset_choices(preset))
}

fn named_rows(include_current: bool) -> Vec<PresetRow> {
    let mut rows = Vec::new();
    if include_current {
        rows.push(PresetRow::Current);
    }
    rows.extend([
        PresetRow::Named(SetupPreset::Balanced),
        PresetRow::Named(SetupPreset::Strict),
        PresetRow::Named(SetupPreset::Minimal),
    ]);
    rows
}

struct CursorGuard {
    term: Term,
}

impl CursorGuard {
    fn hide(term: &Term) -> Result<Self> {
        term.hide_cursor()?;
        Ok(Self { term: term.clone() })
    }
}

impl Drop for CursorGuard {
    fn drop(&mut self) {
        let _ = self.term.show_cursor();
        let _ = self.term.flush();
        let stdout = Term::stdout();
        let _ = stdout.show_cursor();
        let _ = stdout.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use balerx_core::policy::PolicyAction;

    fn secrets_index() -> usize {
        policy_setup::checklist()
            .iter()
            .position(|item| item.id == "secrets")
            .expect("secrets")
    }

    #[test]
    fn cancel_messages_are_mode_specific() {
        assert_eq!(cancel_message(Mode::Create), SETUP_CANCELLED);
        assert_eq!(cancel_message(Mode::Edit), EDIT_CANCELLED);
        assert!(!EDIT_CANCELLED.contains("--yes"));
        assert!(!EDIT_CANCELLED.contains("--replace"));
        assert!(EXISTING_POLICY_BLOCKED_HINT.contains("--yes"));
        assert!(EXISTING_POLICY_BLOCKED_HINT.contains("--replace"));
    }

    #[test]
    fn ctrl_d_ctrl_c_and_eof_cancel() {
        assert_eq!(map_key(&Key::Char('\u{4}')), Some(Event::Cancel));
        assert_eq!(map_key(&Key::CtrlC), Some(Event::Cancel));
        assert_eq!(map_key(&Key::Char('\u{3}')), Some(Event::Cancel));
        assert_eq!(map_key(&Key::Escape), Some(Event::Cancel));
        assert!(is_cancel_io(&io::Error::new(
            ErrorKind::UnexpectedEof,
            "eof"
        )));
        assert!(is_cancel_io(&io::Error::new(
            ErrorKind::Interrupted,
            "sigint"
        )));
        assert!(!is_cancel_io(&io::Error::other("other")));
    }

    #[test]
    fn preset_row_applies_strict_including_deny_actions() {
        let mut state = ChecklistState::new(preset_choices(SetupPreset::Balanced), false);
        assert_eq!(state.preset(), PresetRow::Named(SetupPreset::Balanced));
        assert_eq!(state.handle(Event::Toggle), Step::Continue);
        assert_eq!(state.preset(), PresetRow::Named(SetupPreset::Strict));
        assert_eq!(state.choices(), preset_choices(SetupPreset::Strict));
        assert!(state
            .choices()
            .iter()
            .all(|choice| choice.action == PolicyAction::Deny || choice.enabled));
        let rm = policy_setup::checklist()
            .iter()
            .position(|item| item.id == "destructive")
            .expect("destructive");
        assert_eq!(state.choices()[rm].action, PolicyAction::Deny);
        assert_eq!(state.selection().global_preset, SetupPreset::Strict);
    }

    #[test]
    fn edit_preset_row_starts_at_current_and_can_restore_it() {
        let mut custom = preset_choices(SetupPreset::Balanced);
        custom[1].enabled = false;
        let mut state = ChecklistState::new(custom.clone(), true);
        assert_eq!(state.preset(), PresetRow::Current);
        assert_eq!(state.handle(Event::Right), Step::Continue);
        assert_eq!(state.preset(), PresetRow::Named(SetupPreset::Balanced));
        assert!(state.choices()[1].enabled);
        assert_eq!(state.handle(Event::Left), Step::Continue);
        assert_eq!(state.preset(), PresetRow::Current);
        assert_eq!(state.choices(), custom);
    }

    #[test]
    fn toggling_every_rule_off_is_detected() {
        let mut state = ChecklistState::new(preset_choices(SetupPreset::Minimal), false);
        assert!(!all_rules_off(state.choices()));
        assert_eq!(state.handle(Event::Down), Step::Continue);
        assert_eq!(state.cursor(), secrets_index() + 1);
        assert_eq!(state.handle(Event::Toggle), Step::Continue);
        assert!(all_rules_off(state.choices()));
        assert_eq!(state.preset(), PresetRow::Custom);
        assert_eq!(state.handle(Event::Confirm), Step::Confirm);
        assert_eq!(state.handle(Event::Cancel), Step::Cancel);
    }

    #[test]
    fn empty_choice_slice_is_not_a_zero_rule_warning() {
        assert!(!all_rules_off(&[]));
    }
}
