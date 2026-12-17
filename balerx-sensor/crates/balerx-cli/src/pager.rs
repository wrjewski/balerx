//! Pager for a findings report that is taller than the terminal.
//!
//! `$PAGER` wins. An empty `PAGER` disables paging. Otherwise try `less -R`, then `more`,
//! then a built-in page-at-a-time reader (the Windows fallback when neither binary is on `PATH`).

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use console::{Key, Term};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PagerPlan {
    Off,
    External { program: String, args: Vec<String> },
    Builtin,
}

/// Decide which pager to run. `has_less` and `has_more` are injected so tests do not touch `PATH`.
#[must_use]
pub fn plan_pager(pager_env: Option<&str>, has_less: bool, has_more: bool) -> PagerPlan {
    if let Some(value) = pager_env {
        let mut parts = split_command(value);
        if parts.is_empty() {
            return PagerPlan::Off;
        }
        let program = parts.remove(0);
        ensure_less_raw(&program, &mut parts);
        return PagerPlan::External {
            program,
            args: parts,
        };
    }
    if has_less {
        return PagerPlan::External {
            program: "less".to_string(),
            args: vec!["-R".to_string()],
        };
    }
    if has_more {
        return PagerPlan::External {
            program: "more".to_string(),
            args: Vec::new(),
        };
    }
    PagerPlan::Builtin
}

fn split_command(value: &str) -> Vec<String> {
    value.split_whitespace().map(str::to_string).collect()
}

fn ensure_less_raw(program: &str, args: &mut Vec<String>) {
    if !is_less(program) || less_raw_set(args) {
        return;
    }
    args.push("-R".to_string());
}

fn is_less(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("less") || name.eq_ignore_ascii_case("less.exe")
        })
}

fn less_raw_set(args: &[String]) -> bool {
    args.iter().any(|arg| {
        arg == "-R"
            || arg == "-r"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains(['R', 'r']))
    })
}

pub fn show(text: &str, rows: usize) {
    match resolve_plan() {
        PagerPlan::Off => print!("{text}"),
        PagerPlan::External { program, args } => {
            if run_external(&program, &args, text).is_err() {
                show_builtin_or_print(text, rows);
            }
        }
        PagerPlan::Builtin => show_builtin_or_print(text, rows),
    }
}

fn resolve_plan() -> PagerPlan {
    let pager_env = std::env::var("PAGER").ok();
    plan_pager(
        pager_env.as_deref(),
        command_on_path("less"),
        command_on_path("more"),
    )
}

fn show_builtin_or_print(text: &str, rows: usize) {
    if builtin_pager(text, rows).is_err() {
        print!("{text}");
    }
}

fn run_external(program: &str, args: &[String], text: &str) -> io::Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes());
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} exited with {status}")))
    }
}

fn builtin_pager(text: &str, rows: usize) -> io::Result<()> {
    let term = Term::stdout();
    let lines: Vec<&str> = text.lines().collect();
    let page = rows.saturating_sub(1).max(1);
    let mut start = 0;
    while start < lines.len() {
        let end = (start + page).min(lines.len());
        for line in &lines[start..end] {
            term.write_line(line)?;
        }
        start = end;
        if start >= lines.len() {
            break;
        }
        term.write_str("-- More --")?;
        term.flush()?;
        match term.read_key() {
            Ok(Key::Char('q' | 'Q') | Key::Escape) => {
                term.write_str("\n")?;
                break;
            }
            Ok(_) => {
                term.clear_line()?;
            }
            Err(error) => {
                term.write_str("\n")?;
                for line in &lines[start..] {
                    term.write_line(line)?;
                }
                return Err(error);
            }
        }
    }
    Ok(())
}

fn command_on_path(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path) {
        if dir.join(name).is_file() {
            return true;
        }
        if cfg!(windows) {
            let exe = dir.join(format!("{name}.exe"));
            let com = dir.join(format!("{name}.com"));
            if exe.is_file() || com.is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{plan_pager, PagerPlan};

    #[test]
    fn unset_pager_prefers_less_then_more_then_builtin() {
        assert_eq!(
            plan_pager(None, true, true),
            PagerPlan::External {
                program: "less".to_string(),
                args: vec!["-R".to_string()],
            }
        );
        assert_eq!(
            plan_pager(None, false, true),
            PagerPlan::External {
                program: "more".to_string(),
                args: Vec::new(),
            }
        );
        assert_eq!(plan_pager(None, false, false), PagerPlan::Builtin);
    }

    #[test]
    fn empty_pager_is_off_and_a_set_command_is_kept() {
        assert_eq!(plan_pager(Some(""), true, true), PagerPlan::Off);
        assert_eq!(plan_pager(Some("   "), false, false), PagerPlan::Off);
        assert_eq!(
            plan_pager(Some("less"), false, false),
            PagerPlan::External {
                program: "less".to_string(),
                args: vec!["-R".to_string()],
            }
        );
        assert_eq!(
            plan_pager(Some("less -FR"), false, false),
            PagerPlan::External {
                program: "less".to_string(),
                args: vec!["-FR".to_string()],
            }
        );
        assert_eq!(
            plan_pager(Some("most"), true, true),
            PagerPlan::External {
                program: "most".to_string(),
                args: Vec::new(),
            }
        );
    }
}
