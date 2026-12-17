//! Live scan line. A background tick updates the spinner while the phase runs.
//! The scan thread is not delayed except for a short hold so the first glyph can paint.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use balerx_core::output::terminal::{render_progress_line, spinner_hold, ProgressMark};

const SPINNER_TICK: Duration = Duration::from_millis(80);
use console::Term;

pub struct Progress {
    live: Option<Live>,
}

impl Progress {
    #[must_use]
    pub fn off() -> Self {
        Self { live: None }
    }

    #[must_use]
    pub fn live(color: bool) -> Self {
        Self {
            live: Some(Live::new(color)),
        }
    }

    pub fn begin(&mut self, label: &str) {
        if let Some(live) = self.live.as_mut() {
            live.begin(label);
        }
    }

    pub fn finish(&mut self, warning: bool, detail: &str) {
        if let Some(live) = self.live.as_mut() {
            live.finish(warning, detail);
        }
    }
}

struct Active {
    label: String,
    flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    started: Instant,
}

struct Live {
    term: Term,
    color: bool,
    added: Duration,
    active: Option<Active>,
}

impl Live {
    fn new(color: bool) -> Self {
        Self {
            term: Term::stdout(),
            color,
            added: Duration::ZERO,
            active: None,
        }
    }

    fn begin(&mut self, label: &str) {
        if self.active.is_some() {
            self.finish(true, "");
        }
        let label = label.to_string();
        let first = render_progress_line(ProgressMark::Spinner(0), &label, "", self.color);
        self.paint_current(&first);
        let flag = Arc::new(AtomicBool::new(true));
        let flag_thread = Arc::clone(&flag);
        let term = self.term.clone();
        let color = self.color;
        let label_thread = label.clone();
        let handle = thread::spawn(move || spinner_loop(&term, &flag_thread, &label_thread, color));
        self.active = Some(Active {
            label,
            flag,
            handle: Some(handle),
            started: Instant::now(),
        });
    }

    fn finish(&mut self, warning: bool, detail: &str) {
        let Some(active) = self.active.take() else {
            return;
        };
        stop_spinner(&active.flag, active.handle);
        let hold = spinner_hold(active.started.elapsed(), self.added);
        if !hold.is_zero() {
            thread::sleep(hold);
            self.added += hold;
        }
        let line = render_progress_line(
            ProgressMark::Done { warning },
            &active.label,
            detail,
            self.color,
        );
        let _ = self.term.clear_line();
        let _ = self.term.write_line(&line);
        let _ = self.term.flush();
    }

    fn paint_current(&self, line: &str) {
        let _ = self.term.clear_line();
        let _ = self.term.write_str(line);
        let _ = self.term.flush();
    }

    fn abandon(&mut self) {
        let Some(active) = self.active.take() else {
            return;
        };
        stop_spinner(&active.flag, active.handle);
        let _ = self.term.clear_line();
        let _ = self.term.write_str("\n");
        let _ = self.term.flush();
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.abandon();
    }
}

fn stop_spinner(flag: &AtomicBool, handle: Option<JoinHandle<()>>) {
    flag.store(false, Ordering::Relaxed);
    if let Some(handle) = handle {
        handle.thread().unpark();
        let _ = handle.join();
    }
}

fn spinner_loop(term: &Term, flag: &AtomicBool, label: &str, color: bool) {
    let mut frame = 1usize;
    while flag.load(Ordering::Relaxed) {
        thread::park_timeout(SPINNER_TICK);
        if !flag.load(Ordering::Relaxed) {
            return;
        }
        let line = render_progress_line(ProgressMark::Spinner(frame), label, "", color);
        let _ = term.clear_line();
        let _ = term.write_str(&line);
        let _ = term.flush();
        frame = frame.wrapping_add(1);
    }
}
