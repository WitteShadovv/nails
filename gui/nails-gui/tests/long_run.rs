// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Runs and scans that say more than a page holds, drawn by the renderer the
//! window ships with, which panics on a page it cannot count the pixels of.
//! How long a turn of a long run takes is a measurement of its own, whose
//! times count in a release build only.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use i_slint_backend_testing::ElementHandle;
use nails_api::Event;
use nails_api::protocol::KexecPlanData;
use nails_gui::AppWindow;
use nails_gui::client::{Answer, PlanData, ours};
use nails_gui::mailbox::TURN;
use nails_gui::model::Model;
use nails_gui::model::tools::ToolKind;
use nails_gui::text;
use nails_gui::ui::{Controller, Hooks};
use nails_gui::worker::{Kind, Update};
use serde_json::json;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, LogicalSize, Rgb8Pixel};

/// More turns than a copy of a system prints lines for.
const TURNS: usize = 16;

thread_local! {
    static WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct Software;

impl Platform for Software {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        WINDOW.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&window)));
        Ok(window)
    }
}

/// The decoy's window with a tool open.
struct Drawn {
    app: AppWindow,
    controller: Rc<RefCell<Controller>>,
    adapter: Rc<MinimalSoftwareWindow>,
    pixels: Vec<Rgb8Pixel>,
}

impl Drawn {
    /// The window of `width` with `tool` open, on a screen that draws `scale`
    /// pixels for one.
    fn open(tool: ToolKind, width: f32, scale_factor: f32) -> Self {
        // Set once per thread, which a test has to itself.
        let _ = slint::platform::set_platform(Box::new(Software));
        let app = AppWindow::new().expect("the window builds");
        let session = ToolKind::SESSION.contains(&tool);
        let model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false)
            .in_kexec_session(session)
            .offering_kexec(!session);
        let tools: &[ToolKind] = if session {
            &ToolKind::SESSION
        } else {
            &ToolKind::DECOY
        };
        let row = tools.iter().position(|&row| row == tool);
        let hooks = Hooks {
            ask: Box::new(|_| {}),
            hang_up: Box::new(|| {}),
            close: Box::new(|| {}),
            emergency: Box::new(|| {}),
        };
        let controller = Controller::new(&app, model, hooks);
        app.show().expect("the window shows");
        app.window()
            .dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor });
        app.window().set_size(LogicalSize::new(width, 560.0));
        controller.borrow_mut().update(Update::Connected(ours()));
        if session {
            // Its main page offers the tools once the status is read.
            let status = ended("session_status", 0, &["No kernel is loaded."]);
            controller
                .borrow_mut()
                .update(Update::Answered(Kind::SessionStatus, status));
        }
        app.invoke_link_activated(i32::try_from(row.expect("the tool's row")).expect("a row"));
        let adapter = WINDOW
            .with(|slot| slot.borrow().clone())
            .expect("the window's adapter");
        let size = app.window().size();
        Self {
            app,
            controller,
            adapter,
            pixels: vec![Rgb8Pixel::default(); size.width as usize * size.height as usize],
        }
    }

    /// Take `updates` in one turn and draw the page.
    fn turn(&mut self, updates: impl IntoIterator<Item = Update>) {
        self.controller.borrow_mut().take(updates);
        slint::platform::update_timers_and_animations();
        let width = self.app.window().size().width as usize;
        let drawn = self.adapter.draw_if_needed(|renderer| {
            renderer.render(&mut self.pixels, width);
        });
        assert!(drawn, "what is new draws the page again");
    }

    /// Scroll to the end of the page.
    fn scroll_down(&mut self) {
        self.app
            .window()
            .dispatch_event(WindowEvent::PointerScrolled {
                position: LogicalPosition::new(180.0, 270.0),
                delta_x: 0.0,
                delta_y: -10_000.0,
            });
        self.turn([]);
    }
}

fn line(text: String) -> Update {
    Update::Event(Event::KexecLine { text })
}

/// The answer of a run of `nails` that ended with `code` and said `lines`.
fn ended(command: &str, code: u8, lines: &[&str]) -> Answer {
    let envelope = json!({"schema_version": 2, "command": command, "ok": code == 0,
        "data": {"code": code, "lines": lines}});
    Answer {
        exit: code,
        envelope,
    }
}

/// The question of an entry whose plan said `lines`.
fn planned(lines: Vec<String>) -> Update {
    Update::Planned(PlanData::Kexec(KexecPlanData {
        lines,
        question: "Type yes to go on:".to_string(),
        token: "ab".repeat(16),
    }))
}

/// A refusal of the entry can be longer than the page has room for, with what
/// to do as its last lines. The page scrolls until they stand above the
/// buttons.
#[test]
fn a_page_scrolls_scroll_down_of_a_long_refusal() {
    let mut window = Drawn::open(ToolKind::Kexec, 480.0, 1.0);
    let said = "The volume cannot be closed while programs use it: a program (process 1969) has a \
                file of the volume open; in a terminal that stands there type 'cd /', close the \
                other programs, then try again";
    window.app.invoke_action_activated();
    window.turn([planned(Vec::new())]);
    let answer = ended("kexec_apply", 1, &[&format!("{said} (volume-busy)")]);
    window.turn([Update::Answered(Kind::Apply, answer)]);
    window.scroll_down();
    let bottom = |label: &str| {
        let element = ElementHandle::find_by_accessible_label(&window.app, label)
            .last()
            .unwrap_or_else(|| panic!("{label:?} is out of the page"));
        let top = element.absolute_position().y;
        (top, top + element.size().height)
    };
    let refusal = text::kexec_refusal("volume-busy", said);
    let (_, end) = bottom(&format!("{}: {refusal}", text::REFUSED_WORD));
    let (buttons, _) = bottom(text::KEXEC_ENTER);
    let gap = buttons - end;
    assert!((18.0..60.0).contains(&gap), "{gap} px above the buttons");
}

/// Whatever a page says, it scrolls until its margin stands above the
/// buttons: 18 px with nothing in them. A page cut off shows text there or the
/// sides of a card.
#[test]
fn every_page_with_an_answer_scrolls_to_its_end_in_the_narrowest_window() {
    let long = "a sentence that is far too long for one line of a page this narrow, ".repeat(5);
    let refusal = format!("{long} (volume-busy)");
    let lines = [refusal.as_str(), long.as_str()];
    let finding = json!({"severity": "warn", "category": "file", "message": long,
        "fix_guidance": long});
    let found = json!({"schema_version": 2, "command": "verify", "ok": false,
        "data": {"status": "warning", "findings": [finding, finding], "scan_depth": "deep",
            "checks_run": 9, "areas_not_checked": [long]}});
    let found = Answer {
        exit: 10,
        envelope: found,
    };
    for (tool, kind, answer) in [
        (ToolKind::Verify, Kind::Verify, found),
        (
            ToolKind::Kexec,
            Kind::Apply,
            ended("kexec_apply", 1, &lines),
        ),
        (
            ToolKind::KexecClone,
            Kind::KexecClone,
            ended("kexec_clone", 1, &lines),
        ),
        (
            ToolKind::Media,
            Kind::SessionMedia,
            ended("session_media", 1, &lines),
        ),
    ] {
        let mut window = Drawn::open(tool, NARROW, 1.0);
        if tool == ToolKind::Kexec {
            window.app.invoke_action_activated();
            window.turn([planned(Vec::new())]);
        }
        window.turn([Update::Answered(kind, answer)]);
        let start = window.pixels.clone();
        window.scroll_down();
        assert!(window.pixels != start, "{tool:?} has nothing to scroll");
        let width = NARROW as usize;
        // Beside the scroll bar at the page's edge.
        let row = |y: usize| &window.pixels[y * width..(y + 1) * width - 8];
        let blank = |y: usize| row(y).iter().all(|pixel| *pixel == row(y)[0]);
        let end = 560 - 80;
        assert!((end - 17..end).all(blank), "{tool:?} is cut off");
        assert!(!(end - 60..end - 17).all(blank), "{tool:?} ends too early");
    }
}

/// The narrowest window on the finest screen, where a page is highest.
const NARROW: f32 = 360.0;
const FINE: f32 = 4.0;

#[test]
fn a_run_that_says_more_than_a_page_holds_is_drawn() {
    let mut window = Drawn::open(ToolKind::Kexec, NARROW, FINE);
    window.turn((0..3_000).map(|n| line(format!("line {n} of about forty letters in this run"))));
    window.app.invoke_action_activated();
    window.turn([planned((0..3_000).map(|n| format!("line {n}")).collect())]);
}

#[test]
fn a_scan_that_finds_more_than_a_page_holds_is_drawn() {
    let mut window = Drawn::open(ToolKind::Verify, NARROW, FINE);
    let findings: Vec<_> = (0..3_000)
        .map(|n| {
            json!({"severity": "warn", "category": "file",
                "message": format!("NAILS-related file found: /var/tmp/a-folder/nails-{n}"),
                "fix_guidance": format!("Delete file: rm /var/tmp/a-folder/nails-{n}")})
        })
        .collect();
    let envelope = json!({"schema_version": 2, "command": "verify", "ok": false,
        "data": {"status": "warning", "findings": findings, "scan_depth": "deep",
            "checks_run": 9, "areas_not_checked": ["the swap", "the firmware"]}});
    window.app.invoke_action_activated();
    window.turn([Update::Answered(
        Kind::Verify,
        Answer { exit: 10, envelope },
    )]);
}

#[test]
#[ignore = "a measurement: run it by name to read the times"]
fn the_lines_of_a_long_copy_leave_the_window_quick() {
    let mut window = Drawn::open(ToolKind::KexecClone, 480.0, 1.0);
    window
        .controller
        .borrow_mut()
        .update(Update::Running(Kind::KexecClone));
    let mut slowest = Duration::ZERO;
    for turn in 1..=TURNS {
        let begun = Instant::now();
        window.turn((0..TURN).map(|n| {
            line(format!(
                "turn {turn}, line {n} of the output, about as long as most are"
            ))
        }));
        let took = begun.elapsed();
        slowest = slowest.max(took);
        if turn % 4 == 0 {
            println!("{} lines: this turn took {took:?}", turn * TURN);
        }
    }
    println!("the slowest turn of {TURN} lines took {slowest:?}");
}
