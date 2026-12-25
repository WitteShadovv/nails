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

use nails_api::Event;
use nails_api::protocol::KexecPlanData;
use nails_gui::AppWindow;
use nails_gui::client::{Answer, PlanData, ours};
use nails_gui::mailbox::TURN;
use nails_gui::model::Model;
use nails_gui::model::tools::ToolKind;
use nails_gui::ui::{Controller, Hooks};
use nails_gui::worker::{Kind, Update};
use serde_json::json;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalSize, Rgb8Pixel};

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
        slint::platform::set_platform(Box::new(Software)).expect("the test's own platform");
        let app = AppWindow::new().expect("the window builds");
        let model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
        let row = ToolKind::DECOY.iter().position(|&row| row == tool);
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
}

fn line(text: String) -> Update {
    Update::Event(Event::KexecLine { text })
}

/// The narrowest window on the finest screen, where a page is highest.
const NARROW: f32 = 360.0;
const FINE: f32 = 4.0;

#[test]
fn a_run_that_says_more_than_a_page_holds_is_drawn() {
    let mut window = Drawn::open(ToolKind::Kexec, NARROW, FINE);
    window.turn((0..3_000).map(|n| line(format!("line {n} of about forty letters in this run"))));
    let plan = KexecPlanData {
        lines: (0..3_000).map(|n| format!("line {n}")).collect(),
        question: "Type yes to go on:".to_string(),
        token: "ab".repeat(16),
    };
    window.app.invoke_action_activated();
    window.turn([Update::Planned(PlanData::Kexec(plan))]);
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
