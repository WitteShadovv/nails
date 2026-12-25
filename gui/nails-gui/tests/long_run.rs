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

/// A refusal of the entry can be longer than the page has room for, with what
/// to do as its last lines. The page scrolls until they stand above the
/// buttons.
#[test]
fn a_page_scrolls_to_the_end_of_a_long_refusal() {
    let mut window = Drawn::open(ToolKind::Kexec, 480.0, 1.0);
    let said = "The volume cannot be closed while programs use it: a program (process 1969) has a \
                file of the volume open; in a terminal that stands there type 'cd /', close the \
                other programs, then try again";
    let plan = KexecPlanData {
        lines: Vec::new(),
        question: "Type yes to go on:".to_string(),
        token: "ab".repeat(16),
    };
    window.app.invoke_action_activated();
    window.turn([Update::Planned(PlanData::Kexec(plan))]);
    let line = format!("{said} (volume-busy)");
    let envelope = json!({"schema_version": 2, "command": "kexec_apply", "ok": false,
        "data": {"code": 1, "lines": [line]}});
    window.turn([Update::Answered(Kind::Apply, Answer { exit: 1, envelope })]);
    window
        .app
        .window()
        .dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(240.0, 270.0),
            delta_x: 0.0,
            delta_y: -10_000.0,
        });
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
