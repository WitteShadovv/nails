// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! How long the window takes for the lines of a long run, drawn by the
//! renderer it ships with. The times count in a release build only.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use nails_api::Event;
use nails_gui::AppWindow;
use nails_gui::client::ours;
use nails_gui::mailbox::TURN;
use nails_gui::model::Model;
use nails_gui::model::tools::ToolKind;
use nails_gui::ui::{Controller, Hooks};
use nails_gui::worker::{Kind, Update};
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

#[test]
#[ignore = "a measurement: run it by name to read the times"]
fn the_lines_of_a_long_copy_leave_the_window_quick() {
    slint::platform::set_platform(Box::new(Software)).expect("the test's own platform");
    let app = AppWindow::new().expect("the window builds");
    let model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    let row = ToolKind::DECOY
        .iter()
        .position(|&tool| tool == ToolKind::KexecClone)
        .expect("the copy's row");
    let hooks = Hooks {
        ask: Box::new(|_| {}),
        hang_up: Box::new(|| {}),
        close: Box::new(|| {}),
        emergency: Box::new(|| {}),
    };
    let controller = Controller::new(&app, model, hooks);
    app.show().expect("the window shows");
    app.window().set_size(LogicalSize::new(480.0, 560.0));
    controller.borrow_mut().update(Update::Connected(ours()));
    app.invoke_link_activated(i32::try_from(row).expect("a row"));
    controller
        .borrow_mut()
        .update(Update::Running(Kind::KexecClone));

    let adapter = WINDOW
        .with(|slot| slot.borrow().clone())
        .expect("the window's adapter");
    let size = app.window().size();
    let mut pixels = vec![Rgb8Pixel::default(); size.width as usize * size.height as usize];
    let mut slowest = Duration::ZERO;
    for turn in 1..=TURNS {
        let begun = Instant::now();
        controller.borrow_mut().take((0..TURN).map(|line| {
            Update::Event(Event::KexecLine {
                text: format!("turn {turn}, line {line} of the output, about as long as most are"),
            })
        }));
        slint::platform::update_timers_and_animations();
        let drawn = adapter.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, size.width as usize);
        });
        assert!(drawn, "new lines draw the page again");
        let took = begun.elapsed();
        slowest = slowest.max(took);
        if turn % 4 == 0 {
            println!("{} lines: this turn took {took:?}", turn * TURN);
        }
    }
    println!("the slowest turn of {TURN} lines took {slowest:?}");

    // The tallest page on the finest screen: lines that wrap, three pixels
    // for one.
    app.window()
        .dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: 3.0 });
    app.window().set_size(LogicalSize::new(360.0, 560.0));
    controller.borrow_mut().take((0..TURN * 2).map(|_| {
        Update::Event(Event::KexecLine {
            text: "eighty letters are a line that wraps twice in a narrow window of this kind here"
                .into(),
        })
    }));
    slint::platform::update_timers_and_animations();
    let size = app.window().size();
    assert_eq!(size.width, 1080);
    let mut pixels = vec![Rgb8Pixel::default(); size.width as usize * size.height as usize];
    assert!(adapter.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, size.width as usize);
    }));
}
