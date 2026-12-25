// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The contrast of the text a person has to read to go on, computed from the
//! theme's own colours as WCAG 2 defines it: the grey of hints and fixes and
//! the word of each outcome, on every surface they stand on, in the light and
//! the dark look.

use nails_gui::{Adw, AppWindow};
use slint::{Color, ComponentHandle};

/// WCAG's least ratio for text of this size.
const LEAST: f64 = 4.5;

type Rgb = [f64; 3];

/// `color` over the opaque `under`.
fn over(color: Color, under: Rgb) -> Rgb {
    let alpha = f64::from(color.alpha()) / 255.0;
    let channels = [color.red(), color.green(), color.blue()];
    std::array::from_fn(|i| f64::from(channels[i]) / 255.0 * alpha + under[i] * (1.0 - alpha))
}

fn luminance(color: Rgb) -> f64 {
    let [red, green, blue] = color.map(|channel| {
        if channel <= 0.04045 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/// The contrast of `text` on `surface`.
fn ratio(text: Color, surface: Rgb) -> f64 {
    let (text, surface) = (luminance(over(text, surface)), luminance(surface));
    (text.max(surface) + 0.05) / (text.min(surface) + 0.05)
}

#[test]
fn the_ratio_is_the_one_wcag_defines() {
    let (black, white) = (Color::from_rgb_u8(0, 0, 0), [1.0; 3]);
    assert!((ratio(black, white) - 21.0).abs() < 0.001);
    // The lightest opaque grey that passes on white, and the next one.
    let grey = |value| Color::from_rgb_u8(value, value, value);
    assert!(ratio(grey(0x76), white) >= LEAST);
    assert!(ratio(grey(0x77), white) < LEAST);
}

#[test]
fn the_text_that_says_what_to_do_is_readable_on_every_surface() {
    i_slint_backend_testing::init_no_event_loop();
    let app = AppWindow::new().expect("the window builds");
    let theme = app.global::<Adw>();
    for dark in [false, true] {
        theme.set_dark(dark);
        let window = over(theme.get_window_bg(), [0.0; 3]);
        let card = over(theme.get_card_bg(), window);
        let surfaces = [
            ("the window", window),
            ("a card", card),
            ("a row under the pointer", over(theme.get_row_hover(), card)),
            ("a pressed row", over(theme.get_row_active(), card)),
        ];
        for (surface, color) in surfaces {
            let ratio = ratio(theme.get_window_fg_dim(), color);
            assert!(
                ratio >= LEAST,
                "grey on {surface}, dark {dark}: {ratio:.2}:1"
            );
        }
        for (word, color) in [
            ("passed", theme.get_success()),
            ("a warning", theme.get_warning()),
            ("a problem", theme.get_destructive()),
        ] {
            let ratio = ratio(color, card);
            assert!(ratio >= LEAST, "{word}, dark {dark}: {ratio:.2}:1");
        }
    }
}

/// The test above knows the rows' tints only while the rows use them.
#[test]
fn every_row_takes_the_tints_made_for_rows() {
    let tints: Vec<&str> = include_str!("../ui/adw/lists.slint")
        .lines()
        .filter(|line| line.contains("touch.pressed ?"))
        .collect();
    assert_eq!(tints.len(), 2, "{tints:?}");
    for tint in tints {
        assert!(
            tint.contains("Adw.row-active") && tint.contains("Adw.row-hover"),
            "{tint}"
        );
    }
}
