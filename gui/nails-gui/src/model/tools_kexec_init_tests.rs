// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Install the Volume's System through the model: a page that names the
//! command and starts nothing.

use std::path::PathBuf;

use super::*;
use crate::model::View;
use crate::worker::Update;

fn settled(model: &mut Model) {
    model.apply(Update::Connected(crate::client::ours()));
}

/// `init` asks for passwords, which the window cannot answer: the page has to
/// send the person to a terminal, with nothing on it that starts the install.
#[test]
fn the_install_page_names_the_command_and_starts_nothing() {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    settled(&mut model);
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == ToolKind::KexecInit)
        .expect("the install is named on the decoy");
    assert_eq!(model.open(index), None);
    let page = model.page();
    assert_eq!(page.view, View::Tool(ToolKind::KexecInit));
    assert_eq!(
        page.fix,
        "Open a terminal and run: sudo /mnt/data/nails init <flake folder>#<configuration>"
    );
    assert!(page.description.contains("asks for a password"));
    assert_eq!((page.action, page.secondary), (None, None));
    assert!(page.field.is_none() && page.question.is_none());
    assert_eq!(model.action(), None);
    assert!(page.back);
    assert_eq!(model.back(), None);
    assert_eq!(model.open_tool(), None);
}

#[test]
fn the_install_is_named_only_on_the_decoy_beside_nails_kexec() {
    for mut model in [
        Model::new(Some(PathBuf::from("/mnt/data/nails")), false),
        Model::new(Some(PathBuf::from("/mnt/data/nails")), false)
            .in_kexec_session(true)
            .offering_kexec(true),
    ] {
        settled(&mut model);
        assert!(
            model
                .page()
                .links
                .iter()
                .all(|link| link.tool != ToolKind::KexecInit)
        );
    }
}
