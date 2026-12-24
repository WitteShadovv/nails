// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::cli::output::ExitStatus;

/// A scratch configuration whose hidden root is a plain directory.
fn scratch_config() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hidden");
    std::fs::create_dir_all(&root).unwrap();
    let config = dir.path().join("nails.toml");
    std::fs::write(
        &config,
        format!(
            "hidden_volume_root = {:?}\nstate_file_path = {:?}\nshow_opsec_reminders = false\n",
            root.display().to_string(),
            root.join("state.json").display().to_string()
        ),
    )
    .unwrap();
    (dir, config)
}

fn result(answer: Answer) -> (ExitStatus, serde_json::Value) {
    match answer {
        Answer::Result { exit, envelope } => (exit, envelope),
        Answer::Refused(error) => panic!("refused: {error:?}"),
    }
}

#[test]
fn an_offline_verify_answers_with_the_verify_envelope() {
    let (_dir, config) = scratch_config();
    let image = tempfile::tempdir().unwrap();
    // An empty image root is refused, so the image holds one folder.
    std::fs::create_dir(image.path().join("etc")).unwrap();
    let args = VerifyArgs {
        offline: true,
        root: Some(image.path().display().to_string()),
        ..VerifyArgs::default()
    };
    let (exit, envelope) = result(verify(&RuntimeEnv::default(), &args, Some(&config)));
    assert_eq!(envelope["command"], "verify", "{envelope}");
    assert_eq!(envelope["ok"], exit == ExitStatus::Ok, "{envelope}");
    assert!(envelope["data"].is_object(), "{envelope}");
    assert!(envelope["data"].get("examiner").is_none(), "{envelope}");
}
