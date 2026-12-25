// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::*;
use crate::MockFilesystem;

/// The gate of these tests: every path beneath `root` is admitted, on no
/// particular mount. The attach gate itself is tested below and in the
/// kernel tier.
#[derive(Clone)]
struct Beneath {
    root: PathBuf,
}

impl Gate for Beneath {
    fn admit(&self, path: &Path) -> Result<Target, Failure> {
        let (dir, name) = beneath(&self.root, path)?;
        Ok(Target {
            root: self.root.clone(),
            dir,
            name,
            mount_id: None,
            named_root: false,
        })
    }
}

/// A volume with a `config/` directory, the file's path in it, and its gate.
fn volume() -> (tempfile::TempDir, PathBuf, Beneath) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("config")).unwrap();
    let config = root.join("config").join("nails.toml");
    let gate = Beneath { root };
    (dir, config, gate)
}

/// Clears the cancel this thread asked for, however the test ends.
struct Cancel;

impl Cancel {
    fn request() -> Self {
        crate::cancel::testing::request();
        Self
    }
}

impl Drop for Cancel {
    fn drop(&mut self) {
        crate::cancel::testing::reset();
    }
}

/// The names in `dir`.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A setting, or a retired key: the writer edits a file alike for both, and
/// the retired ones hold every kind.
fn key(name: &str) -> &'static Setting {
    setting(name).or_else(|| retired(name)).unwrap()
}

fn set(name: &str, value: Value) -> Edit {
    Edit::Set(key(name), value)
}

fn string(value: &str) -> Value {
    Value::Text(value.to_string())
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn a_setting_is_written_with_the_files_comments_and_reported() {
    let (_dir, config, gate) = volume();
    let before = "# My settings.\n[persona]\nmode = \"shared-home\" # for now\n";
    std::fs::write(&config, before).unwrap();
    let applied = edit_with(
        &gate,
        Some(&config),
        &[set("persona.mode", string("fresh-home"))],
    )
    .unwrap();
    assert_eq!(
        read(&config),
        "# My settings.\n[persona]\nmode = \"fresh-home\" # for now\n"
    );
    assert!(applied.written);
    assert_eq!(
        serde_json::to_value(applied.data()).unwrap(),
        serde_json::json!({
            "path": config.display().to_string(),
            "written": true,
            "changes": [{ "key": "persona.mode", "before": "shared-home", "after": "fresh-home" }],
        })
    );
}

#[test]
fn every_kind_reaches_the_data_as_json() {
    let (_dir, config, gate) = volume();
    let applied = edit_with(
        &gate,
        Some(&config),
        &[
            set("minimum_space_mb", Value::Integer(2000)),
            set("show_opsec_reminders", Value::Bool(false)),
            set(
                "persona.mask_inherited",
                Value::Names(vec!["dropbox".into()]),
            ),
            Edit::Unset(key("nixos_flake")),
        ],
    )
    .unwrap();
    let data = serde_json::to_value(applied.data()).unwrap();
    assert_eq!(data["changes"][0]["after"], 2000);
    assert_eq!(data["changes"][1]["after"], false);
    assert_eq!(data["changes"][2]["after"], serde_json::json!(["dropbox"]));
    assert_eq!(
        data["changes"][3],
        serde_json::json!({ "key": "nixos_flake", "before": null, "after": null })
    );
    assert!(data["changes"][0]["before"].is_null());
}

#[test]
fn an_edit_that_changes_nothing_writes_nothing() {
    let (_dir, config, gate) = volume();
    std::fs::write(&config, "minimum_space_mb = 750\n").unwrap();
    let inode = std::fs::metadata(&config).unwrap().ino();
    let applied = edit_with(
        &gate,
        Some(&config),
        &[
            set("minimum_space_mb", Value::Integer(750)),
            Edit::Unset(key("nixos_flake")),
        ],
    )
    .unwrap();
    assert!(!applied.written);
    assert_eq!(std::fs::metadata(&config).unwrap().ino(), inode);

    // Nothing to remove from a file that is not there: none is created.
    std::fs::remove_file(&config).unwrap();
    let applied = edit_with(&gate, Some(&config), &[Edit::Unset(key("nixos_flake"))]).unwrap();
    assert!(!applied.written);
    assert!(!config.exists());
}

#[test]
fn a_missing_file_is_created_root_only_with_the_setting_alone() {
    let (_dir, config, gate) = volume();
    edit_with(
        &gate,
        Some(&config),
        &[set("sleep_policy.mode", string("block"))],
    )
    .unwrap();
    assert_eq!(read(&config), "[sleep_policy]\nmode = \"block\"\n");
    let mode = std::fs::metadata(&config).unwrap().mode() & 0o7777;
    assert_eq!(mode, 0o600);
}

#[test]
fn the_files_mode_and_owner_are_kept() {
    let (_dir, config, gate) = volume();
    std::fs::write(&config, "").unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640)).unwrap();
    let before = std::fs::metadata(&config).unwrap();
    edit_with(
        &gate,
        Some(&config),
        &[set("minimum_space_mb", Value::Integer(1))],
    )
    .unwrap();
    let after = std::fs::metadata(&config).unwrap();
    assert_eq!(after.mode() & 0o7777, 0o640);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
}

#[test]
fn a_value_the_loader_refuses_leaves_the_file_byte_for_byte() {
    let (_dir, config, gate) = volume();
    let before = "# keep\nminimum_space_mb = 750\n";
    std::fs::write(&config, before).unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("hidden_volume_root", string("/mnt/data,b"))],
    )
    .unwrap_err();
    assert!(matches!(failure, Failure::Invalid(_)), "{failure:?}");
    assert_eq!(failure.exit_status(), ExitStatus::Config);
    assert_eq!(failure.code(), "config");
    assert!(
        failure.message().contains("must not contain ','"),
        "{}",
        failure.message()
    );
    assert!(failure.message().ends_with("Nothing was written."));
    assert_eq!(read(&config), before);

    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("state_file_path", string("/elsewhere/state.json"))],
    )
    .unwrap_err();
    assert!(
        failure
            .message()
            .contains("must lie inside the hidden volume root"),
        "{}",
        failure.message()
    );
    assert_eq!(read(&config), before);

    // A value of the wrong kind never reaches the file.
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("persona.mode", string("separate-user"))],
    )
    .unwrap_err();
    assert!(matches!(failure, Failure::Usage(_)), "{failure:?}");
    assert_eq!(failure.exit_status(), ExitStatus::Usage);
    assert_eq!(read(&config), before);
}

#[test]
fn a_file_the_loader_refuses_is_named_in_its_words() {
    let (_dir, config, gate) = volume();
    std::fs::write(&config, "log_pth = \"/x\"\n").unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("persona.mode", string("fresh-home"))],
    )
    .unwrap_err();
    assert!(
        failure.message().contains("did you mean `log_path`?"),
        "{}",
        failure.message()
    );
    assert_eq!(read(&config), "log_pth = \"/x\"\n");

    std::fs::write(&config, "minimum_space_mb = \n").unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("persona.mode", string("fresh-home"))],
    )
    .unwrap_err();
    assert!(matches!(failure, Failure::Invalid(_)), "{failure:?}");
    assert!(
        failure.message().contains("line 1, column"),
        "{}",
        failure.message()
    );

    std::fs::write(&config, [0xff, 0xfe]).unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("persona.mode", string("fresh-home"))],
    )
    .unwrap_err();
    assert!(
        failure.message().contains("not UTF-8"),
        "{}",
        failure.message()
    );

    std::fs::write(&config, "persona = 5\n").unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("persona.mode", string("fresh-home"))],
    )
    .unwrap_err();
    assert!(
        failure.message().contains("`persona` is an integer"),
        "{}",
        failure.message()
    );
}

#[test]
fn a_link_at_the_file_or_on_the_way_is_refused() {
    let (dir, config, gate) = volume();
    let outside = tempfile::tempdir().unwrap();
    let decoy = outside.path().join("nails.toml");
    std::fs::write(&decoy, "minimum_space_mb = 1\n").unwrap();
    std::os::unix::fs::symlink(&decoy, &config).unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("minimum_space_mb", Value::Integer(2))],
    )
    .unwrap_err();
    assert!(matches!(failure, Failure::OffVolume(_)), "{failure:?}");
    assert_eq!(failure.code(), "config_off_volume");
    assert_eq!(failure.exit_status(), ExitStatus::PreflightRefused);
    assert_eq!(read(&decoy), "minimum_space_mb = 1\n");
    std::fs::remove_file(&config).unwrap();

    let linked = dir.path().join("linked");
    std::os::unix::fs::symlink(outside.path(), &linked).unwrap();
    let through = gate.root.join("linked").join("nails.toml");
    let failure = edit_with(
        &gate,
        Some(&through),
        &[set("minimum_space_mb", Value::Integer(2))],
    )
    .unwrap_err();
    assert!(matches!(failure, Failure::OffVolume(_)), "{failure:?}");
    assert_eq!(read(&decoy), "minimum_space_mb = 1\n");

    let hard = config.with_file_name("other.toml");
    std::fs::write(&hard, "").unwrap();
    std::fs::hard_link(&hard, &config).unwrap();
    let failure = edit_with(
        &gate,
        Some(&config),
        &[set("minimum_space_mb", Value::Integer(2))],
    )
    .unwrap_err();
    assert!(
        failure.message().contains("hard link"),
        "{}",
        failure.message()
    );
    assert_eq!(read(&hard), "");
}

#[test]
fn a_file_off_the_volume_is_refused_before_it_is_read() {
    let (_dir, _config, gate) = volume();
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("nails.toml");
    std::fs::write(&elsewhere, "minimum_space_mb = 1\n").unwrap();
    for path in [
        elsewhere.clone(),
        gate.root.join("config/../../escape.toml"),
        gate.root.clone(),
    ] {
        let failure = edit_with(
            &gate,
            Some(&path),
            &[set("minimum_space_mb", Value::Integer(2))],
        )
        .unwrap_err();
        assert!(
            matches!(failure, Failure::OffVolume(_)),
            "{path:?}: {failure:?}"
        );
        assert!(
            failure
                .message()
                .contains("is not on the volume nails runs from"),
            "{}",
            failure.message()
        );
    }
    assert_eq!(read(&elsewhere), "minimum_space_mb = 1\n");
}

#[test]
fn concurrent_edits_all_land() {
    let (_dir, config, gate) = volume();
    std::fs::write(&config, "# Shared by every writer.\n").unwrap();
    let edits = [
        set("minimum_space_mb", Value::Integer(1000)),
        set("rebuild_space_mb", Value::Integer(9000)),
        set("show_opsec_reminders", Value::Bool(false)),
        set("persona.mode", string("fresh-home")),
        set("backend_watch.enabled", Value::Bool(false)),
        set("backend_watch.debounce_secs", Value::Integer(40)),
        set("session_mounts.alert", Value::Bool(false)),
        set("sleep_policy.mode", string("teardown")),
    ];
    std::thread::scope(|scope| {
        for edit in &edits {
            let gate = gate.clone();
            let config = config.clone();
            scope.spawn(move || {
                for _ in 0..5 {
                    edit_with(&gate, Some(&config), std::slice::from_ref(edit)).unwrap();
                }
            });
        }
    });
    let text = read(&config);
    assert!(text.starts_with("# Shared by every writer.\n"), "{text}");
    LoadedConfig::parse(&config, &text).unwrap();
    let file: toml::Value = toml::from_str(&text).unwrap();
    for edit in &edits {
        let Edit::Set(setting, value) = edit else {
            unreachable!("every edit sets")
        };
        let held = match setting.table() {
            None => &file[setting.name()],
            Some(table) => &file[table][setting.name()],
        };
        assert_eq!(held, &value.to_toml(), "{}", setting.key);
    }
    let names: Vec<String> = std::fs::read_dir(config.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        vec!["nails.toml".to_string()],
        "no file is left behind"
    );
}

#[test]
fn a_plan_is_applied_only_to_the_file_it_read() {
    let (_dir, config, gate) = volume();
    std::fs::write(&config, "minimum_space_mb = 750\n").unwrap();
    let plan = plan_with(
        &gate,
        Some(&config),
        &[set("minimum_space_mb", Value::Integer(2000))],
    )
    .unwrap();
    assert!(plan.writes());
    assert_eq!(plan.path(), config.as_path());
    assert_eq!(
        read(&config),
        "minimum_space_mb = 750\n",
        "a plan writes nothing"
    );

    std::fs::write(&config, "minimum_space_mb = 800\n").unwrap();
    let failure = apply_with(&gate, &plan).unwrap_err();
    assert!(matches!(failure, Failure::Stale(_)), "{failure:?}");
    assert_eq!(failure.code(), "plan_stale");
    assert_eq!(read(&config), "minimum_space_mb = 800\n");

    let plan = plan_with(
        &gate,
        Some(&config),
        &[set("minimum_space_mb", Value::Integer(2000))],
    )
    .unwrap();
    let applied = apply_with(&gate, &plan).unwrap();
    assert!(applied.written);
    assert_eq!(read(&config), "minimum_space_mb = 2000\n");
    assert_eq!(plan.change_data()[0].after, Some(serde_json::json!(2000)));

    // A plan for another volume is stale too.
    let other = Beneath {
        root: gate.root.join("config"),
    };
    assert!(matches!(apply_with(&other, &plan), Err(Failure::Stale(_))));
}

#[test]
fn a_cancel_stops_an_edit_before_the_file_is_replaced() {
    let (_dir, config, gate) = volume();
    std::fs::write(&config, "minimum_space_mb = 750\n").unwrap();
    let edits = [set("minimum_space_mb", Value::Integer(800))];
    let plan = plan_with(&gate, Some(&config), &edits).unwrap();
    {
        let _cancel = Cancel::request();
        for failure in [
            edit_with(&gate, Some(&config), &edits).unwrap_err(),
            apply_with(&gate, &plan).unwrap_err(),
        ] {
            assert!(matches!(failure, Failure::Cancelled), "{failure:?}");
            assert_eq!(failure.code(), "cancelled");
            assert_eq!(failure.exit_status(), ExitStatus::Cancelled);
            assert_eq!(failure.message(), crate::catalog::CANCEL_CONFIG.text);
        }
    }
    assert_eq!(read(&config), "minimum_space_mb = 750\n");
    assert_eq!(names(&gate.root.join("config")), vec!["nails.toml"]);
    apply_with(&gate, &plan).unwrap();
    assert_eq!(read(&config), "minimum_space_mb = 800\n");
}

#[test]
fn a_folder_that_is_no_volume_of_its_own_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("config")).unwrap();
    std::fs::write(root.join("state.json"), "{}").unwrap();
    let path = root.join("config/nails.toml");
    let failure = admit(&RealFilesystem, &root, &path).unwrap_err();
    let Failure::Refused(refusal) = &failure else {
        panic!("{failure:?}");
    };
    assert_eq!(refusal.code(), "not_separate_volume");
    assert_eq!(failure.exit_status(), ExitStatus::PreflightRefused);
    let body = failure.body(None);
    assert_eq!(body.code, "not_separate_volume");
    assert!(
        body.message.contains("Nothing was written."),
        "{}",
        body.message
    );
    assert!(!path.exists());
}

#[test]
fn every_failure_has_a_code_a_status_and_a_sentence() {
    let path = PathBuf::from("/mnt/data/config/nails.toml");
    let io = || {
        NailsError::io(
            &path,
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        )
    };
    let cases = [
        (
            Failure::Usage("`x` takes y".into()),
            "usage",
            ExitStatus::Usage,
        ),
        (
            Failure::OffVolume("x".into()),
            "config_off_volume",
            ExitStatus::PreflightRefused,
        ),
        (
            Failure::NoLayout(PathBuf::from("/mnt/data")),
            "no_layout",
            ExitStatus::PreflightRefused,
        ),
        (Failure::Read(io()), "config", ExitStatus::Config),
        (
            Failure::Invalid(NailsError::ConfigError("bad".into())),
            "config",
            ExitStatus::Config,
        ),
        (
            Failure::Stale(path.clone()),
            "plan_stale",
            ExitStatus::Failed,
        ),
        (
            Failure::Busy(path.clone()),
            "config_busy",
            ExitStatus::Failed,
        ),
        (Failure::Write(io()), "write_failed", ExitStatus::Failed),
        (Failure::Cancelled, "cancelled", ExitStatus::Cancelled),
    ];
    for (failure, code, status) in cases {
        assert_eq!(failure.code(), code, "{failure:?}");
        assert_eq!(failure.exit_status(), status, "{failure:?}");
        let body = failure.body(None);
        assert_eq!(body.code, code);
        assert!(!body.message.is_empty());
    }
    assert!(Failure::Read(io()).error().is_some());
    assert!(Failure::Busy(path).error().is_none());
}

/// The gate admits a volume by a NAILS marker on it. A marker whose lookup
/// fails may be there: with no other marker the edit is refused naming that
/// error, where it was refused as a volume with no layout; with the other
/// marker there, it is admitted.
#[test]
fn a_marker_nails_cannot_look_up_refuses_the_edit_naming_it() {
    let root = Path::new("/mnt/data");
    let fs = MockFilesystem::new();
    fs.mock_set_path_exists("/mnt/data", true);
    fs.mock_set_device_id(Path::new("/"), 1);
    fs.mock_set_device_id(root, 42);
    fs.mock_set_mount_table(
        "22 0 8:1 / / rw - ext4 /dev/vda1 rw\n\
         30 22 253:0 / /mnt/data rw - ext4 /dev/mapper/data rw\n",
    );
    fs.mock_set_lookup_error("/mnt/data/state.json", std::io::ErrorKind::PermissionDenied);
    let config = root.join("config/nails.toml");
    let failure = admit(&fs, root, &config).unwrap_err();
    match &failure {
        Failure::Read(error) => assert_eq!(
            error.to_string(),
            "/mnt/data/state.json: Mock: the lookup fails here"
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(failure.code(), "config");

    fs.mock_set_path_exists("/mnt/data/config/nails.toml", true);
    let target = admit(&fs, root, &config).expect("the config marker admits");
    assert_eq!(target.mount_id, Some(30));
}

mod kernel_tests {
    use super::*;
    use crate::test_support::{Rerun, ScratchTmpfs};

    /// The engine's gate, for a volume at `root` rather than the test
    /// binary's directory.
    struct At(PathBuf);

    impl Gate for At {
        fn admit(&self, path: &Path) -> Result<Target, Failure> {
            admit(&RealFilesystem, &self.0, path)
        }
    }

    #[test]
    fn a_volume_of_its_own_takes_the_edit_and_nothing_mounted_inside_it_does() {
        let _ = Rerun::new(crate::test_path!(
            a_volume_of_its_own_takes_the_edit_and_nothing_mounted_inside_it_does
        ))
        .in_user_mount_ns()
        .run(|| {
            let volume = ScratchTmpfs::new("");
            let root = volume.path().canonicalize().unwrap();
            let config = root.join("config/nails.toml");
            std::fs::create_dir(root.join("config")).unwrap();
            let gate = At(root.clone());
            let edit = [set("persona.mode", string("fresh-home"))];

            // No layout yet.
            let failure = edit_with(&gate, Some(&config), &edit).unwrap_err();
            assert!(matches!(failure, Failure::NoLayout(_)), "{failure:?}");
            assert!(!config.exists());

            std::fs::write(root.join("state.json"), "{}").unwrap();
            let target = gate.admit(&config).unwrap();
            assert!(target.mount_id.is_some());
            edit_with(&gate, Some(&config), &edit).unwrap();
            assert_eq!(read(&config), "[persona]\nmode = \"fresh-home\"\n");

            // Another filesystem mounted over the directory is not the volume.
            let other = ScratchTmpfs::new("");
            std::fs::write(other.path().join("nails.toml"), "").unwrap();
            nix::mount::mount(
                Some(other.path()),
                &root.join("config"),
                None::<&str>,
                nix::mount::MsFlags::MS_BIND,
                None::<&str>,
            )
            .expect("bind another tmpfs over config");
            let failure = edit_with(&gate, Some(&config), &edit).unwrap_err();
            assert!(matches!(failure, Failure::OffVolume(_)), "{failure:?}");
            assert_eq!(read(&other.path().join("nails.toml")), "");
            nix::mount::umount(&root.join("config")).unwrap();

            // A file on another volume is not this one's.
            let failure =
                edit_with(&gate, Some(&other.path().join("nails.toml")), &edit).unwrap_err();
            assert!(matches!(failure, Failure::OffVolume(_)), "{failure:?}");
        });
    }
}

/// A volume mounted at a real directory as the mock shows it, the real
/// mount ID given to it, with the engine in its folder `engine/`: the gate
/// of that engine, the volume's root and the file beside the engine.
struct Shared {
    _dir: tempfile::TempDir,
    fs: MockFilesystem,
    root: PathBuf,
    folder: PathBuf,
    config: PathBuf,
}

impl Gate for Shared {
    fn admit(&self, path: &Path) -> Result<Target, Failure> {
        admit_engine(&self.fs, &self.folder, path)
    }
}

fn shared(text: &str) -> Shared {
    let (dir, _, Beneath { root, .. }) = volume();
    std::fs::write(root.join("state.json"), "{}").unwrap();
    let folder = root.join("engine");
    std::fs::create_dir_all(folder.join("config")).unwrap();
    let config = folder.join("config/nails.toml");
    std::fs::write(&config, text).unwrap();
    let id = rustix::fs::statx(
        rustix::fs::CWD,
        &root,
        rustix::fs::AtFlags::empty(),
        rustix::fs::StatxFlags::MNT_ID,
    )
    .unwrap()
    .stx_mnt_id;
    let other = if id == 7 { 8 } else { 7 };
    let shown = root.display().to_string();
    let fs = MockFilesystem::new();
    for path in [
        shown.clone(),
        format!("{shown}/state.json"),
        format!("{shown}/engine"),
    ] {
        fs.mock_set_path_exists(&path, true);
    }
    fs.mock_set_device_id(Path::new("/"), 1);
    fs.mock_set_device_id(&root, 42);
    fs.mock_set_device_id(&folder, 42);
    fs.mock_set_mount_table(&format!(
        "{other} 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
         {id} {other} 253:0 / {shown} rw - ext4 /dev/mapper/data rw\n"
    ));
    Shared {
        _dir: dir,
        fs,
        root,
        folder,
        config,
    }
}

fn named(root: &Path) -> String {
    format!("hidden_volume_root = {:?}\n", root.display().to_string())
}

#[test]
fn an_engine_in_a_folder_edits_once_the_file_names_its_volume() {
    let s = shared("");
    let text = named(&s.root);
    std::fs::write(&s.config, &text).unwrap();
    let target = s.admit(&s.config).unwrap();
    assert!(target.named_root);
    assert_eq!(target.root, s.root);
    edit_with(
        &s,
        Some(&s.config),
        &[set("minimum_space_mb", Value::Integer(800))],
    )
    .unwrap();
    assert_eq!(read(&s.config), format!("{text}minimum_space_mb = 800\n"));
    // An edit that would lock config set out of the file is refused.
    let away = edit_with(
        &s,
        Some(&s.config),
        &[set("hidden_volume_root", string("/mnt/typo"))],
    );
    assert!(matches!(away, Err(Failure::Usage(_))), "{away:?}");
    assert_eq!(read(&s.config), format!("{text}minimum_space_mb = 800\n"));
}

#[test]
fn an_engine_in_a_folder_says_which_root_the_file_names() {
    let s = shared("minimum_space_mb = 800\n");
    let failure = s.admit(&s.config).unwrap_err();
    let Failure::InFolder { named, .. } = &failure else {
        panic!("{failure:?}")
    };
    assert_eq!(named, &None);
    let message = failure.message();
    assert!(message.contains("names no hidden_volume_root"), "{message}");
    assert!(
        message.contains(&format!("mounted at {}", s.root.display())),
        "{message}"
    );
    assert_eq!(failure.code(), "not_separate_volume");
    std::fs::write(&s.config, "hidden_volume_root = \"/mnt/elsewhere\"\n").unwrap();
    let failure = s.admit(&s.config).unwrap_err();
    assert!(
        failure.message().contains("names /mnt/elsewhere"),
        "{}",
        failure.message()
    );
    // A file nails does not accept is refused in the loader's words.
    std::fs::write(&s.config, "hidden_volume_root = [\n").unwrap();
    let failure = s.admit(&s.config).unwrap_err();
    assert!(matches!(failure, Failure::Invalid(_)), "{failure:?}");
}

#[test]
fn a_file_off_the_engines_volume_is_refused_unread() {
    let s = shared("");
    let other = tempfile::tempdir().unwrap();
    let elsewhere = other.path().join("nails.toml");
    std::fs::write(&elsewhere, named(other.path())).unwrap();
    let failure = s.admit(&elsewhere).unwrap_err();
    assert!(matches!(failure, Failure::OffVolume(_)), "{failure:?}");
}

#[test]
fn any_other_refusal_of_the_folder_keeps_its_own_words() {
    let s = shared("");
    // The engine's folder as the mock shows it: missing.
    let missing = s.root.join("gone");
    std::fs::create_dir_all(missing.join("config")).unwrap();
    let path = missing.join("config/nails.toml");
    let failure = admit_engine(&s.fs, &missing, &path).unwrap_err();
    assert!(matches!(failure, Failure::Refused(_)), "{failure:?}");
}

#[test]
fn an_engine_at_the_volumes_top_edits_whatever_root_the_file_names() {
    let s = shared("");
    let path = s.root.join("config/nails.toml");
    std::fs::create_dir_all(s.root.join("config")).unwrap();
    std::fs::write(&path, "hidden_volume_root = \"/mnt/data\"\n").unwrap();
    let target = admit_engine(&s.fs, &s.root, &path).unwrap();
    assert!(!target.named_root);
    // The tempdir lives as long as the gate holds it.
    let gate = Top(s);
    edit_with(
        &gate,
        Some(&path),
        &[set("hidden_volume_root", string("/mnt/other"))],
    )
    .unwrap();
    assert_eq!(read(&path), "hidden_volume_root = \"/mnt/other\"\n");

    struct Top(Shared);
    impl Gate for Top {
        fn admit(&self, path: &Path) -> Result<Target, Failure> {
            admit_engine(&self.0.fs, &self.0.root, path)
        }
    }
}

/// The program at `exe` on the volume of a [`Shared`] mock, judged as
/// [`EngineGate`] judges it.
struct Program<'a>(&'a Shared, PathBuf);

impl Gate for Program<'_> {
    fn admit(&self, path: &Path) -> Result<Target, Failure> {
        admit_engine(&self.0.fs, &engine_root_of(&self.1)?, path)
    }
}

/// After `init` the program lies in `usr/local/sbin`, with a link at the top:
/// set, unset and the reader still take the file at the volume's top.
#[test]
fn an_installed_engine_edits_the_file_the_reader_reads() {
    let s = shared("");
    let sbin = s.root.join("usr/local/sbin");
    std::fs::create_dir_all(&sbin).unwrap();
    std::fs::write(sbin.join("nails"), "").unwrap();
    std::os::unix::fs::symlink("usr/local/sbin/nails", s.root.join("nails")).unwrap();
    let exe = s.root.join("nails").canonicalize().unwrap();
    let config = crate::config::config_path_of_program(&exe).unwrap();
    assert_eq!(config, s.root.join("config/nails.toml"));
    std::fs::create_dir_all(s.root.join("config")).unwrap();
    std::fs::write(&config, "# mine\nminimum_space_mb = 800\n").unwrap();
    s.fs.mock_set_path_exists(&config.display().to_string(), true);
    let gate = Program(&s, exe);

    let edit = [set("hidden_volume_root", string("/mnt/other"))];
    let applied = edit_with(&gate, Some(&config), &edit).unwrap();
    assert_eq!(applied.path, config);
    let read_by_reader = LoadedConfig::load(&config).unwrap();
    assert_eq!(
        read_by_reader.config.hidden_volume_root,
        Path::new("/mnt/other")
    );

    let unset = [unset("hidden_volume_root").unwrap()];
    edit_with(&gate, Some(&config), &unset).unwrap();
    assert_eq!(read(&config), "# mine\nminimum_space_mb = 800\n");
    assert!(!sbin.join("config").exists(), "nothing beside the program");

    // A file beside the program is beneath the volume, but one off the volume
    // is refused as before.
    let other = tempfile::tempdir().unwrap();
    let failure = edit_with(&gate, Some(&other.path().join("nails.toml")), &edit).unwrap_err();
    assert!(matches!(failure, Failure::OffVolume(_)), "{failure:?}");
}

/// A program in `usr/local/sbin` of the system itself has no volume above it
/// but `/`: its own folder is judged, and refused.
#[test]
fn an_engine_installed_on_the_system_itself_is_refused() {
    let s = shared("");
    let exe = Path::new("/usr/local/sbin/nails");
    assert_eq!(engine_root_of(exe).unwrap(), Path::new("/usr/local/sbin"));
    s.fs.mock_set_path_exists("/usr/local/sbin", true);
    s.fs.mock_set_device_id(Path::new("/usr/local/sbin"), 1);
    let path = crate::config::config_path_of_program(exe).unwrap();
    let failure = Program(&s, exe.to_path_buf()).admit(&path).unwrap_err();
    assert!(matches!(failure, Failure::Refused(_)), "{failure:?}");
    assert!(engine_root_of(Path::new("/")).is_err());
}
