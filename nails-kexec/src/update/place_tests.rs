// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::stage::lay;
use super::super::{INIT, NEW, VERSION};
use super::*;
use crate::init_nixos::PROGRAM;
use rustix::fd::AsFd;
use std::collections::BTreeSet;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

pub(in crate::update) const A: &str = "0.5.0";
pub(in crate::update) const B: &str = "0.5.1";
const C: &str = "0.5.2";

pub(in crate::update) fn version(text: &str) -> Version {
    Version::parse(text).expect("a version")
}

/// What the file `name` of `version` holds: the marker both programs carry.
pub(in crate::update) fn text(name: &str, version: &str) -> String {
    format!("{name}\0nails-init {version} ")
}

pub(in crate::update) fn put(root: &Path, name: &str, text: &str) {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
}

/// Every file below `root` with its text, sorted. A link counts as its text.
pub(in crate::update) fn listed(root: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(dir) = left.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for path in entries.map(|entry| entry.unwrap().path()) {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap().to_string();
            if path.is_symlink() {
                found.push((name, path.read_link().unwrap().to_str().unwrap().to_string()));
            } else if path.is_dir() {
                left.push(path);
            } else {
                found.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// A volume's links, as `init` makes them and as Fedora has them.
const LINKS: [(&str, &str); 2] = [("nails", "usr/local/sbin/nails"), ("usr/local/sbin", "bin")];

/// A volume with a power-off hook of its own, as a copied system has, and one
/// with a window.
type Kind = (bool, bool);
const KINDS: [Kind; 4] = [(true, true), (false, false), (true, false), (false, true)];

/// The files of a volume that holds `version`.
fn files((hook, window): Kind, version: &str) -> Vec<(String, String)> {
    let mut files = vec![
        ("etc/nails/kexec.conf", "settings".to_string()),
        ("nails", LINKS[0].1.to_string()),
        ("usr/local/bin/nails", text(PROGRAM, version)),
        ("usr/local/bin/nails-init", text(INIT, version)),
        ("usr/local/sbin", LINKS[1].1.to_string()),
    ];
    if window {
        files.push(("gui/bin/session", text(WINDOW, version)));
    }
    if hook {
        files.push(("usr/lib/systemd/system-shutdown/nails-power-off", text(INIT, version)));
    }
    files.sort();
    files.into_iter().map(|(name, text)| (name.to_string(), text)).collect()
}

/// The volume that holds `files`.
fn made(files: &[(String, String)]) -> (tempfile::TempDir, Top) {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        if LINKS.iter().any(|(link, _)| link == name) {
            std::fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
            symlink(text, dir.path().join(name)).unwrap();
        } else {
            put(dir.path(), name, text);
            let mode = if name.contains("/nails") { 0o755 } else { 0o644 };
            std::fs::set_permissions(dir.path().join(name), PermissionsExt::from_mode(mode))
                .unwrap();
        }
    }
    let top = Top::open(dir.path()).unwrap();
    (dir, top)
}

/// A volume that holds version A: a copied system with a window (`clone`),
/// else a NixOS system without one.
pub(in crate::update) fn volume(clone: bool) -> (tempfile::TempDir, Top) {
    made(&files((clone, clone), A))
}

fn updates(volume: &Top) -> Top {
    Top::of(volume.dir_with_mode(DIR, 0o700).unwrap().as_fd()).unwrap()
}

/// Lay `new` ready on a volume that holds `own`, as `stage` does with an
/// archive.
fn lay_ready(volume: &Top, new: &str, own: &str, done: Step<'_>) -> io::Result<()> {
    let fill = |into: &Top| {
        for name in [PROGRAM, INIT] {
            into.write("", name, text(name, new).as_bytes(), 0o600)?;
        }
        if volume.has(WINDOW)? {
            into.write("gui/bin", "session", text(WINDOW, new).as_bytes(), 0o600)?;
        }
        Ok(())
    };
    lay(volume, &updates(volume), (version(new), version(own)), &fill, done)
}

/// Lay version B ready on a volume that holds A.
pub(in crate::update) fn ready(volume: &Top) {
    lay_ready(volume, B, A, &mut || Ok(())).unwrap();
}

/// Begin to put the version that waits in place, and stop after `last` steps.
fn cut_after(volume: &Top, last: usize) {
    let mut done = 0;
    let cut = steps(volume, &updates(volume), &mut || {
        done += 1;
        if done == last { Err(io::Error::other("cut")) } else { Ok(()) }
    });
    assert_eq!(cut.expect_err("cut").to_string(), "cut");
}

/// What is in place on the volume: all but the update's folder.
fn on_volume(root: &Path) -> Vec<(String, String)> {
    let mut files = listed(root);
    files.retain(|(name, _)| !name.starts_with(DIR));
    files
}

/// The version that is whole in place on a volume of this `kind`.
fn whole_of(root: &Path, kind: Kind) -> Option<&'static str> {
    let now = on_volume(root);
    [A, B, C].into_iter().find(|version| files(kind, version) == now)
}

/// The same for a volume of [`volume`]'s.
fn whole(root: &Path) -> Option<&'static str> {
    let clone = root.join("usr/lib").exists();
    whole_of(root, (clone, clone))
}

fn always() -> bool {
    true
}

/// The version of the program that a person types.
fn typed(root: &Path) -> &'static str {
    let program = std::fs::read_to_string(root.join("nails")).unwrap();
    [A, B, C]
        .into_iter()
        .find(|version| text(PROGRAM, version) == program)
        .expect("a whole program")
}

#[test]
fn nothing_that_waits_changes_nothing() {
    let (dir, top) = volume(true);
    let before = listed(dir.path());
    assert_eq!(place(&top, always).unwrap(), None);
    assert_eq!(waiting(&top).unwrap(), None);
    assert_eq!(undo(&top).expect_err("nothing").id, "update-nothing");
    assert_eq!(listed(dir.path()), before);
}

#[test]
fn the_version_that_waits_replaces_programs_hook_and_window() {
    for clone in [true, false] {
        let (dir, top) = volume(clone);
        ready(&top);
        assert_eq!(waiting(&top).unwrap(), Some((version(B), false)));
        assert_eq!(whole(dir.path()), Some(A));
        let placed = place(&top, always).unwrap().expect("one waits");
        assert_eq!(placed, Placed { new: version(B), before: Some(version(A)) });
        assert_eq!(whole(dir.path()), Some(B), "clone {clone}");
        assert_eq!(waiting(&top).unwrap(), None);
        // The mode stays the old file's, and only the old version is kept.
        for (_, path) in PROGRAMS.iter().skip(usize::from(!clone)) {
            let file = dir.path().join(path.trim_start_matches('/'));
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o7777, 0o755);
        }
        let kept = listed(&dir.path().join(DIR));
        assert!(kept.iter().all(|(name, _)| name.starts_with("previous/")), "{kept:?}");
        assert!(kept.iter().all(|(_, text)| !text.contains("0.5.1")), "{kept:?}");
        assert_eq!(place(&top, always).unwrap(), None);
    }
}

/// What a person or a start does with the volume.
#[derive(Debug, Clone, Copy)]
enum Act {
    /// `update` to this version, in a session.
    Update(&'static str),
    /// The next `check` or `activate`.
    Start,
    /// `update --undo`, which [`Act::Start`] follows at once on the decoy.
    Undo,
}

fn act(act: Act, top: &Top, own: &str, done: Step<'_>) -> io::Result<()> {
    match act {
        Act::Update(new) => lay_ready(top, new, own, done),
        Act::Start if waiting(top)?.is_none() => {
            clean(&updates(top));
            Ok(())
        }
        Act::Start => steps(top, &updates(top), done).map(|_| ()),
        Act::Undo => undo_steps(top, &updates(top), done).map(|_| ()),
    }
}

/// `state` with one file for all that [`NEW`] and [`GONE`] hold: nothing reads
/// them, and a cut can leave any part.
fn reduced(state: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut reduced = BTreeSet::new();
    for (name, text) in state {
        let left = [NEW, GONE].into_iter().find(|left| name.starts_with(&format!("{DIR}/{left}/")));
        reduced
            .insert(left.map_or((name, text), |left| (format!("{DIR}/{left}/part"), "x".into())));
    }
    reduced.into_iter().collect()
}

/// The files of a state, sorted by name.
type State = Vec<(String, String)>;

/// From a volume with version A, do everything that can be done with it in
/// every order, and look with `look` at what a power cut, a kill or an error
/// after every step leaves. A session begins only where nothing waits, since
/// a start puts that in place first.
fn every_state(kind: Kind, mut look: impl FnMut(&State)) {
    let mut left = vec![(false, files(kind, A))];
    let mut seen = BTreeSet::new();
    while let Some((session, state)) = left.pop() {
        if !seen.insert((session, state.clone())) {
            continue;
        }
        if !seen.contains(&(!session, state.clone())) {
            look(&state);
        }
        let (dir, top) = made(&state);
        let own = typed(dir.path());
        if waiting(&top).unwrap().is_none() {
            left.push((true, state.clone()));
        }
        let mut acts = vec![Act::Undo];
        if session {
            let newer = |new: &&str| version(new) > version(own);
            acts.extend([B, C].into_iter().filter(newer).map(Act::Update));
        } else {
            acts.push(Act::Start);
        }
        for next in acts {
            let (dir, top) = made(&state);
            let mut stop = || {
                let after = reduced(listed(dir.path()));
                if session {
                    left.push((true, after.clone()));
                }
                left.push((false, after));
                Ok(())
            };
            act(next, &top, own, &mut stop)
                .unwrap_or_else(|e| panic!("{next:?}: {e} in {state:?}"));
            stop().unwrap();
        }
    }
    assert!(seen.len() > 100, "only {} states", seen.len());
}

/// In every state one command makes the volume whole: the next start, and
/// `update --undo` too. The start ends with the version that waits, or else
/// with the one in place. The undo never ends with a newer one than that.
#[test]
fn one_command_makes_the_volume_whole_from_every_state() {
    std::thread::scope(|scope| {
        for kind in KINDS {
            scope.spawn(move || one_command_makes_it_whole(kind));
        }
    });
}

fn one_command_makes_it_whole(kind: Kind) {
    every_state(kind, |state| {
        let ends = [None, Some(Act::Undo)].map(|first| {
            let (dir, top) = made(state);
            let own = typed(dir.path());
            let want = match waiting(&top).unwrap() {
                Some((waits, _)) => waits,
                None => version(whole_of(dir.path(), kind).expect("whole when nothing waits")),
            };
            for next in first.into_iter().chain([Act::Start]) {
                act(next, &top, own, &mut || Ok(()))
                    .unwrap_or_else(|e| panic!("{next:?}: {e} in {state:?}"));
            }
            let end = whole_of(dir.path(), kind)
                .unwrap_or_else(|| panic!("{first:?} did not help {state:?}"));
            let kept = listed(&dir.path().join(DIR));
            assert!(kept.iter().all(|(name, _)| name.starts_with(PREVIOUS)), "{kept:?}");
            assert!(first.is_some() || version(end) == want, "{end}, not {want}: {state:?}");
            version(end)
        });
        assert!(ends[1] <= ends[0], "undo ended with {}: {state:?}", ends[1]);
    });
}

/// The same with one file of a kept version damaged. A start that refuses
/// changes nothing, and the undo that its message names makes the volume
/// whole, alone or with the next start. Or it says that no command can.
#[test]
fn a_damaged_file_and_a_cut_leave_a_way_out_or_say_that_there_is_none() {
    let mut by_hand = 0;
    every_state((false, false), |state| {
        for damaged in 0..state.len() {
            let name = state[damaged].0.strip_prefix(DIR).unwrap_or_default();
            if name.is_empty() || name.contains(GONE) || name.contains(NEW) {
                continue;
            }
            let mut state = state.clone();
            state[damaged].1 = "x".into();
            let helped =
                |top: &Top, root: &Path| whole(root).is_some() && !waits(&updates(top)).unwrap();
            let (dir, top) = made(&state);
            match place(&top, always) {
                Ok(_) => assert!(helped(&top, dir.path()), "{state:?}"),
                Err(_) => assert_eq!(listed(dir.path()), state),
            }
            let (dir, top) = made(&state);
            let undone = undo_in_place(&top, version(typed(dir.path())));
            if helped(&top, dir.path()) || place(&top, always).is_ok() {
                assert!(helped(&top, dir.path()), "{undone:?} {state:?}");
                continue;
            }
            // Only where a start that goes back was cut: no other version is
            // kept then.
            by_hand += 1;
            let refusal = undone.expect_err("nothing helped");
            assert!(refusal.text.contains("by hand"), "{} {state:?}", refusal.text);
            let another = [&format!("{PLACING}/{OLD}"), PREVIOUS];
            let kept = |name: &String| another.iter().any(|kept| name.contains(kept));
            assert!(!state.iter().any(|(name, _)| kept(name)), "{state:?}");
        }
    });
    assert!(by_hand > 0);
}

/// Two runs at the same moment: one puts the version in place. The other,
/// which tries until it gets through, never hears anything but that the
/// volume is busy.
#[test]
fn two_starts_at_once_put_the_version_in_place_once() {
    let mut busy = 0;
    for _ in 0..200 {
        let (dir, top) = volume(true);
        ready(&top);
        let gate = std::sync::Barrier::new(2);
        let run = || {
            let top = Top::open(dir.path()).unwrap();
            gate.wait();
            let mut refused = 0;
            loop {
                match place(&top, always) {
                    Ok(placed) => return (placed.is_some(), refused),
                    Err(refusal) => assert_eq!(refusal.id, "update-busy", "{}", refusal.text),
                }
                refused += 1;
            }
        };
        let (one, other) = std::thread::scope(|scope| {
            let other = scope.spawn(run);
            (run(), other.join().unwrap())
        });
        assert_eq!(whole(dir.path()), Some(B));
        assert!(one.0 != other.0, "one of them put it in place");
        busy += one.1 + other.1;
    }
    assert!(busy > 0, "the runs never met");
}

/// A start and an undo at the same moment end with one whole version.
#[test]
fn a_start_and_an_undo_at_once_leave_one_whole_version() {
    for round in 0..200 {
        let (dir, top) = volume(true);
        ready(&top);
        let gate = std::sync::Barrier::new(2);
        let (start, undo) = std::thread::scope(|scope| {
            let undo = scope.spawn(|| {
                let top = Top::open(dir.path()).unwrap();
                gate.wait();
                std::thread::sleep(std::time::Duration::from_micros(round * 25));
                undo_in_place(&top, version(A))
            });
            gate.wait();
            (place(&top, always), undo.join().unwrap())
        });
        for id in [start.err(), undo.err()].into_iter().flatten().map(|refusal| refusal.id) {
            assert_eq!(id, "update-busy");
        }
        assert!(whole(dir.path()).is_some());
        assert!(!waits(&updates(&top)).unwrap());
    }
}

#[test]
fn undo_drops_what_waits_or_goes_back_once() {
    let (dir, top) = volume(true);
    ready(&top);
    assert_eq!(undo(&top).unwrap(), Undone::Dropped);
    assert_eq!((waiting(&top).unwrap(), whole(dir.path())), (None, Some(A)));
    assert_eq!(undo(&top).expect_err("nothing").id, "update-nothing");

    ready(&top);
    place(&top, always).unwrap();
    assert_eq!(undo(&top).unwrap(), Undone::Ready(version(A)));
    // Still B until the next start, and a second one keeps the way back.
    assert_eq!(whole(dir.path()), Some(B));
    let before = listed(dir.path());
    assert_eq!(undo(&top).unwrap(), Undone::Waits(version(A)));
    assert_eq!(listed(dir.path()), before);
    let back = place(&top, always).unwrap().expect("A waits");
    assert_eq!((back.say(), whole(dir.path())), ("Version 0.5.0 is now in place.".into(), Some(A)));
    assert_eq!(listed(&dir.path().join(DIR)), []);
}

#[test]
fn an_update_after_undo_keeps_the_version_before() {
    let (dir, top) = volume(true);
    ready(&top);
    place(&top, always).unwrap();
    undo(&top).unwrap();
    lay_ready(&top, C, B, &mut || Ok(())).unwrap();
    assert_eq!(undo(&top).unwrap(), Undone::Dropped);
    assert_eq!(undo(&top).unwrap(), Undone::Ready(version(A)));
    place(&top, always).unwrap();
    assert_eq!(whole(dir.path()), Some(A));
}

#[test]
fn undo_on_the_decoy_ends_with_the_version_before_in_place() {
    let (dir, top) = volume(true);
    // Begun by an earlier start and cut in the middle.
    ready(&top);
    cut_after(&top, 5);
    assert_eq!(whole(dir.path()), None);
    let own = version(A);
    assert_eq!(undo_in_place(&top, own).unwrap(), "Version 0.5.0 is now in place.");
    assert_eq!(whole(dir.path()), Some(A));
    // One that only waits is dropped, and nothing else changes.
    ready(&top);
    let said = undo_in_place(&top, own).unwrap();
    assert_eq!(said, "The update that waited is gone. This stays version 0.5.0.");
    assert_eq!(whole(dir.path()), Some(A));
}

/// Changes the file at a path.
type Damage = fn(&Path);

/// A waiting version that is not whole is seen before anything in place
/// changes, before the first step and after one, and `--undo` takes it away.
#[test]
fn a_damaged_version_changes_nothing_and_can_be_undone() {
    let damages: [(&str, Damage); 7] = [
        (PROGRAM, |file| std::fs::remove_file(file).unwrap()),
        (PROGRAM, |file| std::fs::write(file, "").unwrap()),
        (PROGRAM, |file| {
            std::fs::remove_file(file).unwrap();
            symlink("nails-init", file).unwrap();
        }),
        (INIT, |file| std::fs::write(file, "another").unwrap()),
        ("power-off", |file| std::fs::remove_file(file).unwrap()),
        (VERSION, |file| std::fs::write(file, "x").unwrap()),
        (WINDOW, |file| {
            std::fs::remove_dir_all(file).unwrap();
            std::fs::write(file, "x").unwrap();
        }),
    ];
    for (name, damage) in damages {
        for begun in [false, true] {
            let (dir, top) = volume(true);
            ready(&top);
            let updates = updates(&top);
            if begun {
                updates.rename(READY, PLACING).unwrap();
            }
            let folder = if begun { PLACING } else { READY };
            damage(&dir.path().join(DIR).join(folder).join(name));
            assert_eq!(place(&top, always).expect_err(name).id, "update-unfinished", "{name}");
            assert_eq!(whole(dir.path()), Some(A), "{name}");
            undo_in_place(&top, version(A)).unwrap();
            assert_eq!((waiting(&top).unwrap(), whole(dir.path())), (None, Some(A)), "{name}");
        }
    }
    // The kept version is damaged, and the one in place is whole.
    let (dir, top) = volume(true);
    ready(&top);
    place(&top, always).unwrap();
    std::fs::write(dir.path().join(DIR).join("previous/nails"), "x").unwrap();
    assert_eq!(undo(&top).expect_err("damaged").id, "update-undo");
    assert_eq!((place(&top, always).unwrap(), whole(dir.path())), (None, Some(B)));
}

/// The copy of the version before is compared with its sums too, before the
/// first change. Where a start already began, the update can still be
/// finished, and `--undo` leaves it at that.
#[test]
fn a_damaged_copy_of_the_version_before_never_takes_the_way_out() {
    let damaged = |folder: &str| {
        let (dir, top) = volume(true);
        ready(&top);
        if folder == PLACING {
            cut_after(&top, 5);
        }
        std::fs::write(dir.path().join(DIR).join(folder).join("old/nails"), "x").unwrap();
        (dir, top)
    };
    let (dir, top) = damaged(READY);
    assert_eq!(place(&top, always).expect_err("damaged").id, "update-unfinished");
    assert_eq!(whole(dir.path()), Some(A));
    assert_eq!(undo(&top).unwrap(), Undone::Dropped);
    let (dir, top) = damaged(PLACING);
    let refused = undo_in_place(&top, version(A)).expect_err("damaged");
    assert!(refused.text.contains("finishes version 0.5.1"), "{}", refused.text);
    let placed = place(&top, always).unwrap().expect("finished");
    assert_eq!((placed.before, whole(dir.path())), (None, Some(B)));
}

#[test]
fn a_version_that_is_all_in_place_is_done_though_its_name_does_not_read() {
    let (dir, top) = volume(true);
    put(dir.path(), &format!("{DIR}/{PLACING}/{VERSION}"), "x");
    assert_eq!(place(&top, always).expect_err("no name").id, "update-unfinished");
    let said = undo_in_place(&top, version(A)).unwrap();
    assert_eq!(said, "The update that waited is gone. This stays version 0.5.0.");
    assert_eq!((place(&top, always).unwrap(), whole(dir.path())), (None, Some(A)));
}

/// A start that goes back and was cut is finished by another undo, which
/// does not go back one version more.
#[test]
fn a_second_undo_finishes_the_first_and_goes_no_further() {
    let (dir, top) = volume(true);
    ready(&top);
    place(&top, always).unwrap();
    lay_ready(&top, C, B, &mut || Ok(())).unwrap();
    cut_after(&top, 5);
    assert_eq!(undo(&top).unwrap(), Undone::Ready(version(B)));
    cut_after(&top, 5);
    let said = undo_in_place(&top, version(B)).unwrap();
    assert_eq!(said, "Version 0.5.1 is now in place. `update --undo` goes back to 0.5.0.");
    assert_eq!(whole(dir.path()), Some(B));
}

#[test]
fn what_a_cut_left_goes_with_the_next_start() {
    let (dir, top) = volume(true);
    for left in [NEW, GONE] {
        put(dir.path(), &format!("{DIR}/{left}/part"), "x");
    }
    assert_eq!(place(&top, always).unwrap(), None);
    assert_eq!(listed(&dir.path().join(DIR)), []);
}

#[test]
fn programs_installed_by_hand_since_are_not_replaced() {
    let (dir, top) = volume(true);
    ready(&top);
    put(dir.path(), "usr/local/sbin/nails-init", "newer");
    let refused = place(&top, always).expect_err("installed since");
    assert!(refused.text.contains("other programs were installed"), "{}", refused.text);
    assert_eq!(undo(&top).unwrap(), Undone::Dropped);
}

#[test]
fn a_volume_another_run_holds_says_so() {
    let (_dir, top) = volume(true);
    ready(&top);
    let _held = top.lock().unwrap().expect("free");
    assert_eq!(place(&top, always).expect_err("held").id, "update-busy");
    assert_eq!(undo(&top).expect_err("held").id, "update-busy");
}

#[test]
fn a_link_in_the_way_leads_no_write_out_of_the_volume() {
    let outside = tempfile::tempdir().unwrap();
    put(outside.path(), "nails", "decoy");
    put(outside.path(), "nails-init", "decoy");
    let before = listed(outside.path());
    for planted in ["usr/local/sbin", "usr/local/sbin/nails-init", DIR] {
        let (dir, top) = volume(false);
        ready(&top);
        let at = dir.path().join(planted);
        std::fs::rename(&at, dir.path().join("aside")).unwrap();
        let file = planted.ends_with("nails-init");
        let to = if file { outside.path().join("nails-init") } else { outside.path().into() };
        symlink(to, &at).unwrap();
        match place(&top, always) {
            // `update` made no such folder, so none of its versions waits.
            Ok(None) => assert_eq!(planted, DIR),
            other => assert_eq!(other.expect_err(planted).id, "update-unfinished"),
        }
        assert_eq!(listed(outside.path()), before, "{planted}");
    }
}
