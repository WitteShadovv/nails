// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_api::events::Event;
use std::path::Path;
use std::process::Command;

/// The test password named `name` in `tests/fixtures/passwords.txt`, read at
/// run time, so no password is a literal in the code.
fn fixture_password(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/passwords.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let line = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
    line.unwrap_or_else(|| panic!("no password {name} in {path}"))
        .to_string()
}

/// An event sink that keeps what it gets.
#[derive(Default)]
struct Kept(Vec<Event>);

impl EventSink for Kept {
    fn emit(&mut self, event: Event) {
        self.0.push(event);
    }
}

#[test]
fn activate_takes_the_kernel_release_as_its_own_argument() {
    assert_eq!(activate_args(&KexecArgs::default()), ["activate"]);
    let args = activate_args(&KexecArgs {
        kernel: Some("6.12.1".into()),
    });
    assert_eq!(args, ["activate", "--kernel", "6.12.1"]);
}

#[test]
fn nails_kexec_beside_a_test_binary_is_not_roots_and_refuses() {
    assert!(own_program().is_err());
}

#[test]
fn the_question_is_the_one_nails_kexec_asks() {
    let source = include_str!("../../../../nails-kexec/src/activate.rs");
    // The constant is the program's own; it says it as a line and reads the
    // answer right after.
    assert!(
        source.contains("    say(QUESTION);\n    let answer")
            || source.contains("    say(QUESTION);\n    let mut answer"),
        "the program asks something else"
    );
    assert_eq!(QUESTION, nails_kexec::activate::QUESTION);
    assert!(QUESTION.ends_with("Type yes to go on:") && !QUESTION.contains('\n'));
}

/// How long a test that starts a process may take before it fails.
pub(crate) const DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// Run `test`, which starts a process, on a thread of its own, and fail
/// after [`DEADLINE`] instead of hanging: a stuck child never holds a build
/// server. Every test here that starts a process goes through this (a guard
/// test below checks it).
pub(crate) fn within<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(test());
    });
    match done.recv_timeout(DEADLINE) {
        Ok(out) => out,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test ran past its deadline of {DEADLINE:?}")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the test failed on its thread")
        }
    }
}

/// A token that trips after `delay`, from a thread of its own.
fn trips_after(delay: std::time::Duration) -> CancelToken {
    let token = CancelToken::new();
    let tripped = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        tripped.cancel();
    });
    token
}

/// A stand-in for `nails` that runs `script` in `sh`, with `$Q` the
/// question.
///
/// SIGINT is set back to its default first: a test run from a shell in the
/// background inherits it ignored, and a shell cannot trap a signal it was
/// started with ignored.
fn stand_in(script: &str) -> Command {
    let mut command = Command::new("env");
    command
        .args(["--default-signal=INT", "sh", "-c", script])
        .env("Q", QUESTION);
    command
}

/// A stand-in that asks, and writes the answer it read to `answered`.
fn asking(answered: &Path) -> Command {
    stand_in(&format!(
        "echo 'a note'; echo \"$Q\"; read a; printf '%s' \"$a\" > {}; echo after; [ \"$a\" = yes ]",
        answered.display()
    ))
}

#[test]
fn a_refusal_before_the_question_ends_the_plan_with_its_lines_and_code() {
    let (planned, kept) = within(|| {
        let mut kept = Kept::default();
        let command = stand_in("echo 'no IOMMU (iommu-off)' >&2; exit 1");
        (plan(command, &mut kept, None), kept)
    });
    let Ok(Planned::Ended(data)) = planned else {
        panic!("a refusal planned");
    };
    assert_eq!(data.code, Some(1));
    assert_eq!(data.lines, ["no IOMMU (iommu-off)"]);
    assert_eq!(
        kept.0,
        [Event::KexecLine {
            text: "no IOMMU (iommu-off)".into()
        }]
    );
}

#[test]
fn the_plan_holds_at_the_question_and_only_the_apply_answers_yes() {
    within(|| {
        let dir = tempfile::tempdir().unwrap();
        let answered = dir.path().join("answer");
        let mut kept = Kept::default();
        let Ok(Planned::Asked(asked)) = plan(asking(&answered), &mut kept, None) else {
            panic!("no question");
        };
        assert_eq!(asked.lines, ["a note"]);
        assert!(!answered.exists(), "answered before the apply");
        let data = asked.apply(&mut kept);
        assert_eq!(std::fs::read_to_string(&answered).unwrap(), "yes");
        assert_eq!(data.code, Some(0));
        assert_eq!(data.lines, ["after"]);
    });
}

/// A sink that notes, at each line of the program, where the link `fd` of
/// `/proc/self/fd` leads.
struct Looks(PathBuf, Vec<Option<PathBuf>>);

impl EventSink for Looks {
    fn emit(&mut self, _: Event) {
        self.1.push(std::fs::read_link(&self.0).ok());
    }
}

/// `activate` checks what has a file of the volume open between its start and
/// its question. The helper must not have its program open then.
#[test]
fn the_helper_does_not_keep_the_program_open_while_it_runs() {
    within(|| {
        // A shell of this test's own: another test may have the common one
        // open under the same number. `cp` writes it, so that no process
        // another test starts here keeps it open for writing.
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().canonicalize().unwrap().join("sh");
        let copied = Command::new("cp").arg("/bin/sh").arg(&program).status();
        assert!(copied.unwrap().success());
        let script = format!("echo checking; echo '{QUESTION}'; read a");
        let args = ["-c".to_string(), script];
        let launch = command(Trusted::unjudged(&program), &args);
        // The command runs the program by this very link.
        let mut looks = Looks(PathBuf::from(launch.command.get_program()), Vec::new());
        // The control: the same look finds the program while it is open.
        assert_eq!(std::fs::read_link(&looks.0).unwrap(), program);
        let Ok(Planned::Asked(asked)) = plan(launch, &mut looks, None) else {
            panic!("no question");
        };
        assert!(!looks.1.is_empty(), "no line was seen");
        looks.1.push(std::fs::read_link(&looks.0).ok());
        assert!(
            !looks.1.contains(&Some(program)),
            "still open: {:?}",
            looks.1
        );
        drop(asked);
    });
}

#[test]
fn a_program_that_cannot_start_still_says_why() {
    let planned = within(|| {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("nails");
        std::fs::write(&program, "not a program").unwrap();
        plan(
            command(Trusted::unjudged(&program), &[]),
            &mut Kept::default(),
            None,
        )
        .map(|_| ())
    });
    let said = planned.unwrap_err();
    assert!(said.contains("could not be started: "), "{said}");
}

#[test]
fn a_withdrawn_plan_answers_nothing_and_waits_for_the_refusal() {
    within(|| {
        let dir = tempfile::tempdir().unwrap();
        let answered = dir.path().join("answer");
        let Ok(Planned::Asked(asked)) = plan(asking(&answered), &mut Kept::default(), None) else {
            panic!("no question");
        };
        drop(asked);
        // The drop waited for the program: its answer is already written.
        assert_eq!(std::fs::read_to_string(&answered).unwrap(), "");
    });
}

#[test]
fn a_hang_up_during_the_plan_closes_the_programs_input() {
    // SIGINT ignored, so only the closed input can end its read.
    let data = within(|| {
        let token = trips_after(std::time::Duration::from_millis(500));
        let command = stand_in("trap '' INT; echo started; read a; echo eof; exit 3");
        match plan(command, &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("the interrupted program planned"),
        }
    });
    assert_eq!(data.code, Some(3));
    assert_eq!(data.lines, ["started", "eof"]);
}

#[test]
fn a_hang_up_during_the_plan_interrupts_the_program() {
    let data = within(|| {
        let token = trips_after(std::time::Duration::from_millis(500));
        let command =
            stand_in("trap 'echo stopped; exit 3' INT; echo started; while :; do sleep 0.1; done");
        match plan(command, &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("the interrupted program planned"),
        }
    });
    assert_eq!(data.code, Some(3));
    assert!(
        data.lines.contains(&"stopped".to_string()),
        "{:?}",
        data.lines
    );
}

#[test]
fn a_question_printed_with_anything_more_is_no_question() {
    // The program then waits on its read; the window's stop ends it.
    let data = within(|| {
        let token = trips_after(std::time::Duration::from_millis(500));
        let command = stand_in("echo \"$Q \"; read a; exit 1");
        match plan(command, &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("a different line asked"),
        }
    });
    // Ended by the SIGINT or by the closed input: never a pass.
    assert_ne!(data.code, Some(0));
}

/// A withdrawn plan whose program neither reads its end nor stops printing
/// is ended once the wait runs out.
#[test]
fn a_withdrawn_program_that_keeps_printing_is_ended() {
    let ended = within(|| {
        let command = stand_in(
            "echo \"$Q\"; trap '' INT; exec 0</dev/null; while :; do echo x; sleep 0.01; done",
        );
        let Ok(Planned::Asked(asked)) = plan(command, &mut Kept::default(), None) else {
            panic!("no question");
        };
        let begun = std::time::Instant::now();
        drop(asked);
        begun.elapsed()
    });
    assert!(ended < std::time::Duration::from_secs(10), "{ended:?}");
}

/// A device reader over a map of paths: `/mnt/v` and below on device 2,
/// the rest on device 1, `/broken` unreadable.
fn devices(path: &Path) -> Result<u64, String> {
    if path.starts_with("/broken") {
        return Err(format!("{} cannot be read", path.display()));
    }
    Ok(if path.starts_with("/mnt/v") { 2 } else { 1 })
}

#[test]
fn the_mount_root_is_the_highest_directory_on_the_same_device() {
    let root = mount_root_with(Path::new("/mnt/v/w/nails"), &devices).unwrap();
    assert_eq!(root, Path::new("/mnt/v"));
    assert_eq!(
        mount_root_with(Path::new("/srv/nails"), &devices).unwrap(),
        Path::new("/")
    );
    assert!(mount_root_with(Path::new("/broken/v/nails"), &devices).is_err());
}

/// Init makes `<volume>/nails` a link: the engine's own file there is what the
/// operator copied and init installs, a folder or another file there stops the
/// install after the build, a link or nothing there is what init expects.
#[test]
fn init_is_refused_where_it_would_meet_anything_but_the_engine_or_a_link() {
    let entry = |kind: NailsEntry| move |_: &Path| -> Result<NailsEntry, String> { Ok(kind) };
    let engine_at_root = Path::new("/mnt/v/nails");
    let engine_in_folder = Path::new("/mnt/v/window/nails");
    assert_eq!(
        link_name_free_at(engine_at_root, &devices, &entry(NailsEntry::Other)),
        Ok(())
    );
    for fine in [NailsEntry::Absent, NailsEntry::Link] {
        assert_eq!(
            link_name_free_at(engine_in_folder, &devices, &entry(fine)),
            Ok(()),
            "{fine:?}"
        );
    }
    let error =
        link_name_free_at(engine_in_folder, &devices, &entry(NailsEntry::Other)).unwrap_err();
    assert!(error.contains("move it aside"), "{error}");
    let unreadable = |_: &Path| -> Result<NailsEntry, String> { Err("unreadable".to_string()) };
    assert!(link_name_free_at(engine_in_folder, &devices, &unreadable).is_err());
    assert!(
        link_name_free_at(
            Path::new("/broken/nails"),
            &devices,
            &entry(NailsEntry::Absent)
        )
        .is_err()
    );
}

/// A hang-up stops the program and every child it started: a child that
/// ignores SIGINT and SIGTERM and holds the output is ended by SIGKILL to
/// the group, and never gets to its later write.
#[test]
fn a_hang_up_stops_the_programs_children_too() {
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("mark");
    let script = format!(
        "echo started; sh -c 'trap \"\" INT TERM; sleep 2; touch {}; sleep 30'; echo never",
        mark.display()
    );
    let (data, took) = within(move || {
        let token = trips_after(std::time::Duration::from_millis(300));
        let begun = std::time::Instant::now();
        let data = match plan(stand_in(&script), &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("the stopped program planned"),
        };
        (data, begun.elapsed())
    });
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    assert_ne!(data.code, Some(0));
    assert!(
        !data.lines.contains(&"never".to_string()),
        "{:?}",
        data.lines
    );
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(!mark.exists(), "a child of the stopped program went on");
}

/// However much a build prints, the answer keeps its first and last lines
/// and every refusal between them, with a marker for what it left out;
/// every line still streams.
#[test]
fn a_run_keeps_its_head_its_tail_and_every_refusal() {
    let (data, streamed) = within(|| {
        let script = "i=0; while [ $i -lt 20000 ]; do echo x$i; i=$((i+1)); done; \
                      echo 'cannot build: in the middle (init-build)'; \
                      i=0; while [ $i -lt 20000 ]; do echo y$i; i=$((i+1)); done; \
                      echo 'cannot install the programs: x (init-install)'; exit 1";
        let mut count = Count(0);
        let data = match plan(stand_in(script), &mut count, None) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("planned"),
        };
        (data, count.0)
    });
    assert_eq!(streamed, 40_002);
    assert_eq!(data.code, Some(1));
    let lines = &data.lines;
    assert_eq!(lines.first().map(String::as_str), Some("x0"));
    assert_eq!(
        lines.last().map(String::as_str),
        Some("cannot install the programs: x (init-install)"),
        "the last line, a refusal, is kept"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "cannot build: in the middle (init-build)")
    );
    assert!(
        lines.iter().any(|l| l.ends_with("lines left out")),
        "no marker"
    );
    assert!(lines.len() <= HEAD_LINES + TAIL_LINES + MIDDLE_REFUSALS + 1);
}

/// Lines as long as they come, of characters that JSON makes six bytes long,
/// still leave an answer that fits a frame of the window.
#[test]
fn the_kept_lines_never_take_more_than_their_bytes() {
    let mut kept = super::Kept::default();
    let long = "\u{1}".repeat(MAX_LINE);
    kept.push("the first".into());
    for _ in 0..400 {
        kept.push(long.clone());
        kept.push(format!("{} (init-build)", "x".repeat(MAX_LINE)));
    }
    kept.push("the last (init-install)".into());
    let lines = kept.into_lines();
    let sent = serde_json::to_string(&lines).unwrap().len();
    assert!(sent > HEAD_BYTES + TAIL_BYTES, "{sent}");
    assert!(
        sent < HEAD_BYTES + TAIL_BYTES + MIDDLE_BYTES + 100,
        "{sent}"
    );
    assert_eq!(lines[0], "the first");
    assert_eq!(lines.last().unwrap(), "the last (init-install)");
    assert!(lines.iter().any(|line| line.ends_with("lines left out")));
}

/// A sink that counts lines.
struct Count(usize);

impl EventSink for Count {
    fn emit(&mut self, _: Event) {
        self.0 += 1;
    }
}

#[test]
fn only_a_line_that_ends_in_an_identifier_is_a_refusal() {
    assert!(has_refusal_id("cannot build: x (init-build)"));
    assert!(has_refusal_id("x (12)"));
    for not in ["x", "x ()", "x (Upper)", "x (a b)", "(x", "x (a)."] {
        assert!(!has_refusal_id(not), "{not}");
    }
}

/// The device and the kind of an entry, read on a real tree: a file, a link
/// and nothing there; the device of a folder and of its file agree, and an
/// unreadable path refuses.
#[test]
fn the_device_and_the_entry_are_read_without_following_links() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let link = dir.path().join("nails");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(entry_of(&file), Ok(NailsEntry::Other));
    assert_eq!(entry_of(dir.path()), Ok(NailsEntry::Other));
    assert_eq!(entry_of(&link), Ok(NailsEntry::Link));
    assert_eq!(entry_of(&dir.path().join("absent")), Ok(NailsEntry::Absent));
    let own = std::fs::metadata(dir.path()).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(device_of(&file), Ok(own.dev()));
    assert_eq!(device_of(dir.path()), Ok(own.dev()));
    // /proc lies on a device of its own.
    assert_ne!(
        device_of(Path::new("/proc/self")).unwrap(),
        device_of(Path::new("/")).unwrap()
    );
    assert!(device_of(&dir.path().join("absent")).is_err());
    // A path under a file is no path at all.
    assert!(entry_of(&file.join("x")).is_err());
}

/// The running engine's own check reads the real tree: the test binary does
/// not lie at its mount's `nails`, so it passes, unless something else is at
/// that mount's `nails`.
#[test]
fn the_engines_own_check_reads_the_real_tree() {
    let engine = own_file().unwrap();
    assert_eq!(engine, std::fs::canonicalize("/proc/self/exe").unwrap());
    let root = mount_root_with(&engine, &device_of).unwrap();
    let expected = init_refusal(&engine, &root, entry_of(&root.join("nails")).unwrap());
    assert_eq!(link_name_free().err(), expected);
}

#[test]
fn status_and_cancel_take_their_own_arguments() {
    assert_eq!(status_args(), ["status"]);
    assert_eq!(cancel_args(), ["activate", "--cancel"]);
}

#[test]
fn a_clone_takes_each_folder_after_its_own_with() {
    assert_eq!(clone_args(&[]), ["init", "--clone"]);
    let with = ["/opt".to_string(), "/var/lib/sss".to_string()];
    assert_eq!(
        clone_args(&with),
        [
            "init",
            "--clone",
            "--with",
            "/opt",
            "--with",
            "/var/lib/sss"
        ]
    );
    let pw = fixture_password("short");
    assert_eq!(
        clone_input(pw.as_bytes()),
        format!("{pw}\n{pw}\n").into_bytes()
    );
}

/// The clone reads the password twice from its input, which then ends; the
/// stand-in writes what it read where the test can see it.
#[test]
fn the_password_reaches_the_clone_on_its_input_and_nowhere_else() {
    let secret = fixture_password("copy");
    let typed = secret.clone();
    let dir = tempfile::tempdir().unwrap();
    let got = dir.path().join("got");
    let script = format!(
        "read a; read b; printf '%s|%s' \"$a\" \"$b\" > {}; read c && exit 9; echo done",
        got.display()
    );
    let (data, events) = within(move || {
        let mut kept = Kept::default();
        let input = Wiped(clone_input(typed.as_bytes()));
        let data = match run_with_input(stand_in(&script), input, &mut kept, None) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("asked"),
        };
        (data, kept.0)
    });
    assert_eq!(
        std::fs::read_to_string(&got).unwrap(),
        format!("{secret}|{secret}")
    );
    assert_eq!(
        data.code,
        Some(0),
        "the input did not end after the two lines"
    );
    assert!(data.lines.iter().all(|line| !line.contains(&secret)));
    assert!(!format!("{events:?}").contains(&secret));
}

/// Wiped bytes are zeros once wiped, which their drop does.
#[test]
fn wiped_bytes_are_zero_once_wiped() {
    let mut wiped = Wiped(fixture_password("copy").into_bytes());
    wiped.wipe();
    assert_eq!(wiped.0, [0; 6]);
}

/// The guard: every test in these files that starts a process does it
/// inside [`within`], so none can hold a build server.
#[test]
fn every_test_that_starts_a_process_has_a_deadline() {
    let files: [(&str, &str, &[&str]); 2] = [
        (
            "kexec_tests.rs",
            include_str!("kexec_tests.rs"),
            &[
                "plan(",
                "stand_in(",
                "asking(",
                "Command::new(",
                "run_with_input(",
            ],
        ),
        (
            "ops_tests.rs",
            include_str!("ops_tests.rs"),
            &["held(", "kexec::plan("],
        ),
    ];
    for (name, source, starts) in files {
        for test in source.split("#[test]").skip(1) {
            let body = test.split("\n}\n").next().unwrap_or(test);
            let starts_one = starts.iter().any(|start| body.contains(start));
            let guard = body.contains("fn every_test_that_starts_a_process_has_a_deadline");
            assert!(
                !starts_one || guard || body.contains("within("),
                "{name}: a test starts a process without a deadline: {}",
                body.lines().next().unwrap_or_default()
            );
        }
    }
}
