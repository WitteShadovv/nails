// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn a_unit_name_is_escaped_into_its_object_path_as_systemd_does() {
    assert_eq!(
        object_path("systemd-soft-reboot.service"),
        "/org/freedesktop/systemd1/unit/systemd_2dsoft_2dreboot_2eservice"
    );
    assert_eq!(
        object_path("a_b@1.service"),
        "/org/freedesktop/systemd1/unit/a_5fb_401_2eservice"
    );
    assert_eq!(object_path(""), "/org/freedesktop/systemd1/unit/_");
}

/// What `busctl --json=short get-property` prints for a service's
/// `ExecStart` (systemd 260): each command's program and arguments set apart,
/// so an argument that holds the text of another field stays one argument.
#[test]
fn the_commands_are_read_from_the_json_reply_with_each_argument_apart() {
    let reply: Value = serde_json::from_str(
        r#"{"type":"a(sasbttttuii)","data":[
            ["/opt/x",["/opt/x} { path=/run/overlay-runtime/control","transition"],false,0,0,0,0,0,0,0],
            ["/usr/bin/true",["/usr/bin/true"],true,0,0,0,0,0,0,0]]}"#,
    )
    .unwrap();
    assert_eq!(
        parse_commands(&reply["data"]),
        Some(vec![
            ExecCommand {
                path: "/opt/x".to_string(),
                argv: vec![
                    "/opt/x} { path=/run/overlay-runtime/control".to_string(),
                    "transition".to_string()
                ],
                ignores: false,
            },
            ExecCommand {
                path: "/usr/bin/true".to_string(),
                argv: vec!["/usr/bin/true".to_string()],
                ignores: true,
            },
        ])
    );
    assert_eq!(parse_commands(&serde_json::json!([])), Some(Vec::new()));
}

/// A reply of another shape reads as no answer, which refuses the entry.
#[test]
fn a_reply_of_another_shape_reads_as_none() {
    for data in [
        serde_json::json!("x"),
        serde_json::json!([["/opt/x"]]),
        serde_json::json!([["/opt/x", "/opt/x", false]]),
        serde_json::json!([["/opt/x", [1], false]]),
        serde_json::json!([["/opt/x", ["/opt/x"], "no"]]),
    ] {
        assert_eq!(parse_commands(&data), None, "{data}");
    }
}

/// Without a `busctl` that answers there are no commands to read.
#[test]
fn a_busctl_that_does_not_answer_gives_none() {
    assert_eq!(
        commands(
            Path::new("/nonexistent/busctl"),
            "systemd-soft-reboot.service",
            "ExecStart"
        ),
        None
    );
}

/// A fake `busctl` in `dir` that logs its arguments and prints `reply`.
fn fake_busctl(dir: &Path, reply: &str) -> std::path::PathBuf {
    let tool = dir.join("busctl");
    crate::test_support::write_executable(
        &tool,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nprintf '%s\\n' '{reply}'\n",
            dir.join("calls").display()
        ),
        0o755,
    );
    tool
}

/// PID 1's answer of the commands' type is read, and the question names the
/// unit's object path, its service interface and the property.
#[test]
fn the_commands_are_asked_of_pid_1_over_d_bus_and_read() {
    let dir = tempfile::tempdir().unwrap();
    let busctl = fake_busctl(
        dir.path(),
        r#"{"type":"a(sasbttttuii)","data":[["/x",["/x","transition"],false,0,0,0,0,0,0,0]]}"#,
    );
    assert_eq!(
        commands(&busctl, "systemd-soft-reboot.service", "ExecStart"),
        Some(vec![ExecCommand {
            path: "/x".to_string(),
            argv: vec!["/x".to_string(), "transition".to_string()],
            ignores: false,
        }])
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("calls")).unwrap(),
        "--json=short --timeout=2 get-property org.freedesktop.systemd1 \
         /org/freedesktop/systemd1/unit/systemd_2dsoft_2dreboot_2eservice \
         org.freedesktop.systemd1.Service ExecStart\n"
    );
}

/// An answer of another type reads as none, whatever its data: the type is
/// what says the data are commands.
#[test]
fn an_answer_of_another_type_reads_as_none() {
    let dir = tempfile::tempdir().unwrap();
    for kind in ["a(sasbttttuuii)", "as", "s", ""] {
        let busctl = fake_busctl(
            dir.path(),
            &format!(
                r#"{{"type":"{kind}","data":[["/x",["/x","transition"],false,0,0,0,0,0,0,0]]}}"#
            ),
        );
        assert_eq!(
            commands(&busctl, "systemd-soft-reboot.service", "ExecStart"),
            None,
            "{kind}"
        );
    }
    let untyped = fake_busctl(dir.path(), r#"{"data":[]}"#);
    assert_eq!(commands(&untyped, "x.service", "ExecStart"), None);
}

/// A fake `busctl` in `dir` that answers `FragmentPath` with `fragment` and
/// `DropInPaths` with `dropins`, each a JSON reply.
fn files_busctl(dir: &Path, fragment: &str, dropins: &str) -> std::path::PathBuf {
    let tool = dir.join("busctl");
    crate::test_support::write_executable(
        &tool,
        format!(
            "#!/bin/sh\n[ \"$6\" = org.freedesktop.systemd1.Unit ] || exit 1\n\
             case \"$7\" in\n  FragmentPath) printf '%s\\n' '{fragment}' ;;\n  \
             DropInPaths) printf '%s\\n' '{dropins}' ;;\n  *) exit 1 ;;\nesac\n"
        ),
        0o755,
    );
    tool
}

/// The unit file and the drop-ins PID 1 loaded a unit from, each drop-in's
/// path whole, a blank in it included; an answer of another type, or none,
/// reads as no answer.
#[test]
fn the_unit_s_files_are_read_over_d_bus_each_path_whole() {
    let dir = tempfile::tempdir().unwrap();
    let busctl = files_busctl(
        dir.path(),
        r#"{"type":"s","data":"/run/systemd/system.control/x.service"}"#,
        r#"{"type":"as","data":["/etc/systemd/system/x.service.d/a b.conf","/run/y.conf"]}"#,
    );
    assert_eq!(
        unit_files(&busctl, "x.service"),
        Some(UnitFiles {
            fragment: "/run/systemd/system.control/x.service".to_string(),
            dropins: vec![
                "/etc/systemd/system/x.service.d/a b.conf".to_string(),
                "/run/y.conf".to_string(),
            ],
        })
    );
    let none = files_busctl(
        dir.path(),
        r#"{"type":"s","data":""}"#,
        r#"{"type":"as","data":[]}"#,
    );
    assert_eq!(
        unit_files(&none, "x.service"),
        Some(UnitFiles {
            fragment: String::new(),
            dropins: Vec::new(),
        })
    );
    for (fragment, dropins) in [
        (
            r#"{"type":"as","data":["/x"]}"#,
            r#"{"type":"as","data":[]}"#,
        ),
        (r#"{"type":"s","data":"/x"}"#, r#"{"type":"s","data":"/y"}"#),
        (r#"{"type":"s","data":"/x"}"#, r#"{"type":"as","data":[1]}"#),
        (r#"{"type":"s","data":1}"#, r#"{"type":"as","data":[]}"#),
        (r#"{"type":"s","data":"/x"}"#, ""),
    ] {
        let busctl = files_busctl(dir.path(), fragment, dropins);
        assert_eq!(
            unit_files(&busctl, "x.service"),
            None,
            "{fragment} {dropins}"
        );
    }
}
