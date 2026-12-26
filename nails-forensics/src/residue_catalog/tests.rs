// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Invariants of the residue catalog: every row has a detector and a VM test
//! (or says why not), every name it uses exists, and the generated docs match.

use super::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The repository root, above this crate.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("nails-forensics has a parent workspace directory")
        .to_path_buf()
}

/// GitHub's heading anchor for a Markdown heading line.
fn slug(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// Every heading anchor in a doc under `docs/`.
fn anchors(doc: &str) -> BTreeSet<String> {
    let text = std::fs::read_to_string(repo_root().join("docs").join(doc))
        .unwrap_or_else(|err| panic!("cannot read docs/{doc}: {err}"));
    let mut in_fence = false;
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && line.starts_with('#') {
            out.insert(slug(line.trim_start_matches('#')));
        }
    }
    out
}

#[test]
fn ids_are_unique_kebab_case_and_rows_are_complete() {
    let mut seen = BTreeSet::new();
    for row in catalog() {
        assert!(seen.insert(row.id), "duplicate catalog id {}", row.id);
        assert!(
            !row.id.is_empty()
                && row
                    .id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "catalog id {} is not kebab-case",
            row.id
        );
        for (field, value) in [
            ("title", row.title),
            ("risk", row.risk),
            ("mitigation", row.mitigation),
            ("doc_anchor", row.doc_anchor),
        ] {
            assert!(!value.trim().is_empty(), "{}: empty {field}", row.id);
            assert!(
                !value.contains('|'),
                "{}: a | in {field} breaks the doc table",
                row.id
            );
        }
        match row.channel {
            Channel::Paths(paths) => {
                assert!(!paths.is_empty(), "{}: empty channel paths", row.id);
                for path in paths {
                    assert!(
                        path.starts_with('/') || path.starts_with("~/"),
                        "{}: channel path {path} is neither absolute nor home-relative",
                        row.id
                    );
                }
            }
            Channel::Mechanism(text) => assert!(!text.trim().is_empty(), "{}", row.id),
        }
    }
}

#[test]
fn every_row_has_a_detector_or_is_a_declared_residual_channel() {
    for row in catalog() {
        for probe in [row.preflight, row.verify] {
            match probe {
                Probe::None(reason) => {
                    assert!(
                        !reason.trim().is_empty(),
                        "{}: a probe gap needs a reason",
                        row.id
                    );
                }
                Probe::Paths { paths, .. } => {
                    assert!(!paths.is_empty(), "{}: empty probe paths", row.id);
                    assert!(
                        paths.iter().all(|path| path.starts_with('/')),
                        "{}: probe paths must be absolute",
                        row.id
                    );
                }
                Probe::Check(name) => assert!(!name.is_empty(), "{}", row.id),
            }
        }
        // A class nothing can detect is acceptable only as a residual channel:
        // it is then listed in the threat model and in verify's areas not
        // checked, never silently.
        if !row.preflight.detects() && !row.verify.detects() {
            assert!(
                row.residual,
                "{} has no detector; give it one, or mark it a residual channel with reasons",
                row.id
            );
        }
        assert!(
            !row.preflight_blocks || matches!(row.preflight, Probe::Check(_)),
            "{}: only a named check can refuse activation",
            row.id
        );
    }
}

#[test]
fn every_row_names_its_vm_test_or_says_why_none_asserts_it() {
    for row in catalog() {
        if let E2e::None(reason) = &row.e2e {
            assert!(
                !reason.trim().is_empty(),
                "{} has no VM test and no reason",
                row.id
            );
        }
    }
}

/// The texts in double quotes in `text`.
fn quoted(text: &str) -> Vec<&str> {
    text.split('"').skip(1).step_by(2).collect()
}

/// The entry of the cell `name` in the runner's table, the `DISTROS` of
/// `ci/kexec_distro.py`: from its key to the line that closes it.
fn cell_entry<'a>(runner: &'a str, name: &str) -> Option<&'a str> {
    let (_, entry) = runner.split_once(&format!("\n    \"{name}\": {{\n"))?;
    entry.split_once("\n    }").map(|(entry, _)| entry)
}

/// The rows a cell's `code` says it proves, from its tuple `ROWS`.
fn rows_of(code: &str) -> BTreeSet<&str> {
    let (_, rows) = code.split_once("\nROWS = (").expect("the cell's ROWS");
    quoted(rows.split_once(')').expect("the end of ROWS").0)
        .into_iter()
        .collect()
}

/// The cells a row names exist and run in CI: each stands in its lane's table
/// without `pending`, its name is one a group of the lane plans, and the
/// group's workflow runs for pull requests. The nightly run of next takes
/// every group. The checks cell and the init cell list the rows they prove,
/// which are the catalog's.
#[test]
fn every_kexec_cell_a_row_names_runs_in_ci_and_proves_it() {
    let read = |path: &str| std::fs::read_to_string(repo_root().join(path)).unwrap();
    let planner = read("ci/kexec.py");
    let lane_workflow = "uses: ./.github/workflows/kexec.yml";
    let groups = [
        ("fence", "(\"kexec-fence-\",)", "kexec.yml", None),
        (
            "clone",
            "(\"kexec-clone-\",)",
            "distro-e2e.yml",
            Some(lane_workflow),
        ),
        (
            "flow",
            "(\"kexec-flow-\", \"kexec-init-\")",
            "e2e.yml",
            Some(lane_workflow),
        ),
    ];
    let nightly = read(".github/workflows/next-nightly.yml");
    for (group, prefixes, workflow, calls) in groups {
        assert!(
            planner.contains(&format!("\"{group}\": {prefixes}")),
            "{group}"
        );
        let text = read(&format!(".github/workflows/{workflow}"));
        assert!(text.contains("\n  pull_request:"), "{workflow}");
        if let Some(calls) = calls {
            assert!(text.contains(calls), "{workflow}");
            assert!(text.contains(&format!("group: {group}\n")), "{workflow}");
        }
        assert!(nightly.contains(workflow), "{workflow} runs every night");
    }
    let runner = read("ci/kexec_distro.py");
    let lane: serde_json::Value =
        serde_json::from_str(&read("nix/kexec-tests/cells.json")).unwrap();
    let mut claimed = std::collections::BTreeMap::<&str, BTreeSet<&str>>::new();
    for row in catalog() {
        if let E2e::Kexec(names) = row.e2e {
            assert!(!names.is_empty(), "{}: no cell", row.id);
            for name in names {
                claimed.entry(name).or_default().insert(row.id);
            }
        }
    }
    let mut listed = 0;
    for (name, rows) in &claimed {
        let code = if name.starts_with("kexec-clone-") {
            let entry =
                cell_entry(&runner, name).unwrap_or_else(|| panic!("{name} is no clone cell"));
            assert!(!entry.contains("\"pending\""), "{name} is pending");
            entry
                .contains("\"checks\": True")
                .then(|| read("ci/kexec_decoy.py"))
        } else {
            let cell = ["cells", "stops", "ends", "nets", "flows"]
                .iter()
                .find_map(|section| lane[section].get(name))
                .unwrap_or_else(|| panic!("{name} is no cell of cells.json"));
            assert!(cell.get("pending").is_none(), "{name} is pending");
            (cell["init"] == true).then(|| read("nix/kexec-tests/py/nails_kexec/init_cell.py"))
        };
        if let Some(code) = code {
            listed += 1;
            assert_eq!(
                *rows,
                rows_of(&code),
                "the catalog's rows and those of {name}"
            );
        }
    }
    assert_eq!(listed, 2, "{claimed:?}");
}

/// No row speaks of the soft-reboot engine but the one on what it left.
#[test]
fn the_rows_describe_a_kexec_session() {
    for row in catalog() {
        let untested = match row.e2e {
            E2e::None(reason) => reason,
            E2e::Kexec(_) => "",
        };
        let probes = [row.preflight, row.verify].map(|probe| match probe {
            Probe::None(reason) => reason,
            _ => "",
        });
        for text in [
            row.title,
            row.risk,
            row.mitigation,
            untested,
            probes[0],
            probes[1],
        ] {
            for word in [
                "soft-reboot",
                "overlay",
                "the upper",
                "way back",
                "next root",
            ] {
                assert!(
                    row.id == "interrupted-entry" || !text.contains(word),
                    "{}: {word:?} in {text:?}",
                    row.id
                );
            }
        }
    }
}

#[test]
fn a_cell_that_is_not_there_is_not_found() {
    let runner = "DISTROS = {\n    \"kexec-clone-a\": {\n        \"pending\": True,\n    },\n}\n";
    assert!(cell_entry(runner, "kexec-clone-a").is_some_and(|e| e.contains("pending")));
    assert_eq!(cell_entry(runner, "kexec-clone"), None);
}

/// The names of the entry's kept checks, read from nails-kexec's `KEPT` and
/// `BEFORE_COPY`, and its question about a recorded terminal: that crate is above this one, so its source is read.
fn kept_checks() -> BTreeSet<String> {
    let path = repo_root().join("nails-kexec/src/checks.rs");
    let text = std::fs::read_to_string(&path).unwrap();
    let list = text
        .split_once("pub const KEPT: ")
        .and_then(|(_, rest)| rest.split_once("= ["))
        .and_then(|(_, rest)| rest.split_once("];"))
        .expect("nails-kexec's KEPT")
        .0;
    let before = text
        .split_once("pub const BEFORE_COPY: &str = ")
        .and_then(|(_, rest)| rest.split_once(';'))
        .expect("nails-kexec's BEFORE_COPY")
        .0;
    // Asked before either, and before anything is printed.
    let recorded = repo_root().join("nails-kexec/src/recorded.rs");
    let recorded = std::fs::read_to_string(&recorded).unwrap();
    let first = recorded
        .split_once("Refusal::new(")
        .and_then(|(_, rest)| rest.split_once(','))
        .expect("the identifier nails-kexec's recorded refuses with")
        .0;
    let mut names: BTreeSet<String> = quoted(list).into_iter().map(str::to_string).collect();
    assert!(names.len() > 9, "{names:?}");
    names.extend(quoted(before).into_iter().map(str::to_string));
    names.extend(quoted(first).into_iter().map(str::to_string));
    names
}

/// A row may name a pre-flight check, and say it refuses, only while the entry
/// runs that check; a path probe needs the check that runs them all.
#[test]
fn preflight_probes_name_checks_the_entry_runs() {
    let kept = kept_checks();
    for row in catalog() {
        match row.preflight {
            Probe::Check(name) => {
                assert!(
                    kept.contains(name),
                    "{} names pre-flight check {name}, which the entry does not run",
                    row.id
                );
                // The one check the entry runs on NixOS alone.
                assert!(
                    name != "suspicious-nails-reference" || row.platforms == Platforms::NIXOS,
                    "{} says {name} covers more than NixOS",
                    row.id
                );
            }
            Probe::Paths { .. } => assert!(
                kept.contains("residue-catalog"),
                "{} has a pre-flight path probe, which the entry does not run",
                row.id
            ),
            Probe::None(_) => assert!(!row.preflight_blocks, "{}", row.id),
        }
    }
}

#[test]
fn verify_probes_name_verify_checks() {
    let ids: BTreeSet<&str> = crate::verify::VERIFY_CHECK_IDS.iter().copied().collect();
    for row in catalog() {
        if let Probe::Check(id) = row.verify {
            assert!(
                ids.contains(id),
                "{} names verify check {id}, which does not exist",
                row.id
            );
        }
    }
}

#[test]
fn no_reason_verify_lists_as_unchecked_asks_for_the_raw_disk() {
    // verify lists a row it has no probe for among the areas it did not
    // check, even after reading the raw disk, so a reason that names
    // --disk would read as a hint to pass a flag already given.
    for row in catalog() {
        if let Probe::None(reason) = row.verify {
            assert!(!reason.contains("--disk"), "{}: {reason}", row.id);
        }
    }
}

#[test]
fn doc_anchors_resolve_to_headings() {
    for row in catalog() {
        let (doc, anchor) = row
            .doc_anchor
            .split_once('#')
            .unwrap_or_else(|| panic!("{}: doc anchor needs a #section", row.id));
        assert!(
            anchors(doc).contains(anchor),
            "{}: docs/{doc} has no heading #{anchor}",
            row.id
        );
    }
}

#[test]
fn setup_traces_carry_an_examiner_conclusion() {
    for row in catalog() {
        match row.kind {
            ResidueKind::Setup => assert!(
                row.conclusion.is_some_and(|text| !text.trim().is_empty()),
                "setup trace {} needs a conclusion",
                row.id
            ),
            ResidueKind::Session => {
                assert!(
                    row.conclusion.is_none(),
                    "{}: only setup traces conclude",
                    row.id
                )
            }
        }
    }
}

#[test]
fn the_new_research_classes_are_catalogued() {
    for id in [
        "sudo-io-log",
        "lvm-metadata-archive",
        "udisks2-state",
        "timesync-clock",
        "timer-stamps",
        "smart-power-on-hours",
        "decoy-filesystems",
    ] {
        assert!(class(id).is_some(), "catalog row {id} is missing");
    }
}

#[test]
fn the_offline_update_and_domain_rows_say_how_they_are_caught() {
    // A staged offline update acts only at the decoy's next boot, so the
    // entry runs no check for it (nails-kexec's checks), and the row says so.
    let update = class("pending-offline-update").expect("the offline-update row");
    assert!(!update.preflight.detects());
    assert!(!update.preflight_blocks);
    assert!(update.residual);
    // sssd in use on the decoy only warns, through the decoy-posture check;
    // the domain controller's records are out of reach, a residual channel.
    let sssd = class("sssd-domain-records").expect("the sssd row");
    assert_eq!(sssd.preflight, Probe::Check("decoy-persistence"));
    assert!(!sssd.preflight_blocks);
    assert!(sssd.residual);
    for row in [update, sssd] {
        assert_eq!(row.kind, ResidueKind::Session, "{}", row.id);
        assert_eq!(row.platforms, Platforms::ALL, "{}", row.id);
        assert!(!row.verify.detects(), "{}", row.id);
    }
    // They follow the other session rows, ahead of the setup traces.
    let ids: Vec<&str> = catalog().iter().map(|row| row.id).collect();
    let first_setup = catalog()
        .iter()
        .position(|row| row.kind == ResidueKind::Setup)
        .expect("setup traces are catalogued");
    assert_eq!(
        ids[first_setup - 2..first_setup],
        ["pending-offline-update", "sssd-domain-records"]
    );
    assert!(
        catalog()[first_setup..]
            .iter()
            .all(|row| row.kind == ResidueKind::Setup)
    );
}

#[test]
fn the_unattended_upgrades_rows_say_how_they_are_caught() {
    // Both are records the decoy's own unattended-upgrades writes at a
    // switch, each refused by a check of its own: the install at shutdown
    // by decoy-persistence, which lists it among its fail-closed findings,
    // and a daily run in progress by unattended-upgrade-run.
    let install = class("unattended-upgrades-install-on-shutdown").expect("the install row");
    assert_eq!(install.preflight, Probe::Check("decoy-persistence"));
    let run = class("unattended-upgrades-run-at-the-switch").expect("the daily-run row");
    assert_eq!(run.preflight, Probe::Check("unattended-upgrade-run"));
    for row in [install, run] {
        assert!(row.preflight_blocks, "{}", row.id);
        assert!(!row.residual, "{}", row.id);
        assert_eq!(row.kind, ResidueKind::Session, "{}", row.id);
        assert_eq!(row.platforms, Platforms::DEBIAN, "{}", row.id);
        assert_eq!(row.doc_anchor, "decoy-requirements.md#unattended-upgrades");
        assert!(!row.verify.detects(), "{}", row.id);
    }
    let table = super::docs::render_block("fail-closed", "decoy-requirements.md").unwrap();
    assert!(table.contains(install.title), "{table}");
    assert!(!table.contains(run.title), "{table}");
    // Without python3-gi the helper's own lines are only warned of.
    let polling =
        class("unattended-upgrades-polling-without-python3-gi").expect("the python3-gi row");
    assert_eq!(polling.preflight, Probe::Check("decoy-persistence"));
    assert!(!polling.preflight_blocks);
    assert!(!polling.residual);
    assert_eq!(polling.platforms, Platforms::DEBIAN);
    assert_eq!(
        polling.doc_anchor,
        "decoy-requirements.md#unattended-upgrades"
    );
    assert!(polling.mitigation.contains("apt install python3-gi"));
    assert!(!table.contains(polling.title), "{table}");
}

#[test]
fn the_tuned_firewalld_and_abrt_rows_say_how_they_are_caught() {
    // decoy-persistence judges all three on any family: tuned's log file
    // refuses activation, as a syslog daemon's does, firewalld's and ABRT's
    // files only warn. verify probes where each writes.
    let table = super::docs::render_block("fail-closed", "decoy-requirements.md").unwrap();
    for (id, path, blocks, severity) in [
        ("tuned-log", "/var/log/tuned", true, ProbeSeverity::Warn),
        (
            "firewalld-log",
            "/var/log/firewalld",
            false,
            ProbeSeverity::Info,
        ),
        ("abrt-spool", "/var/spool/abrt", false, ProbeSeverity::Warn),
    ] {
        let row = class(id).unwrap_or_else(|| panic!("catalog row {id} is missing"));
        assert_eq!(row.kind, ResidueKind::Session, "{id}");
        assert_eq!(row.platforms, Platforms::ALL, "{id}");
        assert_eq!(row.preflight, Probe::Check("decoy-persistence"), "{id}");
        assert_eq!(row.preflight_blocks, blocks, "{id}");
        assert!(
            matches!(row.channel, Channel::Paths(paths) if paths == [path]),
            "{id}"
        );
        assert!(
            matches!(
                row.verify,
                Probe::Paths { paths, severity: found } if paths == [path] && found == severity
            ),
            "{id}"
        );
        assert_eq!(
            row.doc_anchor, "decoy-requirements.md#tuned-firewalld-and-abrt",
            "{id}"
        );
        assert!(!row.residual, "{id}");
        assert_eq!(table.contains(row.title), blocks, "{id}: {table}");
    }
}

#[test]
fn the_locate_database_row_says_how_it_is_caught() {
    // An updatedb that would list the hidden volume refuses activation
    // through its own check, which no flag lifts; verify notes a database it
    // finds, which may predate the fix.
    let row = class("locate-database").expect("the locate-database row");
    assert_eq!(row.kind, ResidueKind::Session);
    assert_eq!(row.platforms, Platforms::ALL);
    assert_eq!(row.preflight, Probe::Check("locate-database"));
    assert!(row.preflight_blocks);
    let databases: &[&str] = &[
        "/var/lib/plocate/plocate.db",
        "/var/lib/mlocate/mlocate.db",
        "/var/cache/locatedb",
    ];
    assert_eq!(row.channel, Channel::Paths(databases));
    assert_eq!(
        row.verify,
        Probe::Paths {
            paths: databases,
            severity: ProbeSeverity::Info,
        }
    );
    assert_eq!(row.doc_anchor, "decoy-requirements.md#the-locate-database");
    assert!(!row.residual);
}

#[test]
fn sync_rewrites_only_marked_blocks() {
    let text = "intro\n<!-- residue-catalog:begin residual -->\nstale\n\
                <!-- residue-catalog:end residual -->\noutro\n";
    let synced = docs::sync_document(text, "threat-model.md").unwrap();
    assert!(synced.starts_with("intro\n<!-- residue-catalog:begin residual -->\n| Channel"));
    assert!(synced.ends_with("<!-- residue-catalog:end residual -->\noutro\n"));
    assert!(!synced.contains("stale"));
    // Idempotent.
    assert_eq!(
        docs::sync_document(&synced, "threat-model.md").unwrap(),
        synced
    );
}

#[test]
fn sync_rejects_broken_markers() {
    assert_eq!(
        docs::sync_document("<!-- residue-catalog:begin residual -->\n", "x.md"),
        Err(docs::SyncError::Unterminated("residual".to_string()))
    );
    assert_eq!(
        docs::sync_document(
            "<!-- residue-catalog:begin nope -->\n<!-- residue-catalog:end nope -->",
            "x.md"
        ),
        Err(docs::SyncError::UnknownBlock("nope".to_string()))
    );
}

#[test]
fn links_to_the_same_doc_become_bare_anchors() {
    let block = docs::render_block("fail-closed", "decoy-requirements.md").unwrap();
    assert!(
        block.contains("](#fail-closed-activation-is-refused)"),
        "{block}"
    );
    let block = docs::render_block("residual", "decoy-requirements.md").unwrap();
    assert!(
        block.contains("](threat-model.md#residual-channels)"),
        "{block}"
    );
}

/// The `Platforms` bitset: how families compose, which host each class applies
/// to, and how the set reads in the docs.
mod platforms {
    use super::super::Platforms;
    use crate::platform::{FakePlatform, HostProfile, PlatformKind};
    use nails_base::Family;

    /// A detected host of the given kind and family.
    fn host(kind: PlatformKind, family: Option<Family>) -> HostProfile {
        let mut profile = FakePlatform::fhs().host_profile();
        profile.kind = kind;
        profile.family = family;
        profile
    }

    #[test]
    fn all_is_every_family_and_fhs_is_the_three_fhs_families() {
        let all = Platforms::NIXOS | Platforms::DEBIAN | Platforms::FEDORA | Platforms::ARCH;
        assert_eq!(all, Platforms::ALL);
        let fhs = Platforms::DEBIAN | Platforms::FEDORA | Platforms::ARCH;
        assert_eq!(fhs, Platforms::FHS);
        assert_eq!(Platforms::NIXOS | Platforms::FHS, Platforms::ALL);
    }

    #[test]
    fn bitor_takes_the_union_of_overlapping_families() {
        // `|` is a set union: combining a set with a subset it already contains
        // leaves it unchanged, and combining a family with itself is idempotent.
        // A symmetric-difference would instead clear the shared bits and drop
        // those families.
        assert_eq!(Platforms::FHS | Platforms::DEBIAN, Platforms::FHS);
        assert_eq!(
            (Platforms::FHS | Platforms::DEBIAN).label(),
            "Debian, Fedora, Arch"
        );
        assert_eq!(Platforms::NIXOS | Platforms::NIXOS, Platforms::NIXOS);
        assert_eq!(Platforms::ALL | Platforms::DEBIAN, Platforms::ALL);
    }

    #[test]
    fn for_host_maps_each_live_host_to_its_family() {
        assert_eq!(
            Platforms::for_host(&host(PlatformKind::NixOs, None)),
            Some(Platforms::NIXOS)
        );
        assert_eq!(
            Platforms::for_host(&host(PlatformKind::Fhs, Some(Family::Debian))),
            Some(Platforms::DEBIAN)
        );
        // A refused Fedora or Arch host still carries its family.
        assert_eq!(
            Platforms::for_host(&host(PlatformKind::Unsupported, Some(Family::Fedora))),
            Some(Platforms::FEDORA)
        );
        assert_eq!(
            Platforms::for_host(&host(PlatformKind::Unsupported, Some(Family::Arch))),
            Some(Platforms::ARCH)
        );
    }

    #[test]
    fn a_host_detection_cannot_place_reads_as_undetected() {
        // A refused host with no family (ostree, non-systemd, unknown id).
        assert_eq!(
            Platforms::for_host(&host(PlatformKind::Unsupported, None)),
            None
        );
    }

    #[test]
    fn a_class_applies_to_a_host_its_families_overlap() {
        let nixos = Platforms::for_host(&host(PlatformKind::NixOs, None));
        let debian = Platforms::for_host(&host(PlatformKind::Fhs, Some(Family::Debian)));
        let fedora = Platforms::for_host(&host(PlatformKind::Unsupported, Some(Family::Fedora)));

        // `All` applies everywhere; an undetected host takes every class.
        for h in [nixos, debian, fedora, None] {
            assert!(Platforms::ALL.applies_to(h), "{h:?}");
        }

        // A NixOS-only class is NixOS-only; an FHS class spans the FHS families.
        assert!(Platforms::NIXOS.applies_to(nixos));
        assert!(!Platforms::NIXOS.applies_to(debian));
        assert!(!Platforms::NIXOS.applies_to(fedora));
        assert!(Platforms::FHS.applies_to(debian));
        assert!(Platforms::FHS.applies_to(fedora));
        assert!(!Platforms::FHS.applies_to(nixos));
        assert!(Platforms::DEBIAN.applies_to(debian));
        assert!(!Platforms::DEBIAN.applies_to(fedora));

        // An undetected host is never skipped, even for a scoped class.
        assert!(Platforms::NIXOS.applies_to(None));
    }

    #[test]
    fn the_cross_distro_rows_reach_the_right_families() {
        use crate::residue_catalog::class;
        let nixos = Platforms::for_host(&host(PlatformKind::NixOs, None));
        let debian = Platforms::for_host(&host(PlatformKind::Fhs, Some(Family::Debian)));
        let fedora = Platforms::for_host(&host(PlatformKind::Fhs, Some(Family::Fedora)));
        let arch = Platforms::for_host(&host(PlatformKind::Fhs, Some(Family::Arch)));

        let reaches = |id: &str, h| class(id).expect(id).platforms.applies_to(h);

        // Fedora's GRUB boot-success flag is a single-family class.
        assert!(reaches("grubenv-boot-success", fedora));
        for other in [debian, arch, nixos] {
            assert!(!reaches("grubenv-boot-success", other), "{other:?}");
        }

        // chrony, Plymouth and snapper run on any family, NixOS included
        // (services.chrony, boot.plymouth, services.snapper), and a path probe
        // finds nothing where they never ran, so they span every family, as do
        // the copy-on-write and NetworkManager classes.
        for id in [
            "chrony-drift",
            "plymouth-boot-log",
            "snapper-timeline",
            "btrfs-cow-history",
        ] {
            for h in [nixos, debian, fedora, arch] {
                assert!(reaches(id, h), "{id} on {h:?}");
            }
        }
    }

    #[test]
    fn label_reads_all_a_single_family_or_a_list() {
        assert_eq!(Platforms::ALL.label(), "all");
        assert_eq!(Platforms::NIXOS.label(), "NixOS");
        assert_eq!(Platforms::DEBIAN.label(), "Debian");
        assert_eq!(Platforms::FHS.label(), "Debian, Fedora, Arch");
        assert_eq!(
            (Platforms::NIXOS | Platforms::DEBIAN).label(),
            "NixOS, Debian"
        );
    }
}

/// The committed docs carry the tables the catalog generates. Regenerate with
/// `REGENERATE_CATALOG_DOCS=1 cargo test -p nails-forensics residue_catalog`.
#[test]
fn generated_doc_tables_match_the_catalog() {
    let regenerate = std::env::var_os("REGENERATE_CATALOG_DOCS").is_some();
    for doc in docs::GENERATED_DOCS {
        let path = repo_root().join("docs").join(doc);
        let committed = std::fs::read_to_string(&path).unwrap();
        assert!(
            committed.contains("<!-- residue-catalog:begin "),
            "docs/{doc} has no generated block"
        );
        let synced = docs::sync_document(&committed, doc).unwrap();
        if regenerate {
            std::fs::write(&path, &synced).unwrap();
            continue;
        }
        assert!(
            committed == synced,
            "docs/{doc} has drifted from the residue catalog. Regenerate it with \
             `REGENERATE_CATALOG_DOCS=1 cargo test -p nails-forensics residue_catalog`"
        );
    }
}

/// Only `Probe::None` detects nothing, so the detector invariant above sees a
/// row whose both probes are `None` and no other.
#[test]
fn only_a_none_probe_detects_nothing() {
    assert!(!Probe::None("no probe point sees it").detects());
    assert!(Probe::Check("examiner-disk").detects());
    assert!(
        Probe::Paths {
            paths: &["/var/log/x"],
            severity: ProbeSeverity::Warn,
        }
        .detects()
    );
}

/// `covered_by_verify_check` yields every row whose verify probe is the named
/// check, in catalog order, and nothing for a name no row uses.
#[test]
fn covered_by_verify_check_yields_the_rows_of_that_check() {
    let ids: Vec<&str> = covered_by_verify_check("examiner-disk")
        .map(|row| row.id)
        .collect();
    let expected: Vec<&str> = CATALOG
        .iter()
        .filter(|row| row.verify == Probe::Check("examiner-disk"))
        .map(|row| row.id)
        .collect();
    assert!(expected.len() >= 2, "{expected:?}");
    assert_eq!(ids, expected);
    assert_eq!(covered_by_verify_check("no-such-check").count(), 0);
}

/// A path probe tells what is there, nothing, and a path it cannot look up:
/// a lookup that fails for another reason than that nothing is there was
/// taken for no hit, so a probe could report nothing about a path it never
/// saw. So is a directory it cannot list, which may hold what is asked for.
#[test]
fn a_path_probe_tells_a_path_it_cannot_look_up_from_one_that_holds_nothing() {
    use crate::MockFilesystem;
    use crate::filesystem::PathKind;
    let fs = MockFilesystem::new();
    fs.mock_add_file("/probe/file", "x");
    fs.mock_set_path_type("/probe/empty", PathKind::Dir);
    fs.mock_set_directory_contents(Path::new("/probe/empty"), Vec::new());
    fs.mock_set_path_type("/probe/full", PathKind::Dir);
    fs.mock_set_directory_contents(
        Path::new("/probe/full"),
        vec![PathBuf::from("/probe/full/a")],
    );
    fs.mock_set_path_type("/probe/unlistable", PathKind::Dir);
    fs.mock_set_unreadable_dir("/probe/unlistable");
    fs.mock_set_lookup_error("/probe/denied", std::io::ErrorKind::PermissionDenied);

    let probe = |path: &str| path_probe_hit(&fs, Path::new(path));
    for path in ["/probe/file", "/probe/full"] {
        assert!(matches!(probe(path), ProbeHit::Hit), "{path}");
    }
    for path in ["/probe/missing", "/probe/empty"] {
        assert!(matches!(probe(path), ProbeHit::NoHit), "{path}");
    }
    for path in ["/probe/denied", "/probe/denied/below", "/probe/unlistable"] {
        match probe(path) {
            ProbeHit::CannotTell(error) => {
                assert_eq!(
                    error.io_kind(),
                    Some(std::io::ErrorKind::PermissionDenied),
                    "{path}"
                );
                assert!(error.to_string().starts_with(path), "{error}");
            }
            other => panic!("{path}: {other:?}"),
        }
    }
}
