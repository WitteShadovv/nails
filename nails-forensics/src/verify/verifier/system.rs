// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Artifact-file, block-device, process and memory checks, with the finding/severity helpers they share.

use super::session::{HiddenSession, check_decoy_offline};
use super::*;
use nails_base::blockdev::{self, LoopFollow};
use std::os::unix::ffi::OsStrExt;

impl<F: Filesystem> Verifier<F> {
    /// Check for leftover NAILS artifacts drawn from the shared registry.
    ///
    /// Iterates [`artifacts::ARTIFACTS`] and flags every entry that resolves to a
    /// single filesystem path and still exists. Absolute paths (runtime and
    /// decoy traces) are always checked; hidden-root paths are checked against
    /// the configured hidden volume root when a config is available. In an
    /// offline image scan or a decoy-scoped baseline the hidden-root paths are
    /// skipped — the hidden volume is not part of the decoy (it is either absent
    /// from the image or deliberately attached for the activation in progress),
    /// and finding its own files is not the point — while decoy and runtime paths
    /// are still checked (rebased under the image root when offline).
    /// Content markers and bare basenames do not map to one path; they are
    /// covered by the base-config pre-flight check and the disk-image harness.
    ///
    /// Inside the hidden session the live root is the session's overlay: its
    /// own runtime files are skipped (the session note covers them), and a
    /// decoy path is attributed to the layer that holds it.
    ///
    /// A path verify cannot look up is a finding that it cannot tell whether
    /// the artifact is there ([`untold`]), at most a warning.
    pub(super) fn check_artifact_files(&self, session: Option<&HiddenSession>) -> Vec<Finding> {
        let mut findings = Vec::new();
        let hidden_root = self.hidden_root();
        let skip_hidden_root = self.excludes_hidden_root();

        for artifact in artifacts::ARTIFACTS {
            let resolved = match artifact.kind {
                ArtifactKind::HiddenRootPath => {
                    if skip_hidden_root {
                        None
                    } else {
                        hidden_root.and_then(|root| artifact.resolve_path(root))
                    }
                }
                _ => artifact.resolve_path(Path::new("")),
            };
            let Some(path) = resolved else {
                continue;
            };
            if artifact.scope == ArtifactScope::Runtime
                && session.is_some_and(|session| session.owns_runtime_path(&path))
            {
                continue;
            }
            // On the live decoy the session-leftovers check reports the
            // runtime directory, as critical: one finding per leftover.
            if session.is_none()
                && !self.is_offline()
                && path == Path::new(nails_teardown::whole_root::plan::RUNTIME_DIR)
            {
                continue;
            }
            // A probe by `lstat` first, not `stat`: a leaked link whose target
            // does not resolve where verify runs (an offline image, say) is
            // still a trace.
            let entry = self.rebase(&path);
            match self.filesystem.entry_exists(&entry) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    findings.push(untold(
                        map_artifact_severity(artifact.severity),
                        "file",
                        &format!(
                            "Could not tell whether an artifact file is at {}",
                            path.display()
                        ),
                        &entry,
                        &error,
                    ));
                    continue;
                }
            }
            findings.push(match session {
                Some(session) if artifact.scope == ArtifactScope::Decoy => {
                    self.decoy_artifact_in_session(artifact.severity, &path, session)
                }
                _ => Finding::new(
                    map_artifact_severity(artifact.severity),
                    "file",
                    format!("Artifact file found: {}", path.display()),
                )
                .with_fix_guidance(artifact_fix_guidance(artifact, &path)),
            });
        }

        findings
    }

    /// A decoy path found from inside the hidden session. The live root is
    /// the session's overlay, so the entry is the session's own when the
    /// upper holds it, and only an entry from the decoy root beneath keeps
    /// the registry's severity. Where the upper's path cannot be looked up,
    /// the entry is taken for one from the decoy, and the guidance says that
    /// verify could not tell which layer holds it. Deleting either through the
    /// overlay leaves the decoy as it is, so the guidance never suggests it.
    fn decoy_artifact_in_session(
        &self,
        severity: ArtifactSeverity,
        path: &Path,
        session: &HiddenSession,
    ) -> Finding {
        let found = format!("Artifact file found: {}", path.display());
        let upper = session.upper_path(path);
        let layer = match self.filesystem.entry_exists(&upper) {
            Ok(true) => {
                return Finding::new(Severity::Info, "file", found).with_fix_guidance(format!(
                    "The hidden session's own copy, in its hidden layer ({}); the decoy is not \
                     written. The session cannot see the decoy beneath it: to check the decoy, \
                     {}",
                    upper.display(),
                    check_decoy_offline()
                ));
            }
            Ok(false) => {
                "Trace on the decoy filesystem, seen through the hidden session".to_string()
            }
            Err(error) => format!(
                "Taken for a trace on the decoy filesystem, seen through the hidden session: \
                 verify could not tell whether the hidden layer holds it, since {error}"
            ),
        };
        Finding::new(map_artifact_severity(severity), "file", found).with_fix_guidance(format!(
            "{layer}. Deleting it here only hides it in the hidden layer: remove it on the decoy \
             after the session, or first confirm it ({})",
            check_decoy_offline()
        ))
    }

    /// Name-independent detection of open dm-crypt mappers and loop devices.
    ///
    /// Reads `/sys/block`: a `dm-*` device whose `dm/uuid` begins with `CRYPT-`
    /// is a dm-crypt mapper, and a `loop*` device with a non-empty
    /// `loop/backing_file` is an attached loop device. The devices that back the
    /// hidden volume (and therefore the running binary) are reported at Info
    /// level — "close it before handing over the machine" — while any *other*
    /// open crypt mapper or loop device is a warning, because it can expose a
    /// second hidden volume regardless of the neutral name it was given. The
    /// hidden volume's own devices are the one its root is mounted from and
    /// every device below that one: the loop device a file container's crypt
    /// mapping reads from is the hidden volume's as much as the mapping is.
    ///
    /// When `/sys/block` cannot be read (an offline scan, a container, or a mock
    /// without the fixture) this reports nothing rather than erroring.
    pub(super) fn check_block_devices(&self) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let entries = match self.filesystem.list_directory(Path::new(SYS_BLOCK_DIR)) {
            Ok(entries) => entries,
            Err(_) => return Ok(findings),
        };

        let (own_sources, own_devices) = self.hidden_volume_backing();

        for entry in entries {
            let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
                continue;
            };

            if name.starts_with("dm-") {
                let uuid = match self.filesystem.read_file_content(&entry.join("dm/uuid")) {
                    Ok(uuid) => uuid,
                    Err(_) => continue,
                };
                if !uuid.trim().starts_with("CRYPT-") {
                    continue;
                }
                let mapper_name = self
                    .filesystem
                    .read_file_content(&entry.join("dm/name"))
                    .map(|name| name.trim().to_string())
                    .unwrap_or_else(|_| name.to_string());
                let node = format!("/dev/mapper/{mapper_name}");
                let is_own = own_devices.contains(name)
                    || own_sources.iter().any(|source| {
                        source == &node || source.ends_with(&format!("/{mapper_name}"))
                    });
                // A decoy-scoped baseline excludes the hidden volume's own backing
                // device: it is attached on purpose for the activation in progress.
                if is_own && self.scope_to_decoy {
                    continue;
                }
                findings.push(block_device_finding(
                    is_own,
                    "dm-crypt mapper",
                    &mapper_name,
                    &node,
                ));
            } else if name.starts_with("loop") {
                let backing = match self
                    .filesystem
                    .read_file_content(&entry.join("loop/backing_file"))
                {
                    Ok(backing) => backing.trim().to_string(),
                    Err(_) => continue,
                };
                if backing.is_empty() {
                    continue;
                }
                let node = format!("/dev/{name}");
                let is_own = own_devices.contains(name)
                    || own_sources
                        .iter()
                        .any(|source| source == &node || source == &backing);
                if is_own && self.scope_to_decoy {
                    continue;
                }
                findings.push(block_device_finding(is_own, "loop device", &backing, &node));
            }
        }

        Ok(findings)
    }

    /// What backs the configured hidden volume root, used to tell the hidden
    /// volume's own devices apart from any other open crypt mapper or loop
    /// device: the source device(s) `/proc/self/mountinfo` reports for the
    /// root, and the kernel names of the device each such mount sits on and of
    /// every device below it.
    ///
    /// The devices below are read through `slaves/`, and below a loop device
    /// over a block device into that device ([`blockdev::stack`]), so the loop
    /// device under a file container's crypt mapping, or under an LVM volume
    /// on that mapping, is named, and of a partition in the stack (a partition
    /// of a loop device) its disk is named too, since `/sys/block` lists the
    /// disk. The walk stops at a loop device over a file: the filesystem that
    /// holds the file is no device of the hidden volume.
    fn hidden_volume_backing(&self) -> (Vec<String>, BTreeSet<String>) {
        let Some(root) = self.hidden_root() else {
            return (Vec::new(), BTreeSet::new());
        };

        // Without the mount table no device is the hidden volume's own: each
        // open one is then reported as another, the stricter end.
        let Ok(mountinfo) = self.filesystem.read_file_bytes(Path::new(SELF_MOUNTINFO)) else {
            return (Vec::new(), BTreeSet::new());
        };

        // The shared parser decodes the kernel's octal escapes, so a hidden root
        // whose path holds a space or a backslash still finds its own entry.
        let mounts: Vec<_> = crate::filesystem::parse_mountinfo(&mountinfo)
            .into_iter()
            .filter(|entry| entry.mount_point == root)
            .collect();
        // A source that is not valid UTF-8 is compared in the kernel's escaped
        // form, never with a byte replaced.
        let sources = mounts
            .iter()
            .map(|entry| {
                crate::filesystem::mountinfo::escaped_text(entry.source.as_os_str().as_bytes())
            })
            .collect();
        let mut devices = BTreeSet::new();
        for mount in &mounts {
            let Some(top) = blockdev::device_of_mount(&self.filesystem, mount) else {
                continue;
            };
            for layer in blockdev::stack(&self.filesystem, &top, LoopFollow::BlockDevices) {
                if let Some(disk) = layer.partition.and_then(|partition| partition.disk) {
                    devices.insert(disk);
                }
                devices.insert(layer.name);
            }
        }
        (sources, devices)
    }

    /// Check for nails-related processes, distinguishing the real binary from an
    /// unrelated command that merely mentions "nails".
    ///
    /// A strong match (the process runs the NAILS binary, or was invoked as
    /// `nails`) is Critical: a hidden session's worker is still live. A weak
    /// match (any other command line that contains "nails", such as an editor on
    /// a config file, `grep`, `sed` or `tee`) is only Info, so routine use of the
    /// tool's name never produces a critical false positive.
    pub(super) fn check_nails_processes(&self) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        for ProcessMatch { strong, detail, .. } in self.filesystem.nails_process_matches()? {
            if strong {
                findings.push(
                    Finding::new(
                        Severity::Critical,
                        "process",
                        format!("NAILS process is running: {detail}"),
                    )
                    .with_fix_guidance("Stop all nails processes before deactivation"),
                );
            } else {
                findings.push(Finding::new(
                    Severity::Info,
                    "process",
                    format!("A process references NAILS on its command line: {detail}"),
                ));
            }
        }

        Ok(findings)
    }

    /// Check memory status (swap warnings)
    pub(super) fn check_memory_status(&self) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // Classify swap per device, matching the pre-flight check exactly: a disk
        // or file swap (or hibernation) can leak memory to persistent storage and
        // is critical; ephemeral encrypted swap warns; RAM-only zram passes.
        let posture = nails_base::preflight::classify_swap(&self.filesystem);
        match posture.severity {
            SwapSeverity::Pass => {}
            SwapSeverity::Warn => findings.push(
                Finding::new(
                    Severity::Warn,
                    "memory",
                    format!("Swap posture warning: {}", posture.findings.join("; ")),
                )
                .with_fix_guidance("Confirm the encrypted swap key is never persisted"),
            ),
            SwapSeverity::Fail => findings.push(
                Finding::new(
                    Severity::Critical,
                    "memory",
                    format!(
                        "Swap can leak memory to persistent storage: {}",
                        posture.findings.join("; ")
                    ),
                )
                .with_fix_guidance(
                    "Disable disk and file swap (swapoff -a) and hibernation; keep only RAM-only zram",
                ),
            ),
        }

        // Always add the RAM note as Info. A cold boot is the attack on RAM
        // the note guards against, never advice.
        findings.push(
            Finding::new(
                Severity::Info,
                "memory",
                "RAM keeps the session's data until power-off, and briefly after it",
            )
            .with_fix_guidance(format!(
                "Power off (in the hidden session: `{}`) and leave the machine off for a few \
                 minutes before handing it over",
                nails_base::next_step::sudo_line(
                    nails_base::next_step::NextStep::DeactivatePoweroff
                )
            )),
        );

        Ok(findings)
    }
}
/// Map a registry severity hint onto a verification severity.
fn map_artifact_severity(severity: ArtifactSeverity) -> Severity {
    match severity {
        ArtifactSeverity::Info => Severity::Info,
        ArtifactSeverity::Warn => Severity::Warn,
        ArtifactSeverity::Critical => Severity::Critical,
    }
}

/// Fix guidance for a leftover artifact, tailored to where it lives.
fn artifact_fix_guidance(artifact: &artifacts::Artifact, path: &Path) -> String {
    match artifact.scope {
        ArtifactScope::Runtime => runtime_fix_guidance(artifact.id, path),
        ArtifactScope::Decoy => {
            format!(
                "Trace on the decoy filesystem; remove it: rm -rf {}",
                path.display()
            )
        }
        ArtifactScope::HiddenRoot => format!(
            "Expected on the hidden volume while mounted; unmount it before handing over the machine ({})",
            path.display()
        ),
    }
}

/// What to do about a NAILS file left in RAM. `nails recover` removes what an
/// interrupted activation left; nothing removes the read-only rule a session
/// that did not end in a power-off left, the pieces the way back of an
/// earlier release left (this one has no way back), or the fixed paths of an
/// earlier release, but a power-off clears them all.
fn runtime_fix_guidance(id: &str, path: &Path) -> String {
    let path = path.display();
    match id {
        "runtime-copy-dir" => format!(
            "Leftover of an interrupted activation, in RAM; run `{}` on the decoy, \
             or power off (then confirm {path} is gone)",
            nails_base::next_step::sudo_line(nails_base::next_step::NextStep::Recover)
        ),
        "read-only-disks-rule" => format!(
            "Left by a session that did not end in a power-off, or by the way back of an \
             earlier release, in RAM; power off, or remove it as root: rm {path}"
        ),
        "boot-records-copy"
        | "boot-records-unit"
        | "boot-records-unit-link"
        | "boot-writer-dropin" => format!(
            "Left by the way back of an earlier release, whose login- and boot-record \
             step never ran on the decoy's start, in RAM, with /run possibly still \
             executable; power off, or as root remove it (rm -rf {path}) and, where the \
             decoy mounts /run noexec, run: mount -o remount,noexec /run"
        ),
        "nextroot-removal" => format!(
            "Left by the way back of an earlier release, whose decoy start did not run \
             systemd-tmpfiles, in RAM, with an empty /run/nextroot beside it; power off, or \
             remove both as root: rm {path}; rmdir /run/nextroot"
        ),
        "runtime-dir-legacy" | "pivot-staging-run-legacy" => format!(
            "Left by a session of an earlier release, in RAM; power off (then confirm {path} \
             is gone)"
        ),
        _ => format!("In RAM; power off (then confirm {path} is gone)"),
    }
}

/// Build a finding for an open crypt mapper or loop device.
fn block_device_finding(is_own: bool, kind: &str, label: &str, node: &str) -> Finding {
    if is_own {
        Finding::new(
            Severity::Info,
            "block-device",
            format!("Open {kind} backing the hidden volume: {label} ({node})"),
        )
        .with_fix_guidance(
            "Close it before handing over the machine (cryptsetup close / losetup -d)",
        )
    } else {
        Finding::new(
            Severity::Warn,
            "block-device",
            format!("Open {kind} not backing the hidden volume: {label} ({node})"),
        )
        .with_fix_guidance(format!(
            "An unexpected {kind} is open; close it if it is not in use ({node})"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `runtime-copy-dir` leftover is an interrupted activation's RAM copy,
    /// so its guidance is distinct from the bare fallback: it names the cause and
    /// offers `nails recover` on the decoy as the proper undo, not only a
    /// power-off. Dropping the arm would fall through to the generic `_` text,
    /// which says neither, so these assertions pin the per-id guidance contract.
    #[test]
    fn runtime_copy_dir_guidance_names_recover_and_the_interrupted_activation() {
        let path = Path::new("/run/overlay-runtime/copy");
        let guidance = runtime_fix_guidance("runtime-copy-dir", path);

        // The cause, which only this arm states.
        assert!(
            guidance.contains("Leftover of an interrupted activation"),
            "names the interrupted-activation cause: {guidance}"
        );
        // The `recover` remedy this arm offers (via the rendered sudo line),
        // which the generic fallback and the other arms do not mention.
        assert!(
            guidance.contains(" recover"),
            "offers the recover command: {guidance}"
        );
        // Still names the leftover path to confirm after a power-off.
        assert!(
            guidance.contains("/run/overlay-runtime/copy"),
            "names the leftover path: {guidance}"
        );
        // It must not collapse to the generic fallback wording.
        assert_ne!(
            guidance,
            format!(
                "In RAM; power off (then confirm {} is gone)",
                path.display()
            ),
            "runtime-copy-dir gets its own guidance, not the fallback"
        );
    }

    /// Each other kind of leftover names its own cause, not the bare
    /// fallback: the read-only rule a session that did not end in a power-off,
    /// the pieces of an earlier release's way back that way back, and the
    /// fixed paths of an earlier release that release.
    #[test]
    fn each_leftover_names_its_own_cause() {
        let path = Path::new("/run/x");
        let fallback = runtime_fix_guidance("anything-else", path);
        assert_eq!(fallback, "In RAM; power off (then confirm /run/x is gone)");
        for (id, cause) in [
            (
                "read-only-disks-rule",
                "Left by a session that did not end in a power-off",
            ),
            ("boot-records-copy", "login- and boot-record step"),
            ("boot-records-unit", "login- and boot-record step"),
            ("boot-records-unit-link", "login- and boot-record step"),
            ("boot-writer-dropin", "login- and boot-record step"),
            ("nextroot-removal", "did not run systemd-tmpfiles"),
            (
                "runtime-dir-legacy",
                "Left by a session of an earlier release",
            ),
            (
                "pivot-staging-run-legacy",
                "Left by a session of an earlier release",
            ),
        ] {
            let guidance = runtime_fix_guidance(id, path);
            assert!(guidance.contains(cause), "{id}: {guidance}");
            assert!(guidance.contains("/run/x"), "{id}: {guidance}");
            assert_ne!(guidance, fallback, "{id}");
        }
    }
}
