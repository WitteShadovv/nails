// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Deep scan of user homes: shell histories, desktop recent-file lists and temp directories.

use super::*;
use nails_base::next_step::shell_word;

impl<F: Filesystem> Verifier<F> {
    /// Perform deep scan of temporary directories, user homes and shell history.
    pub(super) fn deep_scan(&self) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // 1. Temporary and log directories: recursively scan for nails-named
        //    files and directories, tolerating directories we cannot enter.
        let deep_scan_paths = ["/tmp", "/var/tmp", "/var/log"];
        for base_path in deep_scan_paths {
            // Inside the root, so a link in the image never leads to the
            // folders of the machine running verify.
            let Some(path_buf) = self.place(Path::new(base_path)) else {
                findings.push(not_resolved("Directory", Path::new(base_path)));
                continue;
            };
            let directory = self.filesystem.path_exists(&path_buf).and_then(|exists| {
                if exists {
                    self.filesystem.is_directory(&path_buf)
                } else {
                    Ok(false)
                }
            });
            if let Err(error) = &directory {
                findings.push(untold(
                    Severity::Warn,
                    "file",
                    &format!("Could not tell whether NAILS-related files are left in {base_path}"),
                    &path_buf,
                    error,
                ));
            }
            if matches!(directory, Ok(true)) {
                let scan = self
                    .filesystem
                    .scan_files_with_pattern(&path_buf, "nails")?;
                for file in scan.matches {
                    let name = file.file_name().unwrap_or_default();
                    if !named_after_nails(&name.to_string_lossy()) {
                        continue;
                    }
                    let shown = file.display();
                    // The kind only chooses the words: what does not say it is
                    // a directory is reported as a file.
                    let (found, fix) = if matches!(self.filesystem.is_directory(&file), Ok(true)) {
                        ("directory", self.directory_guidance(&file))
                    } else {
                        (
                            "file",
                            format!("Delete file: rm {}", shell_word(file.as_os_str())),
                        )
                    };
                    findings.push(
                        Finding::new(
                            Severity::Warn,
                            "file",
                            format!("NAILS-related {found} found: {shown}"),
                        )
                        .with_fix_guidance(fix),
                    );
                }
                for unreadable in scan.unreadable {
                    findings.push(Finding::new(
                        Severity::Info,
                        "file",
                        format!(
                            "Directory not checked (permission denied): {}",
                            unreadable.display()
                        ),
                    ));
                }
            }
        }

        // 2. Per-home history and desktop recency files.
        for home in self.user_homes() {
            findings.extend(self.scan_home(&home));
        }

        Ok(findings)
    }

    /// How to delete the directory `path`. One that holds something, or that
    /// cannot be listed, may be somebody's own, so its text says to look first.
    fn directory_guidance(&self, path: &Path) -> String {
        let path_word = shell_word(path.as_os_str());
        let held = self.filesystem.list_directory(path);
        if held.is_ok_and(|held| held.is_empty()) {
            format!("Delete the empty directory: rmdir {path_word}")
        } else {
            format!(
                "Look inside first: ls -lA {path_word}. Delete it only if nothing in it is yours: \
                 rm -r {path_word}"
            )
        }
    }

    /// Scan one user's home for shell history containing nails commands and for
    /// desktop recency files that name the configured hidden root. A file
    /// verify cannot look up or read is a warning that it cannot tell what the file
    /// holds ([`untold`]), and one that does not resolve inside the root of an
    /// offline scan, as a link that leads back through itself, is listed as
    /// not checked, as such a home is.
    fn scan_home(&self, home: &Path) -> Vec<Finding> {
        let mut findings = Vec::new();
        if self.place(home).is_none() {
            return vec![not_resolved("Home", home)];
        }

        for history in HISTORY_FILES {
            let path = home.join(history);
            let Some(probe) = self.place(&path) else {
                findings.push(not_resolved("Shell history", &path));
                continue;
            };
            let unread = |error| {
                untold(
                    Severity::Warn,
                    "file",
                    &format!(
                        "Could not tell whether the shell history {} contains nails commands",
                        path.display()
                    ),
                    &probe,
                    &error,
                )
            };
            match self.filesystem.path_exists(&probe) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    findings.push(unread(error));
                    continue;
                }
            }
            match self.read_lossy(&probe) {
                Ok((content, _)) if content.to_lowercase().contains("nails") => {
                    findings.push(
                        Finding::new(
                            Severity::Warn,
                            "file",
                            format!("Shell history contains nails commands: {}", path.display()),
                        )
                        .with_fix_guidance(format!(
                            "Edit history to remove nails commands: nano {}",
                            path.display()
                        )),
                    );
                }
                Ok((_, true)) => findings.push(beyond_limit(&format!(
                    "Could not tell whether the rest of the shell history {} contains nails \
                     commands",
                    path.display()
                ))),
                Ok((_, false)) => {}
                Err(error) => findings.push(unread(error)),
            }
        }

        // Desktop recency files only matter when they name the hidden root, so
        // there is nothing to look for where its path is not known, which the
        // areas not checked say.
        if let Some(hidden_root) = self.volume_path() {
            let needle = hidden_root.to_string_lossy().to_string();
            for recent in DESKTOP_RECENT_FILES {
                let path = home.join(recent);
                let Some(probe) = self.place(&path) else {
                    findings.push(not_resolved("Desktop recency file", &path));
                    continue;
                };
                match self.filesystem.path_exists(&probe) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        findings.push(untold(
                            Severity::Warn,
                            "file",
                            &format!(
                                "Could not tell whether the desktop recency file {} references \
                                 the hidden volume root",
                                path.display()
                            ),
                            &probe,
                            &error,
                        ));
                        continue;
                    }
                }
                let (content, more) = match self.read_lossy(&probe) {
                    Ok(read) => read,
                    Err(error) => {
                        findings.push(untold(
                            Severity::Warn,
                            "file",
                            &format!(
                                "Could not tell whether the desktop recency file {} references \
                                 the hidden volume root",
                                path.display()
                            ),
                            &probe,
                            &error,
                        ));
                        continue;
                    }
                };
                if names_path(&content, &needle) {
                    findings.push(
                        Finding::new(
                            Severity::Warn,
                            "file",
                            format!(
                                "Desktop recency file references the hidden volume root: {}",
                                path.display()
                            ),
                        )
                        .with_fix_guidance(format!(
                            "Remove the entry that names {} from {}",
                            needle,
                            path.display()
                        )),
                    );
                } else if more {
                    findings.push(beyond_limit(&format!(
                        "Could not tell whether the rest of the desktop recency file {} \
                         references the hidden volume root",
                        path.display()
                    )));
                }
            }
        }

        findings
    }

    /// The home directories to scan: root, every real login account from
    /// `/etc/passwd`, and `$SUDO_USER` when verify was run under sudo.
    ///
    /// Parsing `/etc/passwd` directly (rather than resolving a single user) is
    /// what makes the scan cover *every* user's history instead of the old
    /// hardcoded `/root` plus a bare `/home` history file that never exists. In an
    /// offline image scan the file is read from under the image root.
    fn user_homes(&self) -> Vec<PathBuf> {
        let mut homes: BTreeSet<PathBuf> = BTreeSet::new();
        // Root's home is always present and always worth scanning.
        homes.insert(PathBuf::from("/root"));

        let passwd = self.passwd_text();
        let accounts = passwd.lines().filter_map(login_account);
        homes.extend(accounts.map(|(_, home)| PathBuf::from(home)));

        // Prefer the invoking user's real home when running under sudo on the
        // live host; an offline scan has no meaningful live environment.
        if !self.is_offline()
            && let Some(sudo_user) = self.invoking_user.as_deref()
            && !sudo_user.is_empty()
        {
            for line in passwd.lines() {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() >= 7 && fields[0] == sudo_user && !fields[5].is_empty() {
                    homes.insert(PathBuf::from(fields[5]));
                }
            }
        }

        homes.into_iter().collect()
    }
}

/// Whether the file name `name` holds `nails` as a word of its own, in any case:
/// with no letter right before or after it. Every name NAILS gives a file is of
/// that kind (`nails.log`, `nails-pivot`), and `thumbnails` is not.
fn named_after_nails(name: &str) -> bool {
    let name = name.to_lowercase();
    let around: Vec<&str> = name.split("nails").collect();
    around.windows(2).any(|pair| {
        matches!(pair, [before, after]
            if !before.ends_with(char::is_alphabetic) && !after.starts_with(char::is_alphabetic))
    })
}

/// Whether the recent-files list `content` names `path`: as it is, or as a
/// list writes it ([`unescaped`]).
fn names_path(content: &str, path: &str) -> bool {
    content.contains(path) || unescaped(content).contains(path)
}

/// A recent-files list's `content` without the XML entities and the percent
/// escapes of a `file://` address.
pub(in crate::verify) fn unescaped(content: &str) -> String {
    let text = [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&apos;", "'"),
        ("&#39;", "'"),
    ]
    .iter()
    .fold(content.to_string(), |text, (entity, plain)| {
        text.replace(entity, plain)
    })
    .replace("&amp;", "&");
    let digit = |at: usize| {
        let byte = text.as_bytes().get(at)?;
        (*byte as char)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
    };
    let mut bytes = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(&byte) = text.as_bytes().get(at) {
        let escaped = (byte == b'%')
            .then(|| Some((digit(at + 1)? << 4) | digit(at + 2)?))
            .flatten();
        bytes.push(escaped.unwrap_or(byte));
        at += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// What the deep scan says of the decoy's `path`, a `what` (a directory or a
/// home) that does not resolve inside the root: it read nothing there.
fn not_resolved(what: &str, path: &Path) -> Finding {
    Finding::new(
        Severity::Info,
        "file",
        format!(
            "{what} not checked (it does not resolve inside the root): {}",
            path.display()
        ),
    )
}

/// What the deep scan says of a file that is longer than it reads, where the
/// part it read answers nothing: it cannot tell what `subject` asks.
fn beyond_limit(subject: &str) -> Finding {
    Finding::new(
        Severity::Warn,
        "file",
        format!(
            "{subject}: verify reads the first {} MiB of a file",
            TEXT_LIMIT >> 20
        ),
    )
}

/// The name and the home of the account on the `/etc/passwd` line `line` when
/// the scans read that home: of every account of uid 0, root's and any other,
/// and of every account from [`FIRST_LOGIN_UID`] on with a login shell.
pub(in crate::verify) fn login_account(line: &str) -> Option<(&str, &str)> {
    let fields: Vec<&str> = line.split(':').collect();
    let [user, _, uid, _, _, home, shell, ..] = fields[..] else {
        return None;
    };
    let uid = uid.parse::<u32>().ok()?;
    let login = uid == 0 || (uid >= FIRST_LOGIN_UID && is_login_shell(shell));
    (login && !home.is_empty()).then_some((user, home))
}

/// Whether `shell`, the last field of an `/etc/passwd` line, lets its account
/// log in: set, and neither `nologin` nor `false`.
fn is_login_shell(shell: &str) -> bool {
    !shell.is_empty() && !shell.ends_with("/nologin") && !shell.ends_with("/false")
}

#[cfg(test)]
mod tests {
    use super::{DESKTOP_RECENT_FILES, HISTORY_FILES, named_after_nails, names_path};
    use crate::artifacts::ARTIFACTS;
    use crate::residue_catalog::{self, Channel};

    /// The table of traces names every history and recent-files list the
    /// scan reads in a home, and no other.
    #[test]
    fn the_catalog_names_the_histories_the_scan_reads() {
        let named = |id: &str| match residue_catalog::class(id).unwrap().channel {
            Channel::Paths(paths) => paths.to_vec(),
            Channel::Mechanism(text) => panic!("{id} names no path: {text}"),
        };
        let read = |files: &[&str]| -> Vec<String> {
            files.iter().map(|file| format!("~/{file}")).collect()
        };
        assert_eq!(named("shell-history"), read(HISTORY_FILES));
        let every = [DESKTOP_RECENT_FILES, HISTORY_FILES].concat();
        assert_eq!(named("container-history"), read(&every));
    }

    #[test]
    fn a_name_that_only_contains_the_letters_is_not_nails() {
        for name in [
            "thumbnails",
            "Thumbnails",
            "fingernails.txt",
            "snails-box",
            "nailsmith",
            "\u{fc}nails",
            "nail",
            "",
        ] {
            assert!(!named_after_nails(name), "{name}");
        }
        for name in [
            "nails",
            "NAILS",
            "nails.log.1",
            "nails-gui",
            "nails-init",
            "nails-notify.desktop",
            ".nails.toml.tmp",
            "nails_core-0a1b",
            "nails2",
            "core.nails.0.zst",
            "_run_data_nails.0.crash",
            "nix-build-nails-0.4.0.drv-0",
            "thumbnails of nails",
            "\u{fffd}nails\u{fffd}",
        ] {
            assert!(named_after_nails(name), "{name}");
        }
    }

    /// The names come from the table of the traces NAILS can leave, those of
    /// earlier releases included.
    #[test]
    fn every_name_nails_gives_a_file_is_found() {
        let names: Vec<&str> = ARTIFACTS
            .iter()
            .flat_map(|artifact| artifact.value.split('/'))
            .filter(|name| name.to_lowercase().contains("nails"))
            .collect();
        assert!(names.len() >= 5, "{names:?}");
        for name in names {
            assert!(named_after_nails(name), "{name}");
        }
    }

    #[test]
    fn a_path_is_found_as_a_recent_files_list_writes_it() {
        for (content, path) in [
            ("<bookmark href=\"file:///mnt/data/x.odt\"/>", "/mnt/data"),
            (
                "<bookmark href=\"file:///mnt/my%20disk/x\"/>",
                "/mnt/my disk",
            ),
            (
                "<bookmark href=\"file:///mnt/a&amp;b/%C3%BC\"/>",
                "/mnt/a&b/\u{fc}",
            ),
            ("<volume>/mnt/it&apos;s</volume>", "/mnt/it's"),
        ] {
            assert!(names_path(content, path), "{content}");
        }
        for content in [
            "",
            "file:///mnt/dat%",
            "file:///mnt/dat%6",
            "file:///mnt/dat%zz",
        ] {
            assert!(!names_path(content, "/mnt/data"), "{content}");
        }
    }
}
