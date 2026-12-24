// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The cgroup v2 path of a process.

/// The cgroup v2 path (`/system.slice/foo.service`) in a `/proc/<pid>/cgroup`
/// body; `None` on a v1-only host.
pub fn v2_path(content: &str) -> Option<String> {
    content
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_v2_path_is_read_from_the_unified_line() {
        assert_eq!(
            v2_path("12:pids:/x\n0::/system.slice/a.service\n").as_deref(),
            Some("/system.slice/a.service")
        );
        assert_eq!(v2_path("12:pids:/x\n"), None);
    }
}
