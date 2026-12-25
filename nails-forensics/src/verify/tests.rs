// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests for forensic verification system

use super::Verifier;
use super::types::{Finding, ScanDepth, Severity, StateFileStatus, VerifyResult, VerifyStatus};
use crate::MockFilesystem;
use crate::filesystem::PathKind;

/// A `/proc/self/mountinfo` line for a populated `/run/nextroot`: the next
/// root an interrupted entry left behind.
#[cfg(test)]
fn nextroot_line() -> String {
    "30 1 0:50 / /run/nextroot rw,relatime - overlay overlay \
     rw,lowerdir=/,upperdir=/mnt/hidden/root/upper,workdir=/mnt/hidden/root/work\n"
        .to_string()
}

/// A config-aware verifier (hidden root `/mnt/hidden`, no active state) over a
/// crafted `/proc/self/mountinfo`, used to exercise the upperdir overlay scan.
#[cfg(test)]
fn overlay_verifier(mountinfo: &str) -> (MockFilesystem, Verifier<MockFilesystem>) {
    let fs = MockFilesystem::new();
    fs.mock_add_file("/proc/self/mountinfo", mountinfo);
    let config = crate::config::Config {
        hidden_volume_root: std::path::PathBuf::from("/mnt/hidden"),
        ..crate::config::Config::default()
    };
    let verifier = Verifier::with_config(fs.clone(), config, None, StateFileStatus::NotChecked);
    (fs, verifier)
}

/// Make `root` in `fs` the mount point of a decoy image: a folder that holds
/// the image's `/etc`. An offline scan refuses a root without one.
#[cfg(test)]
fn decoy_image(fs: &MockFilesystem, root: &str) {
    fs.mock_set_path_type(root, PathKind::Dir);
    fs.mock_set_path_type(&format!("{root}/etc"), PathKind::Dir);
}

/// The captured scene's hidden root (`/fixture/mnt/hidden root`, printed with
/// `\040`) is backed by `/dev/mapper/vault`: that open mapper is the hidden
/// volume's own, reported at Info, not as a foreign second volume.
#[test]
fn captured_hidden_root_mapper_is_recognised_as_its_own() {
    use std::path::{Path, PathBuf};
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        &crate::kernel_fixtures::userns("mountinfo-hidden-root.txt"),
    );
    fs.mock_set_directory_contents(
        Path::new("/sys/block"),
        vec![PathBuf::from("/sys/block/dm-2")],
    );
    fs.mock_set_file_content("/sys/block/dm-2/dm/uuid", "CRYPT-LUKS2-abc-vault\n");
    fs.mock_set_file_content("/sys/block/dm-2/dm/name", "vault\n");
    let config = crate::config::Config {
        hidden_volume_root: PathBuf::from("/fixture/mnt/hidden root"),
        ..crate::config::Config::default()
    };
    let result = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked)
        .run(false)
        .unwrap();

    let vault = result
        .findings
        .iter()
        .find(|f| f.category == "block-device")
        .expect("the open mapper is reported");
    assert_eq!(vault.severity, Severity::Info, "{}", vault.message);
    assert!(vault.message.contains("backing the hidden volume"));
}

// ========================================================================
// Data Structure Tests
// ========================================================================

#[test]
fn test_finding_creation() {
    let finding = Finding::new(Severity::Critical, "mount", "Test message");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.category, "mount");
    assert_eq!(finding.message, "Test message");
    assert_eq!(finding.fix_guidance, None);
}

#[test]
fn test_finding_with_fix_guidance() {
    let finding = Finding::new(Severity::Warn, "file", "Artifact found")
        .with_fix_guidance("Run 'nails deactivate'");

    assert_eq!(
        finding.fix_guidance,
        Some("Run 'nails deactivate'".to_string())
    );
}

#[test]
fn test_verify_result_secure() {
    let result = VerifyResult::secure(ScanDepth::Standard);
    assert_eq!(result.status, VerifyStatus::Secure);
    assert!(result.findings.is_empty());
    assert_eq!(result.scan_depth, ScanDepth::Standard);
}

#[test]
fn test_verify_result_new() {
    let findings = vec![Finding::new(Severity::Info, "test", "Test finding")];
    let result = VerifyResult::new(VerifyStatus::Warning, findings.clone(), ScanDepth::Deep);

    assert_eq!(result.status, VerifyStatus::Warning);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.scan_depth, ScanDepth::Deep);
    assert_eq!(result.state_file_status, StateFileStatus::NotChecked);
}

#[test]
fn test_verify_result_new_config_aware_includes_state_file_status() {
    let result = VerifyResult::new_config_aware(
        VerifyStatus::Secure,
        vec![],
        ScanDepth::Standard,
        4,
        StateFileStatus::Missing {
            path: std::path::PathBuf::from("/mnt/hidden/state.json"),
        },
    );

    assert!(result.config_aware);
    assert_eq!(result.config_paths_checked, 4);
    assert_eq!(
        result.state_file_status,
        StateFileStatus::Missing {
            path: std::path::PathBuf::from("/mnt/hidden/state.json")
        }
    );
}

#[test]
fn test_severity_ordering() {
    // Verify severity variants exist
    let _info = Severity::Info;
    let _warn = Severity::Warn;
    let _critical = Severity::Critical;
}

#[test]
fn test_verify_status_variants() {
    // Verify status variants exist
    let _secure = VerifyStatus::Secure;
    let _warning = VerifyStatus::Warning;
    let _critical = VerifyStatus::Critical;
}

#[test]
fn test_scan_depth_variants() {
    // Verify scan depth variants exist
    let _standard = ScanDepth::Standard;
    let _deep = ScanDepth::Deep;
}

// ========================================================================
// Verifier Tests
// ========================================================================

#[test]
fn test_comprehensive_scan_with_all_check_types() {
    let (fs, verifier) = overlay_verifier(&nextroot_line());

    // Set up findings from all check types
    fs.mock_set_path_exists("/run/nails", true); // file (runtime artifact)
    fs.mock_set_swap_enabled(true); // memory
    fs.mock_set_path_exists("/root/.bash_history", true); // deep scan

    let result = verifier.run(true).unwrap();
    assert_eq!(result.status, VerifyStatus::Critical);
    assert_eq!(result.scan_depth, ScanDepth::Deep);

    // Verify all categories are present
    let categories: std::collections::HashSet<_> = result
        .findings
        .iter()
        .map(|f| f.category.as_str())
        .collect();
    assert!(categories.contains("session"));
    assert!(categories.contains("file"));
    assert!(categories.contains("memory"));
}

// ========================================================================
// Acceptance Criteria Tests (Story AC: 9)
// ========================================================================

#[test]
fn test_clean_system_returns_secure() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        "1 0 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n",
    );
    let verifier = Verifier::new(fs);

    let result = verifier.run(false).unwrap();
    // System is secure even with info-level memory warnings
    assert_eq!(result.status, VerifyStatus::Secure);

    // Memory check always returns RAM warning (Info level)
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].severity, Severity::Info);
    assert_eq!(result.findings[0].category, "memory");

    assert_eq!(result.scan_depth, ScanDepth::Standard);
}

#[test]
fn test_deep_scan_flag_sets_scan_depth() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs);

    let result = verifier.run(true).unwrap();
    assert_eq!(result.scan_depth, ScanDepth::Deep);
}

// ========================================================================
// JSON Serialization Tests
// ========================================================================

#[test]
fn test_finding_serializes_to_json() {
    let finding =
        Finding::new(Severity::Critical, "mount", "Test message").with_fix_guidance("Fix this");

    let json = serde_json::to_string(&finding).unwrap();
    assert!(json.contains("\"severity\":\"Critical\""));
    assert!(json.contains("\"category\":\"mount\""));
    assert!(json.contains("\"message\":\"Test message\""));
    assert!(json.contains("\"fix_guidance\":\"Fix this\""));
}

#[test]
fn test_verify_result_serializes_to_json() {
    let findings = vec![Finding::new(Severity::Warn, "file", "Artifact found")];
    let result = VerifyResult::new(VerifyStatus::Warning, findings, ScanDepth::Deep);

    let json = serde_json::to_string(&result).unwrap();
    assert!(json.contains("\"status\":\"Warning\""));
    assert!(json.contains("\"scan_depth\":\"Deep\""));
    assert!(json.contains("\"findings\""));
    assert!(json.contains("\"state_file_status\""));
}

#[test]
fn test_finding_without_fix_guidance_omits_field() {
    let finding = Finding::new(Severity::Info, "test", "Message");
    let json = serde_json::to_string(&finding).unwrap();

    // Field should be omitted if None
    assert!(!json.contains("fix_guidance"));
}

// ========================================================================
// Verification Check Tests
// ========================================================================

/// The whole captured hidden-root scene, unedited: every overlay whose upper
/// lies on the hidden root is a leftover, including the `/nix/store` one a
/// later `/nix` overlay shadows.
#[test]
fn captured_hidden_root_overlays_are_all_reported() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        &crate::kernel_fixtures::userns("mountinfo-hidden-root.txt"),
    );
    let config = crate::config::Config {
        hidden_volume_root: std::path::PathBuf::from("/fixture/mnt/hidden root"),
        ..crate::config::Config::default()
    };
    let result = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked)
        .run(false)
        .unwrap();

    let mounts: Vec<&str> = result
        .findings
        .iter()
        .filter(|f| f.category == "mount" && f.severity == Severity::Critical)
        .map(|f| f.message.as_str())
        .collect();
    for target in ["/fixture/home", "/fixture/nix/store", "/fixture/nix"] {
        assert!(
            mounts
                .iter()
                .any(|m| m.contains(&format!("Leftover overlay at {target}:"))),
            "{target} is reported: {mounts:?}"
        );
    }
    assert_eq!(mounts.len(), 3, "one finding per overlay: {mounts:?}");
}

#[test]
fn test_overlay_with_its_upper_on_the_hidden_volume_is_critical() {
    let (_fs, verifier) = overlay_verifier(
        "30 1 0:50 / /home rw,relatime - overlay overlay \
         rw,lowerdir=/home,upperdir=/mnt/hidden/root/upper,workdir=/mnt/hidden/root/work\n",
    );
    let result = verifier.run(false).unwrap();
    assert_eq!(
        result.status,
        VerifyStatus::Critical,
        "{:?}",
        result.findings
    );
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.category == "mount" && f.message.contains("Leftover overlay at /home")),
        "{:?}",
        result.findings
    );
}

#[test]
fn test_overlay_with_foreign_upperdir_is_not_flagged() {
    // An overlay whose upper layer is not on the hidden volume is somebody
    // else's overlay and must not be attributed to NAILS.
    let (_fs, verifier) = overlay_verifier(
        "30 1 0:50 / /var rw,relatime - overlay overlay \
         rw,lowerdir=/var,upperdir=/opt/other/upper,workdir=/opt/other/work\n",
    );
    let result = verifier.run(false).unwrap();
    assert!(
        result.findings.iter().all(|f| f.category != "mount"),
        "a foreign-upperdir overlay must not be flagged: {:?}",
        result.findings
    );
}

#[test]
fn test_offline_scan_finds_planted_indicator_and_skips_live_checks() {
    use crate::filesystem::ProcessMatch;

    // A read-only decoy image mounted at /mnt/decoy with a leftover /run/nails.
    let fs = MockFilesystem::new();
    decoy_image(&fs, "/mnt/decoy");
    fs.mock_set_path_exists("/mnt/decoy/run/nails", true);
    // A live NAILS process and a hidden-volume overlay that an offline scan must
    // ignore: they describe the machine running verify, not the image.
    fs.mock_set_nails_process_matches(vec![ProcessMatch {
        pid: 7,
        strong: true,
        detail: "live worker".to_string(),
    }]);
    fs.mock_add_file("/proc/self/mountinfo", &nextroot_line());

    let config = crate::config::Config {
        hidden_volume_root: std::path::PathBuf::from("/mnt/hidden"),
        ..crate::config::Config::default()
    };
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked)
        .offline_under(std::path::PathBuf::from("/mnt/decoy"));

    let result = verifier.run(false).unwrap();

    // The planted runtime artifact under the image root is found...
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.category == "file" && f.message.contains("/run/nails")),
        "offline scan missed the planted indicator: {:?}",
        result.findings
    );
    // ...while the live process and mount checks are skipped entirely.
    assert!(
        result
            .findings
            .iter()
            .all(|f| f.category != "process" && f.category != "mount"),
        "offline scan reported a live-only finding: {:?}",
        result.findings
    );
    assert!(
        result
            .areas_not_checked
            .iter()
            .any(|area| area.contains("offline image scan")),
        "offline scan did not disclose its skipped areas: {:?}",
        result.areas_not_checked
    );
}

#[test]
fn test_artifact_file_detection() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up leftover runtime artifacts from the shared registry (both on the
    // /run tmpfs, so both carry the Warn severity).
    fs.mock_set_path_exists("/run/nails", true);
    fs.mock_set_path_exists("/run/nails-pivot", true);

    let result = verifier.run(false).unwrap();
    assert_eq!(result.status, VerifyStatus::Warning);

    let file_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "file")
        .collect();
    assert_eq!(file_findings.len(), 2);

    for finding in file_findings {
        assert_eq!(finding.severity, Severity::Warn);
        assert!(finding.message.contains("Artifact file found"));
        assert!(finding.fix_guidance.is_some());
    }
}

#[test]
fn test_memory_status_with_swap_enabled() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Enable swap
    fs.mock_set_swap_enabled(true);

    let result = verifier.run(false).unwrap();

    let memory_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "memory")
        .collect();
    assert_eq!(memory_findings.len(), 2); // swap warning + RAM warning

    // Check swap finding: a plain disk partition can leak memory, so it is
    // reported as Critical (not Info), matching the pre-flight classification.
    let swap_finding = memory_findings
        .iter()
        .find(|f| f.message.contains("Swap can leak memory"))
        .unwrap();
    assert_eq!(swap_finding.severity, Severity::Critical);
    assert!(swap_finding.fix_guidance.is_some());

    // Check RAM warning
    let ram_finding = memory_findings
        .iter()
        .find(|f| f.message.contains("RAM keeps"))
        .unwrap();
    assert_eq!(ram_finding.severity, Severity::Info);
}

#[test]
fn test_memory_status_with_swap_disabled() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Swap is disabled by default
    let result = verifier.run(false).unwrap();

    let memory_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "memory")
        .collect();
    assert_eq!(memory_findings.len(), 1); // only RAM warning

    let ram_finding = &memory_findings[0];
    assert!(ram_finding.message.contains("RAM keeps"));
    assert!(
        ram_finding
            .fix_guidance
            .as_deref()
            .is_some_and(|fix| fix.contains(" deactivate`") && !fix.contains("--")),
        "{ram_finding:?}"
    );
    assert_eq!(ram_finding.severity, Severity::Info);
}

#[test]
fn test_deep_scan_finds_history_files() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up history files
    fs.mock_set_path_exists("/root/.bash_history", true);
    fs.mock_set_path_exists("/root/.zsh_history", true);

    let result = verifier.run(true).unwrap();
    assert_eq!(result.scan_depth, ScanDepth::Deep);

    let history_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.message.contains("shell history"))
        .collect();
    assert_eq!(history_findings.len(), 2);

    // They are there and give no text, so verify cannot tell what they hold.
    for finding in history_findings {
        assert_eq!(finding.severity, Severity::Warn);
        assert_eq!(finding.category, "file");
    }
}

#[test]
fn test_multiple_critical_findings() {
    // A populated next root and a leftover session plan.
    let (fs, verifier) = overlay_verifier(&nextroot_line());
    fs.mock_set_path_exists("/run/overlay-runtime/plan.json", true);

    let result = verifier.run(false).unwrap();
    assert_eq!(result.status, VerifyStatus::Critical);

    let critical_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .collect();
    assert!(critical_findings.len() >= 2);
}

#[test]
fn test_status_determination_priority() {
    // Set up both critical (overlay) and warning (runtime artifact) findings.
    let (fs, verifier) = overlay_verifier(&nextroot_line());
    fs.mock_set_path_exists("/run/nails", true); // Warning (runtime artifact)

    let result = verifier.run(false).unwrap();
    // Critical takes precedence over Warning
    assert_eq!(result.status, VerifyStatus::Critical);
}

// ========================================================================
// Acceptance Criteria Tests (Story AC: 9)
// ========================================================================

#[test]
fn test_ac9_clean_system_secure_message_exit_0() {
    // AC: Given verify runs and system is clean
    // When no overlays mounted, no artifacts found
    // Then output "SECURE", exit code 0
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        "1 0 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n",
    );
    let verifier = Verifier::new(fs);

    let result = verifier.run(false).unwrap();

    // System should be secure
    assert_eq!(result.status, VerifyStatus::Secure);

    // In CLI, this would translate to exit code 0
    // (We verify this behavior in CLI integration tests)
}

#[test]
fn test_ac9_overlay_mounted_critical_exit_1() {
    // AC: Given verify runs and finds artifacts
    // When overlay mounts exist
    // Then output "CRITICAL" with list, exit code 1
    let (_fs, verifier) = overlay_verifier(&nextroot_line());

    let result = verifier.run(false).unwrap();

    // System should be critical
    assert_eq!(result.status, VerifyStatus::Critical);

    // Should have at least one critical finding
    let critical_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .collect();
    assert!(!critical_findings.is_empty());

    // Findings should include fix guidance
    for finding in critical_findings {
        assert!(finding.fix_guidance.is_some());
    }
}

#[test]
fn test_ac9_artifact_file_found_critical_with_guidance() {
    // AC: Given verify runs and finds a decoy-side artifact
    // Then the finding is critical and includes fix guidance
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // The staged /etc/nixos symlink is a decoy-side, critical leak.
    fs.mock_set_path_exists("/etc/nixos/nails/configuration.nix", true);

    let result = verifier.run(false).unwrap();

    let file_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| {
            f.category == "file" && f.message.contains("/etc/nixos/nails/configuration.nix")
        })
        .collect();

    assert_eq!(file_findings.len(), 1);
    assert_eq!(file_findings[0].severity, Severity::Critical);
    assert!(file_findings[0].fix_guidance.is_some());
    assert!(
        file_findings[0]
            .fix_guidance
            .as_ref()
            .unwrap()
            .contains("rm")
    );
}

#[test]
fn test_ac9_deep_scan_additional_checks() {
    // AC: Given verify runs with --deep
    // Then additional checks run: /tmp scan, history scan, log scan
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    fs.mock_set_path_exists("/root/.bash_history", true);
    fs.mock_set_path_exists("/root/.zsh_history", true);

    let result = verifier.run(true).unwrap();

    // Deep scan should find history files
    let history_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.message.contains("shell history"))
        .collect();

    assert!(history_findings.len() >= 2);
    assert_eq!(result.scan_depth, ScanDepth::Deep);
}

#[test]
fn test_ac9_json_output_valid() {
    // AC: Given verify runs with --json
    // Then output is valid JSON with findings array
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    fs.mock_set_path_exists("/run/nails", true);

    let result = verifier.run(false).unwrap();

    // Serialize to JSON
    let json = serde_json::to_string(&result).unwrap();

    // Parse back to verify validity
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

    // Verify structure
    assert!(parsed.get("status").is_some());
    assert!(parsed.get("findings").is_some());
    assert!(parsed.get("scan_depth").is_some());

    // Verify findings is an array
    assert!(parsed["findings"].is_array());
    assert!(!parsed["findings"].as_array().unwrap().is_empty());
}

#[test]
fn test_ac9_multiple_findings_all_reported() {
    // AC: Test multiple findings all reported
    // Set up multiple findings: two session leftovers plus two artifacts.
    let (fs, verifier) = overlay_verifier(&nextroot_line());
    fs.mock_set_path_exists("/run/overlay-runtime/plan.json", true);
    fs.mock_set_path_exists("/run/nails", true);
    fs.mock_set_path_exists("/mnt/nails-pivot", true);

    let result = verifier.run(false).unwrap();

    // Should have multiple findings
    // At least: 2 mounts + 2 files + 1 memory = 5
    assert!(result.findings.len() >= 5);

    // Verify categories are diverse
    let categories: std::collections::HashSet<_> = result
        .findings
        .iter()
        .map(|f| f.category.as_str())
        .collect();
    assert!(categories.len() >= 2); // at least mount and file
}

// ========================================================================
// New Functionality Tests (Post-Code Review Fixes)
// ========================================================================

#[test]
fn test_process_check_detects_running_nails() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // No nails process running
    let result = verifier.run(false).unwrap();
    let process_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "process")
        .collect();
    assert_eq!(process_findings.len(), 0);

    // Nails process is running
    fs.mock_set_nails_process_matches(vec![crate::filesystem::ProcessMatch {
        pid: 1,
        strong: true,
        detail: "the binary is running".to_string(),
    }]);
    let result = verifier.run(false).unwrap();
    let process_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "process")
        .collect();
    assert_eq!(process_findings.len(), 1);
    assert_eq!(process_findings[0].severity, Severity::Critical);
    assert!(process_findings[0].fix_guidance.is_some());
}

#[test]
fn test_history_file_content_checking() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up history file with nails commands
    fs.mock_set_path_exists("/root/.bash_history", true);
    fs.mock_set_file_content(
        "/root/.bash_history",
        "nails activate\nls\nnails deactivate\n",
    );

    let result = verifier.run(true).unwrap();

    // Should find the history file with nails commands
    let history_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.message.contains("Shell history contains nails commands"))
        .collect();
    assert_eq!(history_findings.len(), 1);
    assert_eq!(history_findings[0].severity, Severity::Warn);
    assert!(
        history_findings[0]
            .fix_guidance
            .as_ref()
            .unwrap()
            .contains("nano")
    );
}

#[test]
fn test_history_file_without_nails_commands() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up history file without nails commands
    fs.mock_set_path_exists("/root/.bash_history", true);
    fs.mock_set_file_content("/root/.bash_history", "ls\ncd /home\nmkdir test\n");

    let result = verifier.run(true).unwrap();

    // Should NOT find warnings for nails commands (though might find info about file existence)
    let nails_warnings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| {
            f.category == "file" && f.message.contains("Shell history contains nails commands")
        })
        .collect();
    assert_eq!(nails_warnings.len(), 0);
}

#[test]
fn test_recursive_directory_scan_finds_nails_files() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up /tmp directory with nails files
    fs.mock_set_path_exists("/tmp", true);
    fs.mock_set_path_type("/tmp", PathKind::Dir);

    // Mock pattern search to find nails files
    fs.mock_set_files_with_pattern(
        "/tmp",
        "nails",
        &[
            std::path::Path::new("/tmp/nails.log"),
            std::path::Path::new("/tmp/nails.toml"),
            std::path::Path::new("/tmp/cache/nails.tmp"),
        ],
    );

    let result = verifier.run(true).unwrap();

    // Should find all nails files
    let nails_file_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "file" && f.message.contains("NAILS-related file found"))
        .collect();
    assert_eq!(nails_file_findings.len(), 3);

    // Verify all findings have fix guidance
    for finding in nails_file_findings {
        assert!(finding.fix_guidance.is_some());
        assert!(
            finding
                .fix_guidance
                .as_ref()
                .unwrap()
                .starts_with("Delete file:")
        );
    }
}

#[test]
fn test_deep_scan_combines_all_checks() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up all types of findings
    fs.mock_set_nails_process_matches(vec![crate::filesystem::ProcessMatch {
        pid: 1,
        strong: true,
        detail: "the binary is running".to_string(),
    }]); // Process
    fs.mock_set_path_exists("/root/.bash_history", true);
    fs.mock_set_file_content("/root/.bash_history", "nails activate\n"); // History
    fs.mock_set_path_exists("/tmp", true);
    fs.mock_set_path_type("/tmp", PathKind::Dir);
    fs.mock_set_files_with_pattern("/tmp", "nails", &[std::path::Path::new("/tmp/nails.log")]); // Files

    let result = verifier.run(true).unwrap();

    // Should have findings from multiple sources
    assert!(result.findings.len() >= 3);

    // Verify categories
    let categories: std::collections::HashSet<_> = result
        .findings
        .iter()
        .map(|f| f.category.as_str())
        .collect();
    assert!(categories.contains("process"));
    assert!(categories.contains("file"));
}

#[test]
fn test_exit_code_2_for_verification_errors() {
    // This test documents that errors return exit code 2
    // Actual CLI testing would require integration tests
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs);

    // Normal verification succeeds
    assert!(verifier.run(false).is_ok());

    // If it fails, CLI should exit with code 2 (documented in CLI code)
}

// ========================================================================
// Additional Coverage Tests
// ========================================================================

#[test]
fn test_history_file_exists_but_unreadable() {
    // Tests the error path when history file exists but can't be read (lines 362-375)
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up history file that exists but has no content set (will trigger read error)
    fs.mock_set_path_exists("/root/.bash_history", true);
    // Don't set file content - this will cause read_file_content to return an error

    let result = verifier.run(true).unwrap();

    // A history nobody read is no clean one: a warning, so the exit code is 10.
    let unread: Vec<_> = result
        .findings
        .iter()
        .filter(|f| {
            f.message
                .contains("Could not tell whether the shell history")
        })
        .collect();
    assert_eq!(unread.len(), 1);
    assert_eq!(unread[0].severity, Severity::Warn);
    assert!(unread[0].fix_guidance.is_some());
}

#[test]
fn test_deep_scan_multiple_history_files_with_content() {
    // History under root and under a real login account from /etc/passwd are both
    // scanned; the old hardcoded bare-`/home` history file (which never exists) is
    // gone, so a real user's home must be discovered from passwd.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n\
         alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
         daemon:x:2:2:daemon:/usr/sbin:/usr/sbin/nologin\n",
    );
    let verifier = Verifier::new(fs.clone());

    fs.mock_set_path_exists("/root/.bash_history", true);
    fs.mock_set_file_content("/root/.bash_history", "nails activate\nls\n");

    fs.mock_set_path_exists("/root/.zsh_history", true);
    fs.mock_set_file_content("/root/.zsh_history", "NAILS deactivate\ncd /home\n");

    fs.mock_set_path_exists("/home/alice/.bash_history", true);
    fs.mock_set_file_content("/home/alice/.bash_history", "nails status\n");

    let result = verifier.run(true).unwrap();

    // Should find all three history files with nails commands.
    let history_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.message.contains("Shell history contains nails commands"))
        .collect();
    assert_eq!(history_findings.len(), 3, "{:?}", history_findings);

    // All should be warnings with fix guidance
    for finding in history_findings {
        assert_eq!(finding.severity, Severity::Warn);
        assert!(finding.fix_guidance.is_some());
    }
}

/// zsh writes a character outside ASCII in an encoding of its own, so a
/// history is seldom UTF-8, and an old `/etc/passwd` can hold a name in
/// Latin-1. Neither hides a nails command from the scan.
#[test]
fn test_deep_scan_reads_a_history_and_a_passwd_that_are_not_utf8() {
    let fs = MockFilesystem::new();
    fs.mock_set_path_exists("/etc/passwd", true);
    fs.mock_set_file_bytes(
        "/etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\n\
          alice:x:1000:1000:J\xfcrgen:/home/alice:/bin/zsh\n",
    );
    fs.mock_set_path_exists("/home/alice/.zsh_history", true);
    fs.mock_set_file_bytes(
        "/home/alice/.zsh_history",
        b": 1:0;echo \xc3\x83\xbc\n: 2:0;nails activate\n",
    );

    let result = Verifier::new(fs).run(true).unwrap();
    let found: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.message.contains("/home/alice/.zsh_history"))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].severity, Severity::Warn);
    assert!(
        found[0].message.contains("contains nails commands"),
        "{found:?}"
    );
}

/// The deep scan reads fish's history as it reads bash's and zsh's.
#[test]
fn test_deep_scan_reads_the_fish_history() {
    let fs = MockFilesystem::new();
    let history = "/root/.local/share/fish/fish_history";
    fs.mock_set_path_exists(history, true);
    fs.mock_set_file_content(history, "- cmd: nails activate\n  when: 1\n");

    let result = Verifier::new(fs).run(true).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.severity == Severity::Warn && f.message.contains(history)),
        "{:?}",
        result.findings
    );
}

#[test]
fn test_deep_scan_all_temp_directories() {
    // Test that deep scan checks all temp directories
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    // Set up all deep scan paths as directories
    fs.mock_set_path_exists("/tmp", true);
    fs.mock_set_path_type("/tmp", PathKind::Dir);
    fs.mock_set_path_exists("/var/tmp", true);
    fs.mock_set_path_type("/var/tmp", PathKind::Dir);
    fs.mock_set_path_exists("/var/log", true);
    fs.mock_set_path_type("/var/log", PathKind::Dir);

    // Mock pattern search results for each directory
    fs.mock_set_files_with_pattern(
        "/tmp",
        "nails",
        &[std::path::Path::new("/tmp/nails-test.log")],
    );
    fs.mock_set_files_with_pattern(
        "/var/tmp",
        "nails",
        &[std::path::Path::new("/var/tmp/nails-cache")],
    );
    fs.mock_set_files_with_pattern(
        "/var/log",
        "nails",
        &[std::path::Path::new("/var/log/nails.log")],
    );

    let result = verifier.run(true).unwrap();

    // Should find files from all three directories
    let nails_file_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.message.contains("NAILS-related file found"))
        .collect();
    assert_eq!(nails_file_findings.len(), 3);
}

#[test]
fn test_non_overlay_mounts_are_not_reported_as_overlay_findings() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs.clone());

    fs.mock_set_mounted(std::path::Path::new("/home"), true);

    let result = verifier.run(false).unwrap();

    assert!(result.findings.iter().all(|f| f.category != "mount"));
}

#[test]
fn test_verify_flags_every_registry_path_artifact() {
    // Every artifact in the shared registry that resolves to a filesystem path
    // and the activation path creates must be flagged by verify when it is left
    // behind. Absolute paths plus hidden-root paths (resolved against the
    // configured hidden volume root) are all covered here.
    use crate::artifacts;
    use crate::config::Config;
    use std::path::PathBuf;

    let fs = MockFilesystem::new();
    let hidden_root = PathBuf::from("/mnt/data");
    let config = Config {
        hidden_volume_root: hidden_root.clone(),
        ..Config::default()
    };

    let mut expected: Vec<PathBuf> = Vec::new();
    for artifact in artifacts::ARTIFACTS {
        if let Some(path) = artifact.resolve_path(&hidden_root) {
            fs.mock_set_path_exists(path.to_str().unwrap(), true);
            expected.push(path);
        }
    }
    assert!(
        !expected.is_empty(),
        "registry must contain path-type artifacts"
    );

    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();

    for path in &expected {
        let display = path.display().to_string();
        assert!(
            result.findings.iter().any(|f| f.message.contains(&display)),
            "verify did not flag registry artifact at {display}"
        );
    }
}

#[test]
fn the_registry_names_the_module_link_init_stages() {
    // The staged module source is the link `nails init` creates in the root
    // overlay's upper, so a verify run with the hidden volume mounted finds it.
    let root = std::path::Path::new("/mnt/hidden");
    let staged = root.join("root/upper/etc/nixos/nails/configuration.nix");
    assert_eq!(
        crate::artifacts::artifact("nixos-module-source")
            .unwrap()
            .resolve_path(root),
        Some(staged)
    );
}

#[test]
fn test_block_device_scan_is_silent_without_sysblock() {
    // When /sys/block is unavailable (offline scan, container, or a mock without
    // the fixture) the crypt/loop scan must stay quiet rather than erroring.
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs);

    let result = verifier.run(false).unwrap();
    assert!(result.findings.iter().all(|f| f.category != "block-device"));
}

#[test]
fn test_block_device_scan_flags_foreign_crypt_and_reports_own_as_info() {
    use crate::config::Config;
    use std::path::{Path, PathBuf};

    let fs = MockFilesystem::new();
    let hidden_root = PathBuf::from("/mnt/data");
    let config = Config {
        hidden_volume_root: hidden_root,
        ..Config::default()
    };

    // The hidden volume is backed by /dev/mapper/data.
    fs.mock_set_file_content(
        "/proc/self/mountinfo",
        "36 35 254:0 / /mnt/data rw,relatime shared:1 - ext4 /dev/mapper/data rw\n",
    );

    // /sys/block lists two crypt mappers and one loop device.
    fs.mock_set_directory_contents(
        Path::new("/sys/block"),
        vec![
            PathBuf::from("/sys/block/dm-0"),
            PathBuf::from("/sys/block/dm-1"),
            PathBuf::from("/sys/block/loop0"),
        ],
    );
    // dm-0 = the hidden volume's own mapper ("data").
    fs.mock_set_file_content("/sys/block/dm-0/dm/uuid", "CRYPT-LUKS2-abc-data\n");
    fs.mock_set_file_content("/sys/block/dm-0/dm/name", "data\n");
    // dm-1 = an unrelated crypt mapper with an arbitrary neutral name.
    fs.mock_set_file_content("/sys/block/dm-1/dm/uuid", "CRYPT-LUKS2-def-vault\n");
    fs.mock_set_file_content("/sys/block/dm-1/dm/name", "vault\n");
    // loop0 = an unrelated attached loop device.
    fs.mock_set_file_content(
        "/sys/block/loop0/loop/backing_file",
        "/home/user/other.img\n",
    );

    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();

    let block_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "block-device")
        .collect();
    assert_eq!(block_findings.len(), 3);

    let own = block_findings
        .iter()
        .find(|f| f.message.contains("/dev/mapper/data"))
        .expect("own mapper reported");
    assert_eq!(own.severity, Severity::Info);
    assert!(own.message.contains("backing the hidden volume"));

    let foreign_crypt = block_findings
        .iter()
        .find(|f| f.message.contains("/dev/mapper/vault"))
        .expect("foreign mapper reported");
    assert_eq!(foreign_crypt.severity, Severity::Warn);
    assert!(
        foreign_crypt
            .message
            .contains("not backing the hidden volume")
    );

    let foreign_loop = block_findings
        .iter()
        .find(|f| f.message.contains("/dev/loop0"))
        .expect("foreign loop device reported");
    assert_eq!(foreign_loop.severity, Severity::Warn);
    assert!(foreign_loop.message.contains("other.img"));
}

/// The VeraCrypt application gives its mapping no uuid up to 1.26.29 and one
/// of its own from 1.26.30 on. Both are open encrypted volumes. A mapping
/// without a uuid under another name is not taken for one.
#[test]
fn test_block_device_scan_reports_a_volume_the_veracrypt_application_opened() {
    let fs = MockFilesystem::new();
    fs.mock_set_directory_contents(
        std::path::Path::new("/sys/block"),
        ["dm-0", "dm-1", "dm-2"]
            .map(|name| std::path::PathBuf::from(format!("/sys/block/{name}")))
            .to_vec(),
    );
    for (dm, uuid, name) in [
        ("dm-0", "\n", "veracrypt1\n"),
        ("dm-1", "VERACRYPT-7-veracrypt2\n", "veracrypt2\n"),
        ("dm-2", "\n", "other\n"),
    ] {
        fs.mock_set_file_content(&format!("/sys/block/{dm}/dm/uuid"), uuid);
        fs.mock_set_file_content(&format!("/sys/block/{dm}/dm/name"), name);
    }

    let result = Verifier::new(fs).run(false).unwrap();
    let block = block_device_findings(&result);
    assert_eq!(block.len(), 2, "{block:?}");
    for name in ["veracrypt1", "veracrypt2"] {
        let found = block
            .iter()
            .find(|f| f.message.contains(&format!("/dev/mapper/{name}")))
            .expect("the open volume is reported");
        assert_eq!(found.severity, Severity::Warn, "{found:?}");
    }
}

/// A hidden volume in a LUKS file container, as `cryptsetup open` attaches
/// one: the mapping `data` (dm-0) reads from the loop device loop0 over the
/// container file, which sysfs shows in dm-0's `slaves/`. loop1 is a second
/// loop device over another file. Each device's directory is under
/// `/sys/block`, and each `slaves/` entry is a link to one of them.
fn luks_file_container_fs(
    slave: &str,
    slave_target: &str,
) -> (MockFilesystem, crate::config::Config) {
    use crate::Filesystem;
    use crate::config::Config;
    use std::path::{Path, PathBuf};

    let fs = MockFilesystem::new();
    let config = Config {
        hidden_volume_root: PathBuf::from("/mnt/data"),
        ..Config::default()
    };
    fs.mock_set_file_content(
        "/proc/self/mountinfo",
        "36 35 254:0 / /mnt/data rw,relatime shared:1 - ext4 /dev/mapper/data rw\n",
    );
    fs.mock_set_directory_contents(
        Path::new("/sys/block"),
        vec![
            PathBuf::from("/sys/block/dm-0"),
            PathBuf::from("/sys/block/loop0"),
            PathBuf::from("/sys/block/loop1"),
        ],
    );
    fs.mock_set_file_content("/sys/block/dm-0/dev", "254:0\n");
    fs.mock_set_file_content("/sys/block/dm-0/dm/uuid", "CRYPT-LUKS2-abc-data\n");
    fs.mock_set_file_content("/sys/block/dm-0/dm/name", "data\n");
    let link = format!("/sys/block/dm-0/slaves/{slave}");
    fs.create_symlink(Path::new(slave_target), Path::new(&link))
        .unwrap();
    fs.mock_set_directory_contents(
        Path::new("/sys/block/dm-0/slaves"),
        vec![PathBuf::from(link)],
    );
    fs.mock_set_file_content("/sys/block/loop0/dev", "7:0\n");
    fs.mock_set_file_content("/sys/block/loop0/loop/backing_file", "/run/blk/data.img\n");
    fs.mock_set_file_content("/sys/block/loop1/dev", "7:1\n");
    fs.mock_set_file_content("/sys/block/loop1/loop/backing_file", "/data.img\n");
    (fs, config)
}

fn block_device_findings(result: &VerifyResult) -> Vec<&Finding> {
    result
        .findings
        .iter()
        .filter(|f| f.category == "block-device")
        .collect()
}

#[test]
fn test_block_device_scan_counts_the_loop_under_the_own_mapper_as_own() {
    let (fs, config) = luks_file_container_fs("loop0", "/sys/block/loop0");
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();
    let block = block_device_findings(&result);
    assert_eq!(block.len(), 3, "{block:?}");

    // The loop device the mapping reads from backs the hidden volume as the
    // mapping does: Info, with the same advice to close it.
    let own_loop = block
        .iter()
        .find(|f| f.message.contains("/dev/loop0"))
        .expect("the container's loop device is reported");
    assert_eq!(own_loop.severity, Severity::Info, "{own_loop:?}");
    assert_eq!(
        own_loop.message,
        "Open loop device backing the hidden volume: /run/blk/data.img (/dev/loop0)"
    );
    let own_mapper = block
        .iter()
        .find(|f| f.message.contains("/dev/mapper/data"))
        .expect("the mapping is reported");
    assert_eq!(own_mapper.severity, Severity::Info, "{own_mapper:?}");

    // A loop device no device of the hidden volume reads from still warns.
    let other = block
        .iter()
        .find(|f| f.message.contains("/dev/loop1"))
        .expect("the other loop device is reported");
    assert_eq!(other.severity, Severity::Warn, "{other:?}");
    assert_eq!(
        other.message,
        "Open loop device not backing the hidden volume: /data.img (/dev/loop1)"
    );
}

#[test]
fn test_decoy_scoped_baseline_leaves_out_the_loop_under_the_own_mapper() {
    let (fs, config) = luks_file_container_fs("loop0", "/sys/block/loop0");
    let verifier =
        Verifier::with_config(fs, config, None, StateFileStatus::NotChecked).scoped_to_decoy();
    let result = verifier.run(false).unwrap();
    let block = block_device_findings(&result);
    // Only the other loop device is left: the mapping and the loop device it
    // reads from are attached on purpose for the activation.
    assert_eq!(block.len(), 1, "{block:?}");
    assert!(block[0].message.contains("/dev/loop1"), "{block:?}");
    assert_eq!(block[0].severity, Severity::Warn);
}

#[test]
fn test_block_device_scan_counts_the_disk_of_a_partition_under_the_own_mapper() {
    // The mapping reads from the first partition of loop0 (`losetup -P`), and
    // `/sys/block` lists the loop device, not its partition.
    let (fs, config) = luks_file_container_fs("loop0p1", "/sys/block/loop0/loop0p1");
    fs.mock_set_file_content("/sys/block/loop0/loop0p1/dev", "259:0\n");
    fs.mock_set_file_content("/sys/block/loop0/loop0p1/partition", "1\n");
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();
    let block = block_device_findings(&result);
    let own_loop = block
        .iter()
        .find(|f| f.message.contains("/dev/loop0"))
        .expect("the partitioned loop device is reported");
    assert_eq!(own_loop.severity, Severity::Info, "{own_loop:?}");
    let other = block
        .iter()
        .find(|f| f.message.contains("/dev/loop1"))
        .expect("the other loop device is reported");
    assert_eq!(other.severity, Severity::Warn, "{other:?}");
}

#[test]
fn test_block_device_scan_counts_a_mapper_below_the_mounted_one_as_own() {
    use crate::Filesystem;
    use std::path::{Path, PathBuf};

    // An LVM volume (dm-1) on the container's mapping (dm-0), mounted at the
    // hidden root: the crypt mapping is below the mounted device, named by no
    // mount, and still the hidden volume's.
    let (fs, config) = luks_file_container_fs("loop0", "/sys/block/loop0");
    fs.mock_set_file_content(
        "/proc/self/mountinfo",
        "36 35 254:1 / /mnt/data rw,relatime shared:1 - ext4 /dev/mapper/vg-hidden rw\n",
    );
    fs.mock_set_directory_contents(
        Path::new("/sys/block"),
        vec![
            PathBuf::from("/sys/block/dm-0"),
            PathBuf::from("/sys/block/dm-1"),
            PathBuf::from("/sys/block/loop0"),
            PathBuf::from("/sys/block/loop1"),
        ],
    );
    fs.mock_set_file_content("/sys/block/dm-1/dev", "254:1\n");
    fs.mock_set_file_content("/sys/block/dm-1/dm/uuid", "LVM-abcdef\n");
    fs.mock_set_file_content("/sys/block/dm-1/dm/name", "vg-hidden\n");
    fs.create_symlink(
        Path::new("/sys/block/dm-0"),
        Path::new("/sys/block/dm-1/slaves/dm-0"),
    )
    .unwrap();
    fs.mock_set_directory_contents(
        Path::new("/sys/block/dm-1/slaves"),
        vec![PathBuf::from("/sys/block/dm-1/slaves/dm-0")],
    );
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();
    let block = block_device_findings(&result);
    for own in ["/dev/mapper/data", "/dev/loop0"] {
        let finding = block
            .iter()
            .find(|f| f.message.contains(own))
            .unwrap_or_else(|| panic!("{own} is reported: {block:?}"));
        assert_eq!(finding.severity, Severity::Info, "{finding:?}");
    }
    let other = block
        .iter()
        .find(|f| f.message.contains("/dev/loop1"))
        .expect("the other loop device is reported");
    assert_eq!(other.severity, Severity::Warn, "{other:?}");
}

// ========================================================================
// Config-Aware and State-Aware Verification Tests
// ========================================================================

#[test]
fn test_verify_with_config_is_config_aware() {
    use crate::config::Config;

    let fs = MockFilesystem::new();
    let config = Config::default();
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);

    let result = verifier.run(false).unwrap();
    assert!(result.config_aware);
    // Should have checked at least hidden_volume_root, log_path, state_file_path
    assert!(result.config_paths_checked >= 3);
}

#[test]
fn test_verify_without_config_not_config_aware() {
    let fs = MockFilesystem::new();
    let verifier = Verifier::new(fs);

    let result = verifier.run(false).unwrap();
    assert!(!result.config_aware);
    assert_eq!(result.config_paths_checked, 0);
}

#[test]
fn test_verify_detects_config_specific_hidden_volume() {
    use crate::config::Config;
    use std::path::PathBuf;

    let fs = MockFilesystem::new();
    let config = Config {
        hidden_volume_root: PathBuf::from("/mnt/test-hidden"),
        ..Config::default()
    };

    // Mark hidden volume as accessible
    fs.mock_set_path_exists("/mnt/test-hidden", true);

    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();

    let config_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "config" && f.message.contains("Hidden volume"))
        .collect();
    assert_eq!(config_findings.len(), 1);
    assert_eq!(config_findings[0].severity, Severity::Warn);
}

#[test]
fn test_verify_ignores_defaulted_install_dir_without_marker() {
    use crate::config::Config;

    // No config/override: the hidden root defaults to the binary's own install
    // directory. On a read-only store install that directory exists (and may sit
    // on its own device), but it carries no NAILS marker, so it is the program's
    // install location, not a mounted hidden volume, and must not be flagged.
    let install_dir = crate::config::derive_hidden_volume_root();
    let fs = MockFilesystem::new();
    fs.mock_set_path_exists(install_dir.to_str().unwrap(), true);
    // Give it its own device to mimic a dedicated /nix/store image; the missing
    // marker alone must keep it from being reported.
    fs.mock_set_device_id(std::path::Path::new("/"), 1);
    fs.mock_set_device_id(&install_dir, 42);
    let config = Config {
        hidden_volume_root: install_dir,
        ..Config::default()
    };
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();
    let hits: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "config" && f.message.contains("Hidden volume"))
        .collect();
    assert!(
        hits.is_empty(),
        "a defaulted install dir without a NAILS marker must not be flagged: {hits:?}"
    );
}

#[test]
fn test_verify_flags_defaulted_root_when_attached_marked_volume() {
    use crate::config::Config;

    // The binary lives on the hidden volume itself (the normal NAILS layout), so
    // the defaulted root *is* the hidden volume: mounted on its own device and
    // carrying a marker. That genuine exposure must still be reported.
    let root = crate::config::derive_hidden_volume_root();
    let marker = root.join(crate::artifacts::STATE_FILE_NAME);
    let fs = MockFilesystem::new();
    fs.mock_set_path_exists(root.to_str().unwrap(), true);
    fs.mock_set_path_exists(marker.to_str().unwrap(), true);
    fs.mock_set_mounted(&root, true);
    fs.mock_set_device_id(std::path::Path::new("/"), 1);
    fs.mock_set_device_id(&root, 42);
    let config = Config {
        hidden_volume_root: root,
        ..Config::default()
    };
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();
    let hits: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "config" && f.message.contains("Hidden volume"))
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "an attached, marked hidden volume must be flagged"
    );
    assert_eq!(hits[0].severity, Severity::Warn);
}

#[test]
fn test_verify_detects_state_file_exists() {
    use crate::config::Config;
    use std::path::PathBuf;

    let fs = MockFilesystem::new();
    let config = Config {
        state_file_path: PathBuf::from("/mnt/hidden/state.json"),
        ..Config::default()
    };

    fs.mock_set_path_exists("/mnt/hidden/state.json", true);

    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();

    let state_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "config" && f.message.contains("State file exists"))
        .collect();
    assert_eq!(state_findings.len(), 1);
}

#[test]
fn test_verify_state_inactive_no_state_findings() {
    use crate::state::StateFile;

    let fs = MockFilesystem::new();
    let state = StateFile::default(); // Inactive

    let config = crate::config::Config::default();
    let verifier = Verifier::with_config(fs, config, Some(state), StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();

    let state_findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "state")
        .collect();
    assert!(state_findings.is_empty());
}

fn writable_mount_findings(result: &crate::verify::VerifyResult) -> Vec<&Finding> {
    result
        .findings
        .iter()
        .filter(|f| f.category == "mount" && f.message.contains("Writable non-overlay decoy mount"))
        .collect()
}

#[test]
fn test_verify_writable_decoy_check_is_inactive_only() {
    // The same writable root, but with no active state, is not flagged: a
    // writable decoy root is expected when nothing is hidden.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        "23 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
    );
    let config = crate::config::Config::default();
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();
    assert!(writable_mount_findings(&result).is_empty());
}

// ========================================================================
// Mount-Table Scan for Leftover NAILS Scaffolding
// ========================================================================

// ========================================================================
// Decoy-Scoped Pre-Activation Baseline Tests
// ========================================================================

/// Fixture shared by the decoy-scope tests: a configured hidden root at
/// `/mnt/hidden` that is attached (mounted on `/dev/mapper/data`) with its own
/// on-volume files present, exactly as it is during a pre-activation baseline.
#[cfg(test)]
fn attached_hidden_volume_fs() -> (MockFilesystem, crate::config::Config) {
    use crate::config::Config;
    use std::path::{Path, PathBuf};

    let fs = MockFilesystem::new();
    let config = Config {
        hidden_volume_root: PathBuf::from("/mnt/hidden"),
        state_file_path: PathBuf::from("/mnt/hidden/state.json"),
        ..Config::default()
    };

    // The hidden volume is mounted on its own crypt mapper for the activation.
    fs.mock_set_mounted(Path::new("/mnt/hidden"), true);
    fs.mock_set_path_exists("/mnt/hidden", true);
    fs.mock_set_file_content(
        "/proc/self/mountinfo",
        "36 35 254:0 / /mnt/hidden rw,relatime shared:1 - ext4 /dev/mapper/data rw\n",
    );

    // Its own on-volume files exist (the registry's hidden-root artifacts).
    fs.mock_set_path_exists("/mnt/hidden/config/nails.toml", true);
    fs.mock_set_path_exists("/mnt/hidden/state.json", true);
    fs.mock_set_path_exists("/mnt/hidden/logs/nails.log", true);
    fs.mock_set_path_exists("/mnt/hidden/reports", true);

    // /sys/block lists the hidden volume's own backing mapper.
    fs.mock_set_directory_contents(
        Path::new("/sys/block"),
        vec![PathBuf::from("/sys/block/dm-0")],
    );
    fs.mock_set_file_content("/sys/block/dm-0/dm/uuid", "CRYPT-LUKS2-abc-data\n");
    fs.mock_set_file_content("/sys/block/dm-0/dm/name", "data\n");

    (fs, config)
}

#[test]
fn test_plain_host_scan_reports_hidden_volume_path_as_self_inflicted() {
    // A plain host scan of an attached hidden volume (state unknown) reports the
    // hidden volume itself — the defect the decoy baseline must not reproduce.
    let (fs, config) = attached_hidden_volume_fs();
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked);
    let result = verifier.run(false).unwrap();

    assert!(
        result
            .findings
            .iter()
            .any(|f| f.message.contains("Hidden volume path is accessible")),
        "plain scan is expected to self-report the hidden volume path"
    );
}

#[test]
fn test_decoy_scoped_baseline_suppresses_self_inflicted_findings() {
    // Scoping the same scan to the decoy must drop every finding about the hidden
    // volume itself: its mount, its on-volume files, its path, its state file and
    // its own backing device. Nothing is self-inflicted, so the baseline is clean.
    let (fs, config) = attached_hidden_volume_fs();
    let verifier =
        Verifier::with_config(fs, config, None, StateFileStatus::NotChecked).scoped_to_decoy();
    let result = verifier.run(false).unwrap();

    assert_eq!(
        result.status,
        VerifyStatus::Secure,
        "a decoy baseline over nothing but the attached hidden volume must be clean: {:?}",
        result.findings
    );
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.message.contains("hidden root still mounted")),
        "the deliberately attached hidden root must not be flagged: {:?}",
        result.findings
    );
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.message.contains("Hidden volume path is accessible")
                || f.message.contains("State file exists")),
        "hidden-volume path and state file must be suppressed: {:?}",
        result.findings
    );
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.category == "file" && f.message.contains("/mnt/hidden/")),
        "hidden-root artifact files must be skipped: {:?}",
        result.findings
    );
    assert!(
        !result.findings.iter().any(|f| f.category == "block-device"),
        "the hidden volume's own backing device must not be listed: {:?}",
        result.findings
    );
}

#[test]
fn test_decoy_scoped_baseline_still_catches_real_decoy_leak_and_foreign_device() {
    use std::path::{Path, PathBuf};

    // The decoy scope only excludes the hidden volume itself: a genuine trace on
    // the decoy and a *second*, unexpected crypt mapper are still reported.
    let (fs, config) = attached_hidden_volume_fs();
    // A runtime leftover on the decoy root.
    fs.mock_set_path_exists("/run/nails", true);
    // A second crypt mapper with an arbitrary neutral name (a different hidden
    // volume), plus the own mapper that must stay suppressed.
    fs.mock_set_directory_contents(
        Path::new("/sys/block"),
        vec![
            PathBuf::from("/sys/block/dm-0"),
            PathBuf::from("/sys/block/dm-1"),
        ],
    );
    fs.mock_set_file_content("/sys/block/dm-1/dm/uuid", "CRYPT-LUKS2-def-vault\n");
    fs.mock_set_file_content("/sys/block/dm-1/dm/name", "vault\n");

    let verifier =
        Verifier::with_config(fs, config, None, StateFileStatus::NotChecked).scoped_to_decoy();
    let result = verifier.run(false).unwrap();

    assert!(
        result
            .findings
            .iter()
            .any(|f| f.category == "file" && f.message.contains("/run/nails")),
        "a decoy-side runtime leftover must still be reported: {:?}",
        result.findings
    );
    let block: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "block-device")
        .collect();
    assert_eq!(
        block.len(),
        1,
        "only the foreign mapper is reported, not the own one: {block:?}"
    );
    assert!(block[0].message.contains("/dev/mapper/vault"));
    assert_eq!(block[0].severity, Severity::Warn);
}

// ========================================================================
// Deep-scan journal leak search
// ========================================================================

use super::journal::FakeJournalReader;

/// A config-aware deep verifier over an empty mock filesystem, with the journal
/// reader replaced by `reader`, run at the given depth.
#[cfg(test)]
fn journal_verifier(reader: FakeJournalReader) -> Verifier<MockFilesystem> {
    let config = crate::config::Config {
        hidden_volume_root: std::path::PathBuf::from("/mnt/hidden"),
        ..crate::config::Config::default()
    };
    Verifier::with_config(
        MockFilesystem::new(),
        config,
        None,
        StateFileStatus::NotChecked,
    )
    .with_journal_reader(Box::new(reader))
}

#[test]
fn deep_scan_reports_journal_tool_name_hits() {
    let reader = FakeJournalReader::with_entries([
        "sudo[123]: root : COMMAND=/mnt/hidden/control nails activate",
    ]);
    let result = journal_verifier(reader).run(true).unwrap();

    let journal: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "journal")
        .collect();
    assert!(
        journal.iter().any(|f| f.message.contains("the tool name")),
        "the tool-name leak must be reported: {journal:?}"
    );
    assert!(journal.iter().all(|f| f.severity == Severity::Warn));
    assert_eq!(result.status, VerifyStatus::Warning);
}

#[test]
fn deep_scan_reports_journal_backend_and_hidden_path_hits() {
    let reader = FakeJournalReader::with_entries([
        "cryptsetup: activating device for /mnt/hidden",
        "systemd: mounting /mnt/hidden",
    ]);
    let result = journal_verifier(reader).run(true).unwrap();

    let journal: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "journal")
        .collect();
    assert!(
        journal
            .iter()
            .any(|f| f.message.contains("the backend unlock command")),
        "the cryptsetup leak must be reported: {journal:?}"
    );
    assert!(
        journal
            .iter()
            .any(|f| f.message.contains("the hidden volume mount path")),
        "the hidden volume path leak must be reported: {journal:?}"
    );
}

#[test]
fn deep_scan_clean_journal_reports_no_journal_findings() {
    let reader =
        FakeJournalReader::with_entries(["systemd: Started Daily apt download activities."]);
    let result = journal_verifier(reader).run(true).unwrap();

    assert!(
        result.findings.iter().all(|f| f.category != "journal"),
        "a clean journal must produce no journal findings: {:?}",
        result.findings
    );
    // The journal was searched, so the honest not-checked note is the scoped one.
    assert!(
        result
            .areas_not_checked
            .iter()
            .any(|a| a.contains("beyond the known leak tokens")),
        "a searched journal must be noted as scoped: {:?}",
        result.areas_not_checked
    );
}

/// The note names the volume's path only when the search looked for it.
#[test]
fn a_searched_journal_names_the_volume_path_only_when_it_is_known() {
    let note = |verifier: Verifier<MockFilesystem>| {
        let areas = verifier.run(true).unwrap().areas_not_checked;
        let mut notes = areas
            .into_iter()
            .filter(|area| area.contains("beyond the known leak tokens"));
        let note = notes.next().expect("the journal was searched");
        assert_eq!(notes.next(), None);
        note
    };
    let reader = || FakeJournalReader::with_entries(["systemd: Started a timer."]);
    assert!(note(journal_verifier(reader())).contains("hidden volume path"));
    let unknown = Verifier::new(MockFilesystem::new()).with_journal_reader(Box::new(reader()));
    assert_eq!(
        note(unknown),
        "the systemd journal beyond the known leak tokens (tool name, backend command names)"
    );
}

#[test]
fn standard_scan_does_not_search_the_journal() {
    // Even with a reader that would match, a non-deep scan never greps it.
    let reader = FakeJournalReader::with_entries(["nails activate"]);
    let result = journal_verifier(reader).run(false).unwrap();

    assert!(result.findings.iter().all(|f| f.category != "journal"));
    assert!(
        result
            .areas_not_checked
            .iter()
            .any(|a| a == "the systemd journal (not searched by verify)"),
        "a standard scan must note the journal as unsearched: {:?}",
        result.areas_not_checked
    );
}

#[test]
fn deep_scan_unreadable_journal_is_reported_as_not_checked() {
    let reader = FakeJournalReader::unreadable("permission denied");
    let result = journal_verifier(reader).run(true).unwrap();

    assert!(
        result.findings.iter().all(|f| f.category != "journal"),
        "an unreadable journal must not fabricate findings: {:?}",
        result.findings
    );
    assert!(
        result
            .areas_not_checked
            .iter()
            .any(|a| a == "the systemd journal (not searched by verify)"),
        "an unreadable journal must be noted as unsearched: {:?}",
        result.areas_not_checked
    );
}

#[test]
fn offline_scan_never_searches_the_journal() {
    // An offline image scan has no live journald; the reader must be untouched.
    let reader = FakeJournalReader::unreadable("must not be called offline");
    let fs = MockFilesystem::new();
    decoy_image(&fs, "/mnt/image");
    let config = crate::config::Config {
        hidden_volume_root: std::path::PathBuf::from("/mnt/hidden"),
        ..crate::config::Config::default()
    };
    let verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked)
        .with_journal_reader(Box::new(reader))
        .offline_under(std::path::PathBuf::from("/mnt/image"));
    let result = verifier.run(true).unwrap();

    assert!(result.findings.iter().all(|f| f.category != "journal"));
    // The image's volume path is the configured one, so no area says that
    // verify does not know it.
    let unknown = "verify does not know that path";
    assert!(
        result
            .areas_not_checked
            .iter()
            .all(|a| !a.contains(unknown)),
        "{:?}",
        result.areas_not_checked
    );
}

#[test]
fn session_leftovers_are_critical_on_the_decoy() {
    let (fs, verifier) = overlay_verifier(&nextroot_line());
    fs.mock_set_path_exists("/run/overlay-runtime/plan.json", true);
    fs.mock_set_path_exists(
        "/run/systemd/system.control/systemd-soft-reboot.service",
        true,
    );
    fs.mock_set_path_exists("/run/systemd/system", true);
    fs.mock_set_path_type("/run/systemd/system", PathKind::Dir);
    fs.mock_set_directory_contents(
        std::path::Path::new("/run/systemd/system"),
        vec![
            std::path::PathBuf::from("/run/systemd/system/overlay-runtime-monitor.service"),
            std::path::PathBuf::from("/run/systemd/system/mnt-data-root-decoy-.mount.d"),
            std::path::PathBuf::from("/run/systemd/system/home-.mount.d"),
        ],
    );
    // The drop-in that quieted the carried filesystems' mount units, and one
    // of the same name with other content, which is not the session's.
    fs.mock_add_file(
        "/run/systemd/system/mnt-data-root-decoy-.mount.d/zz-overlay-runtime.conf",
        "[Mount]\nLogLevelMax=notice\n",
    );
    fs.mock_add_file(
        "/run/systemd/system/home-.mount.d/zz-overlay-runtime.conf",
        "[Mount]\nLogLevelMax=debug\n",
    );
    let result = verifier.run(false).unwrap();
    let session: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "session")
        .collect();
    assert_eq!(session.len(), 5, "{session:?}");
    assert!(
        session.iter().any(|f| f.message.starts_with(
            "the session's runtime guard \
             /run/systemd/system/mnt-data-root-decoy-.mount.d/zz-overlay-runtime.conf is left"
        )),
        "{session:?}"
    );
    assert!(session.iter().all(|f| f.severity == Severity::Critical));
    assert!(session.iter().all(|f| f.fix_guidance.is_some()));
    assert_eq!(result.status, VerifyStatus::Critical);
}

/// The timeout guard left on the decoy makes its next hung soft-reboot power
/// off instead of switching by force: a session leftover like the others.
#[test]
fn a_timeout_guard_left_on_the_decoy_is_critical() {
    let (fs, verifier) = overlay_verifier("");
    let guard = "/run/systemd/system/soft-reboot.target.d/zz-overlay-runtime.conf";
    fs.mock_set_path_exists(guard, true);
    let result = verifier.run(false).unwrap();
    let session: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "session")
        .collect();
    assert_eq!(session.len(), 1, "{session:?}");
    assert_eq!(
        session[0].message,
        format!(
            "the session's runtime guard {guard} is left: soft-reboot.target runs changed \
             until the next boot"
        )
    );
    assert_eq!(session[0].severity, Severity::Critical);
    assert!(session[0].fix_guidance.is_some());
}

#[test]
fn a_skip_drop_in_left_on_the_decoy_is_critical() {
    use nails_base::old_session::{DROPIN_NAME, SKIP_TEXT};
    let (fs, verifier) = overlay_verifier("");
    // The skip of a decoy disk's mount, and the administrator's own drop-in
    // of that name for another unit, which is no skip.
    let dir = std::path::Path::new("/run/systemd/system");
    fs.mock_set_path_exists(dir.to_str().unwrap(), true);
    fs.mock_set_path_type(dir.to_str().unwrap(), PathKind::Dir);
    let skipped = dir.join("srv-data.mount.d");
    let own = dir.join("nginx.service.d");
    fs.mock_set_directory_contents(dir, vec![skipped.clone(), own.clone()]);
    fs.mock_set_file_content(skipped.join(DROPIN_NAME).to_str().unwrap(), SKIP_TEXT);
    fs.mock_set_file_content(
        own.join(DROPIN_NAME).to_str().unwrap(),
        "[Service]\nRestart=always\n",
    );
    let result = verifier.run(false).unwrap();
    let findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "session")
        .collect();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].severity, Severity::Critical);
    assert!(
        findings[0]
            .message
            .contains("srv-data.mount is skipped whenever it starts"),
        "{findings:?}"
    );
    assert!(findings[0].fix_guidance.is_some());
}

#[test]
fn a_runtime_mask_left_on_the_decoy_only_warns() {
    let (fs, verifier) = overlay_verifier("");
    // A swap mask in the runtime unit directory, and a boot-loader mask in
    // the control directory that outranks /etc, where the entry writes it.
    for (dir, unit) in [
        ("/run/systemd/system", "swap.target"),
        (
            "/run/systemd/system.control",
            "systemd-boot-random-seed.service",
        ),
    ] {
        fs.mock_set_path_exists(dir, true);
        fs.mock_set_path_type(dir, PathKind::Dir);
        let mask = std::path::Path::new(dir).join(unit);
        fs.mock_set_directory_contents(std::path::Path::new(dir), vec![mask.clone()]);
        crate::Filesystem::create_symlink(&fs, std::path::Path::new("/dev/null"), &mask).unwrap();
        fs.mock_set_is_symlink(mask.to_str().unwrap(), true);
    }
    let result = verifier.run(false).unwrap();
    let findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "session")
        .collect();
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(findings.iter().all(|f| f.severity == Severity::Warn));
    assert!(
        findings[1]
            .message
            .contains("systemd-boot-random-seed.service is masked at runtime"),
        "{findings:?}"
    );
}

#[test]
fn a_generator_mask_left_on_the_decoy_only_warns() {
    let (fs, verifier) = overlay_verifier("");
    // The GPT auto-generator's mask in the runtime generator directory, where
    // the entry writes it, beside a generator of the administrator's own,
    // which is no mask.
    let dir = std::path::Path::new("/run/systemd/system-generators");
    fs.mock_set_path_exists(dir.to_str().unwrap(), true);
    fs.mock_set_path_type(dir.to_str().unwrap(), PathKind::Dir);
    let mask = dir.join("systemd-gpt-auto-generator");
    let own = dir.join("local-generator");
    fs.mock_set_directory_contents(dir, vec![mask.clone(), own.clone()]);
    crate::Filesystem::create_symlink(&fs, std::path::Path::new("/dev/null"), &mask).unwrap();
    fs.mock_set_is_symlink(mask.to_str().unwrap(), true);
    fs.mock_set_path_exists(own.to_str().unwrap(), true);
    let result = verifier.run(false).unwrap();
    let findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.category == "session")
        .collect();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].severity, Severity::Warn);
    assert!(
        findings[0].message.contains(
            "systemd-gpt-auto-generator is masked at runtime \
             (/run/systemd/system-generators/systemd-gpt-auto-generator)"
        ),
        "{findings:?}"
    );
    assert!(findings[0].fix_guidance.is_some());
}

/// A Debian 13 host as detection reads it.
fn debian_host() -> MockFilesystem {
    let fs = MockFilesystem::new();
    fs.mock_add_file("/etc/os-release", "ID=debian\nVERSION_ID=\"13\"\n");
    fs.mock_add_file("/proc/1/comm", "systemd");
    fs
}

/// A host detection refuses runs no drift scanner, a host whose markers
/// cannot be looked up among them, and the run says so with why: a clean
/// result never hides a drift scan that did not run.
#[test]
fn drift_scanners_that_do_not_run_are_named_as_not_checked() {
    let fs = debian_host();
    fs.mock_set_lookup_error("/run/ostree-booted", std::io::ErrorKind::PermissionDenied);
    let result = Verifier::new(fs).run(false).unwrap();
    assert!(
        result.areas_not_checked.iter().any(|area| area
            == "platform drift scanners (not run on a host NAILS refuses: NAILS cannot tell \
                whether this host boots an ostree image: /run/ostree-booted: Mock: the lookup \
                fails here)"),
        "{:?}",
        result.areas_not_checked
    );
}

/// A package database the drift scanner cannot look up made the scanner
/// fail, and its whole scan was dropped. It is a warning that verify cannot
/// tell whether the database drifted, never dropped, and the run warns.
#[test]
fn a_drift_database_verify_cannot_look_up_is_a_warning() {
    let fs = debian_host();
    fs.mock_set_lookup_error("/var/lib/dpkg/status", std::io::ErrorKind::PermissionDenied);
    let config = crate::config::Config {
        hidden_volume_root: std::path::PathBuf::from("/mnt/hidden"),
        ..crate::config::Config::default()
    };
    let result = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked)
        .run(false)
        .unwrap();
    let drift: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| f.category == "package-drift")
        .collect();
    assert_eq!(drift.len(), 1, "{:#?}", result.findings);
    assert_eq!(drift[0].severity, Severity::Warn);
    assert_eq!(
        drift[0].message,
        "Could not tell whether the dpkg installed-package database changed since activation \
         (/var/lib/dpkg/status): Mock: the lookup fails here"
    );
    assert_eq!(result.status, VerifyStatus::Warning);
    assert!(
        !result
            .areas_not_checked
            .iter()
            .any(|area| area.starts_with("platform drift scanners")),
        "{:?}",
        result.areas_not_checked
    );
}
