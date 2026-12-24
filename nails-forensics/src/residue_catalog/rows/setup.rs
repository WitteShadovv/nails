// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Setup-trace rows: evidence of the encrypted backend or its tooling, which
//! `verify --offline --examiner` reports. Data only; [`super`] appends them to
//! the catalog after the session rows.

use crate::residue_catalog::{
    Channel, E2e, Platforms, Probe, ProbeSeverity, ResidueClass, ResidueKind,
};

/// Setup traces, appended to the catalog after the session rows.
pub(super) const ROWS: &[ResidueClass] = &[
    ResidueClass {
        id: "lvm-metadata-archive",
        title: "LVM metadata archive and backup",
        kind: ResidueKind::Setup,
        channel: Channel::Paths(&["/etc/lvm/archive", "/etc/lvm/backup"]),
        platforms: Platforms::ALL,
        risk: "LVM archives the volume-group metadata before every change, with the command line, host name and time; a volume group the decoy does not use names hidden storage.",
        preflight: Probe::Paths {
            paths: &["/etc/lvm/archive", "/etc/lvm/backup"],
            severity: ProbeSeverity::Warn,
        },
        preflight_blocks: false,
        verify: Probe::Check("examiner-lvm"),
        mitigation: "Never run LVM tools on the hidden backend from the decoy, or disable archive and backup in the decoy's lvm.conf first.",
        doc_anchor: "decoy-requirements.md#lvm-metadata-archives",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Logical volumes existed that the decoy does not use"),
    },
    ResidueClass {
        id: "udisks2-state",
        title: "udisks2 state",
        kind: ResidueKind::Setup,
        channel: Channel::Paths(&["/var/lib/udisks2"]),
        platforms: Platforms::ALL,
        risk: "Unlocking or mounting the backend through udisks (a file manager, GNOME Disks) leaves per-drive state under /var/lib/udisks2.",
        preflight: Probe::Paths {
            paths: &["/var/lib/udisks2"],
            severity: ProbeSeverity::Warn,
        },
        preflight_blocks: false,
        verify: Probe::Paths {
            paths: &["/var/lib/udisks2"],
            severity: ProbeSeverity::Warn,
        },
        mitigation: "Unlock and mount the backend with cryptsetup and mount from a shell, not through the desktop.",
        doc_anchor: "decoy-requirements.md#udisks2-state",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Removable or encrypted storage was handled through the desktop"),
    },
    ResidueClass {
        id: "crypttab-fstab",
        title: "crypttab and fstab entries",
        kind: ResidueKind::Setup,
        channel: Channel::Paths(&["/etc/crypttab", "/etc/fstab"]),
        platforms: Platforms::ALL,
        risk: "An entry for an encrypted mapping, a tcrypt or VeraCrypt volume or a loop-mounted container names storage beyond the decoy's own.",
        preflight: Probe::Check("backend-entries"),
        preflight_blocks: true,
        verify: Probe::Check("examiner-config"),
        mitigation: "Never add the hidden backend to the decoy's crypttab or fstab; open it by hand each time. Activation refuses an entry that opens or mounts the hidden volume; the decoy's own entries are reviewed with verify --examiner.",
        doc_anchor: "decoy-requirements.md#crypttab-and-fstab",
        e2e: E2e::None(
            "the soft-reboot VM test `preflight-decoy-filesystem` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("The decoy is configured to open encrypted storage"),
    },
    ResidueClass {
        id: "luks-headers",
        title: "LUKS headers on partitions",
        kind: ResidueKind::Setup,
        channel: Channel::Mechanism(
            "LUKS1/LUKS2 signatures at partition starts, in gaps and in LUKS2 secondary-header slots",
        ),
        platforms: Platforms::ALL,
        risk: "A LUKS header proves an encrypted volume exists; a second one beside the decoy's own invites the question what it holds.",
        preflight: Probe::Check("backend-detect"),
        preflight_blocks: false,
        verify: Probe::Check("examiner-disk"),
        mitigation: "Prefer a deniable backend (a VeraCrypt hidden volume) over a bare LUKS volume next to the decoy.",
        doc_anchor: "decoy-requirements.md#encryption-headers-high-entropy-space-and-containers",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Encrypted volumes exist on this disk"),
    },
    ResidueClass {
        id: "auto-discovered-partition-type",
        title: "Partition types systemd acts on",
        kind: ResidueKind::Setup,
        channel: Channel::Mechanism(
            "the GPT type of the hidden volume's partition on a disk the decoy boots from",
        ),
        platforms: Platforms::ALL,
        risk: "Unless the decoy masks it, as Ubuntu 24.04 and 26.04 do by default, systemd-gpt-auto-generator acts at every boot of the decoy on the disk it finds below the root file system, one layer of devices down before systemd 259.1 and every layer down from 259.1 on: it mounts the first /home, /srv, /var or /var/tmp partition at that folder when no fstab line mounts the folder and the folder is empty (/var only with the uuid the machine ID gives it), and uses the first swap partition as swap when no fstab line names a swap, passing over those with the no-auto flag and asking first for the passphrase of one that is a LUKS volume, so a hidden volume of such a type on that disk can show a failed mount, a failed swap or a passphrase prompt; masked or not, and on any disk, anyone who reads the partition table sees the type.",
        preflight: Probe::Check("backend-partition-type"),
        preflight_blocks: true,
        verify: Probe::None(
            "verify judges no partition type, and its examiner audit of a raw disk shows one only beside a trace it finds in that partition; the pre-flight check reads the table of the disk the hidden volume is on",
        ),
        mitigation: "Give the hidden volume's partition the generic Linux type from a live system or where setup happens, or keep the hidden volume on a disk of its own.",
        doc_anchor: "decoy-requirements.md#partition-types-systemd-acts-on",
        e2e: E2e::None(
            "the check is unit tested on GPT images; no VM test boots a decoy from a disk with such a partition yet",
        ),
        residual: false,
        conclusion: Some("A partition of this disk is typed for a use the decoy does not have"),
    },
    ResidueClass {
        id: "high-entropy-space",
        title: "High-entropy unpartitioned space",
        kind: ResidueKind::Setup,
        channel: Channel::Mechanism(
            "partition gaps, space after the last partition, partitions with no known signature",
        ),
        platforms: Platforms::ALL,
        risk: "Random-looking bytes where a fresh disk holds zeros, or a partition no tool can identify, are the classic sign of a headerless encrypted volume.",
        preflight: Probe::None(
            "needs the raw disk, which verify --offline --examiner --disk reads",
        ),
        preflight_blocks: false,
        verify: Probe::Check("examiner-disk"),
        mitigation: "Fill free space with random data when the disk is set up, so the hidden region does not stand out; explain it as wiped space.",
        doc_anchor: "decoy-requirements.md#encryption-headers-high-entropy-space-and-containers",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Space on this disk holds encrypted or wiped data"),
    },
    ResidueClass {
        id: "container-candidates",
        title: "Encrypted container candidates",
        kind: ResidueKind::Setup,
        channel: Channel::Mechanism(
            "large files whose size is a multiple of 512, with no known header and high entropy",
        ),
        platforms: Platforms::ALL,
        risk: "This is the TCHunt heuristic: such a file is very likely a TrueCrypt or VeraCrypt container.",
        preflight: Probe::Check("backend-detect"),
        preflight_blocks: false,
        verify: Probe::Check("examiner-containers"),
        mitigation: "Put the hidden volume on a whole device or partition rather than in a file on the decoy.",
        doc_anchor: "decoy-requirements.md#encryption-headers-high-entropy-space-and-containers",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Encrypted containers are stored on the decoy"),
    },
    ResidueClass {
        id: "backend-tooling",
        title: "Encryption tooling and its access times",
        kind: ResidueKind::Setup,
        channel: Channel::Paths(&[
            "/usr/bin/veracrypt",
            "/usr/sbin/cryptsetup",
            "/sbin/cryptsetup",
        ]),
        platforms: Platforms::ALL,
        risk: "VeraCrypt installed on a decoy, or a cryptsetup binary read recently, says encrypted volumes were opened.",
        preflight: Probe::None(
            "the tools are part of the decoy install; their access times are what an examiner reads",
        ),
        preflight_blocks: false,
        verify: Probe::Check("examiner-tooling"),
        mitigation: "Mount the decoy root noatime; run the backend tools from the separate machine or a live medium when you can.",
        doc_anchor: "decoy-requirements.md#backend-tooling-and-history",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Disk-encryption tools are installed and were used"),
    },
    ResidueClass {
        id: "container-history",
        title: "History naming a container or unlock",
        kind: ResidueKind::Setup,
        channel: Channel::Paths(&[
            "~/.local/share/recently-used.xbel",
            "~/.config/VeraCrypt/History.xml",
            "~/.config/VeraCrypt/Favorite Volumes.xml",
            "~/.bash_history",
            "~/.zsh_history",
        ]),
        platforms: Platforms::ALL,
        risk: "A recent-files entry, a VeraCrypt history or favourite, or a shell line running cryptsetup or veracrypt names the container and when it was opened.",
        preflight: Probe::Check("incremental-history-flush"),
        preflight_blocks: false,
        verify: Probe::Check("examiner-history"),
        mitigation: "Disable VeraCrypt's history, harden the decoy shell history, and unlock from a shell that records nothing.",
        doc_anchor: "decoy-requirements.md#backend-tooling-and-history",
        e2e: E2e::None(
            "the soft-reboot VM test `examiner-audit` went with the soft-reboot engine; no kexec cell asserts this row yet",
        ),
        residual: false,
        conclusion: Some("Encrypted volumes were opened from this account"),
    },
];
