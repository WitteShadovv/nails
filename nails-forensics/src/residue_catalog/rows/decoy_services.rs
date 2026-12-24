// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Session-residue rows for the decoy's own services and mechanisms that act
//! across a switch: what they do when the service manager starts again in the
//! hidden root, and what they record about the hidden session where NAILS
//! cannot reach it. Data only; [`super`] appends them to the catalog after
//! the rows of [`super::session`], before the setup traces.

use super::CHECKS_CELL;
use crate::residue_catalog::{
    Channel, E2e, Platforms, Probe, ProbeSeverity, ResidueClass, ResidueKind,
};

/// The decoy's services and mechanisms, in the order the catalog lists them.
pub(super) const ROWS: &[ResidueClass] = &[
    ResidueClass {
        id: "unattended-upgrades-install-on-shutdown",
        title: "unattended-upgrades set to install at shutdown",
        kind: ResidueKind::Session,
        channel: Channel::Paths(&[
            "/var/log/unattended-upgrades",
            "/var/log/apt",
            "/var/log/dpkg.log",
        ]),
        platforms: Platforms::DEBIAN,
        risk: "With Unattended-Upgrade::InstallOnShutdown on, unattended-upgrades' shutdown helper installs the pending updates at every shutdown, also at the one for the entry. It logs that run on the decoy disk, so the decoy keeps the record of a shutdown at the time of the entry. Its packages change too.",
        preflight: Probe::Check("decoy-persistence"),
        preflight_blocks: true,
        verify: Probe::None(
            "the logs and the packages are the decoy's own, as after any shutdown that installs updates",
        ),
        mitigation: "Activation refuses while the decoy's helper runs with the setting on. It also refuses while the helper runs with an apt configuration that NAILS cannot read or follow or that apt refuses. The same goes for one that changed since the helper started while no file sets the setting. Leave the setting off or set it to false.",
        doc_anchor: "decoy-requirements.md#unattended-upgrades",
        e2e: E2e::None("no cell turns the setting on; the refusal is unit tested"),
        residual: false,
        conclusion: None,
    },
    ResidueClass {
        id: "unattended-upgrades-run-at-the-switch",
        title: "A daily unattended-upgrade run at the entry",
        kind: ResidueKind::Session,
        channel: Channel::Paths(&["/var/log/unattended-upgrades"]),
        platforms: Platforms::DEBIAN,
        risk: "While a run of unattended-upgrade holds its lock (a daily run, or the download run of apt-daily.service), the shutdown for the entry makes unattended-upgrades' shutdown helper stop it and write `Unattended-upgrade in progress during shutdown` to its log on the decoy disk, whatever Unattended-Upgrade::InstallOnShutdown says.",
        preflight: Probe::Check("unattended-upgrade-run"),
        preflight_blocks: true,
        verify: Probe::None(
            "the lines are the decoy's own logs, as after a shutdown during a daily run",
        ),
        mitigation: "Activation refuses while apt-daily-upgrade.service or apt-daily.service is active or a process holds /run/unattended-upgrades.lock. Try again in a few minutes, once the run has ended.",
        doc_anchor: "decoy-requirements.md#unattended-upgrades",
        e2e: E2e::Kexec(&[CHECKS_CELL]),
        residual: false,
        conclusion: None,
    },
    ResidueClass {
        id: "unattended-upgrades-polling-without-python3-gi",
        title: "unattended-upgrades' shutdown helper without python3-gi",
        kind: ResidueKind::Session,
        channel: Channel::Paths(&["/var/log/unattended-upgrades/unattended-upgrades-shutdown.log"]),
        platforms: Platforms::DEBIAN,
        risk: "Without python3-gi, which unattended-upgrades only suggests and Debian 13's cloud image does not install, the shutdown helper polls for logind's shutdown signal and writes two WARNING lines to its log on the decoy disk each time it starts. The decoy starts its enabled helper at every boot, the one after a session included.",
        preflight: Probe::Check("decoy-persistence"),
        preflight_blocks: false,
        verify: Probe::None("the lines are the decoy's own log, as after any start of the helper"),
        mitigation: "decoy-persistence warns while the decoy's helper is enabled and python3-gi is not installed. Install it: apt install python3-gi.",
        doc_anchor: "decoy-requirements.md#unattended-upgrades",
        e2e: E2e::None("no cell runs the helper without python3-gi; the warning is unit tested"),
        residual: false,
        conclusion: None,
    },
    ResidueClass {
        id: "tuned-log",
        title: "tuned's log file",
        kind: ResidueKind::Session,
        channel: Channel::Paths(&["/var/log/tuned"]),
        platforms: Platforms::ALL,
        risk: "tuned writes its log to /var/log/tuned on the decoy disk when it is started with -l or -d. Fedora's tuned.service passes -l. The log says when tuned stops for the entry, with the time. tuned-ppd with -l, which Fedora's tuned-ppd.service passes, logs there the power profiles it sets and the holds it releases. Without these options both log to their standard error. A unit or a hand start can send that to a file as well. A unit can also send it to a journal namespace that the decoy keeps on its disk.",
        preflight: Probe::Check("decoy-persistence"),
        preflight_blocks: true,
        verify: Probe::Paths {
            paths: &["/var/log/tuned"],
            severity: ProbeSeverity::Warn,
        },
        mitigation: "Activation refuses while tuned or tuned-ppd can start with a log file or runs with one. It can start when it is enabled, active or started by a timer, path or socket that runs. An installed tuned-ppd counts too, because D-Bus starts it and it needs tuned. A standard error sent to a file or to a journal namespace the decoy keeps counts as a log file. Drop -l and -d from their ExecStart= in a drop-in that also sets StandardError=journal and restart them. Or mask them. Where they log to a journal namespace the decoy keeps, set Storage=volatile in its `journald@<namespace>.conf` and restart that namespace's journald, or drop the unit's LogNamespace=.",
        doc_anchor: "decoy-requirements.md#tuned-firewalld-and-abrt",
        e2e: E2e::None(
            "no cell runs tuned; the refusal is unit tested on Fedora 44's own unit files",
        ),
        residual: false,
        conclusion: None,
    },
    ResidueClass {
        id: "firewalld-log",
        title: "firewalld's log file",
        kind: ResidueKind::Session,
        channel: Channel::Paths(&["/var/log/firewalld"]),
        platforms: Platforms::ALL,
        risk: "firewalld with its default log target, mixed, appends its warnings and errors to /var/log/firewalld on the decoy disk, and every message with --debug or the target file: what it logs when it stops for the entry stays there with the time.",
        preflight: Probe::Check("decoy-persistence"),
        preflight_blocks: false,
        verify: Probe::Paths {
            paths: &["/var/log/firewalld"],
            severity: ProbeSeverity::Info,
        },
        mitigation: "decoy-persistence warns while firewalld can start with a log file or runs with one. It can start when it is enabled, active or started by a timer, path or socket that runs. A journal namespace the decoy keeps counts as a log file. Make it log to the journal with --log-target=syslog. Add that to FIREWALLD_ARGS where its unit reads the variable (/etc/sysconfig/firewalld on Fedora). Where it does not (Debian), add it to its ExecStart= in a drop-in. On NixOS add it to services.firewalld.extraArgs. Then restart it. Where it logs to a journal namespace the decoy keeps, set Storage=volatile in its `journald@<namespace>.conf` and restart that namespace's journald, or drop the unit's LogNamespace=.",
        doc_anchor: "decoy-requirements.md#tuned-firewalld-and-abrt",
        e2e: E2e::None(
            "no cell runs firewalld with a log file; the warning is unit tested on Fedora 44's own unit and sysconfig file",
        ),
        residual: false,
        conclusion: None,
    },
    ResidueClass {
        id: "abrt-spool",
        title: "ABRT's crash reports",
        kind: ResidueKind::Session,
        channel: Channel::Paths(&["/var/spool/abrt"]),
        platforms: Platforms::ALL,
        risk: "ABRT keeps crash reports in /var/spool/abrt on the decoy disk, made from the core dumps systemd-coredump keeps of the programs packages install, the kernel oops messages in the journal and, each time it starts, the crash records pstore holds: a crash on the decoy around the entry lands there with its time.",
        preflight: Probe::Check("decoy-persistence"),
        preflight_blocks: false,
        verify: Probe::Paths {
            paths: &["/var/spool/abrt"],
            severity: ProbeSeverity::Warn,
        },
        mitigation: "decoy-persistence warns while ABRT is in use on the decoy. Turn it off: systemctl disable --now abrtd.service, which the other ABRT units need.",
        doc_anchor: "decoy-requirements.md#tuned-firewalld-and-abrt",
        e2e: E2e::None("no cell runs ABRT; the warning is unit tested on Fedora 44's own unit"),
        residual: false,
        conclusion: None,
    },
    ResidueClass {
        id: "pending-offline-update",
        title: "Pending offline update",
        kind: ResidueKind::Session,
        channel: Channel::Mechanism(
            "systemd's offline updates: a /system-update or /etc/system-update link to a staged update, which the decoy's next boot installs",
        ),
        platforms: Platforms::ALL,
        risk: "The first boot of the decoy after the session installs the update and logs it with that time, as after any time the machine was off.",
        preflight: Probe::None(
            "the entry does not look: a staged update runs only at the decoy's next boot, on the decoy",
        ),
        preflight_blocks: false,
        verify: Probe::None(
            "the link and the update are the decoy's own, not a trace of a session",
        ),
        mitigation: "Install or cancel a pending update before you enter. The entry is no boot of the decoy, so it does not start the update.",
        doc_anchor: "decoy-requirements.md#pending-offline-updates",
        e2e: E2e::None("the entry runs no check for it, so there is nothing to assert"),
        residual: true,
        conclusion: None,
    },
    ResidueClass {
        id: "sssd-domain-records",
        title: "sssd and the domain controller's records",
        kind: ResidueKind::Session,
        channel: Channel::Mechanism(
            "the domain controller's own records of the logins and account lookups sssd makes on a decoy joined to a domain, and sssd's caches under /var/lib/sss and logs under /var/log/sssd",
        ),
        platforms: Platforms::ALL,
        risk: "On a decoy joined to a domain (Active Directory or FreeIPA, through sssd) the domain controller keeps its own records of the decoy's logins and account lookups, with their times. A clone copies the decoy's configuration: with sssd's state copied too (`--with /var/lib/sss`), the session's logins reach the controller as the decoy's do. The decoy's own sssd logs its stop for the entry and its next start under /var/log/sssd by default.",
        preflight: Probe::Check("decoy-persistence"),
        preflight_blocks: false,
        verify: Probe::None(
            "the controller's records are out of reach of any scan of this computer, and what sssd keeps on the decoy disk is the decoy's own",
        ),
        mitigation: "NAILS is not tested on decoys joined to a domain. check and activation warn while sssd is in use on the decoy. Use a decoy that is not joined to a domain. Disable sssd where nothing on the decoy needs it.",
        doc_anchor: "decoy-requirements.md#decoys-joined-to-a-domain",
        e2e: E2e::None("no VM test runs a domain controller; the warning is unit-tested"),
        residual: true,
        conclusion: None,
    },
];
