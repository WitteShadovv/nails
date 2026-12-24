# Residue catalog of design A

> **For the switch.** These are the residue catalog's rows for design A, the
> entry by kexec (`nails-kexec`), as they are to stand once the switch commit
> makes it the default. Until that commit lands, design A is an unreleased
> preview that makes no safety claim, and the
> [residue catalog](../decoy-requirements.md#residue-catalog) of the
> soft-reboot entry is the one that holds. At the switch these rows move into
> the catalog's source (`nails-forensics/src/residue_catalog/rows/`), from
> which the tables of the threat model and the decoy requirements are
> generated.

The [threat model of design A](threat-model.md) says what the entry keeps
off the decoy. This page lists what it does not: each channel, what it
leaves, what bounds it, what keeps the bound, and whether a check can see it
afterwards. "Kept by" names a test, a VM cell of
[nix/kexec-tests](../../nix/kexec-tests/README.md) or of
`ci/kexec_distro.py`, or "none" where nothing does.

## What changes from the soft-reboot catalog

Under design A the session never mounts a decoy disk. So the classes the
whole-root overlay covered (copy-ups, writes that bypass the overlay, the
decoy's daemons running beside the session, disks mounted during the
session, the soft-reboot counter, the old way back) have no row here: the
session's writes go to the volume alone, and the write fence keeps them
there. What is left falls into four groups: what the decoy itself records up
to the entry, what dates the time the machine ran, records outside the disk
image (the drive, the firmware, the network), and RAM.

## Session residue

| Channel | What it leaves | Bounded by | Kept by | Detected by |
|---|---|---|---|---|
| The decoy's journal and shell up to the entry | `sudo` logs the `activate` command line, with the volume's mount path, and the decoy's own shutdown follows. A persistent journal keeps both; a shell that writes each command as it starts writes the line to its history file. | `activate` refuses a journal, syslog or audit log on a disk (`log-journal`, `log-syslog`, `log-audit`, `decoy-persistence`), process accounting and atop's lists (`log-accounting`) and a shell that writes as it starts (`incremental-history-flush`). Type the command with history off. | `nails-kexec/src/checks_tests.rs::the_registry_runs_the_kept_checks_in_their_pinned_order`, cell `kexec-flow-s1` (the decoy's journal of an ssh login says nothing more than the control's) | none: a volatile journal is gone at the kexec |
| The decoy's shutdown at the entry | The decoy shuts down in order, as for any restart: its file systems are unmounted cleanly, and their superblocks and the decoy's own shutdown records carry the time of the entry. | Nothing writes more than a stock `systemctl kexec` does; from the decoy's last userspace instant on, nothing at all. | cells `kexec-flow-f1`, `kexec-flow-m1`, `kexec-flow-u1`, `kexec-flow-a1`, `kexec-flow-n1` | none: it is the decoy's own shutdown |
| The decoy's next boot | A cold boot after a power-off, which the decoy records as any boot. Its root needs no journal recovery. Timers with `Persistent=true` that came due during the session catch up then, and their stamps and output date that boot. | Every session ends in a power-off; use the decoy normally after a session. | cells `kexec-flow-f1` (the cold boot from the entry's drives) | none: the records are the decoy's own |
| Hours the decoy's records do not account for | The decoy's last records (its timesyncd stamp, chrony's drift file, its last log) date the entry; the next boot dates the power-on. A session in between leaves a gap that only the drive's counters fill. | Use the decoy normally, so that its logged uptime is plausible. | none | none: a gap looks like time the machine was off |
| The battery's charge | UPower, which GNOME and KDE Plasma run, writes the battery's charge with the time to `/var/lib/upower/history-charge-*.dat` on the decoy, about every ten minutes and when it stops. After a session on battery, the first charge of the decoy's next start is lower than the last one before the entry, though the computer seems to have been off in between. | `activate` warns when a battery discharges. Plug in the charger before the entry, and leave it plugged in until the session has powered off. | `nails-kexec/src/battery_tests.rs::only_a_discharging_battery_of_the_computer_gets_the_note` | none: nothing can put the charge back |
| SMART power-on hours and power cycles | The drive counts every hour it runs and every power cycle, and smartd's saved state file records those counters just before the entry. | `activate` refuses smartd's attribute log and its saved state (`smartd-log`), and a running smartd that would write one by default. | `nails-kexec/src/pre_entry_tests.rs::a_running_smartd_refuses_by_its_builds_defaults_unless_both_are_off` | none: a disk image does not carry SMART counters |
| Unsafe-shutdown counts | A drive that loses power without a stop counts an unsafe shutdown. | At the session's power-off the kernel sends a stop to SATA disks and, from Linux 6.6, to USB disks (`manage_shutdown`, set by a udev rule nails-init writes for every family). An older kernel sends a USB disk no stop. | cells `kexec-flow-a1` (STANDBY IMMEDIATE to both SATA disks), `kexec-flow-u1`, `kexec-flow-u2` (START STOP UNIT to the USB disk) | none: a disk image does not carry the counter |
| The drive's persistent event log | An NVMe drive with a persistent event log records its resets and power cycles. | `activate` refuses a computer with such a drive, the volume's or another, unless `accept-drive-log <serial>` accepts it. | `nails-kexec/src/drives_tests.rs::only_a_logging_drive_not_accepted_by_its_serial_refuses` | none: only the drive reads its log |
| Firmware event logs and records | Firmware that logs to flash records every boot and power-off. A held power button leaves the firmware's record of a forced power-off. | `activate` refuses coreboot's event log and GSMI (`firmware-log`), a management controller unless `accept-controller-log` accepts it (`management-log`), and notes the firmware of Chrome EC, Dell, HP and Lenovo machines, which keeps records no interface shows. | `nails-kexec/src/firmware_tests.rs::coreboots_log_refuses_by_its_format_or_its_vendor_and_gsmi_refuses_anywhere` | none |
| A failed entry's power-off | From the final kernel load on, a failure powers the decoy off with no orderly shutdown. Its file systems replay their journals at the next start, which dates an abrupt stop. | Everything that can be known refuses before the question or right after it, while the decoy still runs. | cell `kexec-flow-p1` (no plaintext of the volume reaches a drive; what the decoy writes before its own power-off is not judged) | none: an abrupt stop has many causes |
| Crash records of the decoy during the entry | A crash of the decoy kernel while the volume is open could write the kernel log into an EFI variable or another crash store. | `activate` mutes the decoy kernel's crash stores before it closes the volume, and refuses an armed crash kernel and a crash reporter. | cell `kexec-flow-p1` (a SysRq crash after the mute writes nothing into the variable store) | none |
| Access times on the decoy | `check` and `activate` read settings files, links and directories of the decoy and start its `busctl` and `systemctl`. Both read through a copy of the mounts that keeps no access time (`nails_sys::decoy`), and the programs run in such a namespace too. `init --clone` reads the system without access times, measured once on Debian 13. | Mount the decoy's root `noatime`. | `kexec-flow-p1` compares every access time of a `relatime` NixOS decoy around `check` and an `activate` answered no; what the confirmed entry does after its question, and the clone, no cell compares | none: an access time looks like any other read |
| Wake alarms | The quick endings leave a wake alarm the session set armed, and on x86 the entry disarms one the decoy set ([open findings](threat-model.md#open-findings)). An armed alarm starts the machine at its time. | The power-off hook clears the session's alarm on an orderly power-off. | `nails-init/src/hook_tests.rs::a_wake_alarm_the_session_set_is_cleared_at_the_power_off`, cell `kexec-clone-d13-posture` | none |
| A disk opened with `unfence` | What the session writes to a disk the operator opened leaves the session with that disk. | The operator's choice: every disk is fenced until root opens it. See the [open finding](threat-model.md#open-findings) on a decoy disk found late. | cells `kexec-fence-e19`, `kexec-fence-e20` | none |
| Network records | Other machines see the session: DHCP leases, the MAC address and host name it shares with the decoy (a clone copies the decoy's host name, network settings and SSH host keys), and every connection. In Tor mode the provider sees Tor use and when. | None in software. Tor mode hides where the session connects, not that it uses Tor. | none | none: remote records are not on the disk |
| Memory remanence | RAM holds what the decoy and the session held until the power has been off for a while. The kexec does not clear the decoy's memory, and a warm reset keeps it. | Every session ends in a power-off; leave the machine off for a few minutes before you hand it over. | cells `kexec-fence-e1` to `kexec-fence-e9` (every systemd ending powers off) | none |

## Setup traces

| Channel | What it leaves | Bounded by | Kept by | Detected by |
|---|---|---|---|---|
| `init` and `init --clone` on the decoy | Started through `sudo`, their command lines reach the decoy's journal and the shell's history. `init --clone` makes none of `activate`'s journal checks first, so on a decoy with a persistent journal the line stays there. A flake input over `git+ssh` can add to root's `known_hosts`; a crash of Nix can write a core dump record. | Prepare the decoy as [the decoy requirements](decoy-requirements.md) say before setup, and type with history off. | cell `kexec-init-n1` (what `init` writes outside the volume is no more than an idle decoy writes in the same time); clone cells (no file of the decoy's root changes its modification or change time, but a named few of the cells' own logins) | `verify --offline --examiner` names shell history and encryption tooling |
| A visible volume header | A LUKS or BitLocker header at the start of the volume's partition shows anyone who reads the disk that an encrypted volume is there. | `activate` refuses it unless `accept-visible-header` accepts it; a VeraCrypt volume, plain dm-crypt and a detached LUKS header show none. | `nails-kexec/src/header_tests.rs::a_luks_header_on_the_partition_refuses_and_is_read_at_its_start` | `verify --offline --examiner` (encryption headers) |
| The volume's own records | The entry journal (`var/lib/entry/journal`), the system's logs, Tor's state in Tor mode: whoever opens the volume sees when it was entered and how it was used. | Keep the volume's credentials apart from the decoy's. | none: these records are the volume's | none |
| The programs on the volume | `nails-kexec` and `nails-init` (and the engine, on a shared volume) live on the volume, never on the decoy. A program started from the decoy's disk stamps that file's access time. | `activate` refuses to run from anywhere but its own file on the mounted volume (`binary-location`). | `nails-kexec/src/checks_tests.rs::the_registry_runs_the_kept_checks_in_their_pinned_order` | none |

## Out of scope

As in the [current catalog](../decoy-requirements.md#out-of-scope): the
contents of the volume once its credentials are known, coercion beyond the
decoy's credentials, and repeated imaging.
