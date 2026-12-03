"""The gate scenario of an enforcing Fedora decoy: Fedora's admission gate.

``nix/distro-tests/fedora-gate.nix`` builds one host driver per pinned Fedora
image (``<image>-gate``, and ``<image>-gate-noda`` with the policy's dontaudit
rules off, where only NAILS's new denials fail and the others are recorded)
and calls :func:`run` with the driver's machine. The image boots
with SELinux enforcing, and NAILS is the release binary.
Every ``nails`` command runs from a real operator domain: a login session of
its own, a transient unit with the login PAM stack, whose pam_selinux gives
the user its default context (``unconfined_t``), checked with ``id -Z``
first. The harness's own shell runs as a service, in the domain the gate
records (``unconfined_service_t``), not in an operator's.

The scenario runs the assertions of the gate's smoke and way-back lists in one
QEMU process:

1. a power cycle, the reference of the login and boot records;
2. on the decoy: SELinux enforcing with the targeted policy; check refuses the
   stock persistent journal and the running auditd, and passes once the
   journal is volatile and auditd is off by the documented commands, without
   a reboot; tuned, firewalld and ABRT installed from the shared closure with
   every repository disabled and started: check refuses tuned and warns of
   firewalld and ABRT, and names none of them once the documented fixes are
   in; the locate database; lsm-status, before and after ``setenforce 0``;
   check clean on the prepared decoy; a failed login, which btmp records;
3. a plain soft-reboot, the control whose denials, failed units and changes
   on the decoy disk and in ``/run`` are no sign of NAILS;
4. a second power cycle, so that the first entry starts from a cold boot as
   an operator's does: the numbers its consoles' units (a getty, kmscon) get
   are the ones a way back must give them again;
5. a first session, ended with ``deactivate``: SELinux enforcing in it; the
   labels of the hidden ``/``, ``/home`` and ``/var``; a copied-up file keeps
   its type and a new one gets the policy's; NAILS's processes never in
   ``init_t``; the overlay feature options pinned; the canaries land in the
   uppers; no NAILS unit and no unit the hidden root masks failed; a login
   and a failed login in the session, each recorded in the session's own
   files; no swap on a zram device and zram-generator masked, with a marker
   in a unit whose memory the gate asks the kernel to reclaim found on no
   zram device; a kernel log marker and a file in ``/run``; a unit that logs
   through each of journald's sockets as it stops, after journald; a disk
   attached in the session read-only by the disk guard's udev rule; the
   rehearsal planted; the kernel's process numbers pushed far past a cold
   boot's; and after the way back: enforcing; the marker not in the decoy's
   journal, which took no kernel record of the session and none from before
   the switch's last step; no line or audit record the hidden root sent to
   journald's sockets after its journald stopped; nothing the session made
   left in ``/run``, at any depth; ``utab`` given back, a line of a bind mount
   the decoy made among it; ``/run/initramfs`` unchanged; the attached disk
   writable again; none of the session's files on the decoy; the SELinux
   booleans as they were; no failed unit but one the first plain soft-reboot
   left failed, a zram setup unit never; the zram devices, their swap and
   zram-generator's units as at the cold boot, with the session's marker on
   none of them; the login and boot records as a power cycle leaves them,
   with no record of the hidden logins and the consoles' units numbered as at
   the cold boot; the rehearsal's scan, which names the compressing btrfs
   root as not checked;
6. a package the decoy removes after a hidden session changed its own copy of
   the package database: check warns of it with its fix;
7. a second session, as a user through sudo with the fresh-home persona and
   the sleep guard on: its home labelled ``user_home_dir_t``; the same
   assertions in it, the rehearsal's aside; the entry's drift advisory; zram0
   left set up with a swap area out of use and the marker on it, as a stop
   whose reset failed leaves a device; ended with the emergency, and the same
   way-back assertions;
8. a last plain soft-reboot, the second control; the decoy disk and ``/run``
   after each way back changed only where a control changed them, or, on the
   disk, where a run of one of the decoy's own timers did that started after
   the switch: its change dated within the run, its contents unchanged since
   before the entry or changed in the run, and the same change made by the
   unit when the gate starts it once more by hand, or the stamp of its
   persistent timer; in ``/run``, the link PID 1 keeps for a run the decoy's
   PID 1 started after the switch, of a unit not NAILS's whose file lies
   outside ``/run``.
   A timer the gate adds to the decoy before the first entry, which catches
   up at the first way back, is the positive control of that reading. A
   control counts only where it started in the update state of the way
   back's entry (whether /etc and /var follow /usr, ``ConditionNeedsUpdate=``);
   on the disk, read at every depth with the btrfs subvolumes nested in a
   mount and no other filesystem, no name may be gone that no such control
   took away, every partition of the decoy's disk that no filesystem is
   mounted from must hold the bytes it held before the entry (at least one is
   read so), every file of a mounted FAT filesystem its contents, and no
   record file may shrink; in ``/run`` a journal stream file counts only
   where the reading of the streams lists it and the decoy's journald holds
   its stream open for a unit of the decoy's that runs. And a login on the
   decoy, the positive control of the login records.

In the variant with the policy's dontaudit rules on, the kernel also records
every program run from below ``/run`` with its domain, and every program run
from a file labelled as runtime data (audit rules, which a masked
``audit-rules.service`` keeps across the switches): each step NAILS's copies
run must be among them, the reconcile and transition steps and the disk
guard included, which no process listing catches, none in ``init_t`` and
none from a copy the policy does not label as a program.

Every denial and SELinux error is counted from the boot before NAILS ran, in
both roots, from the kernel log and, while auditd runs on the stock decoy,
from its log: one is new when it is NAILS's own, or when the reference boot,
the decoy prepared and its first plain soft-reboot (each check aside), did
not log its signature (``selinux_gate``). From the gate's first marker on, the
audit serial numbers of the boot must leave no gap between the two logs, and
no phase may hold the kernel's notice of a lost record; what the boot's start
lost before it is recorded. Each assertion is recorded with its outcome and
the run goes on where it can, so one run says which assertions hold and which
do not; ``<name>.json``, ``<name>.kmsg.txt`` and ``<name>.audit.log`` in the
directory ``NAILS_GATE_OUT`` names hold them, and the run fails at its end
when one does not hold.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import re
import shlex
import tempfile
import traceback
import uuid
import zlib
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import distro_checks
import fedora_rpms
import selinux_gate as sg

NAILS = "/run/tools/nails"
RUNTIME = "/run/overlay-runtime"
RAM = f"{RUNTIME}/control"
CONFIG = "/run/nails-gate.toml"
FRESH_CONFIG = "/run/nails-gate-fresh.toml"
HIDDEN = "/mnt/data"
UPPER = f"{HIDDEN}/root/upper"
# The hidden root's configuration: the disk guard on, so that a disk attached
# in the session is set read-only. The watcher sweeps the disks, the guard's
# fallback, at the start of the session and then once an hour, so a disk the
# gate attaches later is set read-only by the guard's udev rule or not at all.
CONFIG_TEXT = (
    f'hidden_volume_root = "{HIDDEN}"\n'
    "minimum_space_mb = 100\n"
    "\n[session_mounts]\nread_only = true\n"
    "\n[backend_watch]\npoll_interval_secs = 3600\n"
)
# The second session's: the fresh-home persona, and the sleep guard on, so
# that its process is among those whose domain the gate reads.
FRESH_TEXT = '\n[persona]\nmode = "fresh-home"\n\n[sleep_policy]\nmode = "block"\n'
SLEEP_GUARD = "overlay-runtime-power.service"
# The disk guard's udev rule in a session, and its record of the disks it set
# read-only.
GUARD_RULE = "/run/udev/rules.d/60-overlay-runtime.rules"
GUARD_RECORD = f"{RUNTIME}/read-only-devices"
# The operator of the second session: a user who runs nails through sudo, with
# a home on the decoy's /home.
USER = "gate"
OPERATOR_TYPE = "unconfined_t"
# The shares the driver mounts: the binary and the package closure.
SHARES = (("tools", "/run/tools"), ("rpms", "/run/rpms"))
# Where the operator's commands leave their output and exit status: a
# directory every user may write, in RAM.
OP_DIR = "/run/gate-op"
# The terminal of the console logins that write login records.
LOGIN_TTY = "tty5"
# The terminal of the operator's own console login on the decoy, right before
# each entry, as an operator logs in to run the activation: its records are the
# decoy's, and the judgment must keep them apart from the hidden session's.
OPERATOR_TTY = "tty4"
# A file each session writes in /run, which its way back must take away.
RUN_PROBE = "/run/gate-probe"
# /run at every depth, each entry with its type: the device database udev
# rebuilds at each start, the credentials and /run/nextroot, the switch's
# own mount point, aside (:meth:`Gate.nextroot` judges the last).
RUN_FIND = (
    "find /run -xdev -mindepth 1 \\( -path /run/udev/data -o -path /run/udev/tags "
    "-o -path /run/udev/links -o -path /run/udev/watch -o -path /run/credentials "
    "-o -path /run/nextroot \\) -prune -o -printf '%y %p\\n'"
)
# The link PID 1 keeps in /run for each unit it runs, named after the unit,
# whose target is that run's invocation ID.
INVOCATION_LINK = "/run/systemd/units/invocation:"
# Where a session's udev rules and runtime units go, which the way back must
# leave as the decoy had them.
RUN_UNIT_TREES = ("/run/udev/rules.d", "/run/systemd/system")
# A soft-reboot keeps journald's sockets open, and the decoy's journald reads
# at its start what waits in them. A unit of each hidden session that stops
# after the hidden journald (ordered before it, without the default
# dependencies) logs one line through each of them as it stops: through
# /dev/log, its standard output and the native socket.
LATE_UNIT = "gate-late"
LATE_MARK = "GATELATE"
LATE_STOP = (
    '/bin/sh -c "logger -t gatelate {mark}-syslog; echo {mark}-stdout; '
    "printf 'MESSAGE={mark}-native\\\\nSYSLOG_IDENTIFIER=gatelate\\\\n' "
    '| logger --journald"'
)
# A line logged on the decoy after the way back, the positive control of the
# reading of its journal in every transport.
POST_MARK = "GATEPOSTU"
# The units of the decoy's consoles, whose numbers reach wtmp: the way back
# sets the kernel's counter back so that each gets a number in the range the
# cold boot gave it. Fedora 44 runs a getty on tty1, Fedora 45 kmscon, and the
# cold boot names the ones that run (the serial console is the harness's).
GETTY_UNITS = ("getty@*", "serial-getty@*", "kmsconvt@*")
# The zram devices, the swap on them and the units of zram-generator's first
# device: what a cold boot sets up, and what a way back must set up again.
ZRAM_STATE = (
    'for d in /sys/block/zram*; do test -e "$d/initstate" || continue; '
    'echo "${d##*/} initstate=$(cat $d/initstate) disksize=$(cat $d/disksize) '
    'backing=$(cat $d/backing_dev 2>/dev/null) mm_stat=$(cat $d/mm_stat)"; done; '
    "swapon --show --noheadings --bytes; "
    "systemctl show -p Id,LoadState,ActiveState,Result "
    "systemd-zram-setup@zram0.service dev-zram0.swap; true"
)
# The run of each zram-generator setup unit: a unit keeps its invocation ID
# across a soft-reboot until it is started again.
ZRAM_RUNS = "systemctl show -p Id,InvocationID 'systemd-zram-setup@*'; true"
# The process numbers around the consoles' units: every process with its
# parent, terminal and name, in the order of their numbers.
PID_LISTING = "ps -e -o pid=,ppid=,tty=,comm= --sort=pid | head -n 900"
# How many programs each session starts right before its way back, to push the
# kernel's process numbers far past a cold boot's (as the smoke does): the
# numbers after the way back show the set-back, and every process the hidden
# root starts later, its shutdown's included, has a number above them.
PUSH_FORKS = 8000
# A bind mount the decoy makes before the first entry with a userspace option,
# which libmount keeps in utab: the way back must give its line back.
UTAB_BIND = "/srv/gate-utab"
UTAB_OPTION = "x-gate.utab"
# A disk attached in a session, as a USB disk would be.
HOTPLUG_BYTES = 64 << 20
# The hidden volume: a disk of its own, attached at the start of the run and
# backed by a file on the driver's host, so that it survives every switch and
# the second session finds the first one's upper on it, and nothing of it is
# on the decoy disk. The Cloud image has no cryptsetup, so it holds plain
# ext4. Its serial, like every name the decoy can see, is neutral.
HIDDEN_DISK = "disk2"
HIDDEN_BYTES = 1 << 30
HIDDEN_DEVICE = f"/dev/disk/by-id/virtio-{HIDDEN_DISK}"
HIDDEN_ROOT = f"""
set -eu
for i in $(seq 30); do [ -b {HIDDEN_DEVICE} ] && break; sleep 1; done
if ! mountpoint -q {HIDDEN} ; then
  blkid {HIDDEN_DEVICE} >/dev/null 2>&1 || mkfs.ext4 -q {HIDDEN_DEVICE}
  mkdir -p {HIDDEN}
  mount {HIDDEN_DEVICE} {HIDDEN}
fi
mkdir -p {HIDDEN}/root/work {HIDDEN}/config
"""
# The decoy prepared as its requirements ask, beyond what the gate checks
# before and after its fix: core dumps discarded, the lid switch locking the
# screen, freed memory zeroed (init_on_free=1, from the next boot on), and
# sssd off with the state files its warning looks for removed. The kernel log's
# settings (selinux_gate.KMSG_SETTINGS) hold from the sysctl step of every
# later start on as well, so that the boot the gate counts from loses as little
# of its kernel log as it can, and no start's console line is split, before the
# gate sets them again. From the next boot on the kernel's log buffer holds
# :data:`LOG_BUF_LEN` instead of the 256 KiB Fedora's kernel keeps: the gate
# reads the log at every step but not while a switch runs, a switch logs about
# 100 KB of text in the variant without dontaudit rules, and a part of the log
# the gate reads again (:meth:`Gate.read_kmsg`) must still be in the buffer.
LOG_BUF_LEN = "16M"
PREPARE_DECOY = (
    f"LOG_BUF_LEN={LOG_BUF_LEN}\n"
    """
set -eu
printf '%s\\n' """
    + " ".join(f"'{key} = {value}'" for key, value in sg.KMSG_SETTINGS)
    + """ \\
  > /etc/sysctl.d/50-kmsg.conf
mkdir -p /etc/systemd/coredump.conf.d /etc/systemd/logind.conf.d
printf '%s\\n' '[Coredump]' Storage=none ProcessSizeMax=0 \\
  > /etc/systemd/coredump.conf.d/50-discard.conf
printf '%s\\n' '[Login]' HandleLidSwitch=lock HandleLidSwitchExternalPower=lock \\
  HandleLidSwitchDocked=ignore IdleAction=ignore \\
  > /etc/systemd/logind.conf.d/10-lid.conf
grubby --update-kernel=ALL --args="init_on_free=1 log_buf_len=$LOG_BUF_LEN"
systemctl disable --now sssd.service sssd-kcm.socket sssd-kcm.service || true
rm -f /var/lib/sss/db/config.ldb /var/lib/sss/db/config_kcm.ldb \\
  /var/lib/sss/mc/passwd /var/lib/sss/mc/group /var/lib/sss/mc/initgroups \\
  /var/lib/sss/mc/sid /var/lib/sss/secrets/secrets.ldb \\
  /var/lib/sss/pipes/nss /var/lib/sss/pipes/pam
"""
)
# The policy without its dontaudit rules, for the variant that counts the
# denials those rules keep out of the log: libsemanage rebuilds and loads it,
# and keeps the setting in its store as a flag file, so the next boot loads it
# the same way.
NO_DONTAUDIT = "semodule -DB"
NO_DONTAUDIT_FLAG = "disable_dontaudit"
NO_DONTAUDIT_STORE = "/var/lib/selinux/targeted"
# The kernel's queue of audit records waiting for its log or a daemon. A burst
# beyond it is lost (audit_lost), as the variant without dontaudit rules showed
# at the switches with the kernel's 64, so the gate makes room for one.
AUDIT_BACKLOG = "auditctl -b 8192"
# The variant with the dontaudit rules on has the kernel record every program
# executed from a file labelled as runtime data, the label a copy of NAILS in
# /run has where nothing labels it as a program: whichever domain runs it, the
# record names the program and that domain. Fedora's audit-rules.service loads
# its own rules at every start, a rule that keeps every process from being
# audited among them, so the gate masks it once auditd is off and sets these
# from the next boot on; the kernel keeps them across the switches. The other
# variant keeps the images' rule, as its records would grow with every denial.
# A second rule records every other program run from below /run, with the
# domain it runs in: the steps of NAILS among them.
EXEC_KEY = "gate-runexec"
EXEC_RUN_KEY = f"{EXEC_KEY}-run"
# (unlabeled_t is no such label: a name that does not exist reads as it, so
# every miss of a search of PATH would be recorded.)
EXEC_TYPES = ("var_run_t", "init_var_run_t", "tmpfs_t")
EXEC_RULES = (
    "auditctl -D; "
    + " ".join(
        f"auditctl -a always,exit -F arch=b64 -S execve,execveat "
        f"-F obj_type={kind} -k {EXEC_KEY};"
        for kind in EXEC_TYPES
    )
    + " auditctl -a always,exit -F arch=b64 -S execve,execveat -F dir=/run "
    f"-k {EXEC_RUN_KEY};"
)
# The steps the gate's run has NAILS's copies run, each named by the argument
# that starts it: the watcher and the sleep guard of a session, the last step
# of each switch, the reconcile step of each way back and the disk guard.
NAILS_STEPS = (
    "watch",
    "sleep-guard",
    "transition",
    "reconcile-records",
    "guard-device",
)
AUDIT_RULES_UNIT = "audit-rules.service"
# The program the gate itself executes from a file labelled as runtime data
# in each root, the positive control of those records.
EXEC_PROBE = "/run/gate-exec-probe"
# A failed console login of the user the script is given: util-linux's login
# on a terminal of its own, given a wrong password once, which it records in
# btmp before it says "Login incorrect". The script ends login then and prints
# what the terminal showed.
FAILED_LOGIN = r"""
import errno, os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv("/bin/login", ["login", sys.argv[1]])
seen, sent, deadline = b"", False, time.monotonic() + 40
while time.monotonic() < deadline:
    if os.waitpid(pid, os.WNOHANG)[0]:
        pid = 0
        break
    if not select.select([fd], [], [], 0.5)[0]:
        continue
    try:
        data = os.read(fd, 4096)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
        time.sleep(0.2)
        continue
    seen += data
    if not sent and b"assword" in seen:
        os.write(fd, b"not-the-password\n")
        sent = True
    elif sent and b"incorrect" in seen:
        break
if pid:
    os.kill(pid, 9)
    os.waitpid(pid, 0)
sys.stdout.write(seen.decode("utf-8", "replace"))
"""
# What check warns of on the prepared decoy because of the harness and the VM,
# not the decoy: each with why.
HARNESS_WARNINGS = {
    "backend-encryption": "the hidden volume is plain ext4, as the image has no "
    "cryptsetup",
    "binary-location": "the harness shares the binary into /run over 9p",
    "decoy-nix-trace": "the harness mounts its own Nix store into the VM",
    "dma-protection": "the VM has no IOMMU",
}
# The trees the canaries go to: the whole root is overlaid, /home and /var
# are filesystems of their own on Fedora's btrfs.
CANARY_TREES = ("home", "etc", "var", "usr", "root", "opt", "srv")
# The files each session writes besides the canaries, which the decoy must
# not hold after the way back.
SESSION_FILES = (
    "/etc/gate-new",
    "/root/gate-new",
    "/var/tmp/gate-new",
    "/home/gate-dir",
)
# The units the hidden root keeps from running: none may be failed in either
# root.
HIDDEN_MASKED = (
    "systemd-remount-fs.service",
    "systemd-growfs-root.service",
    "systemd-boot-random-seed.service",
    "grub-boot-indeterminate.service",
    "grub-boot-success.timer",
    "grub-boot-success.service",
)
# The prefix of every unit NAILS runs: the session's watcher and the decoy's
# reconcile step.
NAILS_UNITS = "overlay-runtime"
# The units a switch is known to leave failed on these images, with why. Any
# other failed unit fails the gate, unless the first plain soft-reboot left it
# failed as well.
SOFT_REBOOT_FAILURES: dict[str, str] = {}
# zram-generator's setup units. Their stop at a plain soft-reboot can fail to
# reset the device, and the next root then cannot set it up (zram: Cannot
# change disksize for initialized device), so the first control may leave one
# failed; the power cycle after it starts the device anew. The hidden root
# runs none of them, and the way back resets a zram device left so: none may
# fail after a way back, and in a session only the decoy's own run that failed
# as the switch stopped it, which the session shows failed.
ZRAM_SETUP = "systemd-zram-setup@"
# Where the entry masks zram-generator in the hidden root.
ZRAM_MASK = "/run/systemd/system-generators/zram-generator"
# The pieces the way back leaves in /run for the decoy's first start, which
# its reconcile step removes: its binary's folder, its unit and the link that
# pulls the unit in.
WAY_BACK_PIECES = (
    "/run/overlay-runtime-boot",
    "/run/systemd/system/overlay-runtime-boot.service",
    "/run/systemd/system/multi-user.target.wants/overlay-runtime-boot.service",
)
# The decoy's login and boot record files: the records checks judge them, so
# the comparison of the decoy disk leaves them out, with the files SQLite
# makes beside each as it writes it (``<file>-journal``, ``-wal``, ``-shm``),
# and the folders those come and go in, whose own times change with them.
# Any other file in those folders is compared as every file is.
RECORD_PATHS = (
    "/var/log/wtmp",
    "/var/log/btmp",
    "/var/log/lastlog",
    "/var/log/wtmp.db",
    "/var/lib/lastlog/lastlog2.db",
    "/var/lib/wtmpdb/wtmp.db",
)
RECORD_DIRS = ("/var/lib/lastlog", "/var/lib/wtmpdb")
# The filesystem types of the decoy's disk mounts.
DISK_FSTYPES = ("btrfs", "ext4", "xfs", "vfat")
# How often the gate reads a part of the kernel log before it counts it as
# torn.
KMSG_TRIES = 5
# The decoy's own timers and the units each starts, as the PID 1 of the root
# that runs reports them: whether the timer is persistent, when it last
# triggered, and when its unit last left and last entered its inactive state.
# PID 1 carries these times across a soft-reboot, so the last run it reports
# can be one of the root before the switch, or of an earlier start: the gate
# reads only a run that started from the time a comparison counts from on,
# and after a way back only one that started after its switch
# (:func:`timer_explained`). Times are to the second, the guest's wall clock
# last.
DECOY_TIMERS = r"""
systemctl list-units --all --type=timer --plain --no-legend --no-pager |
while read -r t _; do
  case "$t" in *.timer) ;; *) continue ;; esac
  p=$(systemctl show -P Persistent "$t")
  l=$(systemctl show -P LastTriggerUSec --timestamp=unix "$t")
  for u in $(systemctl show -P Triggers "$t"); do
    echo "timer=$t unit=$u persistent=$p last=$l" \
      "start=$(systemctl show -P InactiveExitTimestamp --timestamp=unix "$u")" \
      "end=$(systemctl show -P InactiveEnterTimestamp --timestamp=unix "$u")" \
      "state=$(systemctl show -P ActiveState "$u")"
  done
done
echo "now=$(date +%s.%N)"
"""
# Where PID 1 keeps a persistent timer's stamp, whose time is the timer's last
# trigger.
TIMER_STAMPS = "/var/lib/systemd/timers"
# How far apart, in seconds, a change and a run of a timer's unit may be and
# still count as that run's: PID 1 gives the times of a run to the second.
TIMER_SLACK = 1.0
# How long, in seconds, a path must stay unchanged right before the gate
# starts a timer's unit once more by hand, and at least as long right after,
# to count as changed by that start: a path another writer changes then is not
# the unit's.
TIMER_QUIET = 30
# The parts of what the gate's start of a timer's unit by hand prints: the
# changes in the quiet time before it, those from the start until it returned,
# and those in the quiet time after it.
RERUN_PARTS = ("# before", "# rerun", "# after")
# A timer of the decoy's own that the gate adds before the first entry, the
# positive control of the comparison's reading of the decoy's timers: it
# triggered last before the time it is set to, so the next start of PID 1 that
# starts it catches up at once, and its unit writes a file on the decoy disk.
# The decoy's PID 1 does not start it before the first entry; the first hidden
# session's does, into its upper, and the decoy's at the first way back, on
# the decoy disk. That run moves the stamp past the set time, so no later
# start triggers it again.
GATE_TIMER = "gate-timer"
GATE_TIMER_FILE = "/var/lib/gate-timer/written"
GATE_TIMER_PLANT = f"""
set -eu
at=$(date -u -d @$(( $(date +%s) - 3600 )) '+%Y-%m-%d %H:%M:%S UTC')
mkdir -p /var/lib/gate-timer
date +%s.%N > {GATE_TIMER_FILE}
printf '%s\\n' '[Unit]' 'Description=gate timer' '[Timer]' "OnCalendar=$at" \\
  Persistent=true '[Install]' WantedBy=timers.target \\
  > /etc/systemd/system/{GATE_TIMER}.timer
printf '%s\\n' '[Unit]' 'Description=gate timer' '[Service]' Type=oneshot \\
  'ExecStart=/bin/sh -c "date +%%s.%%N > {GATE_TIMER_FILE}"' \\
  > /etc/systemd/system/{GATE_TIMER}.service
touch -d @$(( $(date +%s) - 7200 )) {TIMER_STAMPS}/stamp-{GATE_TIMER}.timer
systemctl enable {GATE_TIMER}.timer
systemctl is-active {GATE_TIMER}.timer || true
"""
# Whether the decoy's PID 1 would run, at its next start, the units that bring
# /etc and /var up to date with /usr (``ConditionNeedsUpdate=``: the linker
# cache, the system users, the journal's catalog, ``.updated``), as systemd
# itself judges it: a package manager that changed /usr leaves both pending.
# A plain soft-reboot in such a state changes files a way back from a state
# without it would not, so a control counts for a way back only when both
# were in the same state (:func:`same_state`). Output systemd-analyze does not
# give as a verdict is ``unknown``, which no state matches.
NEEDS_UPDATE = (
    "for d in /etc /var; do "
    'out=$(systemd-analyze condition "ConditionNeedsUpdate=$d" 2>&1); '
    'case "$out" in *"Conditions succeeded"*) echo "$d pending" ;; '
    '*"Conditions failed"*) echo "$d current" ;; *) echo "$d unknown" ;; esac; '
    "done"
)
# The partitions of the disk that holds the decoy's root which no filesystem
# is mounted from, no swap is on and nothing holds (a device mapper or RAID
# device), each with the SHA-256 of its bytes: an ESP left behind its automount
# point, a BIOS boot partition. The comparison of the decoy disk's files reads
# only what is mounted, so these are compared byte for byte instead. A mounted
# one is listed as such.
PARTITIONS = r"""
root=$(findmnt -nvo SOURCE /)
disk=$(lsblk -nro PKNAME "$root" | head -n1)
test -n "$disk" || { echo "no disk under $root"; exit 0; }
lsblk -nrpo NAME,TYPE "/dev/$disk" | while read -r name type; do
  test "$type" = part || continue
  if findmnt -rn -S "$name" >/dev/null ||
    test -n "$(lsblk -nro MOUNTPOINTS "$name" | tr -d '\n')"; then
    echo "$name mounted"; continue
  fi
  if grep -q "^$name " /proc/swaps; then echo "$name swap"; continue; fi
  if test -n "$(ls -A "/sys/class/block/${name##*/}/holders" 2>/dev/null)"; then
    echo "$name held"; continue
  fi
  echo "$name $(sha256sum < "$name" | cut -d' ' -f1)"
done
"""
# The automount points of the decoy's disks (an ESP behind gpt-auto's
# efi.automount), each looked up so that what it mounts is mounted when the
# gate compares: gpt-auto's automount lets the ESP go after 120 idle seconds
# (TimeoutIdleSec=), and what else looks it up after a switch (dbus-broker's
# start on arch-boxes) does so only at its start. Listing a FAT root changes
# no time of it, as a FAT root keeps none. Those of /proc, /sys, /dev and
# /run are none of the disks'.
AUTOMOUNTS = (
    "findmnt -rn -t autofs -o TARGET | while read -r t; do "
    'case "$t" in /proc/*|/sys/*|/dev/*|/run/*) continue ;; esac; '
    'ls "$t" >/dev/null 2>&1; '
    'echo "$t $(findmnt -rn -o FSTYPE --target "$t" | tail -n1)"; '
    "done; true"
)


def automounts_mounted(text: str) -> dict[str, str]:
    """Each automount point :data:`AUTOMOUNTS` looked up, with the type of
    the filesystem mounted there after the lookup (``autofs`` where nothing
    came to be)."""
    found = {}
    for line in text.splitlines():
        target, _, fstype = line.partition(" ")
        if target.startswith("/"):
            found[target] = fstype.strip()
    return found


# What :data:`PARTITIONS` prints in place of a digest.
PARTITION_STATES = ("mounted", "swap", "held")
# journald's stream files in /run and what the gate holds each to after a way
# back: the socket inodes the decoy's journald holds open, and for each
# stream file the unit it names (``-`` for none) with that unit's state.
JOURNAL_STREAMS = r"""
pid=$(systemctl show -P MainPID systemd-journald.service)
echo "journald $pid"
for f in /proc/$pid/fd/*; do readlink "$f"; done 2>/dev/null |
  sed -n 's/^socket:\[\([0-9]*\)\]$/held \1/p' | sort -u
for f in /run/systemd/journal/streams/*; do
  test -f "$f" || continue
  u=$(sed -n 's/^UNIT=//p' "$f" | head -n1)
  s=-
  test -z "$u" || s=$(systemctl show -P ActiveState "$u")
  echo "file ${f##*/} ${u:--} ${s:--}"
done
"""
# The states of a unit that runs: a stream of one is the decoy's.
RUNNING_STATES = ("active", "activating", "reloading", "deactivating", "refreshing")
# How often the gate reads the names on the decoy disk before it counts them
# as not read.
NAMES_TRIES = 3
# Where journald keeps a file of each stream it reads, named
# ``<device>:<inode>`` after the stream's socket.
STREAMS_DIR = "/run/systemd/journal/streams"
# Every file on the decoy's FAT filesystems that are mounted (an ESP), with
# the SHA-256 of its contents, and every folder, by the mount: FAT keeps a
# file's change time to the two seconds and no inode change time at all, so
# its times alone would miss a write that keeps a file's size and time.
FAT_FILES = r"""
findmnt -rn -o TARGET,FSTYPE | while read -r target fstype; do
  test "$fstype" = vfat || continue
  echo "mount $target"
  find "$target" -xdev -type d -printf 'dir %p\n'
  find "$target" -xdev -type f -exec sha256sum {} + | sed 's/^/file /'
done
"""
# The size of each login and boot record file (:data:`RECORD_PATHS`) the
# decoy has, which the comparison of the decoy disk leaves to the records
# checks: whatever a way back does to them, none may shrink or go, as a login
# record file only grows.
RECORD_SIZES = (
    "for p in "
    + " ".join(RECORD_PATHS)
    + '; do test -f "$p" && stat -c \'%s %n\' "$p"; done; true'
)
# The files beside the record files that SQLite makes and removes as it
# writes, which may go.
RECORD_SCRATCH = ("-journal", "-wal", "-shm")
# The blind spot the rehearsal's scan must name for a btrfs root mounted to
# compress, and its exit status when it names one and finds nothing.
COMPRESSED_BLIND_SPOT = "compresses file contents"
SCAN_WARNINGS_EXIT = 9
# Each socket PID 1 listens on for journald, with its socket inode and the
# label of the socket itself (the inode behind PID 1's descriptor), and the
# state and start time of journald's socket units: a plain soft-reboot keeps
# the boot's, and so must a way back. A connection accepted on the stream
# socket shows its path too (journald's stored streams, which PID 1 holds and
# which change with every start), and is left out: a stream socket counts
# only while it listens (flag 00010000). The audit socket is the netlink
# socket of the kernel's audit that takes its records (protocol 9, a group
# set).
JOURNAL_SOCKETS = r"""
for f in /proc/1/fd/*; do
  l=$(readlink "$f") || continue
  case "$l" in socket:\[*\]) ;; *) continue ;; esac
  i=${l#socket:[}; i=${i%]}
  p=$(awk -v i="$i" '$7 == i && ($5 != "0001" || $4 == "00010000") { print $8 }' \
       /proc/1/net/unix)
  case "$p" in
    /run/systemd/journal/*|/run/systemd/journal.*/*) ;;
    *) p=$(awk -v i="$i" \
         'NR > 1 && $2 == 9 && $4 != "00000000" && $NF == i { print "audit" }' \
         /proc/1/net/netlink 2>/dev/null)
       [ -n "$p" ] || continue ;;
  esac
  echo "socket $p inode=$i label=$(stat -L -c %C "$f" 2>/dev/null)"
done | sort
for u in systemd-journald systemd-journald-dev-log systemd-journald-audit; do
  echo "unit $u.socket $(systemctl show -P ActiveState "$u.socket")" \
    "since=$(systemctl show -P ActiveEnterTimestampMonotonic "$u.socket")"
done
"""
TUNED_DROPIN = "[Service]\nExecStart=\nExecStart=/usr/sbin/tuned -P\n"
# What PID 1 logs when the policy of the root it starts in is not loaded, and
# when a policy is.
POLICY_KEPT = "Failed to load new SELinux policy. Continuing with old policy."
POLICY_LOADED = "Successfully loaded SELinux policy"


def judged_row(rows: Mapping[str, Mapping[str, Any]], name: str) -> bool:
    """Whether check's report holds the row ``name`` with a verdict: a report
    check could not print holds no row, so an assertion that a row no longer
    names something holds only where this does. The row may fail for another
    reason than the one judged."""
    row = rows.get(name)
    return row is not None and row.get("status") in ("pass", "warn", "fail")


def failed_units_problems(
    failed: Iterable[str], allowed: Mapping[str, str]
) -> dict[str, list[str]]:
    """The failed units of a root, sorted by what they say: NAILS's own, those
    the hidden root masks, those ``allowed`` names (each with why), and the
    others."""
    found: dict[str, list[str]] = {"nails": [], "masked": [], "known": [], "other": []}
    for unit in failed:
        if unit.startswith(NAILS_UNITS):
            found["nails"].append(unit)
        elif unit in HIDDEN_MASKED:
            found["masked"].append(unit)
        elif unit in allowed:
            found["known"].append(unit)
        else:
            found["other"].append(unit)
    return found


# The private temporary folder systemd makes for a unit at each of its starts
# (PrivateTmp=): named after the boot, the unit and six random characters.
_PRIVATE_TMP = re.compile(
    r"^/var/tmp/systemd-private-[0-9a-f]{32}-([^/]+)-[A-Za-z0-9]{6}(/.*)?$"
)


def changed_paths(listing: str, mount_points: Iterable[str] = ()) -> set[str]:
    """The paths of a listing of changed files on the decoy, without those the
    records checks judge (:data:`RECORD_PATHS`, with SQLite's files beside
    each, and the folders :data:`RECORD_DIRS` themselves), and without
    ``mount_points``, which find may list with the times of the filesystem
    mounted there. A unit's private temporary
    folder is named by its unit alone, its boot ID and random part as ``*``:
    each start of the unit makes a new one, after a way back as after a plain
    soft-reboot, and a control taken before the cold power cycle that comes
    before the first entry has another boot ID."""
    mounted = set(mount_points)
    found = set()
    for line in listing.splitlines():
        path = line.strip()
        if not path.startswith("/") or path in mounted:
            continue
        if path in RECORD_DIRS or any(
            path == kept
            or (kept.endswith(".db") and path in (kept + s for s in RECORD_SCRATCH))
            for kept in RECORD_PATHS
        ):
            continue
        private = _PRIVATE_TMP.match(path)
        if private:
            unit, below = private.group(1), private.group(2) or ""
            path = f"/var/tmp/systemd-private-*-{unit}-*{below}"
        found.add(path)
    return found


def decoy_disk_residue(
    way_back: set[str], controls: Iterable[set[str]]
) -> list[str]:
    """What a way back changed on the decoy disk that no plain soft-reboot
    changed: the paths of ``way_back`` in none of ``controls``."""
    seen: set[str] = set()
    for control in controls:
        seen |= control
    return sorted(way_back - seen)


_TIMER_FIELD = re.compile(r"(\w+)=(\S*)")
_UNIX_TIME = re.compile(r"^@?(\d+(?:\.\d+)?)$")


def _unix_time(value: str) -> float | None:
    match = _UNIX_TIME.match(value)
    return float(match.group(1)) if match else None


def timer_runs(text: str) -> tuple[list[dict[str, Any]], float | None]:
    """The runs of the decoy's own timers in ``text`` (output of
    :data:`DECOY_TIMERS`), and the guest's wall clock at its end. A unit
    whose inactive state PID 1 never saw it leave has not run since the boot
    and is not listed; one still running, or whose last return to its
    inactive state came before its last start, ends at ``None``."""
    runs: list[dict[str, Any]] = []
    now = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("now="):
            now = _unix_time(line[4:])
            continue
        fields = dict(_TIMER_FIELD.findall(line))
        if "timer" not in fields or "unit" not in fields:
            continue
        start = _unix_time(fields.get("start", ""))
        if start is None:
            continue
        end = _unix_time(fields.get("end", ""))
        if end is not None and end < start:
            end = None
        runs.append(
            {
                "timer": fields["timer"],
                "unit": fields["unit"],
                "persistent": fields.get("persistent") == "yes",
                "last": _unix_time(fields.get("last", "")),
                "start": start,
                "end": end,
                "state": fields.get("state", ""),
            }
        )
    return runs, now


def file_times(text: str) -> dict[str, tuple[float, float]]:
    """Each path of ``text`` (``find -printf '%C@ %T@ %p\\n'``) with its
    change and modification times."""
    found = {}
    for line in text.splitlines():
        parts = line.split(" ", 2)
        if len(parts) != 3:
            continue
        try:
            found[parts[2]] = (float(parts[0]), float(parts[1]))
        except ValueError:
            continue
    return found


def timer_run_counts(
    run: Mapping[str, Any], lower: float, switch: float | None = None
) -> bool:
    """Whether ``run`` (one of :func:`timer_runs`) may explain a change: it
    started at or after ``lower`` and, given the time ``switch`` a way back's
    switch ended, after that switch (:func:`after_switch`), it has ended, and
    its timer triggered it, as the timer's last trigger came when the run
    started. A run something else started, one still going, one from before
    ``lower``, or one the hidden root's PID 1 started before the switch
    explains nothing."""
    last = run.get("last")
    return (
        run["start"] >= lower
        and (switch is None or after_switch(run["start"], switch))
        and run["end"] is not None
        and last is not None
        and abs(last - run["start"]) <= TIMER_SLACK
    )


def timer_explained(
    paths: Iterable[str],
    timers: Mapping[str, Any],
) -> dict[str, str]:
    """The paths of ``paths`` a run of the decoy's own timer explains, each
    with the unit or timer that explains it. ``timers`` is what the gate took
    of the decoy's timers right after the listing of the changes: ``lower``,
    the time from which a run counts (the hidden session's last mark, for a
    way back), ``since``, the time the listing counts changes from (right
    before the entry, for a way back), for a way back ``switch``, the time
    its switch's last step ended (:meth:`Gate.switch_of`), ``runs``
    (:func:`timer_runs`), ``times`` (:func:`file_times`) and ``reruns``, the
    paths each unit changed when the gate started it once more by hand and
    nothing else changed in the quiet times around that start
    (:func:`rerun_changes`).

    A path counts as a run's when that run counts (:func:`timer_run_counts`,
    bounded by ``switch``), the path's inode changed while it ran, its
    contents last changed before ``since`` or while the unit ran, and either
    the unit's run by hand changed the path too, or the path is the stamp of
    the run's persistent timer, dated at its trigger. A path with no times,
    one no counting run changed, one changed only outside the run of the
    unit, or one whose contents changed after ``since`` but outside the run,
    is not explained: a write of the session or of NAILS on the decoy disk
    shows. A way back whose switch's time is unknown (``switch`` given as
    None) has nothing explained."""
    if "switch" in timers and timers["switch"] is None:
        return {}
    lower = float(timers.get("lower") or 0.0)
    switch = timers.get("switch")
    since = timers.get("since")
    runs = timers.get("runs") or []
    times = timers.get("times") or {}
    reruns = timers.get("reruns") or {}
    found: dict[str, str] = {}
    for path in sorted(paths):
        if path not in times:
            continue
        changed, modified = times[path]
        for run in runs:
            if not timer_run_counts(run, lower, switch):
                continue
            start, end = run["start"], run["end"]
            if not start - TIMER_SLACK <= changed <= end + TIMER_SLACK:
                continue
            if not (
                (since is not None and modified < since)
                or start - TIMER_SLACK <= modified <= end + TIMER_SLACK
            ):
                continue
            if path in reruns.get(run["unit"], ()):
                found[path] = run["unit"]
                break
            if (
                run["persistent"]
                and path == f"{TIMER_STAMPS}/stamp-{run['timer']}"
                and abs(modified - run["last"]) <= TIMER_SLACK
            ):
                found[path] = run["timer"]
                break
    return found


def rerun_changes(out: str, mount_points: Iterable[str] = ()) -> list[str]:
    """The paths the gate's start of a timer's unit by hand changed, from what
    that start printed (:data:`RERUN_PARTS`): those listed from the start
    until it returned, less every path listed in the quiet time before or
    after it, which another writer changed. Output without all three parts,
    or with a listing that could not read a mount (:func:`walk_errors`), gives
    no path: what it did not read it cannot say another writer left alone."""
    if walk_errors(out):
        return []
    parts: dict[str, list[str]] = {}
    current = None
    for line in out.splitlines():
        line = line.strip()
        if line in RERUN_PARTS:
            current = line
            parts[current] = []
        elif current is not None:
            parts[current].append(line)
    if any(part not in parts for part in RERUN_PARTS):
        return []
    before, rerun, after = (
        changed_paths("\n".join(parts[part]), mount_points) for part in RERUN_PARTS
    )
    return sorted(rerun - before - after)


def decoy_reference(
    controls: Mapping[str, set[str]], explained: Mapping[str, Mapping[str, str]]
) -> list[set[str]]:
    """What each plain soft-reboot changed, as the reference of the ways back:
    a path a run of the decoy's own timer explains in a control
    (``explained``, by the control's label) is left out of that control
    unless another control changed it as well, so that a timer's chance run
    in a control does not widen what a way back may change."""
    reference = []
    for label, paths in controls.items():
        others: set[str] = set()
        for other, more in controls.items():
            if other != label:
                others |= more
        chance = {
            path for path in explained.get(label, {}) if path not in others
        }
        reference.append(paths - chance)
    return reference


def disk_listing(since: str) -> str:
    """The guest command that lists every file and folder on the decoy's disk
    mounts whose contents or inode (its labels among the extended attributes)
    changed since the wall clock ``since`` (a number, or a shell expansion
    of one), the hidden volume and the gate's bind left out."""
    return disk_find(f"\\( -newerct @{since} -o -newermt @{since} \\) -print")


def disk_find(tests: str) -> str:
    """The guest command that runs ``find`` with ``tests`` on each of the
    decoy's disk mounts, the hidden volume and the gate's bind left out, and
    sorts what it prints. find does not stop at another device, as ``-xdev``
    would at each btrfs subvolume nested in the mount without a mount of its
    own (arch-boxes's ``/var/lib/portables``, ``/var/lib/machines`` and
    ``/swap``): it leaves out each mount point below the mount whose device
    is not the mount's own, so it reads no other filesystem, and reads on
    through a bind of the same filesystem (the gate's own bind of
    :data:`UTAB_BIND`), as ``-xdev`` did. A mount whose device it cannot
    read it neither prunes nor passes over: it prints a
    :data:`WALK_ERROR` line, which fails the reading (:func:`walk_errors`).
    Globbing is off (``set -f``), so a mount point named with glob characters
    is the one mount point, and its characters are escaped for ``-path``."""
    return (
        "set -f; mounts=$(findmnt -rn -o TARGET); "
        "findmnt -rn -o TARGET,FSTYPE | while read -r target fstype; do "
        f'case "$fstype" in {"|".join(DISK_FSTYPES)}) ;; *) continue ;; esac; '
        f'case "$target" in {HIDDEN}|{HIDDEN}/*|{UTAB_BIND}) continue ;; esac; '
        f'dev=$(stat -c %d "$target") || {{ echo "{WALK_ERROR} $target"; continue; }}; '
        "set --; for m in $mounts; do "
        '[ "$m" = "$target" ] && continue; '
        'case "$target" in /) ;; *) case "$m" in "$target"/*) ;; *) continue ;; '
        "esac ;; esac; "
        f'd=$(stat -c %d "$m") || {{ echo "{WALK_ERROR} $m"; continue; }}; '
        '[ "$d" = "$dev" ] && continue; '
        """e=$(printf '%s' "$m" | sed 's/[][*?\\\\]/\\\\&/g'); """
        'set -- "$@" -path "$e" -prune -o; done; '
        f'find "$target" "$@" \\( {tests} \\); done | sort -u'
    )


# What :func:`disk_find` prints for a mount whose device it could not read.
WALK_ERROR = "gate-walk-error"


def walk_errors(listing: str) -> list[str]:
    """The mounts :func:`disk_find` could not read the device of, from what
    it printed (:data:`WALK_ERROR` lines)."""
    return sorted(
        line.split(" ", 1)[1]
        for line in listing.splitlines()
        if line.startswith(WALK_ERROR + " ") and " " in line
    )


def names_command() -> str:
    """The guest command that sends every name on the decoy's disk mounts
    (:func:`disk_find`) packed, find's complaints and status left out."""
    return (
        "( set +o pipefail; "
        f"( {disk_find('-print')} ) 2>/dev/null | gzip -1 | base64 -w0 )"
    )


def advisory_text(log: str, name: str) -> str:
    """The advisory ``name`` in what an entry printed: its ``[WARN] <name>:``
    line and the lines below it up to the next ``[`` line, which hold its
    fix; empty where it printed none."""
    lines: list[str] = []
    for line in log.splitlines():
        if lines and line.startswith("["):
            break
        if lines or line.startswith(f"[WARN] {name}:"):
            lines.append(line)
    return "\n".join(lines)


def update_state(text: str) -> str:
    """The state :data:`NEEDS_UPDATE` printed, one ``<dir> <verdict>`` per
    line, sorted; ``unknown`` where it printed no verdict for /etc or /var."""
    found = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) == 2 and words[0] in ("/etc", "/var"):
            found[words[0]] = words[1]
    return "; ".join(
        f"{d} {found[d] if found.get(d) in ('pending', 'current') else 'unknown'}"
        for d in ("/etc", "/var")
    )


def same_state(way_back: str | None, control: str | None) -> bool:
    """Whether a control taken in the update state ``control`` counts for a way
    back from the state ``way_back`` (each :func:`update_state`): only when
    both are known and the same."""
    return (
        way_back is not None
        and control is not None
        and "unknown" not in way_back
        and way_back == control
    )


def gone_names(
    before: set[str], after: set[str], controls: Iterable[tuple[set[str], set[str]]]
) -> list[str]:
    """The names on the decoy disk (each :func:`changed_paths` of a listing of
    every name) that were there before a way back's entry and are gone after
    it, but those a plain soft-reboot also took away (``controls``, each the
    names before and after it): a file deleted on the decoy shows only in its
    folder's times, which a plain soft-reboot may change as well."""
    taken: set[str] = set()
    for was, now in controls:
        taken |= was - now
    return sorted(before - after - taken)


def partition_hashes(text: str) -> dict[str, str]:
    """Each partition :data:`PARTITIONS` listed, with its digest or why it has
    none (``mounted``, ``swap``, ``held``)."""
    found = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) == 2 and words[0].startswith("/"):
            found[words[0]] = words[1]
    return found


def partition_problems(
    before: Mapping[str, str], after: Mapping[str, str]
) -> list[str]:
    """What changed after a way back on the partitions that held a digest
    before its entry (:func:`partition_hashes`): one whose bytes differ, one
    mounted since, or one gone."""
    problems = []
    for name, digest in sorted(before.items()):
        if digest in PARTITION_STATES:
            continue
        now = after.get(name)
        if now is None:
            problems.append(f"{name} is gone")
        elif now in PARTITION_STATES:
            problems.append(f"{name} was not mounted before the entry and is {now} now")
        elif now != digest:
            problems.append(f"{name} holds other bytes than before the entry")
    return problems


def fat_files(text: str) -> dict[str, dict[str, str]]:
    """What :data:`FAT_FILES` printed, by the mount: each path with its
    digest, or ``dir`` for a folder."""
    found: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for line in text.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "mount" and rest:
            current = found.setdefault(rest, {})
        elif current is None:
            continue
        elif kind == "dir" and rest:
            current[rest] = "dir"
        elif kind == "file":
            digest, _, path = rest.partition("  ")
            if digest and path:
                current[path] = digest
    return found


def fat_problems(
    before: Mapping[str, Mapping[str, str]], after: Mapping[str, Mapping[str, str]]
) -> list[str]:
    """What changed on the FAT filesystems mounted before an entry and after
    its way back (:func:`fat_files`): one mounted on one side alone, a file
    whose contents differ, and a file or folder that came or went."""
    problems = [
        f"{mount} is mounted only "
        + ("before the entry" if mount in before else "after the way back")
        for mount in sorted(set(before) ^ set(after))
    ]
    for mount in sorted(set(before) & set(after)):
        was, now = before[mount], after[mount]
        for path in sorted(set(was) | set(now)):
            if path not in now:
                problems.append(f"{path} is gone")
            elif path not in was:
                problems.append(f"{path} is new")
            elif was[path] != now[path]:
                problems.append(f"{path} holds other bytes than before the entry")
    return problems


def record_sizes(text: str) -> dict[str, int]:
    """Each record file :data:`RECORD_SIZES` printed, with its size."""
    found = {}
    for line in text.splitlines():
        size, _, path = line.partition(" ")
        if size.isdigit() and path.startswith("/"):
            found[path] = int(size)
    return found


def record_problems(before: Mapping[str, int], after: Mapping[str, int]) -> list[str]:
    """The record files that shrank or went since before an entry
    (:func:`record_sizes`), SQLite's scratch files aside
    (:data:`RECORD_SCRATCH`)."""
    problems = []
    for path, size in sorted(before.items()):
        if path.endswith(RECORD_SCRATCH):
            continue
        if path not in after:
            problems.append(f"{path} is gone")
        elif after[path] < size:
            problems.append(f"{path} shrank from {size} to {after[path]} bytes")
    return problems


def stream_listed(text: str) -> set[str]:
    """The stream files :data:`JOURNAL_STREAMS` listed, each as its ``f
    <path>`` entry of /run."""
    return {
        f"f {STREAMS_DIR}/{words[1]}"
        for words in (line.split() for line in text.splitlines())
        if len(words) >= 2 and words[0] == "file"
    }


def stream_residue(
    added: Iterable[str], streams: Mapping[str, Any] | None
) -> list[str]:
    """The stream files among ``added`` (entries of /run a way back added)
    that are not the decoy's: every one where the gate read no streams
    (``streams`` None), and otherwise each that the reading did not list or
    found a problem with (``streams``: ``listed`` and ``problems``)."""
    found = []
    for entry in sorted(added):
        if not entry.startswith(f"f {STREAMS_DIR}/"):
            continue
        if (
            streams is None
            or entry not in streams["listed"]
            or entry in streams["problems"]
        ):
            found.append(entry)
    return found


def stream_problems(text: str, own_prefixes: Iterable[str] = ()) -> dict[str, str]:
    """The stream files of :data:`JOURNAL_STREAMS` that are not the decoy's,
    by their ``f <path>`` entry of /run, each with why: one whose socket the
    decoy's journald does not hold open, one that names no unit, one of a
    unit that does not run (:data:`RUNNING_STATES`), and one of a unit whose
    name starts with one of ``own_prefixes`` (NAILS's)."""
    held: set[str] = set()
    files: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) == 2 and words[0] == "held":
            held.add(words[1])
        elif len(words) == 4 and words[0] == "file":
            files[words[1]] = (words[2], words[3])
        elif words and words[0] == "file":
            files[words[1] if len(words) > 1 else ""] = ("-", "-")
    prefixes = tuple(own_prefixes)
    problems = {}
    for name, (unit, state) in files.items():
        inode = name.rpartition(":")[2]
        entry = f"f {STREAMS_DIR}/{name}"
        if inode not in held:
            problems[entry] = "the decoy's journald holds no such stream"
        elif unit == "-":
            problems[entry] = "it names no unit"
        elif prefixes and unit.startswith(prefixes):
            problems[entry] = f"it is NAILS's {unit}"
        elif state not in RUNNING_STATES:
            problems[entry] = f"its unit {unit} does not run ({state})"
    return problems


def rehearse_scan_problems(
    rc: int, scan: Mapping[str, Any], root_device: str
) -> list[str]:
    """Why the rehearsal's scan of the decoy after a clean session is not what
    a decoy whose btrfs root compresses must give; empty when it is: every
    device read without an error or a hit, some bytes read, the root's device
    among them with the compression blind spot and no other device with one,
    and the exit status of a scan that names a blind spot."""
    problems: list[str] = []
    devices = scan.get("devices") or []
    if not devices:
        return ["the scan read no device"]
    if not any(int(device.get("bytes_scanned", 0) or 0) > 0 for device in devices):
        problems.append("the scan read no byte")
    names = [device.get("device") for device in devices]
    if root_device not in names:
        problems.append(
            f"the scan did not read the root's device {root_device}: {names}"
        )
    for device in devices:
        name = device.get("device")
        if "error" in device:
            problems.append(f"{name}: {device['error']}")
        if device.get("hits"):
            problems.append(f"{name}: hits {device['hits']}")
        blind = device.get("blind_spot")
        if name == root_device:
            if not blind or COMPRESSED_BLIND_SPOT not in str(blind):
                problems.append(
                    f"{name}: the blind spot should say {COMPRESSED_BLIND_SPOT!r}, "
                    f"it says {blind!r}"
                )
        elif blind is not None:
            problems.append(f"{name}: an unexpected blind spot: {blind}")
    if rc != SCAN_WARNINGS_EXIT:
        problems.append(f"the scan exited {rc}, not {SCAN_WARNINGS_EXIT}")
    return problems


def in_window(
    audit: Iterable[Mapping[str, Any]], start: float | None, end: float | None
) -> list[Mapping[str, Any]]:
    """The records of auditd's log written from ``start`` up to ``end``."""
    return [
        record
        for record in audit
        if (start is None or float(record["time"]) >= start)
        and (end is None or float(record["time"]) < end)
    ]


def wall_of(marker: Mapping[str, Any]) -> float | None:
    """The guest's wall clock when a marker was written, or None."""
    try:
        return float(str(marker.get("wall", "")).split()[0])
    except (ValueError, IndexError):
        return None


def carried_records(
    entries: Iterable[Mapping[str, Any]],
    late: str,
    last_serial: int | None,
    switch_us: int | None,
    reached: int | None,
) -> dict[str, list[str]]:
    """What the decoy's journal after a way back holds of what the hidden root
    sent to journald's sockets once its own journald had stopped, which the
    soft-reboot keeps open for the decoy's journald to read (entries as
    :func:`selinux_gate.journal_entries` reads them):

    - ``late``: the lines of the gate's late writer, by its marker ``late``;
    - ``audit``: the audit records numbered up to ``last_serial``, the hidden
      root's last before the switch's last step ended;
    - ``datagram``: the syslog and native lines the kernel took in before
      ``switch_us``, the wall clock of that end in microseconds;
    - ``stream``: the lines of a standard output stream of a process numbered
      ``reached`` or higher, the numbers the hidden session gave out after the
      gate pushed the counter there.

    A bound that is None judges nothing. The late writer's own records (its
    unit's stop, say) are left out of the other three."""
    found: dict[str, list[str]] = {
        "late": [],
        "audit": [],
        "datagram": [],
        "stream": [],
    }
    for entry in entries:
        message = str(entry.get("msg", ""))
        transport = str(entry.get("transport", ""))
        text = (
            f"{transport} {entry.get('who', '')}[{entry.get('pid')}] "
            f"sent {entry.get('sent')}: {message[:200]}"
        )
        if late in message:
            found["late"].append(text)
            continue
        if f"{LATE_UNIT}-" in message:
            continue
        serial, sent, pid = entry.get("auditId"), entry.get("sent"), entry.get("pid")
        if transport == "audit":
            if (
                last_serial is not None
                and isinstance(serial, int)
                and serial <= last_serial
            ):
                found["audit"].append(text)
        elif transport in ("syslog", "journal"):
            if switch_us is not None and isinstance(sent, int) and sent < switch_us:
                found["datagram"].append(text)
        elif transport == "stdout":
            if reached is not None and isinstance(pid, int) and pid >= reached:
                found["stream"].append(text)
    return found


_UNIT_STOP = re.compile(r"type=1131 .*\bunit=([^ ']+)")


def stopped_after(
    records: Iterable[Mapping[str, Any]], first: str, then: str
) -> bool | None:
    """Whether the kernel log has the stop of unit ``then`` after that of unit
    ``first`` (PID 1's audit records of a unit's stop, by unit name without
    its suffix), or None when it lacks either."""
    seen: dict[str, int] = {}
    for record in sorted(records, key=lambda r: int(r["seq"])):
        match = _UNIT_STOP.search(str(record["msg"]))
        if match:
            seen.setdefault(match.group(1), int(record["seq"]))
    if first not in seen or then not in seen:
        return None
    return seen[then] > seen[first]


#: The decoy's service manager opening journald's socket, its /dev/log
#: socket or its audit socket.
_REOPENED = re.compile(
    r"systemd\[1\]: Listening on systemd-journald(-dev-log|-audit)?\.socket\b"
)


def reopened_sockets(records: Iterable[Mapping[str, Any]], after: int) -> list[str]:
    """The kernel log's lines, past record ``after``, of a service manager
    opening one of journald's sockets: a plain soft-reboot carries them
    listening, and the decoy's start logs none."""
    return [
        str(record["msg"])
        for record in sorted(records, key=lambda r: int(r["seq"]))
        if int(record["seq"]) > after and _REOPENED.search(str(record["msg"]))
    ]


def socket_identity(listing: str) -> list[str]:
    """The lines of a :data:`JOURNAL_SOCKETS` listing, without blanks."""
    return [line.strip() for line in listing.splitlines() if line.strip()]


def same_sockets(boot: Sequence[str], now: Sequence[str]) -> bool:
    """Whether ``now`` names the very sockets ``boot`` did, with the same
    labels and units' start times: journald's native socket found and every
    line equal."""
    return (
        any(line.startswith("socket /run/systemd/journal/socket ") for line in boot)
        and list(boot) == list(now)
    )


def pid_range(pid: int) -> tuple[int, int]:
    """The power-of-two range a process number falls in, as the forensic
    oracle keys one: 512 to 1023 for 700."""
    if pid < 1:
        return (0, 0)
    low = 1 << (pid.bit_length() - 1)
    return (low, 2 * low - 1)


def zram_shape(state: str) -> list[str]:
    """What :data:`ZRAM_STATE` read of the zram devices, their swap and
    zram-generator's units, without what use changes: each device's state,
    size and writeback device, each swap's device, type, size and priority,
    and each unit's states. Sorted, so two reads compare."""
    shape: list[str] = []
    for line in state.splitlines():
        words = line.split()
        if not words:
            continue
        if words[0].startswith("zram") and "initstate=" in line:
            shape.append(line.split(" mm_stat=")[0].strip())
        elif words[0].startswith("/") and len(words) >= 5:
            shape.append(" ".join([words[0], words[1], words[2], words[4]]))
        elif "=" in words[0]:
            shape.append(line.strip())
    return sorted(shape)


def unit_invocations(text: str) -> dict[str, str]:
    """The invocation ID of each unit in a ``systemctl show -p
    Id,InvocationID`` listing, by unit: units without one left out."""
    found: dict[str, str] = {}
    unit = ""
    for line in text.splitlines():
        key, _, value = line.strip().partition("=")
        if key == "Id":
            unit = value
        elif key == "InvocationID" and unit and value:
            found[unit] = value
    return found


def decoy_zram_failures(
    failed: Iterable[str], before: str, hidden: str
) -> dict[str, str]:
    """The failed zram-generator setup units of a hidden session that are the
    decoy's own runs, which failed as the switch stopped them (their reset
    found the device busy): each has the invocation ID it had in the decoy
    before the entry, so the hidden session never started it. Each with
    why."""
    decoy = unit_invocations(before)
    now = unit_invocations(hidden)
    return {
        unit: "the decoy's own run, failed at its stop at the switch "
        f"(invocation {now[unit]}); the hidden session never started it"
        for unit in failed
        if unit.startswith(ZRAM_SETUP) and unit in now and decoy.get(unit) == now[unit]
    }


def zram_marker_counts(text: str) -> dict[str, int | None]:
    """The marker counts the zram probe printed, ``/dev/zramN=count`` each, by
    device and the phase before it (``held``, ``stopped``, or none after a
    way back): ``None`` where the count is not a number."""
    counts: dict[str, int | None] = {}
    phase = ""
    for line in text.splitlines():
        line = line.strip()
        if line in ("held:", "stopped:"):
            phase = line[:-1] + " "
        elif line.startswith("/dev/zram") and "=" in line:
            device, _, count = line.partition("=")
            counts[phase + device] = int(count) if count.isdigit() else None
    return counts


def getty_logins(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """The process number each console's unit wrote into a wtmp at the last
    start in it: the first record of each line after the last boot record
    that a console's unit (``INIT_PROCESS``, systemd's for kmscon and for a
    getty) or a getty (``LOGIN_PROCESS``) writes."""
    boots = [i for i, r in enumerate(records) if r.get("type") == "BOOT_TIME"]
    if not boots:
        return {}
    found: dict[str, int] = {}
    for record in records[boots[-1] + 1 :]:
        kind = record.get("type")
        if kind in ("INIT_PROCESS", "LOGIN_PROCESS") and record.get("line"):
            found.setdefault(str(record["line"]), int(record.get("pid") or 0))
    return found


def getty_problems(
    cold: Mapping[str, int], back: Mapping[str, int], reached: int | None
) -> list[str]:
    """Why the consoles' numbers after a way back (``back``, by unit or by wtmp
    line) do not read as a cold boot's (``cold``, the same keys): each must be
    there, below ``reached``, the counter the session pushed, and in the
    power-of-two range the cold boot gave it. Empty when they do."""
    if not cold:
        return ["the cold boot ran no console unit to measure by"]
    problems: list[str] = []
    if reached is None:
        problems.append("the session's counter was not read")
    for key, number in cold.items():
        now = back.get(key)
        if now is None:
            problems.append(f"{key} had {number} at the cold boot, none after it")
            continue
        if reached is not None and now >= reached:
            problems.append(f"{key} is {now}, not below the {reached} it reached")
        if pid_range(now) != pid_range(number):
            problems.append(
                f"{key} is {now}, in {pid_range(now)}; the cold boot gave it "
                f"{number}, in {pid_range(number)}"
            )
    return problems


_RUN_ID = re.compile(r"[0-9a-f]{12,}")
_RUN_NUMBER = re.compile(r"\d+")


def run_entries(listing: str) -> set[str]:
    """The entries of a :data:`RUN_FIND` listing, each as ``<type> <path>``."""
    return {line.strip() for line in listing.splitlines() if " /run/" in line}


def run_shape(entry: str) -> str:
    """An entry of /run with its numbers and identifiers as ``#``: the shape
    the decoy's own start gives a new journal stream, session or unit file at
    every switch, whatever its number."""
    return _RUN_NUMBER.sub("#", _RUN_ID.sub("#", entry))


def run_residue(
    before: set[str],
    after: set[str],
    controls: Iterable[tuple[set[str], set[str]]],
    pieces: Iterable[str] = (),
    own: Iterable[str] = (),
) -> list[str]:
    """What a way back left in /run: the entries after it that /run did not
    hold right before the entry, but those of a shape that a plain
    soft-reboot also added (``controls``, each its /run before and after),
    the reconcile step's ``pieces`` that stayed, with what they hold and
    the folders that hold them, which a check of their own judges, and the
    invocation links of the decoy's own runs after the switch (``own``,
    :func:`decoy_invocations`)."""
    mine = set(own)
    shapes: set[str] = set()
    for was, now in controls:
        shapes |= {run_shape(entry) for entry in now - was}
    return sorted(
        entry
        for entry in after - before
        if run_shape(entry) not in shapes
        and not of_pieces(entry, pieces)
        and entry not in mine
    )


def invocation_reading(entries: Iterable[str]) -> str:
    """The guest command that reads, for each invocation link among
    ``entries`` (``<type> <path>``), its target and the unit's invocation ID,
    last start and unit file as the decoy's PID 1 reports them."""
    units = sorted(
        entry[len("l " + INVOCATION_LINK) :]
        for entry in entries
        if entry.startswith("l " + INVOCATION_LINK)
    )
    return "".join(
        f"u={shlex.quote(unit)}; echo \"unit=$u "
        f'link=$(readlink {shlex.quote(INVOCATION_LINK + unit)}) '
        'id=$(systemctl show -P InvocationID "$u") '
        'start=$(systemctl show -P InactiveExitTimestamp --timestamp=unix "$u") '
        'file=$(systemctl show -P FragmentPath "$u")"; '
        for unit in units
    )


def after_switch(start: float, switch: float | None) -> bool:
    """Whether a run whose start PID 1 reports as ``start`` began after the
    switch whose last step ended at ``switch`` (``switchUs`` of
    :meth:`Gate.carried`, in seconds), and so is a run of the decoy's PID 1,
    not of the hidden root's. PID 1 gives a start to the second, cut down, and
    the switch's time comes from a marker's clock: a run counts only from
    :data:`TIMER_SLACK` after the switch. On these images the decoy's PID 1
    starts its first units about one to one and a half seconds after the
    switch, and the runs a way back counts start 1.7 seconds or more after
    it. A run that starts sooner counts as the session's, which fails closed.
    Without the switch's time, no run counts."""
    return switch is not None and start >= switch + TIMER_SLACK


def decoy_invocations(text: str, switch: float | None) -> set[str]:
    """The invocation links of :func:`invocation_reading`'s output that are
    the decoy's own: each leads to the invocation ID the decoy's PID 1 gives
    its unit now, that run started after the switch (:func:`after_switch`),
    and the unit is none of NAILS's (:data:`NAILS_UNITS`) and has its unit
    file outside /run. A link that leads elsewhere, to a run the hidden root's
    PID 1 started before the switch, to a run of NAILS's own unit, or of a unit
    whose file the session could have written in /run or that has none, is
    not."""
    own = set()
    for line in text.splitlines():
        fields = dict(_TIMER_FIELD.findall(line))
        unit, link, ident = fields.get("unit"), fields.get("link"), fields.get("id")
        start = _unix_time(fields.get("start", ""))
        path = fields.get("file", "")
        if (
            unit
            and not unit.startswith(NAILS_UNITS)
            and ident
            and re.fullmatch(r"[0-9a-f]{32}", ident)
            and link == ident
            and start is not None
            and after_switch(start, switch)
            and path.startswith("/")
            and not path.startswith("/run/")
        ):
            own.add(f"l {INVOCATION_LINK}{unit}")
    return own


def of_pieces(entry: str, pieces: Iterable[str]) -> bool:
    """Whether a /run entry (``<type> <path>``, or a path) is one of the
    reconcile step's ``pieces``, lies below one, or is a folder that holds
    one."""
    path = entry.split(" ", 1)[-1].split(" -> ", 1)[0]
    for piece in pieces:
        if path == piece or path.startswith(piece + "/"):
            return True
        if piece.startswith(path + "/"):
            return True
    return False


_ARG = re.compile(r"a(\d+)")


def exec_rules_held(listed: str) -> bool:
    """Whether ``auditctl -l`` lists every rule of :data:`EXEC_RULES`: one for
    each runtime label, and the one of /run."""
    keys = [line.rsplit("key=", 1)[-1].strip() for line in listed.splitlines()]
    return keys.count(EXEC_KEY) == len(EXEC_TYPES) and keys.count(EXEC_RUN_KEY) == 1


def exec_records(
    records: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """The executions the gate's audit rules recorded (:data:`EXEC_RULES`),
    each with the rule's key, the program, the domain it ran in, whether it
    ran, its arguments and the step of NAILS they name (:data:`NAILS_STEPS`),
    and where the kernel log has it. A run the policy refused names the file
    it tried, which the system call's path record holds."""
    calls: dict[int, dict[str, Any]] = {}
    argv: dict[int, list[str]] = {}
    tried: dict[int, str] = {}
    for record in records:
        message = str(record["msg"])
        serial = sg.serial_of(message)
        if serial is None:
            continue
        values = sg.fields(message.split("):", 1)[-1])
        if "type=1300 " in message and values.get("key", "").startswith(EXEC_KEY):
            calls[serial] = {
                "seq": int(record["seq"]),
                "key": values.get("key", ""),
                "exe": values.get("exe", ""),
                "comm": values.get("comm", ""),
                "subj": values.get("subj", ""),
                "ran": values.get("success") == "yes",
                "pid": values.get("pid", ""),
                "ppid": values.get("ppid", ""),
            }
        elif "type=1309 " in message:
            numbered = sorted(
                (int(match.group(1)), value)
                for key, value in values.items()
                if (match := _ARG.fullmatch(key))
            )
            argv[serial] = [value for _, value in numbered]
        elif "type=1302 " in message and values.get("item") == "0":
            tried[serial] = values.get("name", "")
    found = []
    for serial, call in sorted(calls.items()):
        args = argv.get(serial, [])
        program = call["exe"] if call["ran"] else tried.get(serial, call["exe"])
        found.append(
            {
                **call,
                "program": program,
                "argv": args,
                "step": next((a for a in args[1:] if a in NAILS_STEPS), ""),
            }
        )
    return found


class Gate:
    """One gate run on the machine ``vm``.

    The class attributes are what another family's gate sets otherwise
    (``arch_gate.ArchGate``): the shares the driver mounts, the script that
    mounts the hidden volume, the warnings of the harness that check gives on
    the prepared decoy, and the name of the kernel's security state the way
    back must leave as it was. Such a gate also overrides the methods that
    read SELinux, and sets ``zram`` where its image sets up no zram."""

    shares: Sequence[tuple[str, str]] = SHARES
    hidden_root: str = HIDDEN_ROOT
    harness_warnings: Mapping[str, str] = HARNESS_WARNINGS
    security_state_name = "the decoy's SELinux booleans"
    # The files each session writes that must not be on the decoy after its
    # way back.
    session_files: Sequence[str] = SESSION_FILES
    # What the warnings on the prepared decoy may come from, as the clean
    # check's name says it.
    warning_sources = "the harness, the VM and an untested release"

    def __init__(
        self,
        vm: Any,
        session: Any,
        utab: Any,
        records: Any,
        settings: dict[str, Any],
        out_dir: str,
    ) -> None:
        self.vm = vm
        self.session = session
        self.utab = utab
        self.records = records
        self.settings = settings
        self.out_dir = out_dir
        self.image = str(settings["image"])
        # The guest's Python, which reads the kernel log and drives a failed
        # login: the image's own unless the driver names one.
        self.python = str(settings.get("python") or "python3")
        # Whether the zram checks apply: every Fedora image sets up zram.
        self.zram = True
        variant = str(settings.get("variant", ""))
        self.name = f"{self.image}-gate" + (f"-{variant}" if variant else "")
        self.nonce = uuid.uuid4().hex[:10]
        self.boot = -1
        self.boots: list[dict[str, Any]] = []
        self.checks: list[dict[str, Any]] = []
        self.facts: dict[str, Any] = {}
        self.raw: dict[str, Any] = {}
        self.calls = 0
        self.where = "decoy before the first entry"
        self.lost = False
        # The changes on the decoy disk across each switch, by its label, and
        # what the decoy's own timers did there (:meth:`decoy_timers`).
        self.disk: dict[str, set[str]] = {}
        # The mounts each switch's listing of changes could not read the
        # device of (:func:`walk_errors`), by its label.
        self.walk_failures: dict[str, list[str]] = {}
        self.timers: dict[str, dict[str, Any]] = {}
        # Every name on the decoy disk before and after each switch, by its
        # label (None where the gate could not read them).
        self.names: dict[str, tuple[set[str] | None, set[str] | None]] = {}
        # The update state (:data:`NEEDS_UPDATE`) right before each switch:
        # a control's before its soft-reboot, a way back's before its entry.
        self.update_states: dict[str, str] = {}
        # The journal stream files after each way back that are not the
        # decoy's (:func:`stream_problems`), None where they were not read.
        self.streams: dict[int, dict[str, Any] | None] = {}
        # /run before and after each switch, by its label, and the reconcile
        # step's pieces that stayed after each way back.
        self.runs: dict[str, tuple[set[str], set[str]]] = {}
        self.pieces: dict[int, list[str]] = {}
        # What the decoy's PID 1 reported of each invocation link that was new
        # after a way back (:func:`invocation_reading`), by its label.
        self.run_invocations: dict[str, str] = {}
        # The failed units a plain soft-reboot left, which a way back may leave
        # too, with why.
        self.allowed_failed: dict[str, str] = dict(SOFT_REBOOT_FAILURES)
        # The consoles' numbers at the cold boot the first entry starts from, by
        # unit and by the wtmp line each wrote.
        self.cold_units: dict[str, int] = {}
        self.cold_lines: dict[str, int] = {}
        # journald's sockets at the cold boot (:data:`JOURNAL_SOCKETS`).
        self.cold_sockets: list[str] = []
        # The zram devices, their swap and units at that cold boot.
        self.cold_zram = ""
        # The process number each session pushed the counter to.
        self.reached: dict[int, int | None] = {}
        # Whether the kernel records the programs run from runtime data
        # (:data:`EXEC_RULES`), from which boot on, and the gate's own runs of
        # one, each by the label in its path.
        self.exec_audit = False
        self.exec_boot = -1
        self.exec_probes: list[str] = []
        # The guest commands whose output did not reach the gate whole, and
        # those read again before it did.
        self.torn: list[str] = []
        self.read_again: list[str] = []

    # --- recording -------------------------------------------------------

    def check(
        self, name: str, passed: bool, detail: object = "", needs: str = ""
    ) -> bool:
        """Record one assertion and its outcome; the run goes on either way."""
        text = detail if isinstance(detail, str) else repr(detail)
        entry = {
            "name": name,
            "passed": bool(passed),
            "where": self.where,
            "detail": text,
            "needs": needs,
        }
        self.checks.append(entry)
        word = "PASS" if passed else "FAIL"
        extra = f" (needs {needs})" if needs and not passed else ""
        print(f"GATE {word}: {name}{extra}: {text[:2000]}")
        return bool(passed)

    def sh(
        self, label: str, cmd: str, timeout: int = 300, again: bool = False
    ) -> tuple[int, str]:
        """Run ``cmd`` in the guest and keep its output; never fails. An
        output that does not reach the gate whole counts as torn, which fails
        the run; with ``again``, for a command that only reads, it is run
        again first, up to :data:`KMSG_TRIES` times in all."""
        self.calls += 1
        key = f"{self.calls:04}.b{self.boot}.{label}"
        tries = KMSG_TRIES if again else 1
        try:
            for attempt in range(tries):
                status, out = self.vm.execute(
                    f"( set +euo pipefail; {cmd} ) 2>&1 | {self.python} -c "
                    + shlex.quote(sg.WHOLE_TEE),
                    timeout=timeout,
                )
                checked = sg.whole(out, separated=True)
                if checked is not None:
                    out = checked[0]
                    break
                if attempt + 1 < tries:
                    self.read_again.append(key)
            else:
                self.torn.append(key)
        except Exception as error:  # noqa: BLE001 - a dead guest is a result
            status, out = -1, f"<{type(error).__name__}: {error}>"
        self.raw[key] = {"cmd": cmd, "status": status, "out": out}
        print(f"=== {key} (exit {status}) ===\n{out.rstrip()}")
        return status, out

    def fact(
        self, label: str, cmd: str, timeout: int = 300, again: bool = False
    ) -> str:
        _, out = self.sh(label, cmd, timeout, again)
        self.facts[f"b{self.boot}.{label}"] = out.strip()
        return out.strip()

    def wall(self) -> str:
        """The guest's wall clock, to the nanosecond."""
        return self.vm.succeed("date +%s.%N").strip()

    # --- the operator ----------------------------------------------------

    def operator(self, cmd: str, user: str = "root") -> str:
        """``cmd`` as the operator runs it: in a login session of its own,
        whose PAM stack gives ``user`` its default SELinux context. systemd-run
        cannot pass its descriptors across the context change, so the output
        and the exit status go through files in a directory every user may
        write (:data:`OP_DIR`); the standard error goes after the output."""
        out = f"{OP_DIR}/{user}"
        inner = f"( {cmd} ) > {out}.out 2> {out}.err; echo $? > {out}.rc"
        return (
            f"( rm -f {out}.out {out}.err {out}.rc; "
            f"systemd-run --quiet --wait --collect -p PAMName=login -p User={user} "
            f"/bin/sh -c {shlex.quote(inner)}; "
            f"cat {out}.out {out}.err; exit $(cat {out}.rc 2>/dev/null || echo 125) )"
        )

    def pam_login(self, user: str, tty: str = LOGIN_TTY) -> str:
        """A console login of ``user`` on ``tty`` through PAM's login stack,
        as a getty's login runs it on a terminal: systemd opens the PAM
        session and writes the session's utmp and wtmp records, and
        pam_lastlog2 its row."""
        return (
            "systemd-run --wait --collect --quiet -p PAMName=login "
            f"-p User={user} -p TTYPath=/dev/{tty} "
            f"-p UtmpIdentifier={tty} -p UtmpMode=user /bin/true"
        )

    def failed_login(self, label: str, user: str) -> str:
        """A console login of ``user`` that fails (:data:`FAILED_LOGIN`)."""
        script = f"<<'GATEEOF'\n{FAILED_LOGIN}\nGATEEOF\n"
        _, out = self.sh(label, f"{self.python} - {shlex.quote(user)} {script}")
        return out

    def nails(
        self, args: str, user: str = "root", config: str = CONFIG, to: str = ""
    ) -> str:
        """The operator's command line for ``nails <args>``: root's directly,
        another user's through sudo. ``to`` names a file that takes the
        output, written as root."""
        line = f"{NAILS} --config {config} {args}"
        if to:
            line = f"{line} > {to} 2>&1"
        if user != "root":
            line = f"sudo -n /bin/sh -c {shlex.quote(line)}"
        return self.operator(line, user)

    def check_rows(
        self, label: str, user: str = "root", config: str = CONFIG
    ) -> tuple[int, dict[str, dict[str, Any]]]:
        """``nails check --overlay-only --json`` as the operator: its exit
        status and its rows by name. The check runs between markers of its
        own (``check-<label>``), so its denials are judged alone, and the
        harness's next preparation starts a ``prep-`` phase."""
        self.mark(f"check-{label}")
        status, out = self.sh(
            label, self.nails("check --overlay-only --json", user, config), 600
        )
        self.mark(f"prep-after-{label}")
        rows: dict[str, dict[str, Any]] = {}
        start = out.find("{")
        try:
            report, _ = (
                json.JSONDecoder().raw_decode(out[start:]) if start >= 0 else ({}, 0)
            )
            for row in report.get("data", {}).get("checks", []):
                rows[str(row.get("name"))] = row
        except ValueError:
            pass
        return status, rows

    def rehearse(self, label: str, args: str) -> tuple[int, dict[str, Any], str]:
        """``nails --json rehearse <args>`` as root's operator: its exit status,
        its report and its whole output."""
        status, out = self.sh(label, self.nails(f"--json rehearse {args}"), 1200)
        start = out.find("{")
        report: dict[str, Any] = {}
        try:
            if start >= 0:
                report, _ = json.JSONDecoder().raw_decode(out[start:])
        except ValueError:
            pass
        return status, report, out

    # --- the kernel log --------------------------------------------------

    def read_kmsg(self) -> None:
        """The kernel log from the last record read on, in parts of at most
        :data:`selinux_gate.KMSG_PART` records, each read again until it
        reaches the gate whole (:func:`selinux_gate.whole`): the records stay
        in the kernel's buffer, so a read again gives the same ones. A part
        that never does counts as torn, which fails the run."""
        current = self.boots[self.boot]
        while True:
            first = max(current["records"], default=0)
            for _ in range(KMSG_TRIES):
                _, out = self.vm.execute(
                    sg.kmsg_command(first, python=self.python), timeout=300
                )
                checked = sg.whole(out)
                if checked is not None:
                    break
                current["retried"] += 1
            else:
                current["torn"] += 1
                return
            body, count = checked
            found, dropped = sg.parse_kmsg(body)
            current["dropped"] += dropped
            sg.merge(current["records"], found)
            if count < sg.KMSG_PART:
                return

    def mark(self, label: str) -> int | None:
        text = sg.marker(label, self.nonce)
        _, wall = self.vm.execute(
            f"date +%s.%N; echo {shlex.quote(text)} > /dev/kmsg",
            check_return=False,
            timeout=60,
        )
        self.read_kmsg()
        seq = sg.marker_seq(self.boots[self.boot]["records"].values(), text)
        self.boots[self.boot]["markers"].append(
            {"label": label, "seq": seq, "wall": wall.strip()}
        )
        return seq

    def seq_of(self, label: str) -> int | None:
        for marker in self.boots[self.boot]["markers"]:
            if marker["label"] == label:
                return marker["seq"]
        return None

    def read_audit_log(self) -> None:
        """What auditd wrote of this boot while it ran: the kernel gives a
        running auditd every audit record instead of its log, so the denials
        of those moments are only there."""
        current = self.boots[self.boot]
        _, out = self.sh(
            "audit-log",
            "cat $(ls -r /var/log/audit/audit.log* 2>/dev/null) 2>/dev/null; true",
            300,
            again=True,
        )
        os.makedirs(self.out_dir, exist_ok=True)
        with open(
            os.path.join(self.out_dir, f"{self.name}.audit.log"), "w", encoding="utf-8"
        ) as handle:
            handle.write(out)
        current["audit"], info = sg.boot_audit_log(out, float(current.get("btime", 0)))
        info["records"] = len(current["audit"])
        self.facts[f"b{self.boot}.audit-log"] = info

    # --- boots and switches ----------------------------------------------

    def new_boot(self, why: str) -> None:
        self.boot += 1
        self.boots.append(
            {
                "why": why,
                "records": {},
                "dropped": 0,
                "retried": 0,
                "torn": 0,
                "markers": [],
                "console": [],
                "audit": [],
                "btime": 0,
            }
        )

    def prepare(self) -> None:
        """What every boot and every switch needs: the shares mounted again,
        the configuration in /run, and the kernel log's limits lifted."""
        vm = self.vm
        vm.wait_for_unit("multi-user.target")
        for tag, target in self.shares:
            vm.succeed(
                f"mkdir -p {target} && {{ mountpoint -q {target} || mount -t 9p "
                "-o defaults,trans=virtio,version=9p2000.L,cache=loose,msize=268435456 "
                f"{tag} {target}; }}"
            )
        vm.succeed(f"test -x {NAILS}")
        vm.succeed(f"mkdir -p {OP_DIR} && chmod 1777 {OP_DIR}")
        vm.succeed(f"cat > {CONFIG} <<'EOF'\n{CONFIG_TEXT}EOF")
        vm.succeed(f"cat > {FRESH_CONFIG} <<'EOF'\n{CONFIG_TEXT}{FRESH_TEXT}EOF")
        self.sh("limits", f"{sg.KMSG_LIMITS}; {AUDIT_BACKLOG}")
        self.exec_rules()

    def exec_rules(self) -> None:
        """The audit rules that record a program run from runtime data, set
        once a boot: the kernel keeps them across its switches, which the
        gate checks at each one."""
        if not self.exec_audit:
            return
        if self.exec_boot != self.boot:
            self.sh("exec-rules", EXEC_RULES)
            self.exec_boot = self.boot
        listed = self.fact("exec-rules-listed", "auditctl -l")
        if not exec_rules_held(listed):
            self.check("the gate's audit rules hold across the switch", False, listed)
            self.sh("exec-rules-again", EXEC_RULES)

    def exec_probe(self, label: str) -> None:
        """The gate runs a program of its own from a file labelled as runtime
        data, so that its record shows the rules record such a run here."""
        if not self.exec_audit:
            return
        path = f"{EXEC_PROBE}-{label}"
        self.sh(
            f"exec-probe-{label}",
            f"cp /usr/bin/true {path} && chcon -t var_run_t {path} && "
            f"ls -Z {path} && {path}; echo rc=$?; rm -f {path}",
        )
        self.exec_probes.append(path)

    def follow(self, trigger: str, label: str) -> str:
        """Follow a soft-reboot; the place after it, or ``lost``."""
        console_from = len(self.vm.full_console_log)
        try:
            self.session.follow_soft_reboot(self.vm, trigger, label, deadline_s=600)
        except Exception as error:  # noqa: BLE001 - recorded, the run stops
            lines = self.vm.full_console_log[console_from:]
            self.boots[self.boot]["console"].append(
                {"label": label, "lines": lines[-400:]}
            )
            self.check(f"{label}: the switch comes back", False, str(error))
            self.lost = True
            return "lost"
        self.prepare()
        fstype = self.vm.execute("findmnt -no FSTYPE /", timeout=60)[1].strip()
        return "hidden" if fstype == "overlay" else "decoy"

    def power_cycle(self, label: str) -> None:
        """A real reboot in the same QEMU process: QEMU runs with -no-reboot,
        so this one reboot resets the machine instead, and a full reboot in
        place of a soft-reboot still ends the run."""
        before = self.vm.succeed("cat /proc/sys/kernel/random/boot_id").strip()
        client = self.vm.qmp_client
        assert client is not None, "the QMP socket is not connected"
        client.send("set-action", {"reboot": "reset"})
        try:
            self.session.follow_soft_reboot(
                self.vm, "systemctl reboot", label, deadline_s=600
            )
        finally:
            client.send("set-action", {"reboot": "shutdown"})
        after = self.vm.succeed("cat /proc/sys/kernel/random/boot_id").strip()
        assert after != before, f"{label}: the kernel did not restart"
        self.new_boot(label)
        btime = self.vm.succeed("awk '$1 == \"btime\" {print $2}' /proc/stat").strip()
        self.boots[self.boot]["btime"] = int(btime) if btime.isdigit() else 0
        self.prepare()
        cmdline = self.fact(f"cmdline-{label}", "cat /proc/cmdline")
        self.check(
            f"the {label} boot's kernel log buffer holds {LOG_BUF_LEN}",
            f"log_buf_len={LOG_BUF_LEN}" in cmdline.split(),
            cmdline,
        )

    def wait_reconcile(self) -> None:
        self.sh(
            "reconcile-wait",
            "timeout 90 bash -c 'while test -e /run/overlay-runtime-boot; "
            "do sleep 1; done'; systemctl is-system-running --wait; true",
            150,
        )

    # --- facts of a root -------------------------------------------------

    def enforcing(self, where: str) -> None:
        mode = self.fact(f"getenforce.{where}", "getenforce")
        self.check(f"SELinux enforces {where}", mode == "Enforcing", mode)

    def failed_units(self, label: str) -> list[str]:
        out = self.fact(
            label, "systemctl list-units --failed --all --plain --no-legend --no-pager"
        )
        return [line.split()[0] for line in out.splitlines() if line.strip()]

    def judge_failed(
        self, where: str, label: str, decoy_runs: str | None = None
    ) -> list[str]:
        """The failed units of the root the gate is in: none of NAILS's, none
        the hidden root masks, and no other but one a soft-reboot is known to
        leave failed (:data:`SOFT_REBOOT_FAILURES`, empty now) or the first
        plain soft-reboot left failed, a zram setup unit never. In a hidden
        session, where ``decoy_runs`` is the decoy's :data:`ZRAM_RUNS` before
        the entry, a zram setup unit may be failed only as the decoy's own run
        that failed at its stop at the switch (:func:`decoy_zram_failures`).
        Each known one is recorded with where it was seen, and the swap the
        root runs with beside it."""
        failed = self.failed_units(label)
        swap = self.fact(f"swap-{label}", "swapon --show --noheadings; true")
        allowed = dict(self.allowed_failed)
        if decoy_runs is not None:
            runs = self.fact(f"zram-runs-{label}", ZRAM_RUNS)
            allowed.update(decoy_zram_failures(failed, decoy_runs, runs))
        found = failed_units_problems(failed, allowed)
        self.check(f"{where}: no NAILS unit failed", not found["nails"], failed)
        self.check(
            f"{where}: no unit the hidden root keeps off failed",
            not found["masked"],
            failed,
        )
        self.check(
            f"{where}: no unit failed but one a switch is known to leave failed",
            not found["other"],
            {
                "failed": failed,
                "known": {unit: allowed[unit] for unit in found["known"]},
                "swap": swap,
            },
        )
        self.facts.setdefault("known-failed-units", {})[where] = found["known"]
        return failed

    def records_capture(self, label: str) -> Any:
        """The decoy's login and boot records, read live: wtmp, btmp,
        lastlog, lastlog2 and wtmpdb where the image has them. In a session
        they are the session's own."""
        records = self.records
        _, found = self.vm.execute(
            "find /var -name 'wtmp*.db' 2>/dev/null | head -n1", check_return=False
        )
        guest = {key: "/" + rel for key, rel in records.DEFAULT_PATHS.items()}
        guest["wtmpdb"] = found.strip() or "/var/log/wtmp.db"
        tree = tempfile.mkdtemp(prefix=f"gate-records-{label}-")
        for key, path in guest.items():
            q = shlex.quote(path)
            out = self.vm.succeed(
                f"if test -s {q}; then od -An -v -tx1 {q} | tr -d ' \\n'; echo; "
                "else echo; fi"
            )
            text = out.splitlines()[0].strip() if out.splitlines() else ""
            if not text:
                continue
            dest = os.path.join(tree, records.DEFAULT_PATHS[key])
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as handle:
                handle.write(bytes.fromhex(text))
        capture = records.capture_from_tree(label, tree)
        self.facts[f"records.{label}"] = capture.as_dict()
        return capture

    def run_listing(self, label: str) -> set[str]:
        """/run at every depth (:data:`RUN_FIND`), kept as a fact."""
        listing = self.fact(f"run-{label}", f"{RUN_FIND} | sort", 300)
        return run_entries(listing)

    def unit_trees(self, label: str) -> str:
        """The udev rules and runtime units in /run, each with its type."""
        return self.fact(
            f"unit-trees-{label}",
            "for d in " + " ".join(RUN_UNIT_TREES) + "; do "
            'test -e "$d" || { echo "absent $d"; continue; }; '
            "find \"$d\" -xdev -mindepth 1 -printf '%y %p -> %l\\n'; done | sort",
        )

    def booleans(self, label: str) -> str:
        """The kernel's security state a session could change and a way back
        would keep (:attr:`security_state_name`): here the SELinux booleans
        the kernel's policy holds now."""
        return self.fact(f"booleans-{label}", "getsebool -a")

    def getty_numbers(self, label: str, units: Iterable[str] = ()) -> dict[str, int]:
        """The main process numbers of the units of the decoy's consoles
        (:data:`GETTY_UNITS`): at the cold boot those that run once its start
        has settled, and after a way back those same ``units``, each given a
        minute to start."""
        wanted = list(units)
        if not wanted:
            listed = self.fact(
                f"getty-units-{label}",
                "timeout 120 systemctl is-system-running --wait >/dev/null 2>&1; "
                "systemctl list-units --type=service --state=active --plain "
                "--no-legend " + " ".join(f"'{u}'" for u in GETTY_UNITS),
            )
            wanted = [
                line.split()[0]
                for line in listed.splitlines()
                if line.split() and line.split()[0].endswith(".service")
            ]
        numbers: dict[str, int] = {}
        for unit in wanted:
            status, out = self.vm.execute(
                f"timeout 60 bash -c 'until systemctl is-active -q {unit}; "
                f"do sleep 1; done'; systemctl show -P MainPID {unit}",
                timeout=120,
            )
            words = out.split()
            if status == 0 and words and words[-1].isdigit() and int(words[-1]) > 0:
                numbers[unit] = int(words[-1])
        self.facts[f"getty-numbers-{label}"] = numbers
        return numbers

    def initramfs(self) -> str:
        return self.fact(
            "run-initramfs",
            "test -e /run/initramfs || { echo absent; exit 0; }; "
            "find /run/initramfs -xdev -printf '%y %m %s %p\\n' | sort; "
            "find /run/initramfs -xdev -type f -exec sha256sum {} + | sort",
        )

    def disk_changes(self, label: str, since: str) -> set[str]:
        """Every file and folder on the decoy's disk mounts whose contents or
        inode (its labels among the extended attributes) changed since the
        wall clock ``since``: the hidden volume and the gate's bind left out,
        and the record files the records checks judge."""
        listing = self.fact(f"disk-changes-{label}", disk_listing(since), 600)
        errors = walk_errors(listing)
        if errors:
            self.walk_failures[label] = errors
        changed = changed_paths(listing, self.other_mounts())
        self.disk[label] = changed
        return changed

    def other_mounts(self) -> list[str]:
        """The mount points find lists with the times of the filesystem mounted
        there: those of other filesystems than the decoy's disk mounts, the
        hidden volume's and the gate's bind. The roots of the decoy's own stay
        listed."""
        return [
            target
            for target, _, fstype in (
                line.partition(" ")
                for line in self.vm.succeed("findmnt -rn -o TARGET,FSTYPE").splitlines()
            )
            if fstype not in DISK_FSTYPES
            or target in (HIDDEN, UTAB_BIND)
            or target.startswith(HIDDEN + "/")
        ]

    def decoy_timers(self, label: str, lower: float, since: str) -> None:
        """What the decoy's own timers did around the switch of ``label``,
        taken right after the listing of its changes on the decoy disk since
        ``since``: the last run of each that PID 1 reports, once every run
        started since ``lower`` has ended (two minutes at most), the times of
        each path the listing has that no control taken so far has, and, for
        each unit whose counting run (:func:`timer_run_counts`, not yet bounded
        by the switch, whose time the gate reads later) held such a change, the
        paths that unit changed when the gate started it once more by hand
        (:func:`rerun_changes`; :func:`timer_explained` reads them)."""
        runs, now = timer_runs(self.fact(f"decoy-timers-{label}", DECOY_TIMERS))
        going = sorted(
            {
                run["unit"]
                for run in runs
                if run["start"] >= lower and run["end"] is None
            }
        )
        if going:
            units = " ".join(shlex.quote(unit) for unit in going)
            self.vm.execute(
                f"for i in $(seq 120); do busy=0; for u in {units}; do "
                'case "$(systemctl show -P ActiveState "$u")" in '
                "inactive|failed) ;; *) busy=1 ;; esac; done; "
                '[ "$busy" = 0 ] && break; sleep 1; done',
                timeout=180,
            )
            runs, now = timer_runs(
                self.fact(f"decoy-timers-ended-{label}", DECOY_TIMERS)
            )
        known: set[str] = set()
        for other, paths in self.disk.items():
            if "control" in other and other != label:
                known |= paths
        open_paths = sorted(
            path for path in self.disk.get(label, set()) - known if "*" not in path
        )
        times: dict[str, tuple[float, float]] = {}
        if open_paths and runs:
            times = file_times(
                self.fact(
                    f"changed-times-{label}",
                    "find "
                    + " ".join(shlex.quote(path) for path in open_paths)
                    + " -maxdepth 0 -printf '%C@ %T@ %p\\n' 2>/dev/null; true",
                )
            )
        reruns: dict[str, list[str]] = {}
        for run in runs:
            if not timer_run_counts(run, lower) or run["unit"] in reruns:
                continue
            held = [
                path
                for path, (changed, _) in times.items()
                if run["start"] - TIMER_SLACK <= changed <= run["end"] + TIMER_SLACK
            ]
            if not held:
                continue
            # Once the unit's own run has ended, the gate lists what changes in
            # a quiet time, starts the unit, lists what changed from then on,
            # and lists what changes in a quiet time as long as the start
            # took, TIMER_QUIET at least.
            unit = shlex.quote(run["unit"])
            before, during, after = RERUN_PARTS
            out = self.fact(
                f"timer-rerun-{label}-{run['unit']}",
                f"for i in $(seq 120); do s=$(systemctl show -P ActiveState {unit}); "
                'case "$s" in inactive|failed) break ;; esac; sleep 1; done; '
                f"quiet=$(date +%s.%N); sleep {TIMER_QUIET}; echo '{before}'; "
                + disk_listing('"$quiet"')
                + "; since=$(date +%s.%N); "
                f"timeout 300 systemctl start {unit}; echo rc=$?; "
                f"ended=$(date +%s.%N); echo '{during}'; "
                + disk_listing('"$since"')
                + "; d=$(( ${ended%.*} - ${since%.*} + 1 )); "
                f'[ "$d" -ge {TIMER_QUIET} ] || d={TIMER_QUIET}; sleep "$d"; '
                f"echo '{after}'; "
                + disk_listing('"$ended"'),
                1200,
            )
            reruns[run["unit"]] = rerun_changes(out, self.other_mounts())
        self.timers[label] = {
            "lower": lower,
            "since": float(since),
            "now": now,
            "runs": runs,
            "times": times,
            "reruns": reruns,
        }
    def disk_names(self, label: str) -> set[str] | None:
        """Every name on the decoy's disk mounts, as :meth:`disk_changes`
        reads them (:func:`changed_paths`), sent packed, as they are many;
        None where the guest did not send them whole in
        :data:`NAMES_TRIES` reads. find's complaints of a name that went
        away while it ran are left out, as is its status. The count, or why
        each read failed, is kept as a fact."""
        failures: list[str] = []
        for _ in range(NAMES_TRIES):
            try:
                status, out = self.vm.execute(names_command(), timeout=600)
            except Exception as error:  # noqa: BLE001 - a dead guest is a result
                failures.append(f"{type(error).__name__}: {error}")
                continue
            try:
                text = gzip.decompress(
                    base64.b64decode(out.strip(), validate=True)
                ).decode("utf-8", "replace")
            except (ValueError, OSError, EOFError, zlib.error) as error:
                failures.append(
                    f"exit {status}, {len(out)} characters: "
                    f"{type(error).__name__}: {error}"
                )
                continue
            errors = walk_errors(text)
            if errors:
                failures.append(f"could not read the device of {', '.join(errors)}")
                continue
            names = changed_paths(text, self.other_mounts())
            if status != 0 or not names:
                failures.append(f"exit {status}, {len(names)} names")
                continue
            self.facts[f"disk-names-{label}"] = (
                {"names": len(names), "failed reads": failures}
                if failures
                else len(names)
            )
            return names
        self.facts[f"disk-names-{label}"] = {"not read": failures}
        return None

    def before_disk(self, n: int) -> dict[str, Any]:
        """What way back ``n`` is held to on the decoy disk, read right before
        its entry (:meth:`way_back_disk` reads the same after it): its names,
        the bytes of its partitions that no filesystem is mounted from, the
        files of its FAT filesystems and the sizes of its record files."""
        automounts = automounts_mounted(
            self.fact(f"automounts-before-{n}", AUTOMOUNTS, again=True)
        )
        return {
            "automounts": automounts,
            "names": self.disk_names(f"before-{n}"),
            "partitions": partition_hashes(
                self.fact(f"partitions-before-{n}", PARTITIONS, 600, again=True)
            ),
            "fat": fat_files(self.fact(f"fat-before-{n}", FAT_FILES, 600, again=True)),
            "records-sizes": record_sizes(
                self.fact(f"record-sizes-before-{n}", RECORD_SIZES, again=True)
            ),
        }

    def session_files_left(self, n: int) -> None:
        """None of the files session ``n`` wrote is on the decoy after its way
        back: the canaries and :attr:`session_files`."""
        files = [f"/{t}/{distro_checks.canary_name(t)}-{n}" for t in CANARY_TREES]
        on_decoy = self.fact(
            f"session-files-{n}",
            "for p in "
            + " ".join(shlex.quote(p) for p in (*files, *self.session_files))
            + '; do test -e "$p" -o -L "$p" && echo "$p"; done; '
            "grep -nx '# gate' /etc/protocols; true",
        )
        self.check(
            f"way back {n}: none of the session's files is on the decoy",
            not on_decoy,
            on_decoy,
        )

    def way_back_disk(self, n: int, state: Mapping[str, Any]) -> None:
        """What way back ``n`` left on the decoy disk, read right after it as
        before its entry (``state``): its changes since the entry, its names,
        the bytes of its partitions that no filesystem is mounted from, the
        files of its FAT filesystems and the sizes of its record files. Its
        automount points are looked up first (:data:`AUTOMOUNTS`)."""
        automounts = automounts_mounted(
            self.fact(f"automounts-after-{n}", AUTOMOUNTS, again=True)
        )
        self.check(
            f"way back {n}: each automount point of the decoy's disks has a "
            "filesystem of the type it had before the entry mounted when the "
            "gate compares",
            automounts == state["automounts"],
            {"before": state["automounts"], "after": automounts},
        )
        self.disk_changes(f"way-back-{n}", state["since"])
        self.names[f"way-back-{n}"] = (state["names"], self.disk_names(f"after-{n}"))
        partitions = partition_hashes(
            self.fact(f"partitions-after-{n}", PARTITIONS, 600, again=True)
        )
        self.judge_partitions(n, state["partitions"], partitions)
        fat = fat_files(self.fact(f"fat-after-{n}", FAT_FILES, 600, again=True))
        problems = fat_problems(state["fat"], fat)
        self.check(
            f"way back {n}: every file of the decoy's FAT filesystems holds the "
            "bytes it held before the entry, and none came or went",
            bool(set(state["fat"]) & set(fat)) and not problems,
            {"mounts": sorted(set(state["fat"]) & set(fat)), "problems": problems},
        )
        sizes = record_sizes(
            self.fact(f"record-sizes-after-{n}", RECORD_SIZES, again=True)
        )
        problems = record_problems(state["records-sizes"], sizes)
        self.check(
            f"way back {n}: no login or boot record file shrank or went",
            bool(state["records-sizes"]) and not problems,
            {"before": state["records-sizes"], "after": sizes, "problems": problems},
        )

    def judge_partitions(
        self, n: int, before: Mapping[str, str], after: Mapping[str, str]
    ) -> None:
        """The partitions of way back ``n`` (:func:`partition_problems`): at
        least one of them read byte for byte before the entry, as every image
        of the gate has a BIOS boot partition that nothing mounts, and none
        changed."""
        problems = partition_problems(before, after)
        digests = [
            name for name, digest in before.items() if digest not in PARTITION_STATES
        ]
        self.check(
            f"way back {n}: the partitions of the decoy's disk that no filesystem "
            "is mounted from hold the bytes they held before the entry",
            bool(digests) and not problems,
            {"before": dict(before), "after": dict(after), "problems": problems},
        )

    def needs_update(self, label: str) -> str:
        """The update state right before a switch (:data:`NEEDS_UPDATE`),
        kept by the switch's label."""
        return update_state(
            self.fact(f"needs-update-{label}", NEEDS_UPDATE, again=True)
        )

    def usable_controls(self, label: str) -> list[str]:
        """The controls that count for the way back ``label``: those taken in
        the update state its entry had (:func:`same_state`)."""
        state = self.update_states.get(label)
        return [
            control
            for control in self.update_states
            if "control" in control
            and same_state(state, self.update_states.get(control))
        ]

    # --- the decoy -------------------------------------------------------

    def decoy(self) -> None:
        """Everything on the decoy before the first entry, with a hidden root
        mounted, which check needs to judge the decoy."""
        vm = self.vm
        self.mark("prep-decoy")
        self.sh("hidden-root", self.hidden_root)
        self.enforcing("on the decoy before the first entry")
        config = self.fact(
            "selinux-config", "grep -E '^SELINUX(TYPE)?=' /etc/selinux/config"
        )
        self.check(
            "the decoy runs the targeted policy, enforcing",
            "SELINUX=enforcing" in config and "SELINUXTYPE=targeted" in config,
            config,
        )
        if self.settings.get("dontaudit") is False:
            flag = self.fact(
                "no-dontaudit",
                f"find {NO_DONTAUDIT_STORE} -maxdepth 2 -name {NO_DONTAUDIT_FLAG}",
            )
            self.check(
                "the policy runs without its dontaudit rules",
                flag.endswith("/" + NO_DONTAUDIT_FLAG),
                flag,
            )
        self.fact(
            "versions",
            "rpm -q selinux-policy-targeted systemd kernel audit plocate 2>&1; "
            "uname -r",
        )
        # What a VeraCrypt backend could use on this decoy: the kernel's FIPS
        # mode, the cryptsetup the image holds, and the ciphers and hashes
        # its kernel ships as modules or has loaded.
        self.fact(
            "crypto",
            "cat /proc/sys/crypto/fips_enabled; rpm -q cryptsetup 2>&1; "
            "ls /usr/lib/modules/$(uname -r)/kernel/crypto/ | sort; "
            "grep -E '^name' /proc/crypto | sort -u",
        )
        backdoor = self.fact("backdoor-id", "id -Z")
        self.facts["harness-domain"] = sg.context_type(backdoor)
        op = self.fact("operator-id", self.operator("id -Z"))
        self.check(
            "the operator's login runs in unconfined_t",
            f":{OPERATOR_TYPE}:" in op and "denied" not in op.lower(),
            op,
        )
        # The user of the second session, with a home on /home and sudo
        # without a password, as a decoy's operator has it.
        vm.succeed(
            f"id {USER} >/dev/null 2>&1 || useradd -m {USER}; "
            f"printf '%s\\n' '{USER} ALL=(ALL) NOPASSWD: ALL' "
            f"> /etc/sudoers.d/90-{USER}; "
            f"chmod 0440 /etc/sudoers.d/90-{USER}"
        )
        user_op = self.fact("user-id", self.operator("id -Z; sudo -n id -Z", USER))
        self.check(
            "the user's login and sudo keep unconfined_t",
            user_op.count(f":{OPERATOR_TYPE}:") == 2,
            user_op,
        )
        self.journal()
        self.auditd()
        self.posture()
        self.locate()
        self.lsm()
        self.clean_check()
        self.failed_positive()

    def journal(self) -> None:
        status, rows = self.check_rows("check-journal")
        row = rows.get("decoy-persistence", {})
        self.check(
            "check refuses the stock persistent journal",
            status == 4
            and row.get("status") == "fail"
            and "journal" in str(row.get("message", "")).lower(),
            row or status,
        )
        self.vm.succeed(
            "printf '\\n[Journal]\\nStorage=volatile\\n' "
            ">> /etc/systemd/journald.conf; "
            "mkdir -p /etc/systemd/journald.conf.d; "
            "printf '[Journal]\\nStorage=volatile\\n' > "
            "/etc/systemd/journald.conf.d/zz-volatile.conf; "
            "systemctl restart systemd-journald"
        )
        _, rows = self.check_rows("check-journal-volatile")
        row = rows.get("decoy-persistence", {})
        self.check(
            "check no longer names the journal once it is volatile",
            judged_row(rows, "decoy-persistence")
            and "journal" not in str(row.get("message", "")).lower(),
            row or "check printed no decoy-persistence row",
        )

    def auditd(self) -> None:
        running = self.fact("auditd-before", "pgrep -x auditd || true")
        if not running:
            self.check("auditd runs on the stock image", False, "no auditd process")
            return
        _, rows = self.check_rows("check-auditd")
        row = rows.get("decoy-persistence", {})
        message = str(row.get("message", "")) + str(row.get("remediation", ""))
        self.check(
            "check refuses a running auditd",
            row.get("status") == "fail" and "audit" in message.lower(),
            row,
        )
        fix = str(row.get("remediation", ""))
        self.check(
            "check's fix for auditd is disable, mask and auditctl --signal stop",
            "auditctl --signal stop" in fix and "mask" in fix,
            fix,
        )
        # The documented commands, with PID 1's reload held back until auditd
        # has exited: a reload logs records of its own (BPF programs loaded
        # and unloaded), and those that reach auditd while it stops reach
        # neither its log nor the kernel's, which the gate's count of audit
        # serials would read as lost.
        self.sh(
            "auditd-off",
            "systemctl --no-reload disable auditd.service; "
            "systemctl --no-reload mask auditd.service; "
            "auditctl --signal stop; "
            "for i in $(seq 30); do pgrep -x auditd >/dev/null || break; "
            "sleep 1; done; "
            "systemctl daemon-reload; "
            "pgrep -x auditd; systemctl is-active auditd.service; true",
        )
        gone = self.fact("auditd-after", "pgrep -x auditd || echo gone")
        self.check(
            "auditd stops for good by the documented commands, PID 1 reloaded "
            "only once it has exited, without a reboot",
            gone == "gone",
            gone,
        )
        if gone == "gone":
            self.read_audit_log()
        if self.settings.get("dontaudit") is not False:
            # The gate's own audit rules from the next switch on, in place of
            # those the image loads at every start (:data:`EXEC_RULES`).
            self.sh(
                "audit-rules-off",
                f"systemctl mask {AUDIT_RULES_UNIT}; "
                f"systemctl is-enabled {AUDIT_RULES_UNIT}; auditctl -l",
            )
            self.exec_audit = True
        _, rows = self.check_rows("check-auditd-off")
        row = rows.get("decoy-persistence", {})
        self.check(
            "check no longer names auditd once it is off",
            judged_row(rows, "decoy-persistence")
            and "audit"
            not in (
                str(row.get("message", "")) + str(row.get("remediation", ""))
            ).lower(),
            row or "check printed no decoy-persistence row",
        )

    def posture(self) -> None:
        """tuned, firewalld and ABRT, installed offline and started."""
        held = self.fact(
            "posture-in-image",
            "rpm -q " + " ".join(fedora_rpms.REQUESTED) + " 2>&1; true",
        )
        self.facts["posture-in-image"] = held
        status, out = self.sh(
            "posture-install", fedora_rpms.install_command("/run/rpms"), 1200
        )
        installed = status == 0 and all(
            f"{name}-" in out for name in fedora_rpms.REQUESTED
        )
        self.check(
            "the closure installs offline with every repository disabled",
            installed,
            out[-1500:],
        )
        # What the install leaves in the decoy's package database besides
        # the packages: the key it was checked with, recorded as a package.
        self.fact(
            "rpm-keys",
            "rpm -q gpg-pubkey "
            "--qf '%{NAME}-%{VERSION}-%{RELEASE} %{SUMMARY}\\n'; true",
        )
        if not installed:
            return
        self.sh(
            "posture-start",
            "systemctl daemon-reload; "
            "systemctl enable --now tuned.service firewalld.service abrtd.service; "
            "for u in tuned firewalld abrtd; do systemctl is-active $u.service; done",
            300,
        )
        self.fact(
            "posture-units",
            "systemctl cat tuned.service firewalld.service abrtd.service 2>&1 | "
            "grep -E '^(# /|ExecStart|EnvironmentFile)'; "
            "cat /etc/sysconfig/firewalld 2>&1; ps -eo comm,args | "
            "grep -E 'tuned|firewalld|abrtd' | grep -v grep",
        )
        # A refusal hides the warnings of its row, so each daemon is judged
        # where it shows: tuned's refusal first, then, with tuned fixed, the
        # warnings of firewalld and ABRT, then none of them with all fixed.
        status, rows = self.check_rows("check-posture")
        row = rows.get("decoy-persistence", {})
        found = {"tuned": row.get("status") == "fail" and "tuned" in json.dumps(row)}
        self.check(
            "check refuses tuned while it logs to its file",
            found["tuned"] and status == 4,
            row or status,
        )
        # tuned's documented fix: its units start it without -l.
        self.vm.succeed(
            "mkdir -p /etc/systemd/system/tuned.service.d && "
            f"printf %s {shlex.quote(TUNED_DROPIN)} > "
            "/etc/systemd/system/tuned.service.d/50-journal.conf && "
            "if systemctl cat tuned-ppd.service >/dev/null 2>&1; then "
            "mkdir -p /etc/systemd/system/tuned-ppd.service.d && printf %s "
            + shlex.quote("[Service]\nExecStart=\nExecStart=/usr/sbin/tuned-ppd\n")
            + " > /etc/systemd/system/tuned-ppd.service.d/50-journal.conf; fi; "
            "systemctl daemon-reload && systemctl restart tuned.service"
        )
        status, rows = self.check_rows("check-posture-tuned")
        row = rows.get("decoy-persistence", {})
        text = json.dumps(row)
        found["firewalld"] = row.get("status") == "warn" and "firewalld" in text
        found["ABRT"] = row.get("status") == "warn" and "abrt" in text.lower()
        self.check(
            "check names tuned no more after its documented fix",
            found["tuned"]
            and judged_row(rows, "decoy-persistence")
            and "tuned" not in text
            and status != 4,
            text,
        )
        self.check(
            "check warns of firewalld's log file",
            found["firewalld"],
            text,
        )
        self.check("check warns of ABRT", found["ABRT"], text)
        # The documented fixes of the other two: firewalld logs to the
        # journal, ABRT off.
        self.vm.succeed(
            "printf 'FIREWALLD_ARGS=--log-target=syslog\\n' "
            "> /etc/sysconfig/firewalld && "
            "systemctl restart firewalld.service && "
            "systemctl disable --now abrtd.service"
        )
        status, rows = self.check_rows("check-posture-fixed")
        text = json.dumps(rows.get("decoy-persistence", {}))
        for daemon in ("firewalld", "ABRT"):
            # Where check never named a daemon, a pass here would say nothing.
            self.check(
                f"check names {daemon} no more after its documented fix",
                found[daemon]
                and judged_row(rows, "decoy-persistence")
                and daemon.lower() not in text.lower(),
                text if found[daemon] else "not judged: check never named it",
            )

    def locate(self) -> None:
        plocate = self.fact("plocate", "rpm -q plocate 2>&1; true")
        _, rows = self.check_rows("check-locate")
        row = rows.get("locate-database", {})
        if "not installed" in plocate:
            self.check(
                "locate-database passes where plocate is not installed",
                row.get("status") == "pass",
                row,
            )
            self.facts["locate"] = "plocate absent"
            return
        self.facts["locate"] = plocate
        self.check(
            "locate-database refuses an updatedb that does not skip the volume",
            row.get("status") == "fail",
            row,
        )

    def lsm(self) -> None:
        _, rows = self.check_rows("check-lsm")
        row = rows.get("lsm-status")
        self.check(
            "lsm-status passes on the enforcing decoy",
            row is not None and row.get("status") == "pass",
            row,
        )
        self.sh("permissive", "setenforce 0; getenforce")
        _, rows = self.check_rows("check-lsm-permissive")
        self.sh("enforcing-again", "setenforce 1; getenforce")
        row = rows.get("lsm-status")
        self.check(
            "lsm-status warns once SELinux is permissive",
            row is not None and row.get("status") == "warn",
            row,
        )
        self.enforcing("again after setenforce 1")

    def clean_check(self) -> None:
        """check on the prepared decoy: nothing refuses, and what warns is
        only what the family table says of the release."""
        status, rows = self.check_rows("check-clean")
        failed = {
            name: row for name, row in rows.items() if row.get("status") == "fail"
        }
        warned = {
            name: row for name, row in rows.items() if row.get("status") == "warn"
        }
        self.facts["clean-check-warnings"] = warned
        self.check(
            "check refuses nothing on the prepared decoy",
            bool(rows) and not failed and status in (0, 9),
            {"exit": status, "rows": len(rows), "failed": failed},
        )
        allowed = dict(self.harness_warnings)
        if not self.settings.get("validated"):
            allowed["platform"] = "the family table does not validate the release yet"
        self.facts["clean-check-allowed"] = allowed
        self.check(
            "check warns of nothing on the prepared decoy but what "
            f"{self.warning_sources} bring",
            bool(rows) and set(warned) <= set(allowed),
            {name: row.get("message", "") for name, row in warned.items()},
        )

    def failed_positive(self) -> None:
        """A failed login on the decoy is recorded where the reader sees it:
        the records the gate reads can show one."""
        before = self.records_capture("before-decoy-failed-login")
        self.facts["decoy-failed-login"] = self.failed_login("decoy-failed-login", USER)
        after = self.records_capture("after-decoy-failed-login")
        added = self.records.utmp_added(before.btmp, after.btmp)
        self.check(
            "a failed login on the decoy writes a btmp record the reader sees",
            bool(added),
            added or self.facts["decoy-failed-login"][-500:],
        )

    # --- a session -------------------------------------------------------

    def before_entry(self, n: int) -> dict[str, Any]:
        """What the way back is compared with, taken on the decoy right before
        the entry."""
        state: dict[str, Any] = {}
        if n == 1:
            bind = self.fact(
                "utab-bind",
                f"mkdir -p {UTAB_BIND}; mountpoint -q {UTAB_BIND} || "
                f"mount --bind -o {UTAB_OPTION} {UTAB_BIND} {UTAB_BIND}; "
                f"grep -F TARGET={UTAB_BIND} /run/mount/utab",
            )
            self.check(
                "the decoy's utab holds the line of its bind mount before the entry",
                UTAB_OPTION in bind,
                bind,
            )
            plant = self.fact("gate-timer", GATE_TIMER_PLANT)
            self.check(
                "the gate's timer waits for the next start of PID 1 before the "
                "first entry",
                plant.splitlines()[-1:] == ["inactive"],
                plant,
            )
        state["bound"] = self.vm.execute(f"mountpoint -q {UTAB_BIND}")[0] == 0
        state["mountinfo"] = self.vm.succeed("cat /proc/self/mountinfo")
        state["utab"] = self.vm.succeed("cat /run/mount/utab 2>/dev/null || true")
        state["initramfs"] = self.initramfs()
        state["records"] = self.records_capture(f"before-{n}")
        state["noexec"] = "noexec" in self.vm.succeed("findmnt -no OPTIONS /run")
        state["failed"] = self.failed_units(f"failed-before-{n}")
        self.fact(f"swap-before-{n}", "swapon --show --noheadings; true")
        self.fact(f"zram-before-{n}", ZRAM_STATE)
        state["zram_runs"] = self.fact(f"zram-runs-before-{n}", ZRAM_RUNS)
        state["booleans"] = self.booleans(f"before-{n}")
        state["trees"] = self.unit_trees(f"before-{n}")
        return state

    def enter(self, n: int, user: str, config: str, state: dict[str, Any]) -> bool:
        # The operator logs in on the decoy's console first, then checks and
        # activates.
        self.facts[f"operator-{n}"] = user
        self.sh(f"operator-login-{n}", self.pam_login(user, OPERATOR_TTY))
        status, rows = self.check_rows(f"check-before-{n}", user, config)
        self.facts[f"check-before-{n}"] = rows
        drift = rows.get("package-drift", {})
        self.facts[f"drift-{n}"] = drift
        # What the way back is held to, taken as close to the entry as the
        # harness can: the update state its controls must share, every name
        # on the decoy disk, the bytes of its partitions no filesystem
        # mounts, /run as the decoy has it, at every depth, and the time from
        # which the decoy disk's changes count.
        self.update_states[f"way-back-{n}"] = self.needs_update(f"before-{n}")
        state.update(self.before_disk(n))
        state["run"] = self.run_listing(f"before-{n}")
        state["since"] = self.wall()
        self.mark(f"enter-{n}")
        place = self.follow(
            self.nails("activate -y", user, config, to=f"{HIDDEN}/activate-{n}.log"),
            f"activate-{n}",
        )
        if place == "lost":
            return False
        self.where = f"hidden session {n}"
        self.mark(f"hidden-{n}")
        log = self.fact(f"activate-{n}.log", f"cat {HIDDEN}/activate-{n}.log")
        self.facts[f"activate-{n}.log"] = log
        if not self.check(f"session {n} starts", place == "hidden", log[-2000:]):
            return False
        return True

    def hidden(self, n: int, user: str, state: dict[str, Any]) -> None:
        """The assertions inside a hidden session."""
        self.enforcing(f"in hidden session {n}")
        root = self.fact(f"root-{n}", "findmnt -no FSTYPE,OPTIONS /")
        self.check(
            f"session {n}'s / is the overlay on the hidden root",
            root.startswith("overlay") and f"upperdir={UPPER}" in root,
            root,
        )
        # The session's own files, as the operator writes them: a line added
        # to a file of the decoy, which copies it up, and new files.
        work = self.operator(
            "echo '# gate' >> /etc/protocols; echo n > /etc/gate-new; "
            "echo n > /root/gate-new; echo n > /var/tmp/gate-new; "
            "mkdir -p /home/gate-dir && echo n > /home/gate-dir/f"
        )
        self.sh(f"session-writes-{n}", work)
        self.session_security(n, user)
        if state.get("sleep_guard"):
            guard = self.fact(
                f"sleep-guard-{n}",
                f"systemctl is-active {SLEEP_GUARD}; "
                f"systemctl show -P ExecStart {SLEEP_GUARD}",
            )
            self.check(
                f"session {n}: the sleep guard runs, so its process is read with "
                "the watcher's",
                guard.splitlines()[:1] == ["active"],
                guard,
            )
        self.nails_processes(n)
        self.hidden_mounts(n)
        failed = self.judge_failed(
            f"session {n}", f"failed-hidden-{n}", state.get("zram_runs", "")
        )
        self.facts[f"failed-hidden-{n}"] = failed
        if self.zram:
            self.zram_in_session(n)
        self.hidden_logins(n, state)
        self.volume_label(n)
        self.late_writer(n, state)

    def session_security(self, n: int, user: str) -> None:
        """What the policy gives the session's files: the labels of the hidden
        ``/``, ``/home`` and ``/var``, a copied-up file's type kept and a new
        one's the policy's, and the fresh home's."""
        labels = self.fact(f"labels-{n}", "stat -c '%C %n' / /home /var")
        types = {
            line.split()[-1]: sg.context_type(line.split()[0])
            for line in labels.splitlines()
            if line.split()
        }
        self.check(
            f"session {n}: / is root_t, /home home_root_t, /var var_t",
            types == {"/": "root_t", "/home": "home_root_t", "/var": "var_t"},
            labels,
        )
        made = self.fact(
            f"new-files-{n}",
            f"stat -c '%C %n' /etc/protocols /etc/gate-new /root/gate-new "
            f"/var/tmp/gate-new /home/gate-dir/f {UPPER}/etc/protocols "
            f"{UPPER}/etc/gate-new",
        )
        got = {
            line.split()[-1]: sg.context_type(line.split()[0])
            for line in made.splitlines()
            if len(line.split()) == 2
        }
        expected = {
            "/etc/protocols": "etc_t",
            f"{UPPER}/etc/protocols": "etc_t",
            "/etc/gate-new": "etc_t",
            f"{UPPER}/etc/gate-new": "etc_t",
            "/root/gate-new": "admin_home_t",
            "/home/gate-dir/f": "user_home_t",
        }
        self.check(
            f"session {n}: a copied-up file keeps its type, "
            "a new one gets the policy's",
            all(got.get(path) == kind for path, kind in expected.items()),
            made,
        )
        if user != "root":
            home = self.fact(
                f"fresh-home-{n}", f"stat -c '%C %n' /home/{user}; ls -A /home/{user}"
            )
            first = home.splitlines()[0].split() if home else []
            self.check(
                f"session {n}: the fresh home is user_home_dir_t",
                bool(first) and sg.context_type(first[0]) == "user_home_dir_t",
                home,
            )

    def nails_processes(self, n: int) -> None:
        """NAILS's processes in the session run unconfined, and its RAM copy
        is labelled as a program."""
        processes = self.fact(
            f"processes-{n}",
            "ps -e -o label=,pid=,comm=,args= | grep -E 'overlay-runtime|control' | "
            "grep -v grep; true",
        )
        nails_lines = [
            line for line in processes.splitlines() if "overlay-runtime" in line
        ]
        self.check(
            f"session {n}: NAILS's processes run unconfined, none in init_t",
            bool(nails_lines)
            and all(sg.unconfined(line.split()[0]) for line in nails_lines),
            processes,
        )
        copy = self.fact(f"ram-copy-{n}", f"stat -c '%C' {RAM}")
        self.check(
            f"session {n}: the RAM copy is labelled bin_t",
            sg.context_type(copy) == "bin_t",
            copy,
        )

    def hidden_mounts(self, n: int) -> None:
        """Every NAILS overlay pins its feature options, and each canary
        lands in its upper."""
        vm = self.vm
        pairs = distro_checks.parse_findmnt_pairs(
            vm.succeed("findmnt -rn -t overlay -o TARGET,OPTIONS")
        )
        ours = distro_checks.nails_overlays(pairs, HIDDEN)
        violations = distro_checks.overlay_targets_with_violations(ours)
        self.check(
            f"session {n}: every NAILS overlay pins its feature options",
            bool(ours) and not violations,
            {"overlays": ours, "violations": violations},
        )
        mounts = distro_checks.parse_mount_targets(vm.succeed("findmnt -rn -o TARGET"))
        missing = []
        for tree in CANARY_TREES:
            path = f"/{tree}/{distro_checks.canary_name(tree)}-{n}"
            vm.succeed(f"mkdir -p /{tree} && echo {self.nonce}-{tree}-{n} > {path}")
            upper = distro_checks.canary_upper(HIDDEN, tree, mounts) + f"-{n}"
            if (
                vm.execute(f"grep -qF {self.nonce}-{tree}-{n} {shlex.quote(upper)}")[0]
                != 0
            ):
                missing.append(upper)
        self.check(f"session {n}: each canary lands in its upper", not missing, missing)

    def zram_in_session(self, n: int) -> None:
        """No swap on a zram device and zram-generator masked, the marker of a
        unit whose memory is reclaimed on no zram device, and in the second
        session zram0 left set up for the way back to reset."""
        zram = self.fact(f"zram-hidden-{n}", ZRAM_STATE)
        mask = self.fact(f"zram-mask-{n}", f"readlink {ZRAM_MASK}; true")
        swaps = [line for line in zram.splitlines() if line.startswith("/dev/zram")]
        self.check(
            f"session {n}: no swap on a zram device, zram-generator masked",
            not swaps and mask == "/dev/null",
            {"zram": zram, "mask": mask},
        )
        counts = zram_marker_counts(self.zram_probe(n))
        self.check(
            f"session {n}: the marker of a unit whose memory the kernel is asked "
            "to reclaim is on no zram device",
            all(count == 0 for count in counts.values()),
            counts,
        )
        if n == 2:
            self.zram_leftover(n)

    def hidden_logins(self, n: int, state: dict[str, Any]) -> None:
        """A login and a failed login in the hidden session, each recorded in
        the session's own files."""
        # A login and a failed login in the hidden session: their records land
        # in the session's own files, and none may reach the decoy.
        start = self.fact(
            f"hidden-start-{n}",
            "systemctl show -P UserspaceTimestamp --timestamp=unix",
        )
        self.facts[f"hidden-start-{n}"] = start.lstrip("@")
        self.sh(f"hidden-login-{n}", self.pam_login(USER))
        self.facts[f"hidden-failed-login-{n}"] = self.failed_login(
            f"hidden-failed-login-{n}", USER
        )
        inside = self.records_capture(f"hidden-{n}")
        before = state["records"]
        # Each session's own records, dated from its start on: the second
        # session's files hold the first one's too, from the upper they share.
        stamp = start.lstrip("@")
        began = float(stamp) if stamp.replace(".", "", 1).isdigit() else 0.0
        logins = [
            row
            for row in self.records.utmp_added(before.wtmp, inside.wtmp)
            if row.get("line") == LOGIN_TTY
            and row.get("type") == "USER_PROCESS"
            and float(str(row.get("tv_sec", 0))) >= int(began)
        ]
        self.check(
            f"session {n}: the session's own wtmp records its login",
            began > 0 and bool(logins),
            logins or self.records.utmp_added(before.wtmp, inside.wtmp),
        )
        failures = [
            row
            for row in self.records.utmp_added(before.btmp, inside.btmp)
            if float(str(row.get("tv_sec", 0))) >= int(began)
        ]
        self.check(
            f"session {n}: the session's own btmp records its failed login",
            began > 0 and bool(failures),
            failures or self.facts[f"hidden-failed-login-{n}"][-500:],
        )
        state["hidden-btmp"] = failures

    def volume_label(self, n: int) -> None:
        """The hidden volume keeps the label the session sets on a file."""
        _, label = self.sh(
            f"rt-{n}",
            f"touch {HIDDEN}/.gate-rt && chcon -t etc_t {HIDDEN}/.gate-rt && "
            f"stat -c %C {HIDDEN}/.gate-rt; rm -f {HIDDEN}/.gate-rt",
        )
        self.check(
            f"session {n}: the hidden volume keeps a security.selinux label",
            ":etc_t:" in label,
            label,
        )

    def late_writer(self, n: int, state: dict[str, Any]) -> None:
        """A file in /run and a kernel log marker of the session, the late
        writer that logs through each of journald's sockets after the hidden
        journald stopped, and the gate's own run of a program from runtime
        data."""
        vm = self.vm
        vm.succeed(f"echo {self.nonce}-{n} > {RUN_PROBE}-{n}")
        self.vm.execute(f"echo GATEIN-{self.nonce}-{n} > /dev/kmsg", check_return=False)
        self.read_kmsg()
        self.facts[f"in-session-seq-{n}"] = sg.marker_seq(
            self.boots[self.boot]["records"].values(), f"GATEIN-{self.nonce}-{n}"
        )
        # The late writer: a unit that stops after the hidden journald and
        # logs a line through each of its sockets as it does (LATE_STOP).
        stop = LATE_STOP.format(mark=f"{LATE_MARK}-{self.nonce}-{n}")
        late = self.fact(
            f"late-writer-{n}",
            f"systemd-run --unit={LATE_UNIT}-{n} --remain-after-exit "
            "-p DefaultDependencies=no -p Conflicts=shutdown.target "
            "-p Before=shutdown.target -p Before=systemd-journald.service "
            f"-p ExecStop={shlex.quote(stop)} /bin/true; "
            f"systemctl is-active {LATE_UNIT}-{n}.service",
        )
        state["late"] = late.splitlines()[-1:] == ["active"]
        self.exec_probe(f"hidden-{n}")

    def zram_marker(self, n: int) -> tuple[str, str]:
        """The marker the zram probe of session ``n`` holds, as the shell
        writes it, so that no command line holds it whole, and the command
        that counts it on every zram device. The count reads each device past
        the page cache and cuts its zeros into short lines, so that reading
        the device's gigabytes does not press other memory, the counting
        shell's with the marker among it, out to the zram swap it counts on."""
        mark = f'"GATE""ZRAM-{self.nonce}-{n}"'
        count = (
            "for z in /dev/zram*; do test -b $z || continue; "
            "echo $z=$(dd if=$z iflag=direct bs=1M status=none | "
            "tr -s '\\000' '\\n' | "
            f"grep -a -c 'GATE[Z]RAM-{self.nonce}-{n}'); done"
        )
        return mark, count

    def zram_probe(self, n: int) -> str:
        """Whether the hidden session's pages reach a zram device: a unit holds
        a marker in its memory, and the kernel is asked to reclaim the unit's
        memory (``memory.reclaim``), which can move part of it to a swap where
        the session has one. The marker is counted on every zram device while
        the unit holds it and once it has stopped."""
        unit = f"gate-zram-{n}"
        flag = f"{HIDDEN}/.gate-zram-{n}"
        mark, count = self.zram_marker(n)
        return self.fact(
            f"zram-probe-{n}",
            f"systemd-run --unit={unit} --collect bash -c "
            f"'x=$(yes {mark} | head -c 16000000); touch {flag}; sleep 600'; "
            f"for i in $(seq 90); do test -e {flag} && break; "
            f"systemctl -q is-active {unit} || break; sleep 1; done; "
            f"cg=/sys/fs/cgroup$(systemctl show -P ControlGroup {unit}); "
            "echo 256M > $cg/memory.reclaim; echo reclaim=$?; "
            f"grep VmSwap /proc/$(systemctl show -P MainPID {unit})/status; "
            f"echo held:; {count}; systemctl stop {unit}; rm -f {flag}; "
            f"sleep 2; echo stopped:; {count}; swapon --show --noheadings --bytes",
            600,
        )

    def zram_leftover(self, n: int) -> None:
        """Leave zram0 as a stop whose reset failed leaves it, with the
        session's own swap area and the marker on it, for the way back to
        reset: set up with a swap area out of use. Where a swap uses the
        device, it is left alone."""
        mark, count = self.zram_marker(n)
        out = self.fact(
            f"zram-leftover-{n}",
            "grep -q '^/dev/zram0 ' /proc/swaps && { echo in use; exit; }; "
            "if test \"$(cat /sys/block/zram0/initstate)\" = 0; then "
            "echo 64M > /sys/block/zram0/disksize && mkswap /dev/zram0; fi; "
            f"printf '%s\\n' {mark} | "
            "dd of=/dev/zram0 bs=4096 seek=4 conv=notrunc,fsync status=none; "
            f"echo initstate=$(cat /sys/block/zram0/initstate); {count}",
        )
        counts = zram_marker_counts(out)
        self.check(
            f"session {n}: zram0 is left set up with a swap area out of use "
            "and the marker on it",
            "initstate=1" in out and (counts.get("/dev/zram0") or 0) > 0,
            out,
        )

    def plant(self) -> None:
        """The rehearsal's first step in the first session, and the refusal
        of its scan there."""
        status, report, out = self.rehearse("rehearse-plant", "plant --user root")
        data = report.get("data", {})
        channels = data.get("channels", []) if isinstance(data, dict) else []
        self.facts["rehearse-plant"] = {"exit": status, "data": data}
        self.check(
            "session 1: the rehearsal plants its canary",
            status == 0
            and str(data.get("next_step", "")).startswith("Step 2 of 3")
            and any(
                c.get("kind") == "overlay-file" and "skipped" not in c for c in channels
            ),
            out[-2000:],
        )
        status, report, out = self.rehearse("rehearse-scan-in-session", "scan")
        self.check(
            "session 1: the rehearsal refuses its scan in the planting session",
            status == 6 and report.get("error", {}).get("code") == "same_boot",
            out[-1000:],
        )

    def scan(self) -> None:
        """The rehearsal's scan on the decoy, in the planting boot, after its
        first way back: nothing found, and the compressing root named as not
        checked."""
        self.sh("rehearse-hidden-root", self.hidden_root)
        _, token = self.sh(
            "rehearse-token",
            f"{self.python} -c 'import json; print(json.load(open(\"{HIDDEN}/rehearse/"
            "state.json\"))[\"token\"])'",
        )
        token = token.strip()
        status, report, out = self.rehearse("rehearse-status", "status")
        self.check(
            "way back 1: the rehearsal's next step is its scan",
            status == 0
            and str(report.get("data", {}).get("next_step", "")).startswith(
                "Step 3 of 3"
            ),
            out[-1000:],
        )
        root_device = self.fact("root-device", "findmnt -nvo SOURCE /")
        status, report, out = self.rehearse("rehearse-scan", "scan")
        scan = report.get("data", {}).get("scan", {}) or {}
        self.facts["rehearse-scan"] = {"exit": status, "scan": scan}
        problems = rehearse_scan_problems(status, scan, root_device)
        if token and token in out:
            problems.append("the scan printed the token")
        if not token:
            problems.append("the rehearsal's state holds no token")
        self.check(
            "way back 1: the rehearsal's scan finds nothing and names the "
            "compressing root as not checked",
            not problems,
            problems or scan,
        )

    def attach(self, serial: str, size: int) -> str:
        """Attach a sparse disk of ``size`` bytes, backed by a file on the
        driver's host, whose serial is ``serial``; the device's path."""
        image = os.path.abspath(f"gate-{self.nonce}-{serial}.img")
        with open(image, "wb") as handle:
            handle.truncate(size)
        self.vm.send_monitor_command(
            f"drive_add 0 if=none,id={serial},file={image},format=raw"
        )
        self.vm.send_monitor_command(
            f"device_add virtio-blk-pci,drive={serial},id={serial}d,serial={serial}"
        )
        return f"/dev/disk/by-id/virtio-{serial}"

    def hotplug(self, n: int) -> str:
        """A disk attached during the session, as a USB disk would be: the
        disk guard's udev rule sets it read-only as udev handles it, and
        records it. Its read-only flag is read as soon as udev has settled,
        and the watcher's sweep, the fallback, does not run again in the
        gate's sessions (:data:`CONFIG_TEXT`)."""
        rule = self.fact(f"guard-rule-{n}", f"cat {GUARD_RULE} 2>&1; true")
        self.check(
            f"session {n}: the disk guard's udev rule is in place",
            "guard-device" in rule,
            rule,
        )
        disk = self.attach(f"extra{n}", HOTPLUG_BYTES)
        out = self.fact(
            f"hotplug-{n}",
            f"for i in $(seq 30); do [ -b {disk} ] && break; sleep 1; done; "
            f"udevadm settle -t 30; readlink -f {disk}; blockdev --getro {disk}",
        )
        lines = out.strip().splitlines()
        self.check(
            f"session {n}: a disk attached in the session reads getro 1",
            lines[-1:] == ["1"],
            out,
        )
        node = lines[-2] if len(lines) >= 2 else disk
        record = self.fact(f"guard-record-{n}", f"cat {GUARD_RECORD} 2>&1; true")
        self.check(
            f"session {n}: the disk guard recorded the attached disk",
            any(line.split()[-1:] == [node] for line in record.splitlines()),
            {"disk": node, "record": record},
        )
        return disk

    def push(self, n: int) -> None:
        """Push the kernel's process numbers far past a cold boot's, as the
        last thing the session does before its way back."""
        # The last number the kernel gave out once they ran: a shell's own
        # number would be the subshell's, taken before them.
        out = self.fact(
            f"push-{n}",
            f"for i in $(seq {PUSH_FORKS}); do /bin/sh -c :; done; "
            "cat /proc/sys/kernel/ns_last_pid",
            900,
        )
        words = out.split()
        reached = int(words[-1]) if words and words[-1].isdigit() else None
        self.reached[n] = reached
        cold = max(self.cold_units.values(), default=0)
        self.check(
            f"session {n}: the process numbers run far past the cold boot's",
            reached is not None and cold > 0 and reached > 4 * cold,
            {"reached": reached, "cold": self.cold_units},
        )

    def leave(self, n: int, how: str, user: str, config: str) -> bool:
        self.push(n)
        self.fact(
            f"pid-plan-{n}",
            f"tr -d '\\n ' < {RUNTIME}/plan.json | grep -o '\"pids\".\\{{0,600\\}}'",
        )
        self.fact(f"pids-hidden-{n}", PID_LISTING)
        self.mark(f"leave-{n}")
        self.facts[f"leave-wall-{n}"] = self.session.wall_clock(self.vm)
        if how == "deactivate":
            trigger = self.nails("deactivate -y", user, config)
        else:
            trigger = self.operator(
                f"{RAM} --config {config} emergency --json > /dev/null"
            )
        place = self.follow(trigger, f"{how}-{n}")
        if place == "lost":
            return False
        self.where = f"decoy after way back {n} ({how})"
        self.mark(f"back-{n}")
        return self.check(
            f"way back {n} ({how}) reaches the decoy", place == "decoy", place
        )

    def wall_us_at(self, seq: int | None, label: str) -> int | None:
        """The guest's wall clock in microseconds when the kernel logged
        record ``seq`` of this boot: the marker ``label`` holds the wall clock
        it was written at, and its record the kernel's time."""
        boot = self.boots[self.boot]
        marker = next((m for m in boot["markers"] if m["label"] == label), None)
        if seq is None or marker is None or marker.get("seq") is None:
            return None
        wall = wall_of(marker)
        mark = boot["records"].get(int(marker["seq"]))
        at = boot["records"].get(int(seq))
        if wall is None or mark is None or at is None:
            return None
        return int(wall * 1_000_000) - int(mark["us"]) + int(at["us"])

    def carried(
        self,
        n: int,
        state: dict[str, Any],
        cursor: Mapping[str, Any],
        records: Sequence[Mapping[str, Any]],
    ) -> None:
        """What the decoy's journald read at its start from journald's
        sockets, which the soft-reboot keeps open: none of what the hidden
        root sent them after its own journald stopped (:func:`carried_records`),
        the late writer's lines first, and a line logged after the way back,
        the positive control of the reading."""
        _, text = self.sh(
            f"journal-all-{n}",
            "journalctl -D /run/log/journal -b 0 -o json --no-pager "
            "--output-fields=_TRANSPORT,_PID,_COMM,SYSLOG_IDENTIFIER,MESSAGE,"
            "_AUDIT_ID,_SYSTEMD_UNIT,_SOURCE_REALTIME_TIMESTAMP",
            600,
            again=True,
        )
        entries = sg.journal_entries(text)
        leave, end = self.seq_of(f"leave-{n}"), cursor.get("stepEnd")
        last_serial = (
            sg.last_serial_between(records, leave, end)
            if leave is not None and isinstance(end, int)
            else None
        )
        switch_us = self.wall_us_at(end if isinstance(end, int) else None, f"leave-{n}")
        journald = self.fact(
            f"journald-pid-{n}", "systemctl show -P MainPID systemd-journald.service"
        )
        pid = int(journald) if journald.isdigit() else None
        reached = self.reached.get(n)
        # The numbers the session gave out from the push on tell its streams
        # apart only where the decoy's journald, started after the way back,
        # has one below them.
        streams = reached if reached and pid and pid < reached else None
        found = carried_records(
            entries, f"{LATE_MARK}-{self.nonce}-{n}", last_serial, switch_us, streams
        )
        bounds = {
            "entries": len(entries),
            "transports": sorted({str(e["transport"]) for e in entries}),
            "lastHiddenSerial": last_serial,
            "switchUs": switch_us,
            "reached": reached,
            "journald": pid,
        }
        self.facts[f"carried-{n}"] = {
            **bounds,
            **{kind: lines[:40] for kind, lines in found.items()},
            "counts": {kind: len(lines) for kind, lines in found.items()},
        }
        # The late writer counts only where it stopped after the hidden
        # journald: before, its lines went to the hidden journal, which the
        # way back deletes, and its absence would show nothing.
        window = [
            r
            for r in records
            if leave is not None
            and isinstance(end, int)
            and leave < int(r["seq"]) < end
        ]
        order = stopped_after(window, "systemd-journald", f"{LATE_UNIT}-{n}")
        late = bool(state.get("late")) and order is True
        self.facts[f"late-writer-stopped-after-journald-{n}"] = order
        self.check(
            f"way back {n}: the decoy's journal holds none of the late writer's "
            "lines, logged in the session after its journald stopped",
            late and bool(entries) and not found["late"],
            found["late"]
            or (
                ""
                if late
                else "not judged: the late writer did not run, or not after "
                f"the hidden journald stopped ({order})"
            ),
        )
        judged = bool(entries) and None not in (last_serial, switch_us, streams)
        natural = {kind: found[kind][:20] for kind in ("audit", "datagram", "stream")}
        self.check(
            f"way back {n}: the decoy's journal holds no audit record or line the "
            "hidden root sent to journald's sockets",
            judged and not any(natural.values()),
            natural if judged else {"not judged": bounds},
        )
        post = f"{POST_MARK}-{self.nonce}-{n}"
        seen = self.fact(
            f"positive-line-{n}",
            f"logger -t gatepost {post}; sleep 2; journalctl -D /run/log/journal "
            f"-b 0 -o cat --no-pager | grep -cF {post}; true",
        )
        self.check(
            f"way back {n}: a line logged after it reaches the decoy's journal",
            seen.splitlines()[-1:] == ["1"],
            seen,
        )

    def nextroot(self, n: int) -> None:
        """/run/nextroot, where the decoy root was mounted for the switch, is
        gone after the way back, as after a cold boot: the decoy's start
        removes it."""
        found = self.fact(
            f"nextroot-{n}",
            "test -e /run/nextroot -o -L /run/nextroot || { echo absent; exit 0; }; "
            "mountpoint -q /run/nextroot && echo mounted; "
            "find /run/nextroot -xdev -mindepth 1 -maxdepth 2 | head -n 20; "
            "stat -c '%F %C' /run/nextroot",
        )
        lines = found.splitlines()
        self.check(
            f"way back {n}: /run/nextroot is gone",
            lines == ["absent"],
            found,
        )

    def after(self, n: int, state: dict[str, Any], disk: str | None) -> None:
        """The way-back assertions, on the decoy: taken before any login on it."""
        vm = self.vm
        # /run first, once the reconcile step is done and before the harness
        # adds to it; then the records, before any login on the decoy writes
        # its own, and the decoy disk's changes before the harness writes
        # anything.
        self.wait_reconcile()
        run_after = self.run_listing(f"after-{n}")
        self.runs[f"way-back-{n}"] = (state["run"], run_after)
        # Right away, while the units it names still run: the invocation
        # links /run did not hold before the entry, against the decoy's
        # PID 1. judge_run reads them against the switch's time.
        new_links = invocation_reading(run_after - state["run"])
        if new_links:
            self.run_invocations[f"way-back-{n}"] = self.fact(
                f"invocations-after-{n}", new_links
            )
        streams = self.fact(f"journal-streams-{n}", JOURNAL_STREAMS, again=True)
        self.streams[n] = (
            {
                "listed": stream_listed(streams),
                "problems": stream_problems(streams, (NAILS_UNITS,)),
            }
            if re.search(r"^held \d+$", streams, re.M)
            else None
        )
        after = self.records_capture(f"after-{n}")
        self.way_back_disk(n, state)
        self.decoy_timers(
            f"way-back-{n}", float(self.facts[f"leave-wall-{n}"]), state["since"]
        )
        self.enforcing(f"after way back {n}")
        try:
            self.session.assert_decoy_root(vm)
            self.check(f"way back {n}: / is the plain decoy root", True)
        except AssertionError as error:
            self.check(f"way back {n}: / is the plain decoy root", False, str(error))
        self.read_kmsg()
        records = list(self.boots[self.boot]["records"].values())
        journal = self.fact(
            f"journal-k-json-{n}",
            "journalctl -D /run/log/journal -k -b 0 -o json "
            "--output-fields=_SOURCE_MONOTONIC_TIMESTAMP,MESSAGE --no-pager",
            300,
            again=True,
        )
        found = sg.cursor(
            records,
            journal,
            self.seq_of(f"enter-{n}"),
            self.seq_of(f"leave-{n}"),
            self.seq_of(f"back-{n}"),
        )
        self.facts[f"cursor-{n}"] = found
        self.check(
            f"way back {n}: the decoy's journal took no kernel record of the session",
            found["known"] and found["leakedFromSession"] == 0,
            found,
        )
        # The cursor the transition step writes is read and rewritten by the
        # decoy's journald before the gate can read it: what it did shows in
        # what the journal took, from the first record on.
        file = self.fact(
            f"kernel-seqnum-{n}", "od -An -t u8 /run/systemd/journal/kernel-seqnum"
        )
        first, end = found.get("firstImported"), found.get("stepEnd")
        self.check(
            f"way back {n}: the first kernel record the decoy's journal took "
            "follows the switch's last step",
            found["known"]
            and isinstance(first, int)
            and isinstance(end, int)
            and first >= end,
            {
                "first": first,
                "stepEnd": end,
                "beforeTheStep": found.get("beforeStep"),
                "cursorFileNow": sg.seqnum_from_od(file),
            },
        )
        marker = f"GATEIN-{self.nonce}-{n}"
        shown = self.fact(
            f"marker-in-journal-{n}",
            f"journalctl -k -b 0 -o cat --no-pager | grep -cF {marker}; true",
        )
        self.check(
            f"way back {n}: the session's kernel log marker "
            "is not in the decoy's journal",
            shown.strip() == "0",
            shown,
        )
        post = f"GATEPOST-{self.nonce}-{n}"
        vm.execute(f"echo {post} > /dev/kmsg", check_return=False)
        seen = self.fact(
            f"positive-{n}",
            f"sleep 3; journalctl -k -b 0 -o cat --no-pager | grep -cF {post}; true",
        )
        self.check(
            f"way back {n}: a marker written after it reaches the decoy's journal",
            seen.strip() == "1",
            seen,
        )
        self.carried(n, state, found, records)
        sockets = socket_identity(self.fact(f"journal-sockets-{n}", JOURNAL_SOCKETS))
        self.check(
            f"way back {n}: journald's sockets are those of the cold boot, with "
            "their labels and their units' start times",
            same_sockets(self.cold_sockets, sockets),
            {"coldBoot": self.cold_sockets, "now": sockets},
        )
        reopened = reopened_sockets(records, end) if isinstance(end, int) else None
        self.check(
            f"way back {n}: the decoy's start opened none of journald's sockets "
            "anew, as after a plain soft-reboot",
            reopened == [],
            reopened if reopened is not None else {"not judged": {"stepEnd": end}},
        )
        gone = self.fact(
            f"run-probe-{n}",
            f"for p in {RUN_PROBE}-{n} {RUNTIME}; do "
            'test -e "$p" -o -L "$p" && echo "$p"; done; true',
        )
        self.check(
            f"way back {n}: the session's file in /run and NAILS's runtime "
            "folder are gone",
            not gone,
            gone,
        )
        pieces = [
            p for p in WAY_BACK_PIECES if vm.execute(f"test -e {p} -o -L {p}")[0] == 0
        ]
        self.pieces[n] = pieces
        # Without the RAM copy's label, the decoy's policy keeps the reconcile
        # unit from running the copy, and the unit's pieces stay.
        self.check(
            f"way back {n}: the reconcile step left none of its pieces",
            not pieces,
            pieces,
        )
        # The pieces that stayed are judged above; anything else counts.
        # Without the RAM copy's label NAILS's steps run in init_t, and after
        # the emergency the watcher's and the sleep guard's wants links stay;
        # with it, no run left one.
        trees = self.unit_trees(f"after-{n}")
        added = sorted(
            line
            for line in set(trees.splitlines()) - set(state["trees"].splitlines())
            if not of_pieces(line, pieces)
        )
        self.check(
            f"way back {n}: no udev rule and no runtime unit of the session stays "
            "in /run",
            not added,
            {"added": added, "now": trees},
        )
        self.nextroot(n)
        noexec = "noexec" in vm.succeed("findmnt -no OPTIONS /run")
        self.check(
            f"way back {n}: /run is "
            + ("noexec again, as" if state["noexec"] else "not noexec, as before")
            + " the decoy had it",
            noexec == state["noexec"],
            {"before": state["noexec"], "after": noexec},
        )
        utab_now = vm.succeed("cat /run/mount/utab 2>/dev/null || true")
        mountinfo = vm.succeed("cat /proc/self/mountinfo")
        foreign, lost = self.session_utab(state, utab_now, mountinfo)
        self.check(
            f"way back {n}: utab holds the lines it held, under their new mount IDs",
            not foreign and not lost,
            {"foreign": foreign, "lost": lost, "utab": utab_now},
        )
        bound = vm.execute(f"mountpoint -q {UTAB_BIND}")[0] == 0
        if state["bound"]:
            self.check(
                f"way back {n}: the decoy's bind mount is back with its utab line",
                bound
                and any(
                    f"TARGET={UTAB_BIND}" in line and UTAB_OPTION in line
                    for line in utab_now.splitlines()
                ),
                {"mounted": bound, "utab": utab_now},
            )
        else:
            self.facts[f"utab-bind-{n}"] = "not judged: the bind was not there before"
        self.check(
            f"way back {n}: /run/initramfs is unchanged",
            self.initramfs() == state["initramfs"],
            "",
        )
        if disk is not None:
            ro = self.fact(f"hotplug-after-{n}", f"blockdev --getro {disk}")
            self.check(
                f"way back {n}: the attached disk reads getro 0", ro.strip() == "0", ro
            )
        self.session_files_left(n)
        # A boolean set in the session would still be the kernel's after the
        # way back, as a policy loaded there would.
        now = self.booleans(f"after-{n}")
        was = state.get("booleans", "")
        self.check(
            f"way back {n}: {self.security_state_name} are as they were before "
            "the entry",
            bool(now) and now == was,
            sorted(set(now.splitlines()) ^ set(was.splitlines()))[:40],
        )
        failed = self.judge_failed(f"way back {n}", f"failed-after-{n}")
        self.facts[f"failed-after-{n}"] = failed
        self.records_judged(n, state, after)
        self.exec_probe(f"after-{n}")

    def session_utab(
        self, state: dict[str, Any], utab_now: str, mountinfo: str
    ) -> tuple[list[str], list[str]]:
        foreign, lost = self.utab.not_given_back(
            state["utab"], state["mountinfo"], utab_now, mountinfo
        )
        return list(foreign), list(lost)

    def records_judged(self, n: int, state: dict[str, Any], after: Any) -> None:
        """The login and boot records after the way back read as a plain
        shutdown and boot at the same moments: one boot record added, dated at
        the way back, and no record of the hidden session's login or failed
        login. The operator's own logins on the decoy, before the entry, are
        the decoy's: a row of theirs is dated before the switch."""
        records = self.records
        before = state["records"]
        window = (
            float(self.facts[f"leave-wall-{n}"]),
            float(self.session.wall_clock(self.vm)),
        )
        problems = records.classic_way_back_problems(before.wtmp, after.wtmp, window)
        self.check(
            f"way back {n}: wtmp gained the one boot a power cycle adds",
            not problems,
            problems or records.utmp_added(before.wtmp, after.wtmp),
        )
        hidden_login = [
            row
            for row in records.utmp_added(before.wtmp, after.wtmp)
            if row.get("line") == LOGIN_TTY
            and row.get("type") in ("USER_PROCESS", "LOGIN_PROCESS", "DEAD_PROCESS")
        ]
        self.check(
            f"way back {n}: wtmp holds no login of the hidden session",
            not hidden_login,
            hidden_login,
        )
        failed = records.utmp_added(before.btmp, after.btmp)
        self.check(
            f"way back {n}: btmp holds no failed login of the hidden session",
            bool(state.get("hidden-btmp")) and not failed,
            {"added": failed, "in the session": state.get("hidden-btmp")},
        )
        operator = str(self.facts.get(f"operator-{n}", ""))
        # The hidden session's own time: from the start of its userspace,
        # which the operator's logins for check and activate come before,
        # to its way back.
        start = str(self.facts.get(f"hidden-start-{n}", ""))
        entered = float(start) if start.replace(".", "", 1).isdigit() else 0.0
        left = float(self.facts[f"leave-wall-{n}"])
        added = records.sql_rows_added(before.lastlog2, after.lastlog2)
        inside = [
            row
            for row in after.lastlog2
            if isinstance(row.get("Time"), int) and entered <= row["Time"] <= left + 2
        ]
        self.check(
            f"way back {n}: lastlog2 holds no row dated inside the session",
            not inside,
            {"added": added, "inside": inside},
        )
        self.facts[f"lastlog2-added-{n}"] = added
        self.check(
            f"way back {n}: lastlog2 rows added are the operator's own, "
            "before the entry",
            entered > 0
            and all(
                isinstance(row.get("Time"), int)
                and row["Time"] < entered
                and row.get("Name") in ("root", USER)
                for row in added
            )
            and not inside,
            added,
        )
        # The operator's console login right before the entry is the decoy's
        # own: the records keep it, dated before the session.
        console = [
            row
            for row in records.utmp_added(before.wtmp, after.wtmp)
            if row.get("line") == OPERATOR_TTY
            and row.get("type") == "USER_PROCESS"
            and row.get("user") == operator
            and 0 < float(str(row.get("tv_sec", 0))) < entered
        ]
        self.check(
            f"way back {n}: wtmp keeps the operator's console login, dated "
            "before the entry",
            bool(console),
            console or records.utmp_added(before.wtmp, after.wtmp),
        )
        # The consoles' units of the way back's start: the numbers the
        # set-back gave them, in wtmp and as their units run, in the range the
        # cold boot gave each, and below the counter the session pushed.
        reached = self.reached.get(n)
        units = self.getty_numbers(f"after-{n}", self.cold_units)
        lines = getty_logins(after.wtmp)
        self.fact(f"pids-after-{n}", PID_LISTING)
        if self.zram:
            self.zram_after(n)
        problems = [
            *getty_problems(self.cold_units, units, reached),
            *getty_problems(self.cold_lines, lines, reached),
        ]
        self.check(
            f"way back {n}: the consoles' units it started are numbered in the "
            "range the cold boot gave them, in wtmp and as they run",
            not problems,
            {
                "problems": problems,
                "cold": {"units": self.cold_units, "wtmp": self.cold_lines},
                "back": {"units": units, "wtmp": lines},
                "reached": reached,
            },
        )
        if self.settings.get("lastlog2"):
            # lastlog2 keeps one row a user, the last login: the operator's
            # commands after the console login are logins of theirs too
            # (pam_lastlog2 writes them without a terminal), so the row is
            # the last of those, dated from the console login to the entry.
            since = min((int(row.get("tv_sec", 0)) for row in console), default=0)
            last = [
                row
                for row in after.lastlog2
                if row.get("Name") == operator
                and isinstance(row.get("Time"), int)
                and 0 < since <= row["Time"] < entered
            ]
            self.check(
                f"way back {n}: lastlog2 keeps the operator's last login on the "
                "decoy, dated from the console login to the entry",
                bool(last),
                {"console": since, "entered": entered, "rows": after.lastlog2},
            )

    def zram_after(self, n: int) -> None:
        """The zram devices, their swap and zram-generator's units after way
        back ``n`` as at the cold boot, and the session's marker on none."""
        zram = self.fact(f"zram-after-{n}", ZRAM_STATE)
        cold = self.cold_zram
        self.check(
            f"way back {n}: the zram devices, their swap and zram-generator's "
            "units are as at the cold boot",
            bool(cold) and zram_shape(zram) == zram_shape(cold),
            {"cold": zram_shape(cold), "after": zram_shape(zram)},
        )
        counts = zram_marker_counts(
            self.fact(f"zram-marker-after-{n}", self.zram_marker(n)[1])
        )
        self.check(
            f"way back {n}: the session's marker is on no zram device",
            all(count == 0 for count in counts.values()),
            counts,
        )

    # --- the controls ----------------------------------------------------

    def control(self, label: str) -> None:
        self.update_states[label] = self.needs_update(f"before-{label}")
        names = self.disk_names(f"before-{label}")
        run = self.run_listing(f"before-{label}")
        since = self.wall()
        self.mark(f"{label}-start")
        place = self.follow("systemctl soft-reboot", label)
        if place == "lost":
            return
        self.mark(f"{label}-end")
        self.wait_reconcile()
        self.runs[label] = (run, self.run_listing(f"after-{label}"))
        self.disk_changes(label, since)
        self.names[label] = (names, self.disk_names(f"after-{label}"))
        self.decoy_timers(label, float(since), since)
        self.enforcing(f"after {label}")
        failed = self.failed_units(f"failed-{label}")
        swap = self.fact(f"swap-{label}", "swapon --show --noheadings; true")
        found = failed_units_problems(failed, self.allowed_failed)
        self.check(f"after {label}: no NAILS unit failed", not found["nails"], failed)
        if label == "control-1":
            # What a plain soft-reboot leaves failed before any session may
            # be failed after a way back too.
            for unit in found["other"]:
                if not unit.startswith(ZRAM_SETUP):
                    self.allowed_failed[unit] = (
                        f"failed after the plain {label} as well"
                    )
        self.facts.setdefault("known-failed-units", {})[f"after {label}"] = [
            *found["known"],
            *found["other"],
        ]
        self.facts[f"failed-{label}"] = {"failed": failed, "swap": swap}

    def judge_disk(self) -> None:
        """The decoy disk after each way back changed only where a plain
        soft-reboot changed it or a run of the decoy's own timer after the
        switch did (:func:`timer_explained`, bounded by the switch's time of
        :meth:`switch_of`), its login records aside, which
        the records checks judge: a label or a file the session or NAILS wrote
        on the decoy would show as a path neither explains. A path that only a
        timer's run explains in one control is not part of the reference
        (:func:`decoy_reference`). Only the controls taken in the update state
        of the way back's entry count (:meth:`usable_controls`), and a name
        there before the entry and gone after it counts as a change unless
        such a control took it away too (:func:`gone_names`)."""
        self.where = "the decoy disk"
        timers = {label: dict(found) for label, found in self.timers.items()}
        for label in self.disk:
            if label.startswith("way-back-"):
                n = int(label.rsplit("-", 1)[-1])
                timers.setdefault(label, {})["switch"] = self.switch_of(n)
        explained = {
            label: timer_explained(paths, timers.get(label, {}))
            for label, paths in self.disk.items()
        }
        self.facts["disk-timers"] = {
            label: {**timers[label], "explained": explained.get(label, {})}
            for label in timers
        }
        controls_by_label = {
            label: paths for label, paths in self.disk.items() if "control" in label
        }
        self.facts["disk-controls"] = {
            label: sorted(paths) for label, paths in controls_by_label.items()
        }
        self.facts["update-states"] = dict(self.update_states)
        for label, paths in self.disk.items():
            if not label.startswith("way-back-"):
                continue
            usable = [c for c in self.usable_controls(label) if c in controls_by_label]
            reference = decoy_reference(
                {c: controls_by_label[c] for c in usable}, explained
            )
            own = explained.get(label, {})
            residue = decoy_disk_residue(paths - set(own), reference)
            before, after = self.names.get(label, (None, None))
            taken = [
                (was, now)
                for was, now in (self.names.get(c, (None, None)) for c in usable)
                if was is not None and now is not None
            ]
            gone = (
                gone_names(before, after, taken)
                if before is not None and after is not None
                else None
            )
            self.check(
                f"{label.replace('-', ' ')}: the decoy disk changed only where a "
                "plain soft-reboot or a run of the decoy's own timer changes it",
                bool(usable)
                and not residue
                and gone == []
                and not any(self.walk_failures.get(c) for c in (label, *usable)),
                {
                    "not in a control": residue,
                    "mounts not read": {
                        c: self.walk_failures[c]
                        for c in (label, *usable)
                        if c in self.walk_failures
                    },
                    "gone": gone if gone is not None else "names not read",
                    "the decoy's timers": own,
                    "controls": usable,
                    "changed": sorted(paths),
                }
                if usable
                else {
                    "no control was taken in the update state of its entry": (
                        self.update_states.get(label)
                    ),
                    "controls": {
                        c: self.update_states[c]
                        for c in self.update_states
                        if "control" in c
                    },
                },
            )
        # The positive control: the gate's own timer of the decoy caught up at
        # the first way back, and its write counts as its run's.
        first = "way-back-1"
        if first in self.disk:
            runs = [
                run
                for run in self.timers.get(first, {}).get("runs", [])
                if run["timer"] == f"{GATE_TIMER}.timer"
            ]
            self.check(
                "way back 1: the gate's timer of the decoy caught up at its start, "
                "and the comparison counts its write as the timer's",
                bool(runs)
                and GATE_TIMER_FILE in self.disk[first]
                and explained.get(first, {}).get(GATE_TIMER_FILE)
                == f"{GATE_TIMER}.service",
                {
                    "runs": runs,
                    "changed": GATE_TIMER_FILE in self.disk[first],
                    "explained": explained.get(first, {}),
                },
            )

    def switch_of(self, n: int) -> float | None:
        """The guest's wall clock, in seconds, when the last step of way back
        ``n``'s switch ended (``switchUs`` of :meth:`carried`), or None."""
        carried = self.facts.get(f"carried-{n}")
        switch = carried.get("switchUs") if isinstance(carried, dict) else None
        return switch / 1_000_000 if isinstance(switch, int) else None

    def judge_run(self) -> None:
        """/run after each way back holds, at every depth, only what it held
        right before the entry, entries of a shape that a plain soft-reboot
        from the same update state also adds (:meth:`usable_controls`: a
        session or a unit file of the decoy's own start), a journal stream
        file only where the decoy's journald holds its stream open for a unit
        of the decoy's that runs (:func:`stream_problems`), and the invocation
        links of runs the decoy's PID 1 started after the switch, of units not
        NAILS's with their files outside /run (:func:`decoy_invocations`,
        :func:`run_residue`)."""
        self.where = "/run"
        for label, (before, after) in self.runs.items():
            if not label.startswith("way-back-"):
                continue
            n = int(label.rsplit("-", 1)[-1])
            controls = [
                self.runs[c] for c in self.usable_controls(label) if c in self.runs
            ]
            own = decoy_invocations(
                self.run_invocations.get(label, ""), self.switch_of(n)
            )
            residue = run_residue(before, after, controls, self.pieces.get(n, []), own)
            # A stream file is of a shape every start adds, so its shape
            # excuses none: it must be one the decoy's journald holds open,
            # of a unit of the decoy's that runs now (:func:`stream_problems`).
            streams = self.streams.get(n)
            residue = sorted(
                set(residue) | set(stream_residue(after - before, streams))
            )
            self.facts[f"stream-problems-{label}"] = (
                {"listed": sorted(streams["listed"]), "problems": streams["problems"]}
                if streams is not None
                else "not read"
            )
            self.facts[f"run-residue-{label}"] = residue
            self.facts[f"run-own-{label}"] = {
                "switch": self.switch_of(n),
                "own": sorted(own),
            }
            # As the unit check after the way back: without the RAM copy's
            # label the emergency leaves the session's wants links.
            self.check(
                f"{label.replace('-', ' ')}: nothing of the session stays in /run, "
                "at any depth",
                bool(controls) and not residue,
                {"left": residue, "new": sorted(after - before)[:200]}
                if controls
                else "no control was taken in the update state of its entry",
            )

    def judge_execs(self) -> None:
        """The programs the kernel recorded as run from below /run
        (:data:`EXEC_RULES`): the gate's own, run from a file labelled as
        runtime data in each root, the positive control; none of NAILS's from
        such a file and none in ``init_t``; and each step of NAILS the run
        has it run (:data:`NAILS_STEPS`) among them, each with its domain."""
        if not self.exec_audit:
            return
        self.where = "the programs run from /run"
        found = [
            {**record, "boot": boot["why"]}
            for boot in self.boots
            for record in exec_records(boot["records"].values())
        ]
        self.facts["exec-records"] = found
        seen = {str(r["program"]) for r in found if r["key"] == EXEC_KEY}
        missing = [path for path in self.exec_probes if path not in seen]
        self.check(
            "the kernel recorded the gate's own program run from runtime data, "
            "in each root",
            bool(self.exec_probes) and not missing,
            {"missing": missing, "probes": self.exec_probes},
        )
        nails = [r for r in found if str(r["program"]).startswith(RUNTIME)]
        # A run the policy refused counts here as well: its copy was labelled
        # so, whatever the domain that tried it.
        data = [r for r in nails if r["key"] == EXEC_KEY]
        self.check(
            "no copy of NAILS labelled as runtime data was run or tried, in "
            "either root",
            not data,
            data,
        )
        in_init = [
            r for r in nails if r["ran"] and sg.context_type(str(r["subj"])) == "init_t"
        ]
        self.check(
            "no NAILS program ran in init_t, in either root",
            not in_init,
            in_init,
        )
        domains: dict[str, list[str]] = {}
        for record in nails:
            if record["ran"] and record["step"]:
                domains.setdefault(str(record["step"]), []).append(
                    sg.context_type(str(record["subj"]))
                )
        self.facts["nails-step-domains"] = domains
        self.check(
            "the kernel recorded each step of NAILS the run has its copies run, "
            "with its domain",
            all(step in domains for step in NAILS_STEPS),
            {
                "missing": [s for s in NAILS_STEPS if s not in domains],
                "domains": domains,
            },
        )

    def records_positive(self) -> None:
        """A login on the decoy is recorded where the reader sees it: the
        records the gate reads can show a login."""
        before = self.records_capture("before-decoy-login")
        self.sh("decoy-login", self.pam_login(USER))
        after = self.records_capture("after-decoy-login")
        logged = [
            row
            for row in self.records.utmp_added(before.wtmp, after.wtmp)
            if row.get("line") == LOGIN_TTY and row.get("type") == "USER_PROCESS"
        ]
        self.check(
            "a login on the decoy writes wtmp records the reader sees",
            bool(logged),
            logged,
        )
        rows = self.records.sql_rows_added(before.lastlog2, after.lastlog2)
        self.facts["decoy-login-lastlog2"] = rows
        if self.settings.get("lastlog2"):
            self.check(
                "a login on the decoy writes a lastlog2 row the reader sees",
                bool(rows),
                rows,
            )

    # --- the denials -----------------------------------------------------

    @staticmethod
    def baseline_labels(boot: Mapping[str, Any]) -> set[str]:
        """The phases of ``boot`` whose denials, NAILS's aside, are what the
        decoy logs without NAILS: those of the reference boot before the
        first entry (the decoy prepared as a user prepares it: accounts,
        packages, settings, logins, and the first plain soft-reboot), each
        run of check aside, which runs in a phase of its own."""
        if boot.get("why") != "reference":
            return set()
        found = set()
        for marker in boot.get("markers", []):
            label = str(marker["label"])
            if label == "enter-1":
                break
            if not label.startswith("check-"):
                found.add(label)
        return found

    def phases(
        self, boot: Mapping[str, Any]
    ) -> list[tuple[str | None, int | None, int | None, list[Mapping[str, Any]]]]:
        """The phases of ``boot``: the part before its first marker, then one
        a marker, each with its bounds in the kernel log and the records
        auditd's log holds of it, by the wall clock of its markers."""
        markers = [m for m in boot["markers"] if m["seq"] is not None]
        audit = boot.get("audit", [])
        found: list[
            tuple[str | None, int | None, int | None, list[Mapping[str, Any]]]
        ] = []
        if markers:
            first = markers[0]
            found.append(
                (None, None, first["seq"], in_window(audit, None, wall_of(first)))
            )
        for start, end in zip(markers, [*markers[1:], None], strict=False):
            found.append(
                (
                    start["label"],
                    start["seq"],
                    end["seq"] if end else None,
                    in_window(audit, wall_of(start), wall_of(end) if end else None),
                )
            )
        return found

    def baseline(self) -> set[str]:
        """The signatures of the denials logged without NAILS: the reference
        boot before the first entry, each check aside (:meth:`baseline_labels`).
        A denial of a NAILS process or path never counts."""
        found: set[str] = set()
        for boot in self.boots:
            if boot["why"] != "reference":
                continue
            records = list(boot["records"].values())
            labels = self.baseline_labels(boot)
            for label, first, last, audit in self.phases(boot):
                if label is not None and label not in labels:
                    continue
                window = sg.phase(records, first, last, audit=audit)
                found |= {
                    a["signature"] for a in window["denials"] if a["source"] != "nails"
                }
        return found

    def judge_denials(self) -> None:
        """Every phase NAILS ran in, in both roots, holds no new denial, and
        no phase holds a denial of NAILS's own; the kernel lost no record, and
        no audit record of the boot reached neither log."""
        known = self.baseline()
        self.facts["baseline-signatures"] = sorted(known)
        for boot in self.boots:
            records = list(boot["records"].values())
            dropped = boot["dropped"] or sg.gaps(sorted(boot["records"]))
            self.where = f"boot {boot['why']}"
            self.check("the kernel log lost no record", not dropped, dropped)
            self.check(
                "every read of the kernel log reached the gate whole",
                not boot.get("torn"),
                {"torn": boot.get("torn"), "readAgain": boot.get("retried")},
            )
            missing = [m["label"] for m in boot["markers"] if m["seq"] is None]
            self.check("every marker reached the kernel log", not missing, missing)
            markers = [m for m in boot["markers"] if m["seq"] is not None]
            if not markers:
                continue
            audit = boot.get("audit", [])
            serials = sg.audit_serials(r["msg"] for r in records) | {
                int(r["serial"]) for r in audit
            }
            # From the first marker on, after the gate lifted printk's rate
            # limit: what the boot's start lost there, before NAILS ran, is
            # recorded only.
            first = markers[0]
            later = sg.audit_serials(
                r["msg"] for r in records if int(r["seq"]) > int(first["seq"])
            ) | {
                int(r["serial"])
                for r in in_window(audit, wall_of(first), None)
            }
            start = min(later, default=None)
            holes = sg.serial_gaps(serials, start) if start is not None else []
            self.facts[f"audit-serials-{boot['why']}"] = {
                "fromFirstMarker": start,
                "highest": max(serials, default=None),
                "lostAtTheBootsStart": sg.serial_gaps(
                    {s for s in serials if start is None or s <= start}
                ),
            }
            self.check(
                "every audit record of the boot from its first marker on is in the "
                "kernel log or auditd's log",
                start is not None and not holes,
                {
                    "from": start,
                    "gaps": holes[:20],
                    "highest": max(serials, default=None),
                },
            )
            labels = self.baseline_labels(boot)
            for label, first, last, audit in self.phases(boot):
                found = sg.phase(records, first, last, known, audit)
                name = label or "the boot's start"
                boot.setdefault("phases", []).append({"label": name, **found})
                if label is None:
                    # Before the gate's first marker, before NAILS ran and
                    # before the gate could lift printk's rate limit in this
                    # boot: what the boot's start lost is recorded.
                    self.facts[f"lost-at-the-boots-start-{boot['why']}"] = found[
                        "suppressed"
                    ]
                else:
                    self.check(
                        f"the kernel lost no record from {name} on",
                        not found["suppressed"],
                        found["suppressed"][:10],
                    )
                new = found["new"]
                where = f"{'marker ' + label if label else name}"
                if label is None or label in labels:
                    new = [a for a in new if a["source"] == "nails"]
                elif self.settings.get("dontaudit") is False:
                    # Without the dontaudit rules the policy's quiet denials of
                    # every program show: those of NAILS are judged, the others
                    # recorded.
                    self.facts.setdefault("noda-other-new", {})[where] = [
                        f"{a['signature']} ({a['why']}, {a['log']} log)"
                        for a in new
                        if a["source"] != "nails"
                    ]
                    new = [a for a in new if a["source"] == "nails"]
                self.check(
                    f"no new denial from {where} on",
                    not new,
                    [f"{a['signature']} ({a['why']}, {a['log']} log)" for a in new],
                )
                if label is None:
                    continue
                if label.split("-")[0] in ("enter", "leave", "control") and not (
                    label.endswith("-end")
                ):
                    # Each switch keeps the decoy's loaded policy: PID 1's load
                    # of the new root's policy fails, as at a plain
                    # soft-reboot, and nothing else is loaded.
                    loads = found["policy"]
                    self.check(
                        f"the switch from marker {label} keeps the decoy's policy",
                        any(POLICY_KEPT in line for line in loads)
                        and not any(POLICY_LOADED in line for line in loads),
                        loads,
                    )

    # --- the run ---------------------------------------------------------

    def write(self) -> None:
        os.makedirs(self.out_dir, exist_ok=True)
        base = os.path.join(self.out_dir, self.name)
        failed = [c for c in self.checks if not c["passed"]]
        result = {
            "image": self.image,
            "settings": self.settings,
            "nonce": self.nonce,
            "passed": not failed,
            "checks": self.checks,
            "failed": [c["name"] for c in failed],
            "facts": self.facts,
            "boots": [
                {key: value for key, value in boot.items() if key != "records"}
                for boot in self.boots
            ],
        }
        with open(base + ".json", "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1, sort_keys=True, default=str)
        with open(base + ".raw.json", "w", encoding="utf-8") as handle:
            json.dump(self.raw, handle, indent=1, sort_keys=True)
        with open(base + ".kmsg.txt", "w", encoding="utf-8") as handle:
            for index, boot in enumerate(self.boots):
                for seq in sorted(boot["records"]):
                    record = boot["records"][seq]
                    handle.write(f"{index} {seq} {record['us']} {record['msg']}\n")
        print(
            f"=== the gate of {self.image}: {len(self.checks) - len(failed)} of "
            f"{len(self.checks)} assertions hold ==="
        )
        for entry in self.checks:
            word = "PASS" if entry["passed"] else "FAIL"
            needs = (
                f" [needs {entry['needs']}]"
                if entry["needs"] and not entry["passed"]
                else ""
            )
            print(f"{word} {entry['where']}: {entry['name']}{needs}")

    def run(self) -> None:
        self.new_boot("first")
        try:
            self.flows()
        except Exception as error:  # noqa: BLE001 - recorded, then the run fails
            self.check(
                "the run reaches its end", False, f"{error}\n{traceback.format_exc()}"
            )
        finally:
            try:
                self.judge_disk()
            except Exception as error:  # noqa: BLE001
                self.check("the decoy disk is judged", False, str(error))
            try:
                self.judge_run()
            except Exception as error:  # noqa: BLE001
                self.check("/run is judged", False, str(error))
            try:
                self.judge_execs()
            except Exception as error:  # noqa: BLE001
                self.check(
                    "the programs run from runtime data are judged", False, str(error)
                )
            try:
                self.judge_denials()
            except Exception as error:  # noqa: BLE001
                self.check("the denials are judged", False, str(error))
            self.where = "the run"
            self.check(
                "every output of the guest reached the gate whole",
                not self.torn,
                {"torn": self.torn[:20], "readAgain": self.read_again[:20]},
            )
            self.write()
        failed = [c["name"] for c in self.checks if not c["passed"]]
        assert not failed, f"{len(failed)} assertions of the gate do not hold: {failed}"

    def flows(self) -> None:
        """The run's steps, in order; a switch that is lost ends them."""
        vm = self.vm
        vm.wait_for_unit("multi-user.target")
        self.prepare()
        self.attach(HIDDEN_DISK, HIDDEN_BYTES)
        self.sh("prepare-decoy", PREPARE_DECOY)
        if self.settings.get("dontaudit") is False:
            self.sh("no-dontaudit", NO_DONTAUDIT, 900)
        self.power_cycle("reference")
        self.mark("boot-ready")
        self.decoy()
        self.control("control-1")
        # The first entry starts from a cold boot, as an operator's does: the
        # numbers its consoles' units get are those a way back must give them again.
        self.where = "decoy at the cold boot"
        self.power_cycle("cold")
        self.mark("prep-cold")
        self.cold_units = self.getty_numbers("cold")
        self.cold_lines = getty_logins(self.records_capture("cold").wtmp)
        self.cold_sockets = socket_identity(
            self.fact("journal-sockets-cold", JOURNAL_SOCKETS)
        )
        self.fact("pids-cold", PID_LISTING)
        self.cold_zram = self.fact("zram-cold", ZRAM_STATE)
        self.where = "decoy before the first entry"
        # The first session: shared home, ended with deactivate.
        self.sh("hidden-root-1", self.hidden_root)
        state = self.before_entry(1)
        self.mark("prep-session-1")
        if self.enter(1, "root", CONFIG, state):
            self.hidden(1, "root", state)
            disk = self.hotplug(1)
            self.plant()
            self.sh(
                "hidden-rpm-1",
                "rpm -e --nodeps --noscripts "
                + shlex.quote(self.settings["hiddenRemoves"]),
            )
            if self.leave(1, "deactivate", "root", CONFIG):
                self.after(1, state, disk)
                self.scan()
        if self.lost:
            return
        # The decoy changes its own packages after the hidden session
        # copied the database: the next entry's drift.
        self.where = "decoy between the sessions"
        self.mark("prep-drift")
        removed = self.settings["decoyRemoves"]
        self.sh(
            "decoy-rpm",
            f"rpm -e --nodeps --noscripts {shlex.quote(removed)}; "
            f"rpm -q {shlex.quote(removed)}",
        )
        self.sh("hidden-root-2", self.hidden_root)
        _, rows = self.check_rows("check-drift")
        row = rows.get("package-drift", {})
        # The row's message names each drifted package and what to run in a
        # hidden session to bring the copy back in line.
        text = str(row.get("message", "")) + str(row.get("remediation", ""))
        self.check(
            "package-drift warns of the package the decoy removed, with its fix",
            row.get("status") == "warn" and removed in text and "sudo dnf" in text,
            row,
        )
        state = self.before_entry(2)
        state["sleep_guard"] = True
        if self.enter(2, USER, FRESH_CONFIG, state):
            log = self.facts.get("activate-2.log", "")
            advisory = advisory_text(log, "package-drift")
            self.check(
                "the entry shows the drift advisory with its fix",
                removed in advisory and "sudo dnf" in advisory,
                advisory or log[-2000:],
            )
            self.hidden(2, USER, state)
            disk = self.hotplug(2)
            if self.leave(2, "emergency", "root", FRESH_CONFIG):
                self.after(2, state, disk)
        if self.lost:
            return
        self.control("control-2")
        self.mark("prep-login")
        self.records_positive()
        # The kernel log read to the end: the audit serials are judged up to
        # the last record read.
        self.mark("run-end")


def run(
    vm: Any,
    session: Any,
    utab: Any,
    records: Any,
    settings: dict[str, Any],
) -> None:
    """Run the gate of the image ``settings`` names on ``vm``, with the e2e
    package's ``session`` and ``utab`` helpers and the ``records`` readers."""
    out_dir = os.environ.get("NAILS_GATE_OUT") or os.getcwd()
    Gate(vm, session, utab, records, settings, out_dir).run()
