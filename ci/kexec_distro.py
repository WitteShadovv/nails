"""The kexec lane's distribution cells: a cloud image of a family other than
NixOS as the decoy, its system copied onto a second disk with
``nails init --clone``, entered with ``activate``.

A cell boots the image under QEMU with KVM and UEFI (split pflash, the
variable store its own file), provisions it over ssh (cloud-init: a key for
root, an operator account with a password, ``cryptsetup``), makes a LUKS2
volume over the whole second disk, unpacks both programs of the release
archive onto it and runs:

1. ``init --clone`` with the hidden password on its standard input;
2. a probe unit in the clone only (enabled in the clone's ``/etc``), which
   prints ``PROBE`` lines on the serial port once the hidden system is up
   and then powers off;
3. ``activate`` in a scope of its own, answered ``yes``, once the seed
   disc is taken out of its drive (QMP; ``activate`` refuses a drive that
   holds a disc) and the guest sees the drive empty.

The distribution's periodic jobs ([`PERIODIC`]) are stopped and masked for
the running boot before step 1, so that none of them writes to the decoy
inside a measured window.

The cell passes when the hidden system reaches ``running`` with no failed
unit, its root on the device-mapper device of the second disk, the decoy's
password failing and the hidden one working for the operator's account,
``/opt`` empty (no ``--with``), ``init --clone`` changing no file of the decoy
but a named allowlist and the session nothing from
the kexec to the power-off (QEMU dirty bitmaps on the decoy drive), the decoy's
clock convention (local time, Asia/Tokyo) carried into the copy, the power-off
hook executable at
``/usr/lib/systemd/system-shutdown/nails-power-off`` (where Debian's
systemd-shutdown runs it), and QEMU ends by the hidden system's
power-off.

The two ending cells judge the session's quick endings on a clone: in
``kexec-clone-d13-chord`` the host presses Ctrl+Alt+Backspace twice over QMP
on the guest's only keyboard, a USB one that is plugged in from the start, in
``kexec-clone-f44-plasma-lid`` (the project's Fedora 44 KDE Plasma test image,
its desktop logged in) a uinput lid switch closes while PowerDevil holds
logind's lid lock. Each must power off within seconds through
``nails listen`` (no
systemd-shutdown), clearing the wake alarm the probe set. Every cell asks
that the listener runs.

The Debian 13 cell also sets every access time of the decoy back three days
and compares them around ``init --clone`` and, on the drive, after the session
with those an ordinary power-off leaves ([`Times`]).

Ubuntu's images run sysstat's collector, which saves the disks' counters
every ten minutes: ``check`` refuses it in one cell until its remedy is
followed (:func:`collector`), and every other cell follows that first.

The Ubuntu cells also make the clone refuse a running snapd first, enter
with snapd running as on every day, and judge AppArmor, the network
netplan configures and the decoy's SSH host key in the copy. The Secure
Boot cell boots OVMF with Microsoft's keys, so the decoy runs in lockdown
and the hidden system on the decoy's own kernel. Two cells end in a refusal
of ``activate`` instead, the decoy staying up: the upgrade cell (the decoy
restarted into a newer kernel the copy has no modules for,
``kernel-modules``) and the LOAD_KEXEC cell (``load-kexec``, EN-3). The
checks cell clones and enters nothing: it runs
``check``, ``activate`` and ``verify`` on a decoy with faults and leftovers
(``ci/kexec_decoy.py``).

Three cells also hold what docs/kexec-install.md says to its own commands
(``ci/kexec_guide.py``): that ``check`` changes nothing
(``kexec-clone-d13``), a volume whose key is in the kernel's keyring
(``kexec-clone-arch-deactivate``) and the update of a copy by hand
(``kexec-clone-f44-deactivate``).

Every cell that enters also compares the firmware's variable store before
``activate`` with the one after the session's power-off: not one byte may
differ, so neither the decoy's shutdown nor the session wrote a variable.

Usage: ``python3 -m ci.kexec_distro run <cell> --archive <file> --work <dir>``,
where ``<file>`` is the release archive (``nix build .#nails-release``): the
cell sets the volume up from it as docs/kexec-install.md tells a user to.
With ``--images <dir>`` the cell also keeps the decoy disk for the forensic
oracle (:func:`take_images`): ``before.raw``, ``control.raw`` after a plain
restart, and ``after.raw`` once the session has powered off. Such a run does
not compare access times (:func:`access_times`).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import itertools
import json
import mmap
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from ci import kexec_calamares, kexec_decoy, kexec_guide

#: Makes the decoy's card one of ifupdown's ``allow-hotplug`` cards, which
#: Debian's installer writes: ``ifup@<card>.service`` is bound to the device,
#: and runs ``ifdown`` when that goes.
HOTPLUG = (
    "set -e; nic=$(ip -o -4 route show default | awk '{print $5; exit}'); "
    "printf 'allow-hotplug %s\\niface %s inet manual\\n' $nic $nic "
    ">> /etc/network/interfaces; systemctl start ifup@$nic.service"
)

#: Each cell's image, the packages it adds, and what makes it differ:
#: ``secure_boot`` (OVMF with Microsoft's keys and Secure Boot on, so the
#: kernel runs in lockdown and the hidden system boots the decoy's own
#: running kernel), ``ubuntu`` (AppArmor and netplan judged too),
#: ``upgrade`` (run after the clone, then a restart into the decoy's new
#: kernel), ``setup`` (run after the clone) and ``refuse`` (the refusal
#: ``activate`` must name, or several with a space between, the decoy
#: staying up). The Ubuntu images and
#: Debian's generic one carry the generic kernel, with the NVMe driver as a
#: module (the cloud flavours build it in, which ``activate`` refuses).
#: kexec-tools is installed to show that it loads nothing at shutdown on
#: these releases (EN-3): its LOAD_KEXEC option is gone since 2.0.28, whose
#: postinst deletes it, and the package ships no unit.
UBUNTU_PACKAGES = "cryptsetup perl python3-gi kexec-tools"
NOBLE = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
RESOLUTE = (
    "https://cloud-images.ubuntu.com/resolute/current/"
    "resolute-server-cloudimg-amd64.img"
)
ARCH = "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2"
FEDORA = "https://download.fedoraproject.org/pub/fedora/linux/releases/{}/Cloud/x86_64/images/"
FEDORA_PACKAGES = "cryptsetup perl-interpreter tar policycoreutils"


def journal_denials(*sources: str) -> frozenset[tuple[str, str, str, str, str]]:
    """The journal-socket denials of ``sources``."""
    return frozenset(
        (
            source,
            "syslogd_t",
            "unix_dgram_socket",
            "sendto",
            "/run/systemd/journal/socket",
        )
        for source in sources
    )


#: The denials a Fedora copy's boot may show, and no others: services the
#: policy lets send only to a journal socket labelled ``init_t`` or
#: ``kernel_t``, which is the label the socket has when an initrd's systemd
#: made it before the policy was loaded. Without an initrd systemd makes it
#: after the load, with journald's label (docs/kexec-preview.md, limits).
#: Each is (source type, target type, class, permission, path). Each Fedora
#: cell names its own: Fedora 44's cloud image shows both, 45's only oomd's.
KNOWN_DENIALS = journal_denials("systemd_oomd_t", "systemd_ssh_issue_t")

# "pending" keeps a cell out of the lane until a fix it waits for lands.
DISTROS: dict[str, dict[str, object]] = {
    "kexec-clone-d13": {
        "image": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        # ifupdown, in every standard Debian but not in its cloud image: its
        # udev rule runs a script for a network card that goes.
        "packages": "cryptsetup perl python3-gi ifupdown",
        "setup": HOTPLUG,
        "running": "systemctl is-active --quiet 'ifup@*.service'",
        # QEMU's two pvpanic devices: the decoy's kernel binds both, the
        # hidden one neither (its panic would reach the host).
        "pvpanic": True,
        "account_local": True,
        # The decoy's access times around the clone and after the session.
        "atimes": True,
        "verbs": True,
        "moved": True,
        "volume_script": True,
        "unchanged": True,
    },
    # The kept checks' refusals and warnings, the attach gate and verify on
    # one boot of the decoy (ci/kexec_decoy.py); no clone and no entry.
    "kexec-clone-d13-checks": {
        "image": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        "packages": kexec_decoy.PACKAGES,
        "checks": True,
    },
    # A decoy installed encrypted as Debian's live images install one
    # (ci/kexec_calamares.py): /boot inside the LUKS1 root, the key file in
    # the initramfs and `keyscript=/bin/cat` in crypttab. The whole flow, and
    # the decoy started again after the session.
    "kexec-clone-d13-calamares": {
        "image": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        "packages": "cryptsetup perl python3-gi",
        "calamares": True,
    },
    # Arch has no stock Hetzner image: its own cloud image is the one place
    # an Arch decoy runs. pacman installs without upgrading (an upgraded
    # kernel would leave the running one without its modules).
    # Arch's systemd runs a forced shutdown without a verb: each forced end
    # of the session (reboot, kexec, halt) must still power the machine off.
    "kexec-clone-arch": {
        "image": ARCH,
        "packages": "cryptsetup perl",
        "arch": True,
        "end": "reboot -f",
        "moved": True,
    },
    "kexec-clone-arch-kexec": {
        "image": ARCH,
        "packages": "cryptsetup perl",
        "arch": True,
        "end": "kexec -f",
    },
    "kexec-clone-arch-halt": {
        "image": ARCH,
        "packages": "cryptsetup perl",
        "arch": True,
        "end": "halt -f",
    },
    # And the end the guide gives, which the cells above do not take.
    "kexec-clone-arch-deactivate": {
        "image": ARCH,
        "packages": "cryptsetup perl",
        "arch": True,
        "keyring": True,
    },
    # Fedora's cloud images, SELinux enforcing: the newest image of each
    # release directory. As on Arch, each forced end of the session
    # (reboot, kexec, halt) must still power the machine off.
    "kexec-clone-f44": {
        "index": FEDORA.format(44),
        "pattern": r"Fedora-Cloud-Base-Generic-44-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t", "systemd_ssh_issue_t"),
        "end": "reboot -f",
        # On btrfs, with unit files and presets of its own.
        "atimes": True,
        "moved": True,
    },
    "kexec-clone-f44-kexec": {
        "index": FEDORA.format(44),
        "pattern": r"Fedora-Cloud-Base-Generic-44-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t", "systemd_ssh_issue_t"),
        "end": "kexec -f",
    },
    "kexec-clone-f44-halt": {
        "index": FEDORA.format(44),
        "pattern": r"Fedora-Cloud-Base-Generic-44-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t", "systemd_ssh_issue_t"),
        "end": "halt -f",
    },
    "kexec-clone-f44-deactivate": {
        "index": FEDORA.format(44),
        "pattern": r"Fedora-Cloud-Base-Generic-44-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t", "systemd_ssh_issue_t"),
        # SELinux labels a copied program by how it was put there.
        "update": True,
    },
    # A driver that hangs at the session's end (the harness's scsi_debug
    # disk): the power-off hook must open the kernel's last resort under
    # enforcing SELinux, and the machine restart.
    "kexec-clone-f44-stuck": {
        "index": FEDORA.format(44),
        "pattern": r"Fedora-Cloud-Base-Generic-44-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t", "systemd_ssh_issue_t"),
        "stuck": True,
    },
    "kexec-clone-f45": {
        "index": FEDORA.format(45),
        "pattern": r"Fedora-Cloud-Base-Generic-45-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t"),
        "end": "reboot -f",
    },
    "kexec-clone-f45-kexec": {
        "index": FEDORA.format(45),
        "pattern": r"Fedora-Cloud-Base-Generic-45-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t"),
        "end": "kexec -f",
    },
    "kexec-clone-f45-halt": {
        "index": FEDORA.format(45),
        "pattern": r"Fedora-Cloud-Base-Generic-45-[0-9.]+\.x86_64\.qcow2",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t"),
        "end": "halt -f",
    },
    # The session's posture (M2a) on a cloned Debian 13 root: the decoy runs
    # power-profiles-daemon and UPower, and the session must hold them,
    # with the firmware-setting daemons, masked, the restorers' state on
    # tmpfs, and clear the wake alarm it set at its power-off.
    "kexec-clone-d13-posture": {
        "image": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        "packages": "cryptsetup perl python3-gi power-profiles-daemon upower",
        "posture": True,
        "account_local": True,
        "with": "/usr/local",
    },
    # The quick endings on clones: the chord on a Debian clone with no
    # desktop, at a text console, and the lid on a KDE Plasma clone, where
    # logind's lid lock is held (PowerDevil's, or taken as root) and
    # only the listener can end it.
    "kexec-clone-d13-chord": {
        "image": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        "packages": "cryptsetup perl python3-gi",
        "ending": "chord",
    },
    "kexec-clone-f44-plasma-lid": {
        "desktop": "fedora-44-kde",
        "packages": FEDORA_PACKAGES,
        "fedora": True,
        "denials": journal_denials("systemd_oomd_t", "systemd_ssh_issue_t"),
        # mcelog fails in a VM, on the decoy as in the copy, and gssproxy in
        # the copy, whose /var/lib/gssproxy the clone makes empty and whose
        # start may not make its clients directory there under SELinux:
        # both off (gssproxy masked: the NFS units pull it in), for a copy
        # with no failed unit. tuned and
        # tuned-ppd log to the system disk, which activate refuses
        # (decoy-persistence): masked, as its remedy says. cupsd rewrites a
        # desktop's printer-event subscriptions on its own, which the setup
        # window would count against the clone: stopped. The desktop's
        # plocate would index the volume (locate-database): removed, as the
        # refusal says.
        "before": (
            "dnf -y -q remove plocate && "
            "systemctl disable --now mcelog.service && "
            "systemctl mask --now gssproxy.service && "
            "systemctl mask --now tuned.service tuned-ppd.service && "
            "systemctl disable --now cups.socket cups.path cups.service && "
            "! systemctl is-active -q cups.service"
        ),
        "ending": "lid",
        "memory": 4096,
        "disk": "24G",
        "data": "20G",
    },
    # The cloud image's 6.8 kernel keeps pci_stub in linux-modules-extra,
    # and the clone refuses a kernel with no stub (module-missing).
    "kexec-clone-u2404": {
        "image": NOBLE,
        "packages": UBUNTU_PACKAGES + " linux-modules-extra-$(uname -r)",
        "ubuntu": True,
    },
    # It enters by the daily line of docs/kexec-preview.md. A stock 26.04
    # loads no AppArmor profile for the line's `unshare`; the log names any.
    "kexec-clone-u2604": {
        "image": RESOLUTE,
        "packages": UBUNTU_PACKAGES,
        "ubuntu": True,
        "collector": True,
        "daily": True,
    },
    "kexec-clone-u2604-sb": {
        "image": RESOLUTE,
        "packages": UBUNTU_PACKAGES,
        "ubuntu": True,
        "secure_boot": True,
        "end": "emergency",
    },
    # The decoy's kernel is updated after the clone (Ubuntu 24.04's HWE
    # kernel, a newer release), and the decoy restarts into it: in lockdown
    # the hidden system must boot that kernel, and the copy has no modules
    # for it. The clone refuses a kernel with no pci_stub, as above.
    "kexec-clone-u2404-upgrade": {
        "image": NOBLE,
        "packages": UBUNTU_PACKAGES + " linux-modules-extra-$(uname -r)",
        "ubuntu": True,
        "secure_boot": True,
        "upgrade": "apt-get -q install -y linux-generic-hwe-24.04",
        "refuse": "kernel-modules",
    },
    # EN-3: an old kexec-tools' LOAD_KEXEC=true would load a kernel of its
    # own at shutdown; activate refuses it. So does Ubuntu's acct package,
    # whose unit turns process accounting on as it is installed.
    "kexec-clone-u2604-load-kexec": {
        "image": RESOLUTE,
        "packages": UBUNTU_PACKAGES,
        "ubuntu": True,
        "setup": "set -e; echo LOAD_KEXEC=true >> /etc/default/kexec; "
        "DEBIAN_FRONTEND=noninteractive apt-get -q install -y acct; "
        "systemctl is-active acct.service",
        "refuse": "load-kexec log-accounting",
    },
}

#: The keys a cell may have.
SPEC_KEYS = {
    "pending",
    "image",
    "index",
    "pattern",
    "fedora",
    "denials",
    "packages",
    "ubuntu",
    "arch",
    "secure_boot",
    "upgrade",
    "setup",
    "refuse",
    "posture",
    "pvpanic",
    "end",
    "ending",
    "stuck",
    "desktop",
    "before",
    "memory",
    "disk",
    "data",
    # The decoy's /usr/local is an ordinary account's and group-writable; the
    # copy's must end root's, 0755.
    "account_local",
    # A directory `init --clone --with` adds.
    "with",
    # Only the checks of ci/kexec_decoy.py run.
    "checks",
    "atimes",
    # The decoy is installed encrypted, as Calamares does it on Debian.
    "calamares",
    # `check`, then the entry, by the page's daily line (:func:`daily_line`).
    "daily",
    # The session runs `config` and `verify` too.
    "verbs",
    "moved",
    # The archive's prepare/volume.sh makes the volume (:func:`volume_by_script`).
    "volume_script",
    # What must hold before the ordinary power-off and before the entry.
    "running",
    # The image's sysstat stays on until `check` has refused it.
    "collector",
    # What docs/kexec-install.md says, by its own commands (ci/kexec_guide.py):
    # `check` changes nothing; the volume's key is in the kernel's keyring; the
    # copy is one of an older release and updated by hand.
    "unchanged",
    "keyring",
    "update",
}

#: Where the project's desktop test images are published
#: (nix/distro-tests/mirrors.nix): ``<base>/images-<family>/<family>-latest.json``
#: names the newest build, whole or in parts.
TEST_IMAGES = "https://github.com/WitteShadovv/nails-test-images/releases/download"

#: What ``nails-kexec`` writes to the kernel's log, which reaches the
#: session's screen, when a quick ending cleared the wake alarm the session set
#: (nails-kexec's ``power::ALARM_CLEARED``).
KEXEC_ALARM_CLEARED = "quick ending: wake alarm cleared"
#: The name systemd's orderly shutdown logs under.
ORDERLY = "systemd-shutdown["
#: The kernel's line for the restart a power-off that hangs ends in.
LAST_RESORT = "sysrq: Resetting"
#: How long the end of a session with a driver that hangs takes, from the
#: probe's ``stuck-ready``: longer than the limit of the hook's power-off
#: (nails-fence's ``LIMIT``), and no longer than the shutdown before it and
#: slack add to that.
STUCK_WITHIN = (30.0, 105.0)
#: How long an ending may take, from the probe's ``ready-ending`` to the
#: machine's power-off: the lid closes right after it, the chord comes
#: 1.5 s after it, and the listener's sync waits at most a second.
ENDING_WITHIN = 20.0

#: The units the session masks that write settings the firmware or the
#: embedded controller keeps (a subset of nails-tripwire's ``MASKS``).
POSTURE_MASKED = (
    "power-profiles-daemon.service tlp.service thinkfan.service asusd.service "
    "supergfxd.service system76-power.service auto-cpufreq.service "
    "nbfc_service.service tuned.service tuned-ppd.service fwupd.service"
)
#: The restorers' state directories, each on a tmpfs in the session
#: (nails-tripwire's ``TMPFS``).
POSTURE_TMPFS = (
    "/var/lib/systemd/backlight /var/lib/systemd/rfkill "
    "/var/lib/power-profiles-daemon /var/lib/upower"
)
#: What the power-off hook writes to the kernel's log, which reaches the
#: session's screen, when it cleared a wake alarm the session set
#: (nails-init's ``hook::ALARM_CLEARED``).
ALARM_CLEARED = "nails-init: wake alarm cleared"
#: What the cells look for on the session's screen at its power-off.
SCREEN_WORDS = (ALARM_CLEARED, KEXEC_ALARM_CLEARED, ORDERLY, LAST_RESORT)
#: How much of the screen before and after a word :func:`screen_lines` reads:
#: a text console of 128 columns and 48 rows, two bytes a character.
SCREEN_BYTES = 128 * 48 * 2

#: The distributions' periodic jobs, each the stem of a timer and its
#: service, with what it writes. One that fires while ``init --clone`` runs
#: changes the decoy's files for reasons of its own, so every family's decoy
#: stops and masks them all before the setup window (a unit a family does not
#: ship is masked to no effect).
PERIODIC = {
    "dpkg-db-backup": "Debian, Ubuntu: copies dpkg's database to /var/backups",
    "apt-daily": "Debian, Ubuntu: refreshes apt's lists and cache",
    "apt-daily-upgrade": "Debian, Ubuntu: unattended upgrades",
    "apt-listchanges": "Debian: rebuilds its record of changelogs seen",
    "man-db": "Debian, Ubuntu, Arch: rebuilds the manual page index",
    "logrotate": "all: rotates /var/log and writes its state file",
    "fstrim": "all: discards free blocks on the decoy drive",
    "e2scrub_all": "Debian, Ubuntu, Arch: checks ext4 file systems",
    "systemd-tmpfiles-clean": "all: deletes old files under /var/tmp",
    "dnf-makecache": "Fedora: refreshes dnf's metadata cache",
    "unbound-anchor": "Fedora: rewrites the DNSSEC root trust anchor",
    "plocate-updatedb": "Fedora, Arch: rebuilds the locate database",
    "mlocate-updatedb": "Fedora: the older locate database",
    "raid-check": "Fedora: checks md arrays",
    "shadow": "Arch: verifies the password and group files",
    "archlinux-keyring-wkd-sync": "Arch: refreshes pacman's keyring",
    "fwupd-refresh": "Ubuntu, Fedora: downloads firmware metadata",
    "motd-news": "Ubuntu: fetches the login message's news",
    "update-notifier-download": "Ubuntu: retries package data downloads",
    "update-notifier-motd": "Ubuntu: looks for a newer release",
    "ua-timer": "Ubuntu: the Ubuntu Pro client's jobs",
    "apport-autoreport": "Ubuntu: files crash reports",
}

#: The chord, as QMP's key codes.
CHORD_KEYS = ("ctrl", "alt", "backspace")

OVMF = Path("/usr/share/OVMF")
DECOY_PASSWORD = "decoy-pw-1"
HIDDEN_PASSWORD = "hidden-pw-2"
MNT = "/run/data"

#: One word per pvpanic device the kernel sees, the ISA one (ACPI QEMU0001)
#: and the PCI one (1b36:0011): ``bound,`` when a driver has it, else
#: ``unbound,``.
PVPANIC_STATE = (
    "for d in /sys/bus/platform/devices/QEMU0001:* /sys/bus/pci/devices/*; do "
    '[ "$(cat $d/vendor $d/device 2>/dev/null)" = "$(printf \'0x1b36\\n0x0011\')" ] '
    "|| case $d in */QEMU0001:*) [ -e $d ] ;; *) false ;; esac || continue; "
    "if [ -e $d/driver ]; then printf bound,; else printf unbound,; fi; done"
)

#: What snapd does on a default Ubuntu: it holds an audit socket that joined
#: no group, to send messages, and a file open for writing.
AUDIT_SENDER = (
    "import socket, time; "
    "s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9); s.bind((0, 0)); "
    "f = open('/var/lib/cell-audit-sender', 'w'); time.sleep(1e6)"
)
#: The audit sockets of programs that joined no group; fails with none.
AUDIT_SENDERS = (
    'awk \'$2 == 9 && $3 != 0 && $4 == "00000000" { print $3; n++ } '
    "END { exit !n }' /proc/net/netlink"
)

#: Start snapd so that it stays. With no snap installed it ends by itself after
#: five seconds (snapd's overlord/standby/standby.go), and a slow clone looks
#: for it later than that.
SNAPD_STAYS = (
    "systemctl set-environment SNAPD_STANDBY_WAIT=1h && systemctl restart snapd.service"
)

#: What the local network sees of the running system, one ``id-key=value``
#: line each, on the decoy and in the clone alike.
IDENTITY = r"""nic=
for _ in $(seq 90); do
  nic=$(ip -o route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
  [ -n "$nic" ] && ip -6 -o addr show dev "$nic" scope link |
    grep -v tentative | grep -q inet6 && break
  sleep 1
done
echo "id-hostname=$(cat /proc/sys/kernel/hostname)"
echo "id-static=$(cat /etc/hostname)"
echo "id-machine=$(cat /etc/machine-id)"
echo "id-mac=$(cat "/sys/class/net/$nic/address")"
echo "id-link-local=$(ip -6 -o addr show dev "$nic" scope link | awk '{print $4}')"
routed() {
  got=$(ip -6 -o addr show dev "$nic" |
    grep -vE 'scope link|temporary|tentative' | awk '{print $4}' | sort | paste -sd, -)
  echo "${got:-none}"
}
for _ in $(seq 15); do [ "$(routed)" = none ] || break; sleep 1; done
echo "id-routed=$(routed)"
echo "id-client=$({ cat "/run/systemd/netif/leases/$(cat "/sys/class/net/$nic/ifindex")"
  networkctl --json=short status "$nic"
  networkctl status --no-pager "$nic"
  nmcli -f DHCP4 device show "$nic"; } 2>/dev/null |
  sed -n 's/.*"ClientId[a-z]*": *\(\[[^]]*\]\).*/\1/p; s/^CLIENTID=//p
    s/.*DHCPv4 Client ID: *//p
    s/.*dhcp_client_identifier = //p' | head -n 1)"
"""

#: A decoy that changed after its clone was made: another host name, and
#: another MAC address, through NetworkManager's profile where it runs, else
#: on the link itself. Detached, since the link carries this very login.
MOVED_NAME = "moved-decoy"
MOVED_MAC = "02:5a:17:c4:09:3e"
#: QEMU's DHCP server gives a new MAC address the next address, which the
#: port forward to the guest must follow (:func:`follow`).
MOVED_ADDRESS = "10.0.2.16"
MOVE = f"""hostnamectl set-hostname {MOVED_NAME}
nic=$(ip -o route show default | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n 1)
if systemctl is-active -q NetworkManager; then
  uuid=$(nmcli -g GENERAL.CON-UUID device show "$nic")
  nmcli connection modify "$uuid" 802-3-ethernet.cloned-mac-address {MOVED_MAC}
  nmcli connection up "$uuid"
else
  # cloud-init's settings may name the card by the address it has now.
  for file in /etc/systemd/network/*.network; do
    [ ! -f "$file" ] || sed -i 's/^MACAddress=/PermanentMACAddress=/' "$file"
  done
  ip link set dev "$nic" down
  ip link set dev "$nic" address {MOVED_MAC}
  ip link set dev "$nic" up
  if systemctl is-active -q systemd-networkd; then
    systemctl restart systemd-networkd
  fi
fi
sleep 10
ip -o addr show dev "$nic" > /dev/ttyS0
"""

#: What the session of an images run writes, in shapes bulk_extractor reads.
SESSION_DATA = (
    "hidden-session@session.oracle.example",
    "https://session.oracle.example/hidden-session",
)

PROBE = (
    r"""#!/bin/sh
# The cell's probe, in the clone only.
out() { printf '\nPROBE %s\n' "$*" > /dev/ttyS0; }
[ -e /etc/cell-marker ] || exit 0
# The session's program as the guide has a person run it: logged in, by sudo,
# with the password they gave the copy.
person() { echo 'HIDDEN' | su - op -c "sudo -S -p '' /nails $1"; }
out begin
state=$(timeout 600 systemctl is-system-running --wait)
out state=$state
out failed=$(systemctl --failed --no-legend --plain | wc -l)
systemctl --failed --no-legend --plain |
  while read -r unit _; do out failed-unit=$unit; done
dev=$(mountpoint -d /)
out root=$dev
if [ -e "/sys/dev/block/$dev/dm" ]; then out root-dm=yes; else out root-dm=no; fi
out opt=$(ls -A /opt 2>/dev/null | wc -l)
hook=/usr/lib/systemd/system-shutdown/nails-power-off
if [ -f $hook ] && [ -x $hook ]; then out hook=yes; else out hook=no; fi
out local-owner=$(stat -c %U:%G:%a /usr/local /usr/local/sbin | tr '\n' ' ')
out rtc=$(sed -n 3p /etc/adjtime)
out zone=$(readlink /etc/localtime)
out pvpanic=$(PVSTATE)
# Every entry of a home belongs to its account: a desktop does not start with
# a ~/.config of root's (skel's Firefox directories make one on Fedora). /root
# is root's alone: Fedora's system account operator names it as its home too.
homes=$(getent passwd |
  awk -F: '($6 == "/root" && $3 == 0) || $6 ~ "^/home/" {print $3, $4, $6}')
foreign=$(printf '%s\n' "$homes" | while read -r uid gid home; do
  [ ! -d "$home" ] || find "$home" -xdev \( ! -uid "$uid" -o ! -gid "$gid" \) \
    -printf '%U:%G %p\n'
done)
[ -z "$homes" ] || out foreign-homes=$(printf '%s' "$foreign" | grep -c .)
printf '%s\n' "$foreign" | grep . | head -n 5 |
  while read -r entry; do out foreign-home=$entry; done
check() {
  perl -e '@f = split /:/, `getent shadow op`;
    print crypt($ARGV[0], $f[1]) eq $f[1] ? "yes" : "no"' "$1"
}
out release=$(uname -r)
out lockdown=$(sed -n 's/.*\[\(.*\)\].*/\1/p' /sys/kernel/security/lockdown)
out apparmor=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)
out hostkey=$(sha256sum < /etc/ssh/ssh_host_ed25519_key.pub | cut -c1-16)
identity() {
IDENTITY}
identity | while read -r line; do out "$line"; done
# netplan's configuration, rendered at boot, brings the copied interface up.
if [ -n "$(ls /run/systemd/network/*netplan* 2>/dev/null)" ] &&
  timeout 120 /usr/lib/systemd/systemd-networkd-wait-online -o routable; then
  out network=yes
else
  out network=no
fi
# The session's posture, in the posture cell only: the masks, the
# restorers on tmpfs, and a wake alarm set here, which the power-off hook
# must clear.
if [ -e /etc/cell-posture ]; then
  out unmasked=$(for u in MASKED; do
    [ "$(systemctl show -P LoadState "$u")" = masked ] || printf '%s,' "$u"
  done)
  out untmpfs=$(for p in TMPFS; do
    [ "$(findmnt -n -o FSTYPE -M "$p")" = tmpfs ] || printf '%s,' "$p"
  done)
  if [ -e /run/nails-wakealarm ]; then out kept-alarm=yes; else out kept-alarm=no; fi
  echo +3600 > /sys/class/rtc/rtc0/wakealarm
  if [ -n "$(cat /sys/class/rtc/rtc0/wakealarm)" ]; then
    out alarm-set=yes
  else
    out alarm-set=no
  fi
fi
out endings=$(systemctl is-active nails-endings.service)
person status > /run/cell-status 2>&1
out status-exit=$?
out status-start=$(grep -c "^This session's start " /run/cell-status)
while read -r line; do out status-line="$line"; done < /run/cell-status
if [ -e /etc/cell-verbs ]; then
  person 'config path' > /run/cell-config 2>&1
  out config-exit=$?
  person verify > /run/cell-verify 2>&1
  # 10 and 11 are its findings; anything else is a run that broke off.
  case $? in 0 | 10 | 11) out verify=ran ;; *) out verify=broke ;; esac
  tail -n 5 /run/cell-verify | while read -r line; do out verify-line="$line"; done
  # The start is recorded as finished once a person is logged in. `script`
  # gives them a terminal: logind counts a login without one as a job's.
  script -qec "su - op -c 'sleep 90'" /dev/null < /dev/null > /dev/null 2>&1 &
  for i in $(seq 60); do
    person status > /run/cell-status 2>&1
    if grep -q "^This session's start finished " /run/cell-status; then break; fi
    sleep 1
  done
  out status-finished=$(grep -c "^This session's start finished " /run/cell-status)
fi
# For the forensic oracle's images: what the session writes on its own disk
# and the decoy's image must not hold.
if [ -e /etc/cell-images ]; then
  printf '%s\n' SESSIONDATA > /root/session-data
  sync /root/session-data
  out session-data=yes
fi
out decoy-password=$(check DECOY)
out hidden-password=$(check HIDDEN)
if command -v getenforce > /dev/null; then
  out selinux=$(getenforce)
  # Denials from the whole boot: the kernel's ring buffer and the journal
  # (journald reads the audit socket; the copy runs no auditd). A journal
  # that cannot be read, or lost audit lines, fail the cell.
  dmesg 2>/dev/null | grep -q 'audit_lost\|printk limit exceeded' && out audit-lost=yes
  journalctl -b -o cat > /run/cell-journal 2>/dev/null || out journal-failed=yes
  { dmesg 2>/dev/null; cat /run/cell-journal; } |
    grep 'avc: *denied' | sort -u > /run/cell-avc || true
  out avc=$(wc -l < /run/cell-avc)
  while read -r line; do out avc-line="$line"; done < /run/cell-avc
  out keys-relabel=$(restorecon -nRv /run/keys 2>&1 | wc -l)
  out clock-relabel=$(restorecon -nv /etc/localtime /etc/adjtime 2>&1 | wc -l)
  # A policy update rebuilds the rules from the modules in /var/lib/selinux.
  # Last, so that nothing it is denied counts as the copy's own boot.
  # With no module there, semodule ends with 0 all the same.
  out policy-modules=$(semodule -l | wc -l)
  size() { cat /etc/selinux/targeted/policy/policy.* | wc -c; }
  old=$(size)
  policy=failed
  if semodule -nB > /run/cell-policy 2>&1; then policy=rebuilt; fi
  out policy=$policy
  out policy-bytes=$old,$(size)
  tail -n 3 /run/cell-policy | while read -r line; do out policy-line="$line"; done
fi
out end
sync
# The quick endings, in the ending cells only: a wake alarm set for the
# power-off to clear, then the chord from the host's keyboard or a uinput
# lid switch that closes, with the desktop's lid lock held. The listener's
# power-off cuts this short; an orderly power-off 120 s on says it missed.
if [ -e /etc/cell-ending ]; then
  go=yes
  dmesg -n 8
  echo +3600 > /sys/class/rtc/rtc0/wakealarm
  if [ -n "$(cat /sys/class/rtc/rtc0/wakealarm)" ]; then
    out ending-alarm=yes
  else
    out ending-alarm=no
  fi
  if [ "$(cat /etc/cell-ending)" = lid ]; then
    # The switch is there, open, before the desktop's lock is looked for.
    setsid /usr/local/sbin/cell-lid < /dev/null > /dev/null 2>&1 &
    # PowerDevil takes logind's lid lock at its start, and the lid closes only
    # once it holds it: a desktop whose PowerDevil does not start (a home the
    # clone gave to root once stopped it) fails the cell.
    held() {
      systemd-inhibit --list --no-legend | grep -i powerdevil |
        grep -q 'handle-lid-switch.*block'
    }
    lock=no
    for i in $(seq 120); do
      if held; then lock=yes; break; fi
      sleep 1
    done
    out powerdevil-lock=$lock
    go=$lock
    # The helper may only be starting when the desktop holds its lock already.
    # It gives its console up after 5 seconds.
    for i in $(seq 50); do
      if [ -e /run/cell-lid-console ]; then break; fi
      sleep 0.2
    done
    if [ -e /run/cell-lid-console ]; then
      out kernel-console=yes
    else
      out kernel-console=no
    fi
    systemd-inhibit --list --no-legend | grep handle-lid-switch |
      while read -r line; do out lid-lock-holder="$line"; done
    out display-manager=$(systemctl is-active display-manager.service)
    out sessions=$(loginctl list-sessions --no-legend | wc -l)
    out plasmashell=$(pgrep -cx plasmashell)
    out powerdevil=$(pgrep -cf org_kde_powerdevil)
    for u in $(loginctl list-users --no-legend | awk '$1 >= 1000 {print $2}'); do
      pd=$(systemctl --user -M "$u@" is-active plasma-powerdevil.service 2>&1)
      out powerdevil-unit="$u $pd"
    done
    out powerdevil-cores=$(coredumpctl list --no-legend 2>/dev/null | grep -c powerde)
    journalctl -b -o cat --no-pager 2>/dev/null | grep -i powerde | tail -n 15 |
      while read -r line; do out powerdevil-log="$line"; done
  else
    # The one USB device (bus 0003) with a full row of keys. The ACPI buttons
    # have a kbd handler too.
    keyboard='no USB keyboard in the session'
    for i in $(seq 30); do
      if awk -v RS= '/Bus=0003/ && /KEY=[^\n]*fffe\n/ { n++ } END { exit n != 1 }' \
        /proc/bus/input/devices; then keyboard=USB; break; fi
      sleep 1
    done
    out keyboard=$keyboard
  fi
  # The listener reads the input directory again each second.
  sleep 2
  sync
  if [ "$go" = yes ]; then
    out ready-ending
    # The host reads the clock's alarm first.
    sleep 1
    touch /run/cell-lid-close
  fi
  sleep 120
  out ending-missed
fi
ENDCOMMAND > /run/cell-end 2>&1
out end-exit=$?
# The power-off stops this script. One that never came fails the cell.
sleep 120 && {
  out end-missed
  while read -r line; do out end-line="$line"; done < /run/cell-end
  systemctl poweroff
}
""".replace("IDENTITY}", IDENTITY + "}")
    .replace("DECOY", DECOY_PASSWORD)
    .replace("PVSTATE", PVPANIC_STATE)
    .replace("HIDDEN", HIDDEN_PASSWORD)
    .replace("SESSIONDATA", " ".join(SESSION_DATA))
    .replace("MASKED", POSTURE_MASKED)
    .replace("in TMPFS", "in " + POSTURE_TMPFS)
)

#: The session's own ends, which a person runs; any other ``end`` is a verb of
#: systemctl's, which root runs.
OWN_ENDS = ("deactivate", "emergency")


def probe(spec: Mapping[str, object]) -> str:
    """The probe of the cell ``spec``, which ends the session as it says."""
    end = str(spec.get("end", "deactivate"))
    command = f"person {end}" if end in OWN_ENDS else f"systemctl {end}"
    if spec.get("stuck"):
        # The screen shows every line of the kernel's log, as in an ending cell.
        steps = ["dmesg -n 8", *harness("fence").STUCK_DRIVER, "out stuck-ready"]
        command = f"{{ {' && '.join(f'({step})' for step in steps)} && {command}; }}"
    return PROBE.replace("ENDCOMMAND", command)


#: The lid cell's switch: a uinput device with SW_LID, open at its start,
#: which closes once ``/run/cell-lid-close`` exists (the probe makes it right
#: after its ``ready-ending``). First it sends the kernel's messages to the
#: text console 12 (``TIOCL_SETKMSGREDIRECT``): a desktop holds its own console
#: in graphics mode, where the kernel writes none of them, and the cell reads
#: the ending's lines from a text console in the guest's memory. A line of its
#: own, read back there, shows that they arrive.
LID = r"""#!/usr/bin/python3
import fcntl
import os
import struct
import time

UI_SET_EVBIT = 0x40045564
UI_SET_SWBIT = 0x4004556D
UI_DEV_SETUP = 0x405C5503
UI_DEV_CREATE = 0x5501
EV_SYN, EV_SW, SW_LID, BUS_VIRTUAL = 0, 5, 0, 6
TIOCLINUX, TIOCL_SETKMSGREDIRECT = 0x541C, 11
CONSOLE, LINE = 12, "cell-lid: kernel console"

console = open(f"/dev/tty{CONSOLE}", "wb", buffering=0)
fcntl.ioctl(console, TIOCLINUX, bytes([TIOCL_SETKMSGREDIRECT, CONSOLE]))
with open("/dev/kmsg", "w") as log:
    log.write(f"<5>{LINE}\n")
for _ in range(50):
    with open(f"/dev/vcs{CONSOLE}", "rb") as text:
        if LINE.encode() in text.read():
            open("/run/cell-lid-console", "w").close()
            break
    time.sleep(0.1)

os.system("modprobe uinput")
fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
fcntl.ioctl(fd, UI_SET_EVBIT, EV_SW)
fcntl.ioctl(fd, UI_SET_SWBIT, SW_LID)
setup = struct.pack("<HHHH80sI", BUS_VIRTUAL, 1, 1, 1, b"Lid Switch", 0)
fcntl.ioctl(fd, UI_DEV_SETUP, setup)
fcntl.ioctl(fd, UI_DEV_CREATE)


def emit(value):
    for kind, code, val in ((EV_SW, SW_LID, value), (EV_SYN, 0, 0)):
        os.write(fd, struct.pack("<qqHHi", 0, 0, kind, code, val))


emit(0)
while not os.path.exists("/run/cell-lid-close"):
    time.sleep(0.2)
with open("/dev/kmsg", "w") as log:
    log.write("<5>cell-lid: closing\n")
emit(1)
time.sleep(600)
"""

UNIT = """[Unit]
Description=kexec cell probe
After=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/cell-probe

[Install]
WantedBy=multi-user.target
"""


def quiet_command() -> str:
    """Stop and mask [`PERIODIC`]'s timers and services. The masks are
    runtime ones, in /run, which ``init --clone`` does not copy: the hidden
    system keeps the image's own timers."""
    units = " ".join(f"{job}.timer {job}.service" for job in PERIODIC)
    # stop fails on a unit the family does not ship: still_active judges.
    return (
        f"systemctl stop {units} 2>/dev/null; systemctl mask --runtime --quiet {units}"
    )


def purge(*packages: str) -> str:
    """Purge each of ``packages`` that is installed, with its records. A
    family without dpkg has none."""
    return (
        f"set -e; for p in {' '.join(packages)}; do "
        'if dpkg-query -W "$p" >/dev/null 2>&1; then '
        'DEBIAN_FRONTEND=noninteractive apt-get -q purge -y "$p"; fi; done'
    )


def collector_wrong(before: str, after: str) -> list[str]:
    """What ``check``'s two reports get wrong about sysstat's collector: with
    it on, ``log-accounting`` refuses by its record and names the way to be
    rid of it; without it, nothing refuses by that name."""

    def refused(output: str) -> list[kexec_decoy.Line]:
        lines = kexec_decoy.report(output).get("log-accounting", [])
        return [line for line in lines if line.mark == "refused"]

    first = refused(before)
    named = [line for line in first if "(/var/log/sysstat/sa" in line.text]
    wrong = []
    if not named:
        wrong.append(f"check does not refuse sysstat's records: {first}")
    for command in ("sudo apt purge sysstat", "sudo rm -rf /var/log/sysstat"):
        if named and command not in named[0].text:
            wrong.append(f"check does not name {command!r}: {named[0].text!r}")
    if "pre-entry" not in kexec_decoy.report(after):
        wrong.append(f"check did not judge the decoy after the purge: {after}")
    if left := refused(after):
        wrong.append(f"check still refuses with sysstat purged: {left}")
    return wrong


def collector(vm: VM) -> None:
    """``check`` refuses the image's sysstat, and no longer once the operator
    did what it says. The volume is open and no system is on it yet."""
    before = kexec_decoy.program(vm, MNT, "check")
    vm.must(purge("sysstat") + "; rm -rf /var/log/sysstat")
    after = kexec_decoy.program(vm, MNT, "check")
    log("check with sysstat on", before)
    if wrong := collector_wrong(before, after):
        raise CellFailed("; ".join(wrong))


def still_active_command() -> str:
    """Print each unit of [`PERIODIC`] that is not masked or still runs, and
    fail if there is one."""
    units = " ".join(f"{job}.timer {job}.service" for job in PERIODIC)
    return (
        f"bad=0; for u in {units}; do "
        's=$(systemctl show -P ActiveState "$u"); '
        'l=$(systemctl show -P LoadState "$u"); '
        'case "$l:$s" in masked:inactive|masked:failed) ;; '
        '*) echo "periodic unit not quiet: $u load=$l active=$s"; bad=1 ;; '
        "esac; done; [ $bad = 0 ]"
    )


def log(*parts: object) -> None:
    print(time.strftime("%H:%M:%S"), *parts, flush=True)


def run(args: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, check=True, text=True, **kw)  # type: ignore[call-overload]


#: GRUB's prompt for the passphrase of the partition its files are on.
GRUB_ASKS = "Enter passphrase for "


class VM:
    """One QEMU machine: the decoy disk, the second disk, its serial lines."""

    def __init__(
        self,
        work: Path,
        image: Path,
        secure_boot: bool = False,
        memory: int = 3072,
        disk: str = "16G",
        data: str = "12G",
        pvpanic: bool = False,
        usb_keyboard: bool = False,
    ) -> None:
        self.work = work
        self.usb_keyboard = usb_keyboard
        self.pvpanic = pvpanic
        self.secure_boot = secure_boot
        self.memory = memory
        self.key = work / "id"
        self.disk0 = work / "decoy.qcow2"
        self.disk1 = work / "data.qcow2"
        self.vars = work / "OVMF_VARS.fd"
        self.seed = work / "seed.iso"
        self.port = 22200
        #: What the firmware's console is answered when GRUB asks for the
        #: passphrase of an encrypted decoy.
        self.passphrase = ""
        self.lines: list[str] = []
        #: Called with each serial line, in the reader thread.
        self.on_line: list[object] = []
        self.proc: subprocess.Popen[bytes] | None = None
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)])
        run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(image),
                str(self.disk0),
                disk,
            ]
        )
        run(["qemu-img", "create", "-q", "-f", "qcow2", str(self.disk1), data])
        # With Secure Boot, the store with Microsoft's keys enrolled.
        store = "OVMF_VARS_4M.ms.fd" if secure_boot else "OVMF_VARS_4M.fd"
        shutil.copy(OVMF / store, self.vars)
        self.vars.chmod(0o644)
        seed = work / "seed"
        seed.mkdir()
        pub = (work / "id.pub").read_text().strip()
        (seed / "meta-data").write_text(
            "instance-id: kexec-cell\nlocal-hostname: decoy\n"
        )
        (seed / "user-data").write_text(
            "#cloud-config\ndisable_root: false\nssh_pwauth: false\n"
            f"ssh_authorized_keys:\n  - {pub}\n"
            "package_update: false\npackage_upgrade: false\n"
        )
        run(
            [
                "genisoimage",
                "-quiet",
                "-output",
                str(self.seed),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                str(seed / "user-data"),
                str(seed / "meta-data"),
            ]
        )

    def start(self, clock: str | None = None) -> None:
        """Boot the machine. ``clock`` names the time zone the hardware clock
        keeps local time of; without it the clock keeps UTC."""
        serial = self.work / "serial.sock"
        serial.unlink(missing_ok=True)
        args = [
            "qemu-system-x86_64",
            "-machine",
            ("q35,smm=on,accel=kvm" if self.secure_boot else "q35,accel=kvm")
            + (",i8042=off" if self.usb_keyboard else ""),
            "-cpu",
            "host",
            "-m",
            str(self.memory),
            "-smp",
            "2",
            "-drive",
            f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF / self.code}",
            "-drive",
            f"if=pflash,format=raw,unit=1,file={self.vars}",
            "-chardev",
            f"socket,id=s0,path={serial},server=on,wait=on",
            "-serial",
            "chardev:s0",
            "-display",
            "none",
            "-no-shutdown",
            "-qmp",
            f"unix:{self.work / 'qmp.sock'},server=on,wait=off",
            "-netdev",
            f"user,id=n0,hostfwd=tcp:127.0.0.1:{self.port}-:22",
            "-device",
            "virtio-net-pci,netdev=n0",
            # An IOMMU, as activate refuses a decoy without one (iommu-off).
            # Interrupt remapping stays off: with KVM it needs a split irqchip.
            "-device",
            "intel-iommu,intremap=off",
            "-drive",
            f"file={self.seed},if=none,id=cd,media=cdrom,readonly=on",
            "-device",
            "ide-cd,drive=cd,bus=ide.2,id=seed",
            "-drive",
            f"file={self.disk0},if=none,id=d0,format=qcow2,discard=unmap",
            "-device",
            "virtio-blk-pci,drive=d0,serial=DECOY0,bootindex=0",
            "-drive",
            f"file={self.disk1},if=none,id=d1,format=qcow2",
            "-device",
            "virtio-blk-pci,drive=d1,serial=DATA1",
        ]
        if self.pvpanic:
            # Last, so no other device's PCI slot moves.
            args += ["-device", "pvpanic", "-device", "pvpanic-pci"]
        if self.usb_keyboard:
            # The only keyboard, as the machine has no PS/2 controller.
            args += ["-device", "qemu-xhci,id=kbd", "-device", "usb-kbd,bus=kbd.0"]
        env = None
        if clock:
            args += ["-rtc", "base=localtime"]
            env = {**os.environ, "TZ": clock}
        if self.secure_boot:
            args += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
        self.proc = subprocess.Popen(
            args,
            stdout=open(self.work / "qemu.log", "ab"),
            stderr=subprocess.STDOUT,
            env=env,
        )
        sock = socket.socket(socket.AF_UNIX)
        for _ in range(200):
            try:
                sock.connect(str(serial))
                break
            except OSError:
                time.sleep(0.05)
        threading.Thread(target=self._read, args=(sock,), daemon=True).start()

    @property
    def code(self) -> str:
        """The firmware: the build that enforces Secure Boot (it needs SMM)
        or the plain one."""
        return "OVMF_CODE_4M.secboot.fd" if self.secure_boot else "OVMF_CODE_4M.fd"

    def _unlock(self, sock: socket.socket) -> None:
        """Type the passphrase as a person would: the firmware's serial
        console drops keys that come at once."""
        time.sleep(1)
        for key in self.passphrase + "\r":
            sock.sendall(key.encode())
            time.sleep(0.05)

    def _read(self, sock: socket.socket) -> None:
        partial = ""
        asked = False
        with open(self.work / "serial.log", "a", encoding="utf-8") as out:
            while chunk := sock.recv(4096):
                partial += chunk.decode("utf-8", "replace")
                *done, partial = partial.split("\n")
                if done:
                    asked = False
                if self.passphrase and not asked and GRUB_ASKS in partial:
                    asked = True
                    threading.Thread(
                        target=self._unlock, args=(sock,), daemon=True
                    ).start()
                for line in done:
                    line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).rstrip("\r")
                    self.lines.append(line)
                    out.write(line + "\n")
                    for hook in self.on_line:
                        hook(line)  # type: ignore[operator]
                out.flush()

    def ssh(
        self, command: str, timeout: int = 600, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        args = [
            "ssh",
            "-q",
            "-i",
            str(self.key),
            "-p",
            str(self.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
            "root@127.0.0.1",
            command,
        ]
        return subprocess.run(
            args, text=True, capture_output=True, timeout=timeout, input=stdin
        )

    def put(self, data: bytes, remote: str) -> None:
        args = [
            "ssh",
            "-q",
            "-i",
            str(self.key),
            "-p",
            str(self.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "root@127.0.0.1",
            f"cat > {remote} && chmod 755 {remote}",
        ]
        done = subprocess.run(args, input=data, capture_output=True, timeout=300)
        if done.returncode != 0:
            raise CellFailed(
                f"cannot copy {remote}: {done.stderr.decode(errors='replace')}"
            )

    def must(self, command: str, timeout: int = 900, stdin: str | None = None) -> str:
        done = self.ssh(command, timeout, stdin)
        log("$", command.splitlines()[0][:120], f"-> {done.returncode}")
        if done.stdout.strip():
            print(done.stdout, flush=True)
        if done.stderr.strip():
            print(done.stderr, file=sys.stderr, flush=True)
        if done.returncode != 0:
            raise CellFailed(
                f"`{command.splitlines()[0][:80]}` ended with {done.returncode}"
            )
        return done.stdout

    def wait_ssh(self, seconds: int) -> None:
        end = time.time() + seconds
        while time.time() < end:
            try:
                if self.ssh("true", timeout=20).returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(3)
        raise CellFailed("no ssh")

    def wait_exit(self, seconds: int) -> int | None:
        assert self.proc
        try:
            return self.proc.wait(seconds)
        except subprocess.TimeoutExpired:
            return None


def alarm_on(qmp: Qmp) -> bool:
    """Whether the clock's wake alarm is on, read in the chip itself from
    outside the guest: AIE, bit 5 of its register B, through the index port
    0x70 and the data port 0x71. The guest must stand still."""

    def port(command: str) -> str:
        return str(qmp.call("human-monitor-command", **{"command-line": command}))

    port("o /b 0x70 0x0b")
    said = port("i /b 0x71")
    value = re.search(r"= 0x([0-9a-f]+)", said)
    if not value:
        raise CellFailed(f"the clock's register B was not read: {said!r}")
    return bool(int(value[1], 16) & 0x20)


def guest_off(reply: Mapping[str, object]) -> float | None:
    """The host's time of the guest's own power-off, when ``reply`` is QEMU's
    event of it. The harness's ``quit`` makes a second SHUTDOWN event, which
    is not the guest's and can arrive before the reply to ``quit``."""
    data, at = reply.get("data"), reply.get("timestamp")
    if reply.get("event") != "SHUTDOWN" or not isinstance(data, dict):
        return None
    if data.get("guest") is not True or not isinstance(at, dict):
        return None
    return float(at["seconds"] + at["microseconds"] / 1e6)


class Qmp:
    """QEMU's monitor protocol on a Unix socket: one command at a time."""

    def __init__(self, path: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        for _ in range(200):
            try:
                self.sock.connect(str(path))
                break
            except OSError:
                time.sleep(0.05)
        self.file = self.sock.makefile("rw", encoding="utf-8")
        self.lock = threading.Lock()
        #: The host's time of the guest's power-off (QEMU's SHUTDOWN event,
        #: read with the next command's reply).
        self.off: float | None = None
        self.file.readline()  # the greeting
        self.call("qmp_capabilities")

    def call(self, command: str, **arguments: object) -> object:
        message: dict[str, object] = {"execute": command}
        if arguments:
            message["arguments"] = arguments
        with self.lock:
            try:
                self.file.write(json.dumps(message) + "\n")
                self.file.flush()
                while line := self.file.readline():
                    reply = json.loads(line)
                    self.off = guest_off(reply) or self.off
                    if "return" in reply:
                        return reply["return"]
                    if "error" in reply:
                        raise CellFailed(f"QMP {command}: {reply['error']}")
            except OSError as e:
                raise CellFailed(f"QMP {command}: {e}") from e
        raise CellFailed(f"QMP {command}: no reply")


#: A drive with no disc, as ``CDROM_DRIVE_STATUS`` (0x5326) on the guest's
#: ``/dev/sr0`` answers: ``CDS_NO_DISC``, the only answer ``activate`` takes.
NO_DISC = (
    "for i in $(seq 40); do python3 -c 'import fcntl, os, sys; "
    'fd = os.open("/dev/sr0", os.O_RDONLY | os.O_NONBLOCK); '
    "sys.exit(fcntl.ioctl(fd, 0x5326, 0x7FFFFFFF) != 1)' && exit 0; "
    "sleep 0.5; done; exit 1"
)


def eject_seed(vm: VM, qmp: Qmp) -> None:
    """Take the cloud-init seed out of its drive and close the empty tray
    (a guest eject would only open it, with the disc still in), then make
    sure the guest sees no disc."""
    qmp.call("eject", id="seed", force=True)
    qmp.call("blockdev-close-tray", id="seed")
    vm.must(NO_DISC)


def follow(qmp: Qmp, port: int) -> None:
    """Point the port forward at the address a moved decoy gets."""

    def monitor(line: str) -> str:
        said = qmp.call("human-monitor-command", **{"command-line": line})
        return str(said).strip()

    monitor(f"hostfwd_remove n0 tcp:127.0.0.1:{port}")
    if said := monitor(f"hostfwd_add n0 tcp:127.0.0.1:{port}-{MOVED_ADDRESS}:22"):
        raise CellFailed(f"the port forward did not follow the decoy: {said}")


#: The decoy drive's dirty bitmap: what the guest wrote to the decoy disk
#: since its last clear, in 64 KiB clusters.
BITMAP = "decoy-writes"


def dirty(qmp: Qmp, name: str = BITMAP) -> int:
    """The bytes the decoy disk's bitmap `name` marks as written."""
    devices = qmp.call("query-block")
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict) or device.get("device") != "d0":
            continue
        for bitmap in device.get("inserted", {}).get("dirty-bitmaps", []):
            if bitmap.get("name") == name:
                return int(bitmap["count"])
    raise CellFailed(f"no dirty bitmap {name} on the decoy drive")


def clear(qmp: Qmp) -> None:
    qmp.call("block-dirty-bitmap-clear", node="d0", name=BITMAP)


def harness(module: str) -> Any:
    """The ``module`` of the kexec harness (nix/kexec-tests)."""
    root = Path(__file__).resolve().parents[1]
    for tree in ("nix/kexec-tests/py", "nix/e2e-tests/py"):
        if str(root / tree) not in sys.path:
            sys.path.insert(0, str(root / tree))
    return importlib.import_module(f"nails_kexec.{module}")


def atimes() -> Any:
    """The kexec harness's access-time comparison."""
    return harness("atimes")


#: Lists every entry of the decoy's root file system with its change and
#: modification times, sorted, into /run (a RAM file system, not listed).
SNAPSHOT = (
    "find / -xdev \\( -path /proc -o -path /sys -o -path /dev -o -path /run "
    "-o -path /tmp \\) -prune -o -printf '%p\\t%T@\\t%C@\\n' 2>/dev/null "
    "| LC_ALL=C sort > /run/cell-{name}"
)

#: What may change on the decoy while init --clone runs, each with why.
ALLOWED = {
    "/var/log/wtmp": "sshd records each of the cell's own ssh logins",
    "/var/log/lastlog": "sshd records each of the cell's own ssh logins",
    "/var/log/btmp": "sshd's record of failed logins",
    "/var/lib/wtmpdb/wtmp.db": "Debian 13's login records, written per ssh login",
    "/var/lib/systemd/timesync/clock": "timesyncd stamps its clock file",
    "/var/lib/landscape/landscape-sysinfo.cache": "Ubuntu's login message, per login",
    "/var/lib/lastlog/lastlog2.db": "Fedora's and Arch's login records, per ssh login",
    "/var/lib/chrony/drift": "Fedora's chronyd writes its drift",
    "/var/lib/lastlog": "Arch's login records' folder, per ssh login",
}


#: The private /var/tmp of systemd-timedated, which systemd removes when the
#: service exits idle (cloud-init started it at boot). Its removal also
#: changes /var/tmp's own times.
IDLE_EXIT = re.compile(
    r"^/var/tmp/systemd-private-[0-9a-f]+-systemd-timedated\.service-"
)


def snapshot(text: str) -> dict[str, str]:
    """A snapshot's entries: each path and its two times."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        path, _, times = line.partition("\t")
        out[path] = times
    return out


def changed(before: str, after: str) -> set[str]:
    """The paths added, removed or with another time between two
    snapshots. Two that list nothing would differ in nothing."""
    a, b = snapshot(before), snapshot(after)
    if not a or not b:
        raise CellFailed("a list of the decoy's files is empty")
    return {path for path in a.keys() | b.keys() if a.get(path) != b.get(path)}


def setup_verdict(paths: set[str]) -> list[str]:
    """The setup window: no file of the decoy changes while init --clone
    runs but those [`ALLOWED`] names, which the cell's own logins and the
    decoy's clock service write."""
    idle = {path for path in paths if IDLE_EXIT.match(path)}
    if idle:
        idle.add("/var/tmp")
    left = sorted(path for path in paths if path not in ALLOWED and path not in idle)
    if left:
        return [f"init --clone changed on the decoy: {', '.join(left[:20])}"]
    return []


#: List every file of the first btrfs of the disk image ``$1``, read-only and
#: with no log replayed: its access time, when it was made, and its path below
#: the subvolume it is in. ``stat`` lists them: Ubuntu 24.04's ``find`` does
#: not know when any file was made.
BTRFS_TIMES = """set -eu
loop=$(losetup --read-only --partscan --find --show "$1"); at=$(mktemp -d)
trap 'umount "$at" 2>/dev/null || :; rmdir "$at"; losetup -d "$loop"' EXIT
udevadm settle
for part in "$loop"p*; do
  [ "$(blkid -o value -s TYPE "$part")" = btrfs ] || continue
  mount -t btrfs -o ro,noatime,subvolid=5,rescue=nologreplay "$part" "$at"
  (cd "$at" && find . -exec stat --printf '%X %W %n\\0' {} +)
  exit
done
"""


def btrfs_since(raw: Path, begun: int) -> set[str]:
    """The paths on the raw disk's btrfs, if it has one, whose access time is
    ``begun`` or later and which were there then, as Fedora's subvolumes
    ``root``, ``home`` and ``var`` are mounted."""
    done = subprocess.run(
        ["sudo", "sh", "-c", BTRFS_TIMES, "sh", str(raw)], capture_output=True
    )
    if done.returncode != 0:
        why = done.stderr.decode(errors="replace").strip()
        raise CellFailed(f"cannot read the drive's btrfs: {why}")
    return stamped_since(done.stdout.decode("utf-8", "surrogateescape"), begun)


def seconds(stamp: str) -> int | None:
    """The whole seconds of a time as ``stat`` or ``find`` prints it, or none
    when it is not known: empty or ``-``. ``find``'s nanoseconds can have a
    sign of their own: ``-1.-000000010``, for a time it does not know."""
    if stamp in ("", "-"):
        return None
    found = re.fullmatch(r"(-?[0-9]+)(?:\.-?[0-9]+)?", stamp)
    if found is None:
        raise ValueError(f"not a time: {stamp!r}")
    return int(found.group(1))


def stamped_since(listing: str, begun: int) -> set[str]:
    """The paths of a :data:`BTRFS_TIMES` list stamped since ``begun``. A file
    whose making the file system does not know counts as an old one. An entry
    that does not read fails the cell: left out, it would hide a stamp."""
    found = set()
    for entry in filter(None, listing.split("\0")):
        try:
            atime, made, path = entry.split(" ", 2)
            read, born = seconds(atime), seconds(made)
        except ValueError as error:
            raise CellFailed(f"cannot read the times of {entry!r}: {error}") from error
        if read is None:
            raise CellFailed(f"no access time in {entry!r}")
        if read >= begun and (born is None or born < begun):
            found.add(path.removeprefix(".").removeprefix("/root") or "/")
    return found


#: Where the kernel's device events of the clone's window are listed.
UEVENTS = "/run/cell-uevents"
#: A device event with no program of its own, more than three seconds after the
#: last one: systemd-udevd then lists its rules' directories, and dates them,
#: whichever device sent it.
DEVICE_EVENT = "sleep 4; udevadm trigger --action=change --settle /dev/null"


#: The device :data:`DEVICE_EVENT` names, as the kernel's events show it.
MARKER = "/devices/virtual/mem/null"

#: What ifupdown's rule for a net device runs: the script, its shell, and what
#: the unit of an ``allow-hotplug`` card runs when the card goes.
CARD_READS = ("/ifupdown-hotplug", "/dash", "/ifdown", "/ifup", "/interfaces")
#: How the log shows one of SELinux's denials.
AVC = "avc:  denied"
#: Succeeds when the kernel log and the journal were read and hold no denial.
NO_DENIAL = (
    'kernel=$(dmesg) && journal=$(journalctl -b -o cat) && [ -n "$kernel" ] && '
    '[ -n "$journal" ] && '
    "! printf '%s\\n' \"$kernel\" \"$journal\" | grep 'avc: *denied'"
)
#: Shows them on the serial console up to the power-off or the kexec, and
#: makes one: no policy lets a shell's program start in the kernel's domain.
SHOW_DENIALS = (
    "systemd-run --quiet --unit=cell-denials --property=DefaultDependencies=no "
    "/bin/sh -c 'journalctl -f -n 0 -o cat | "
    f'grep --line-buffered "{AVC}" > /dev/ttyS0\'; sleep 2; '
    "! runcon system_u:system_r:kernel_t:s0 true 2>/dev/null; sleep 1"
)

#: What the wait for the entry reads, without its access times: whether it
#: comes before the kexec is chance.
READ_LOG = "cat /run/activate.log"
#: Seconds the decoy's shutdown may take once ``activate`` has ended with 0.
SHUTDOWN_LIMIT = 120
#: What the decoy logged last, for an entry that ended with the decoy up.
LOGGED = "journalctl -b -n 80 -o short-monotonic --no-pager"
#: The kernel's last line of the decoy.
KEXEC = "kexec_core: Starting new kernel"
#: Removes the mapping ``data`` with the bare ioctl, as the entry does.
#: cryptsetup's library marks every removal it asks for, with
#: ``DM_DISABLE_UDEV`` set too, and the kernel hands the mark on as DM_COOKIE,
#: for which a rule of the decoy runs dmsetup. An owner who closes the volume
#: with cryptsetup dates dmsetup and its libraries again if it was open for
#: more than a day. The entry does not, and neither does a power-off with the
#: volume still open. Something can still hold the mapping for a moment.
REMOVE = """import fcntl, struct, time
DM_DEV_REMOVE = 0xC138FD04
ask = struct.pack("=10IQ128s136x", 4, 0, 0, 312, 312, 0, 0, 0, 0, 0, 0, b"data")
with open("/dev/mapper/control", "rb") as control:
    for again in range(10):
        try:
            fcntl.ioctl(control, DM_DEV_REMOVE, ask)
            break
        except OSError:
            if again == 9:
                raise
            time.sleep(0.5)
"""
CLOSE_AS_ENTRY = f"python3 -I -S -c {shlex.quote(REMOVE)}"


class Times:
    """The decoy's access times in a cell marked ``atimes``: around ``init
    --clone``, and after a whole session against an ordinary power-off
    (nix/kexec-tests/py/nails_kexec/atimes.py)."""

    def __init__(self, vm: VM, selinux: bool = False, running: str = "") -> None:
        self.vm = vm
        self.running = running
        self.selinux = selinux
        self.at = atimes()
        self.wrong: list[str] = []
        #: The denials of an ordinary power-off.
        self.usual: set[tuple[str, ...]] = set()

    def hold(self) -> None:
        """The plants and the namespace without access times, made again after
        each start of the decoy."""
        at, vm = self.at, self.vm
        vm.must("findmnt -no OPTIONS / | tr , '\\n' | grep -qx relatime")
        vm.must("; ".join(["set -e", *at.plant(nixos=False)]))
        script = shlex.quote(at.hold(MNT))
        # timesyncd dates its clock file at times of its own, in one window
        # and not in the other by chance.
        vm.must("systemctl stop systemd-timesyncd.service 2>/dev/null || :")
        vm.must(
            "systemd-run --quiet --unit=kexec-atimes "
            "--property=DefaultDependencies=no --expand-environment=no "
            f"/bin/sh -c {script}"
        )
        vm.must(f"for i in $(seq 60); do [ -s {at.PID} ] && exit; sleep 1; done; false")

    def drop(self) -> None:
        """End the namespace: it holds every mount but the volume's."""
        self.vm.must(f"systemctl stop kexec-atimes; rm -f {self.at.PID}")

    def age(self) -> int:
        """Age every access time; the decoy's clock just before."""
        return int(self.at.since(self.vm.must))

    def control(self) -> set[str]:
        """What a login, a scope, a `sync` and a device event read on the aged
        decoy: opening the volume, just before, sent such events too."""
        self.age()
        self.vm.must("sync")
        self.vm.must(self.at.watched("true"))
        self.vm.must(self.at.quiet(DEVICE_EVENT))
        idle = self.stamped()
        self.wrong += self.at.judge_off(idle)
        return idle

    def watch_devices(self) -> None:
        """List the kernel's device events from here on, to tell whether the
        clone sends one. The first is the cell's own, before the times are set
        back: a list without it saw nothing."""
        self.vm.must(
            "systemd-run --quiet --unit=cell-uevents "
            f"/bin/sh -c 'exec udevadm monitor --kernel --property > {UEVENTS}'"
        )
        self.vm.must(self.at.quiet(DEVICE_EVENT))

    def show_devices(self) -> None:
        """Show the kernel's device events on the serial console from here on,
        with their uptimes, up to the power-off or the kexec."""
        if self.running:
            self.vm.must(self.running)
        self.vm.must(
            "systemd-run --quiet --unit=cell-shown "
            "/bin/sh -c 'exec udevadm monitor --kernel --property > /dev/ttyS0'"
        )
        self.vm.must(self.at.quiet(DEVICE_EVENT))
        if self.selinux:
            self.vm.must(SHOW_DENIALS)

    def denials(self, name: str, start: int) -> set[tuple[str, ...]]:
        """SELinux's denials the console showed since its line ``start``, up to
        the kexec: the hidden system's own come after it and are judged with its
        probe. The cell's own is one of them, or the list is blind."""
        if not self.selinux:
            return set()
        shown = itertools.takewhile(lambda x: KEXEC not in x, self.vm.lines[start:])
        lines = [line for line in shown if AVC in line]
        found: set[tuple[str, ...]] = set()
        for line in lines:
            found.add(denial(line) or (line.strip(),))
        own = {one for one in found if "kernel_t" in one}
        if not own:
            self.wrong.append(f"denials of {name}: not known, the list is blind")
        for line in lines:
            log(f"denials of {name}: {line.strip()}")
        return found - own

    def log_shown(self, name: str, start: int) -> None:
        """Log the events the console showed since its line ``start``, and the
        kernel's lines of the steps they fall between."""
        steps = ("KERNEL[", "DM_COOKIE=", "unmounting filesystem", KEXEC)
        lines = [line.strip() for line in self.vm.lines[start:]]
        told = [line for line in lines if any(step in line for step in steps)]
        if not any(MARKER in line for line in told):
            log(f"device events of {name}: not known, the list is blind")
        for line in told:
            log(f"device events of {name}: {line}")

    def tell_devices(self) -> None:
        """Log the events since :func:`watch_devices`. A `SYNTH_UUID` is one a
        program asked for: udevd itself does when a disk opened for writing is
        closed. One without it is the kernel's own, a module's or a device's."""
        said = self.vm.must(f"systemctl stop cell-uevents; cat {UEVENTS}")
        events = [
            " ".join(
                line
                for line in event.splitlines()
                if line.startswith(("KERNEL[", "SYNTH_UUID="))
            )
            for event in said.split("\n\n")
            if "KERNEL[" in event
        ]
        own = [event for event in events if MARKER not in event]
        told = own if len(own) < len(events) else "not known, the list is blind"
        log(f"access times: device events during init --clone: {told}")

    def stamped(self) -> set[str]:
        """What was stamped since [`age`], listed on the running decoy. The
        probe's read is, or the list is blind."""
        at = self.at
        found = set(self.vm.must(at.quiet(at.CHANGED)).splitlines())
        if at.PROBE not in found:
            self.wrong.append(f"the access times do not show the read of {at.PROBE}")
        return found

    def on_the_drive(self, begun: int) -> set[str]:
        """The same, read from the drive once QEMU ended."""
        raw = self.vm.work / "atimes.raw"
        run(["qemu-img", "convert", "-O", "raw", str(self.vm.disk0), str(raw)])
        tools = {"debugfs": "/usr/sbin/debugfs", "sfdisk": "/usr/sbin/sfdisk"}
        try:
            found = set(self.at.offline(raw, tools, begun))
            return found | btrfs_since(raw, begun)
        finally:
            raw.unlink()

    def judge(self, name: str, own: set[str], control: set[str]) -> None:
        log(f"access times: {name} changed {sorted(own - control)}")
        self.wrong += self.at.judge(name, [own], control)

    def judge_session(self, cell: str, own: set[str], control: set[str]) -> None:
        """A whole session against an ordinary power-off, which must stamp the
        same: nothing more, and nothing less. In that power-off systemd-udevd
        runs to the end, and in the entry the first unit stops it, so a time
        its stop dates, or a rule it still ran for the card, shows here. The
        paths listed as known and unfixed are printed and fail the release,
        not the cell; any other fails the cell."""
        known, rest = harness("known_open").split(cell, own - control)
        for line in harness("known_open").told(cell, known):
            log(line)
        besides = " besides the known open ones" if known else ""
        self.judge(f"a whole session{besides}", rest, control)
        log(f"access times: a whole session left out {sorted(control - own)}")
        self.wrong += self.at.missing("a whole session", [own], [control])
        for name, stamped in (("ordinary power-off", control), ("session", own)):
            read = sorted(path for path in stamped if path.endswith(CARD_READS))
            log(f"access times: of a card's rules the {name} read {read}")


def access_times(
    vm: VM, spec: Mapping[str, object], images: Path | None
) -> Times | None:
    """The access-time comparison of a cell marked ``atimes``, unless it keeps
    images for the oracle: the comparison stamps every file of the decoy and
    starts it once more, which the scan would find in the last image alone."""
    if not spec.get("atimes"):
        return None
    if images:
        log(
            "access times: NOT compared, because this run keeps images for the "
            "oracle; it proves nothing about them"
        )
        return None
    running = str(spec.get("running", ""))
    return Times(vm, bool(spec.get("fedora")), running)


def wait_shutdown(qmp: Qmp, seconds: int) -> None:
    """Wait until QEMU paused at the guest's power-off."""
    end = time.time() + seconds
    while True:
        status = qmp.call("query-status")
        if isinstance(status, dict) and status.get("status") == "shutdown":
            return
        if time.time() > end:
            raise CellFailed(f"the decoy did not power off within {seconds} s")
        time.sleep(1)


#: Setting the access times back moves every file's change time, by which the
#: clone and the entry tell whether apt's configuration changed after the
#: shutdown helper started, and they refuse. With this setting they need not
#: tell. So the aged row does not cover that look at the change times;
#: kexec-clone-d13-posture and kexec-clone-d13-chord clone and enter from a
#: stock Debian, without the setting.
#: Ageing before the boot, or restarting the helper after it, would cover less:
#: both read files again that a read of the entry's would then not show on.
APT_SAYS_NO = """set -e; [ ! -d /etc/apt/apt.conf.d ] ||
echo 'Unattended-Upgrade::InstallOnShutdown "false";' > /etc/apt/apt.conf.d/99-cell"""


def ordinary_power_off(vm: VM, qmp: Qmp, times: Times) -> tuple[Qmp, set[str]]:
    """Close the volume of the aged decoy, power it off as usual and start it
    again: the new QMP connection, and what that stamped."""
    shown = len(vm.lines)
    times.hold()
    times.show_devices()
    begun = times.age()
    vm.must(times.at.close(MNT, CLOSE_AS_ENTRY, nixos=False))
    down = times.at.quiet("sleep 1; systemctl poweroff")
    vm.ssh(f"{down} > /dev/null 2>&1 < /dev/null &", timeout=60)
    wait_shutdown(qmp, 300)
    qmp.call("quit")
    vm.wait_exit(60)
    stamped = times.on_the_drive(begun)
    log(f"access times: an ordinary power-off changed {sorted(stamped)}")
    times.log_shown("the ordinary power-off", shown)
    times.usual = times.denials("the ordinary power-off", shown)
    times.wrong += times.at.judge_off(stamped)
    vm.start(clock=ZONE)
    fresh = Qmp(vm.work / "qmp.sock")
    fresh.call("block-dirty-bitmap-add", node="d0", name=BITMAP, granularity=65536)
    vm.wait_ssh(900)
    vm.must(quiet_command())
    vm.must(OPEN)
    return fresh, stamped


def session_verdict(written: int | None, opened: str | None = "") -> list[str]:
    """The session window: the decoy disk untouched from the kexec (the
    decoy's last kernel line, or the hidden kernel's first) to the power-off.
    A window never opened or never read fails."""
    if opened is None:
        return ["the session window never opened: no kexec line on the serial port"]
    if written is None:
        return ["the session window was not measured"]
    if written:
        return [f"the session wrote {written} bytes of the decoy disk"]
    return []


class CellFailed(Exception):
    """The cell failed, and why."""


#: The seconds waited after each failed try of the package setup but the last.
SETUP_WAITS = (30, 90)


def setup_packages(
    vm: VM, command: str, clean: str, wait: Callable[[float], None] = time.sleep
) -> None:
    """Install the cell's packages, before NAILS is on the machine.

    A distribution mirror fails now and then, so a failed try is taken again,
    three in all, with the package manager's metadata removed in between.
    """
    tries = len(SETUP_WAITS) + 1
    for attempt in range(1, tries + 1):
        try:
            vm.must(command, 1800)
            return
        except CellFailed as error:
            if attempt == tries:
                raise CellFailed(
                    f"setup failed: mirror: no packages after {tries} tries ({error}). "
                    "NAILS was not on the machine yet: not a product failure"
                ) from error
            pause = SETUP_WAITS[attempt - 1]
            log(f"package setup: try {attempt} of {tries} failed, next in {pause} s")
            vm.ssh(clean, timeout=120)
            wait(pause)


#: Terminal control sequences: CSI, OSC and two-byte escapes.
ESCAPES = re.compile(r"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|.)")


def entry_wrong(said: str, since: float) -> str | None:
    """What is wrong with an entry whose session has not opened yet, from what
    ``activate`` said and the seconds since its end was read. Nothing is while
    it runs, nor for :data:`SHUTDOWN_LIMIT` after an end with 0: logind took
    the power-off then, and the decoy answers until its shutdown stops sshd.
    The daily line also ends with 0 after a refusal, which the limit finds."""
    ended = re.search(r"activate-ended=(\d+)", said)
    if not ended:
        return None
    if ended[1] != "0":
        return f"activate ended and the decoy stayed up: {said.strip()}"
    if since > SHUTDOWN_LIMIT:
        return (
            f"activate ended and the decoy stayed up for {SHUTDOWN_LIMIT} s: "
            f"{said.strip()}"
        )
    return None


def restarted(lines: list[str]) -> bool:
    """Whether a kernel booted again after the probe's last line: the
    session's end restarted the machine instead of powering it off."""
    ends = [i for i, line in enumerate(lines) if line.rstrip().endswith("PROBE end")]
    after = lines[ends[-1] :] if ends else []
    return any("Linux version" in line for line in after)


def probe_results(lines: list[str]) -> dict[str, list[str]]:
    """The ``PROBE key=value`` lines from the last ``PROBE begin`` on, by key."""
    begin = max(
        (i for i, line in enumerate(lines) if line.rstrip().endswith("PROBE begin")),
        default=None,
    )
    found: dict[str, list[str]] = {}
    if begin is None:
        return found
    for line in lines[begin:]:
        # systemd's terminal reset can land inside a line on the console.
        line = ESCAPES.sub("", line)
        match = re.search(r"PROBE ([a-z-]+)(?:=(.*))?$", line)
        if match:
            found.setdefault(match.group(1), []).append((match.group(2) or "").strip())
    return found


def newest(listing: str, pattern: str) -> str | None:
    """The last name in sort order that matches ``pattern`` in a directory
    listing, or ``None``."""
    names = sorted(set(re.findall(pattern, listing)))
    return names[-1] if names else None


def desktop_files(manifest: Mapping[str, Any], family: str) -> list[tuple[str, str]]:
    """The URLs of a desktop test image's files, in order, with each one's
    SHA-256 (hexadecimal): its parts, or the whole image."""
    base = f"{TEST_IMAGES}/images-{family}"
    parts = manifest.get("parts") or []
    if isinstance(parts, list) and parts:
        return [(f"{base}/{part['name']}", str(part["sha256Hex"])) for part in parts]
    return [(f"{base}/{manifest['asset']}", str(manifest["sha256Hex"]))]


def fetch_desktop(family: str, image: Path) -> None:
    """The newest build of the desktop test image ``family`` into ``image``,
    each part checked and the whole checked against its manifest."""
    url = f"{TEST_IMAGES}/images-{family}/{family}-latest.json"
    manifest = json.loads(
        run(["curl", "-fsSL", "--retry", "3", url], capture_output=True).stdout
    )
    whole = hashlib.sha256()
    with image.open("wb") as out:
        for part_url, want in desktop_files(manifest, family):
            part = image.with_suffix(".part")
            run(["curl", "-fsSL", "--retry", "3", "-o", str(part), part_url])
            digest = hashlib.sha256()
            with part.open("rb") as data:
                while chunk := data.read(1 << 20):
                    digest.update(chunk)
                    whole.update(chunk)
                    out.write(chunk)
            part.unlink()
            if digest.hexdigest() != want:
                raise CellFailed(f"{part_url}: sha256 {digest.hexdigest()}, not {want}")
    if whole.hexdigest() != manifest["sha256Hex"]:
        raise CellFailed(
            f"{family}: sha256 {whole.hexdigest()}, not {manifest['sha256Hex']}"
        )
    log("image", family, manifest.get("asset"), whole.hexdigest())


def image_url(spec: dict[str, object]) -> str:
    """The URL of a cell's image: fixed, or found in its release directory."""
    if "image" in spec:
        return str(spec["image"])
    index = str(spec["index"])
    listing = run(["curl", "-fsSL", "--retry", "3", index], capture_output=True).stdout
    name = newest(listing, str(spec["pattern"]))
    if name is None:
        raise CellFailed(f"no image in {index}")
    return index + name


def denial(line: str) -> tuple[str, str, str, str, str] | None:
    """A denial line read as (source type, target type, class, permission,
    path), or ``None`` when it does not read as one."""
    match = re.search(
        r"denied\s+\{ (?P<perm>[a-z_]+) \}.*?"
        r' path="?(?P<path>[^" ]+)"?.*?'
        r" scontext=[^: ]+:[^: ]+:(?P<source>[^: ]+):\S*"
        r" tcontext=[^: ]+:[^: ]+:(?P<target>[^: ]+):\S*"
        r" tclass=(?P<tclass>\S+)",
        line,
    )
    if not match or line.count("denied") != 1:
        return None
    return (
        match["source"],
        match["target"],
        match["tclass"],
        match["perm"],
        match["path"],
    )


#: Fewer modules than this are not Fedora's policy, which has some 400.
POLICY_MODULES = 100


def selinux_wrong(
    found: dict[str, list[str]],
    known: frozenset[tuple[str, str, str, str, str]] = KNOWN_DENIALS,
) -> list[str]:
    """What a Fedora cell's probe fails on beyond :func:`verdict`'s own:
    SELinux enforcing, no denial in the copy's boot but ``known`` (its decoy
    boots with none), a readable journal, no lost audit line,
    ``/run/keys`` labelled as the policy says and a policy that can be
    rebuilt from its modules, as an update does."""
    wrong = [
        f"{key}={found.get(key)} (want {value})"
        for key, value in {
            "selinux": "Enforcing",
            "keys-relabel": "0",
            "clock-relabel": "0",
            "policy": "rebuilt",
        }.items()
        if found.get(key) != [value]
    ]
    modules = found.get("policy-modules")
    if not (modules and modules[0].isdigit() and int(modules[0]) >= POLICY_MODULES):
        wrong.append(f"policy-modules={modules} (want {POLICY_MODULES} or more)")
    sizes = [int(n) for n in found.get("policy-bytes", [""])[0].split(",") if n]
    if len(sizes) != 2 or sizes[1] * 10 < sizes[0] * 9:
        wrong.append(f"the rebuilt policy is not the old one's size: {sizes}")
    lines = found.get("avc-line", [])
    if found.get("avc") != [str(len(lines))]:
        wrong.append(f"avc={found.get('avc')} for {len(lines)} lines")
    wrong += [f"denial {line}" for line in lines if denial(line) not in known]
    if "journal-failed" in found:
        wrong.append("the journal could not be read")
    if "audit-lost" in found:
        wrong.append("audit lines were lost")
    return wrong


def wants(spec: dict[str, object], decoy: dict[str, str]) -> dict[str, str]:
    """What a cell wants of the probe beyond :func:`verdict`'s own, by the
    decoy's ``hostkey``, running ``release`` and ``id-`` rows
    (:data:`IDENTITY`): what the network sees of the decoy as it was when the
    entry started, always; the decoy's SSH host key
    always (cloud-init does not run again in the copy), lockdown at
    integrity always (every clone boots with ``lockdown=integrity``), AppArmor
    on and the network up on Ubuntu, and under Secure Boot the decoy's own
    kernel."""
    out = {"hostkey": decoy["hostkey"], "lockdown": "integrity", "endings": "active"}
    out |= {key: value for key, value in decoy.items() if key.startswith("id-")}
    if spec.get("ubuntu"):
        out |= {"apparmor": "Y", "network": "yes"}
    if spec.get("secure_boot"):
        out |= {"release": decoy["release"]}
    if spec.get("account_local"):
        out |= {"local-owner": "root:root:755 root:root:755"}
    if spec.get("verbs"):
        out |= {"config-exit": "0", "verify": "ran", "status-finished": "1"}
    if spec.get("posture"):
        out |= {"unmasked": "", "untmpfs": "", "kept-alarm": "yes", "alarm-set": "yes"}
    if spec.get("ending") == "chord":
        out |= {"ending-alarm": "yes", "keyboard": "USB", "ready-ending": ""}
    if spec.get("ending") == "lid":
        out |= {
            "ending-alarm": "yes",
            "powerdevil-lock": "yes",
            "kernel-console": "yes",
            "ready-ending": "",
        }
    if spec.get("pvpanic"):
        out |= {"pvpanic": "unbound,unbound,"}
    if spec.get("stuck"):
        out |= {"stuck-ready": ""}
    return out


def stuck_wrong(screen: set[str], ready: float | None, off: float | None) -> list[str]:
    """What a cell with a driver that hangs fails on: the session's end must be
    the hook's last resort, at its limit. ``ready`` and ``off`` are the host's
    times of the probe's ``stuck-ready`` and of QEMU's shutdown event, which
    the restart makes too (:func:`cell`), and ``screen`` is as for
    :func:`ending_wrong`."""
    wrong = [
        f"the session's screen has no {words!r}"
        for words in (ORDERLY, LAST_RESORT)
        if words not in screen
    ]
    if ready is None or off is None:
        return [*wrong, "no restart after the driver hung"]
    least, most = STUCK_WITHIN
    if not least <= off - ready <= most:
        wrong.append(f"the restart came {off - ready:.1f} s after the driver hung")
    return wrong


def ending_wrong(
    lines: list[str], screen: set[str], ready: float | None, off: float | None
) -> list[str]:
    """What an ending cell fails on: the power-off must come within
    :data:`ENDING_WITHIN` of the probe's ``ready-ending`` (``ready`` and
    ``off`` are the host's times of that line and of QEMU's shutdown event),
    through the listener, which clears the probe's wake alarm and runs no
    systemd-shutdown, and never by the probe's own fallback. ``lines`` are the
    probe's serial lines, ``screen`` which of :data:`SCREEN_WORDS` the
    session's screen shows at the power-off."""
    marks = [
        i
        for i, line in enumerate(lines)
        if line.rstrip().endswith("PROBE ready-ending")
    ]
    if not marks or ready is None:
        return ["the probe never got ready for the ending"]
    after = lines[marks[-1] :]
    wrong = []
    if off is None:
        wrong.append("no power-off after the ending")
    elif off - ready > ENDING_WITHIN:
        wrong.append(
            f"the power-off came {off - ready:.1f} s after the ending was ready"
        )
    if any(line.rstrip().endswith("PROBE ending-missed") for line in after):
        wrong.append("the ending ended nothing: the probe's fallback powered off")
    if ORDERLY in screen:
        wrong.append("an orderly shutdown ran: the power-off was not the listener's")
    if KEXEC_ALARM_CLEARED not in screen:
        wrong.append("the ending's power-off did not clear the wake alarm")
    return wrong


def moves(spec: Mapping[str, object], images: Path | None) -> bool:
    """Whether the cell's decoy takes a new name and address (:data:`MOVE`)
    before the entry. In a run that keeps images for the oracle it does not:
    ``before`` and ``control`` are made by then, so the scan would find the
    change in ``after`` alone and take it for the session's. It cannot come
    before them either, because a restart undoes the address of a card that
    no profile keeps."""
    return bool(spec.get("moved")) and not images


def decoy_identity(output: str, moved: bool) -> dict[str, str]:
    """The decoy's ``id-`` rows; a row without a value, or a decoy that did
    not take the change of its name and address, fails the cell."""
    rows = dict(re.findall(r"^(id-[a-z-]+)=(.*)$", output, re.M))
    # networkctl shows some client ids by their form only, without the DUID.
    whole = not rows.get("id-client", "").endswith("/DUID")
    if len(rows) != 7 or not all(rows.values()) or not whole:
        raise CellFailed(f"the decoy's network identity did not read: {rows}")
    if moved and (rows["id-static"], rows["id-mac"]) != (MOVED_NAME, MOVED_MAC):
        raise CellFailed(f"the decoy did not take its new name and address: {rows}")
    return rows


def on_screen(memory: Path, words: str) -> bool:
    """Whether a text console in the guest's memory shows ``words``: the entry
    carries no serial console, so the session's kernel writes to the screen,
    whose buffer holds each character with its colours after it. The words as
    a program in memory holds them do not count (the harness's ``screen.py``)."""
    cells = b"".join(re.escape(c.encode()) + b"." for c in words)
    with (
        memory.open("rb") as file,
        mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as held,
    ):
        return re.search(b"(?s)" + cells, held) is not None


def screen_lines(memory: Path, words: str = KEXEC_ALARM_CLEARED) -> list[str]:
    """The kernel's lines, each with its time, on the text console that shows
    ``words`` in the dump ``memory``: when the lid closed, when the listener
    cleared the alarm and when the kernel said it powers down. They tell a
    slow machine from an ending that hung."""
    cells = b"".join(re.escape(c.encode()) + b"." for c in words)
    with (
        memory.open("rb") as file,
        mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as held,
    ):
        at = re.search(b"(?s)" + cells, held)
        if at is None:
            return []
        first = max(at.start() - SCREEN_BYTES, at.start() % 2)
        text = held[first : at.start() + SCREEN_BYTES : 2].decode("latin-1")
    stamp = r"\[ *\d+\.\d{6}\]"
    said = re.findall(stamp + r"[ -~]*?(?= {2,}|" + stamp + r"|[^ -~]|$)", text)
    return [line.strip() for line in said]


def screen_words(memory: Path) -> set[str]:
    """Which of :data:`SCREEN_WORDS` the screen in the dump ``memory`` shows."""
    return {words for words in SCREEN_WORDS if on_screen(memory, words)}


def alarm_wrong(screen: set[str]) -> list[str]:
    """What a posture cell's screen at the power-off fails on: the power-off
    hook must say it cleared the wake alarm the probe set."""
    if ALARM_CLEARED in screen:
        return []
    return ["the wake alarm the session set was not cleared at the power-off"]


def clock_wrong(alarm: list[bool], ending: bool) -> list[str]:
    """What the clock's own wake alarm (:func:`alarm_on`) fails on: it must be
    off at the power-off, the last of ``alarm``, and in an ``ending`` cell on
    at the ending's start, the first."""
    wrong = []
    if alarm[-1]:
        wrong.append("the clock's wake alarm is still on after the power-off")
    if ending and (len(alarm) != 2 or not alarm[0]):
        wrong.append("the clock's wake alarm was not on at the ending's start")
    return wrong


def store_verdict(before: bytes, after: bytes) -> list[str]:
    """The firmware's variable store across the entry and the session: the
    same bytes, or how many differ."""
    if before == after:
        return []
    count = sum(a != b for a, b in zip(before, after, strict=False))
    count += abs(len(before) - len(after))
    return [f"the firmware's variable store changed in {count} bytes"]


def refusal_wrong(output: str, refusal: str) -> list[str]:
    """What a refusal cell's ``activate`` output fails on: it must name
    each refusal of ``refusal`` and end with a status other than 0."""
    wrong = [
        f"no refusal ({name})" for name in refusal.split() if f"({name})" not in output
    ]
    ended = re.findall(r"^activate-ended=(\d+)$", output, re.M)
    if not ended or ended[-1] == "0":
        wrong.append(f"activate-ended={ended} (want a failure)")
    return wrong


def verdict(
    found: dict[str, list[str]], extra: dict[str, str] | None = None
) -> list[str]:
    """What the probe's results fail on: empty when the cell passes."""
    want = {
        "state": "running",
        "failed": "0",
        "opt": "0",
        "hook": "yes",
        "foreign-homes": "0",
        "decoy-password": "no",
        "hidden-password": "yes",
        "root-dm": "yes",
        "rtc": "LOCAL",
        # `sudo /nails status`, as the person who logs in runs it.
        "status-exit": "0",
        "status-start": "1",
        **(extra or {}),
    }
    wrong = [
        f"{key}={found.get(key)} (want {value})"
        for key, value in want.items()
        if found.get(key) != [value]
    ]
    zones = found.get("zone", [])
    if len(zones) != 1 or not zones[0].endswith("zoneinfo/Asia/Tokyo"):
        wrong.append(f"zone={zones} (want the decoy's Asia/Tokyo)")
    if "end" not in found:
        wrong.append("no PROBE end")
    if "end-missed" in found:
        wrong.append(
            f"the session's end ended nothing: {found.get('end-exit')} "
            f"{found.get('end-line')}"
        )
    # None where the power-off came first; over 128, its signal ended the
    # command.
    if any(code != "0" and int(code or 0) <= 128 for code in found.get("end-exit", [])):
        wrong.append(f"the session's end failed: end-exit={found['end-exit']}")
    wrong += [f"failed unit {unit}" for unit in found.get("failed-unit", [])]
    wrong += [f"not the account's: {path}" for path in found.get("foreign-home", [])]
    return wrong


def unpack_command(archive: str) -> str:
    """The guest's command that puts the two programs of the release archive
    at ``MNT``/release.tar.gz, named ``archive``, at the volume's top."""
    directory = archive.removesuffix(".tar.gz")
    if directory == archive or not re.fullmatch(r"nails-[0-9A-Za-z._-]+", directory):
        raise CellFailed(f"{archive} is no release archive's name")
    return (
        f"set -e; tar -xzf {MNT}/release.tar.gz -C {MNT} --strip-components=1 "
        f"{directory}/nails {directory}/nails-init; rm {MNT}/release.tar.gz; "
        f'test "$(stat -c %u:%g:%a {MNT}/nails {MNT}/nails-init | sort -u)" = 0:0:755'
    )


#: Where the cell unpacks the archive for ``prepare/volume.sh``: in RAM.
UNPACKED = "/run/cell-release"

#: Answers ``prepare/volume.sh`` on a terminal, as a person does. The passphrase
#: is what /root/key holds. With ``hangup`` the terminal closes as soon as the
#: open volume gets its file system.
VOLUME_TERMINAL = """\
import os, pty, sys, time
script, device, *how = sys.argv[1:]
key = open("/root/key").read()
steps = [
    ("(yes or no)", "no"),
    ("type its name again:", device),
    ("in capital letters", "YES"),
    ("Enter passphrase for", key),
    ("Verify passphrase", key),
    ("Enter passphrase for", key),
]
if how:
    steps.append(("mke2fs", None))
child, terminal = pty.fork()
if child == 0:
    os.execvp("sh", ["sh", script, device])
seen = ""
while True:
    try:
        got = os.read(terminal, 4096).decode(errors="replace")
    except OSError:
        break
    sys.stdout.write(got)
    seen += got
    if steps and steps[0][0] in seen:
        seen = ""
        answer = steps.pop(0)[1]
        if answer is None:
            os.close(terminal)
            break
        # cryptsetup drops what is typed before it turns the echo off.
        time.sleep(1)
        os.write(terminal, answer.encode() + b"\\n")
code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
sys.exit(f"questions left: {steps}" if steps else code)
"""

#: No volume of the script's is open or mounted.
SCRIPT_CLOSED = (
    "! ls /dev/mapper/data-* 2>/dev/null && ! grep /dev/mapper/data- /proc/mounts"
)


def volume_by_script(vm: VM, archive: Path) -> None:
    """Make the volume with the ``archive``'s ``prepare/volume.sh``, after it
    refused the decoy's own disk and after a terminal that closed halfway. The
    volume ends open and mounted, as :data:`OPEN` does it."""
    script = f"{UNPACKED}/{archive.name.removesuffix('.tar.gz')}/prepare/volume.sh"
    disk = vm.must("lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}'").strip()
    # A passphrase that can be typed: cryptsetup takes the key file's bytes for
    # the same one.
    vm.must(
        f"set -e; mkdir -p {UNPACKED}; "
        "head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /root/key"
    )
    vm.put(archive.read_bytes(), f"{UNPACKED}/release.tar.gz")
    vm.must(f"tar -xzf {UNPACKED}/release.tar.gz -C {UNPACKED}")
    root = vm.must("findmnt -no SOURCE /").strip()
    for own in (root, f"/dev/{vm.must(f'lsblk -dnro PKNAME {root}').strip()}"):
        done = vm.ssh(f"sh {script} {own} 2>&1", 60, stdin="no\n")
        log("the script on the decoy's disk", own, done.stdout.strip())
        if done.returncode != 1 or " is in use: " not in done.stdout:
            raise CellFailed(f"volume.sh did not refuse {own}: {done}")
    vm.must(f"cat > {UNPACKED}/terminal.py", stdin=VOLUME_TERMINAL)
    typed = f"timeout 300 python3 {UNPACKED}/terminal.py {script} {disk}"
    cut = vm.ssh(f"{typed} hangup 2>&1", 400)
    log("the script on a terminal that closes", str(cut.returncode), cut.stdout)
    if cut.returncode != 1 or "questions left" in cut.stdout:
        raise CellFailed(f"volume.sh on a closed terminal: {cut}")
    vm.must(SCRIPT_CLOSED)
    vm.must(f"{typed} 2>&1", 400)
    vm.must(SCRIPT_CLOSED)
    vm.must(f"cryptsetup isLuks --type luks2 {disk}")
    vm.must(OPEN)
    unpacked = script.removesuffix("/prepare/volume.sh")
    vm.must(
        f"set -e; cmp {unpacked}/nails {MNT}/nails; "
        f"cmp {unpacked}/nails-init {MNT}/nails-init; "
        f'test "$(stat -c %u:%g:%a {MNT}/nails {MNT}/nails-init | sort -u)" = 0:0:755; '
        'test "$(blkid -p -s TYPE -o value /dev/mapper/data)" = ext4; '
        'test -z "$(blkid -p -s LABEL -o value /dev/mapper/data)"; '
        f"rm -r {UNPACKED}"
    )


def programs(archive: Path) -> dict[str, bytes]:
    """The two programs of the release ``archive``, by name."""
    directory = archive.name.removesuffix(".tar.gz")
    out = {}
    with tarfile.open(archive, "r:gz") as tar:
        for name in ("nails", "nails-init"):
            held = tar.extractfile(f"{directory}/{name}")
            if held is None:
                raise CellFailed(f"{archive.name} holds no program {name}")
            out[name] = held.read()
    return out


#: The volume's layout after the clone: one place per program, and the link.
LAYOUT = (
    f'cd {MNT} && test "$(readlink nails)" = usr/local/sbin/nails && '
    "test -x usr/local/sbin/nails && test -x usr/local/sbin/nails-init && "
    "test ! -e nails-init"
)


#: The clock convention the cell gives its decoy after the clone.
ZONE = "Asia/Tokyo"

#: Opens and mounts the volume, as the cell made it.
OPEN = (
    "set -e; cryptsetup open --key-file /root/key "
    "$(lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}') data; "
    "cryptsetup refresh --disable-keyring --key-file /root/key data; "
    f"mkdir -p {MNT}; mount /dev/mapper/data {MNT}"
)
CLOSE = f"set -e; sync; umount {MNT}; cryptsetup close data"

#: The oracle's coverage canary (ci/oracle/controls-real.json), at the path
#: run-scan.sh reads. On btrfs it is kept uncompressed, or bulk_extractor
#: could not read it.
CANARY = (
    "set -e; mkdir -p /var/lib/nails-oracle; f=/var/lib/nails-oracle/canary; "
    'touch $f; if [ "$(findmnt -n -o FSTYPE -T $f)" = btrfs ]; then chattr +m $f; fi; '
    "printf '# NAILS forensic-oracle coverage canary (synthetic)\\n"
    "canary address: canary@oracle.example\\n' > $f; sync"
)

#: The login logs, on btrfs, stored uncompressed from here on and written
#: again in place. bulk_extractor reads the bytes on the disk, and compressed
#: it saw only the blocks btrfs happened to store plain: a record the live log
#: still held was then missing from the last image alone. The database of last
#: logins (lastlog2) holds no records of this kind.
PLAIN_LOGINS = (
    "set -e; for f in /var/log/wtmp /var/log/btmp; do [ -f $f ] || continue; "
    '[ "$(findmnt -n -o FSTYPE -T $f)" = btrfs ] || continue; '
    "chattr +m $f; old=$(mktemp -p /run); cat $f > $old; cat $old > $f; "
    "cmp $old $f; rm $old; done; sync"
)

#: Print how the login logs of the disk image ``$1`` are stored (``plain`` or
#: ``compressed``) and then the bytes of its wtmp, read-only and with no log
#: replayed. Nothing when it has no wtmp.
IMAGE_LOGINS = """set -eu
loop=$(losetup --read-only --partscan --find --show "$1"); at=$(mktemp -d)
trap 'umount "$at" 2>/dev/null || :; rmdir "$at"; losetup -d "$loop"' EXIT
udevadm settle
for part in "$loop" "$loop"p*; do
  case "$(blkid -o value -s TYPE "$part" || :)" in
    btrfs) options=subvolid=5,rescue=nologreplay ;;
    ext4) options=noload ;;
    *) continue ;;
  esac
  mount -o "ro,noatime,$options" "$part" "$at"
  for logs in "$at/var/log" "$at/root/var/log"; do
    [ -f "$logs/wtmp" ] || continue
    stored=plain
    for file in "$logs/wtmp" "$logs/btmp"; do
      [ -f "$file" ] || continue
      extents=$(filefrag -v "$file")
      case "$extents" in *encoded*) stored=compressed ;; esac
    done
    echo "$stored"
    cat "$logs/wtmp"
    exit
  done
  umount "$at"
done
"""

#: glibc's names of a login record's types.
LOGIN_TYPES = (
    "EMPTY RUN_LVL BOOT_TIME NEW_TIME OLD_TIME INIT_PROCESS LOGIN_PROCESS "
    "USER_PROCESS DEAD_PROCESS ACCOUNTING"
).split()


def login_records(data: bytes) -> list[str]:
    """The records of a wtmp, in their order: type, terminal, user, process
    and exit status."""
    size = 384
    out = []
    for at in range(0, len(data) - len(data) % size, size):
        kind, pid = struct.unpack_from("<hxxi", data, at)
        name = LOGIN_TYPES[kind] if 0 <= kind < len(LOGIN_TYPES) else str(kind)
        line, user = (
            data[at + start : at + start + 32].split(b"\0")[0].decode(errors="replace")
            for start in (8, 44)
        )
        ended, status = struct.unpack_from("<hh", data, at + 332)
        out.append(f"{name} {line} {user or '-'} pid={pid} exit={ended}/{status}")
    if len(data) % size:
        out.append(f"{len(data) % size} bytes that are no whole record")
    return out


def show_logins(raw: Path) -> None:
    """Print the live login records of the image ``raw``, so that a finding
    about them can be judged from the log, and fail the cell when its login
    logs are stored compressed: bulk_extractor would not see them."""
    done = subprocess.run(
        ["sudo", "sh", "-c", IMAGE_LOGINS, "sh", str(raw)], capture_output=True
    )
    if done.returncode != 0:
        why = done.stderr.decode(errors="replace").strip()
        raise CellFailed(f"cannot read the login logs of {raw.name}: {why}")
    stored, _, data = done.stdout.partition(b"\n")
    if not stored:
        log(f"logins: {raw.name} has no wtmp")
        return
    log(f"logins: {raw.name}, stored {stored.decode()}, {len(data)} bytes")
    for number, record in enumerate(login_records(data)):
        print(f"  {number:3} {record}", flush=True)
    if stored != b"plain":
        raise CellFailed(
            f"the login logs of {raw.name} are stored {stored.decode()}, so the "
            "oracle would not see their records"
        )


def settled(vm: VM) -> None:
    """Wait until the decoy's boot is over, whatever failed in it."""
    vm.must(
        "timeout 600 systemctl is-system-running --wait || "
        '[ "$(systemctl is-system-running)" = degraded ]; sync'
    )


def power_off(vm: VM, qmp: Qmp) -> None:
    """Power the decoy off in order and end QEMU, which holds it paused."""
    vm.ssh("nohup sh -c 'sleep 1; systemctl poweroff' > /dev/null 2>&1 &", timeout=60)
    end = time.time() + 600
    while qmp.call("query-status").get("status") != "shutdown":  # type: ignore[attr-defined]
        if time.time() > end:
            raise CellFailed("the decoy did not power off within 10 minutes")
        time.sleep(2)
    quit_qemu(vm, qmp)


def quit_qemu(vm: VM, qmp: Qmp) -> None:
    qmp.call("quit")
    if vm.wait_exit(120) is None:
        raise CellFailed("QEMU did not end")


def largest_partition(table: str) -> tuple[int, int]:
    """The start and size in bytes of the largest partition of ``sfdisk
    --json``'s ``table``: the root of a cloud image."""
    disk = json.loads(table)["partitiontable"]
    sector = int(disk.get("sectorsize", 512))
    root = max(disk["partitions"], key=lambda part: int(part["size"]))
    return int(root["start"]) * sector, int(root["size"]) * sector


def keep_image(vm: VM, images: Path, label: str, whole: bool) -> None:
    """Keep the decoy disk of the ended QEMU as ``<label>.raw``: the whole
    disk, or its root file system alone (plaso reads no disk with several
    partitions unattended)."""
    images.mkdir(parents=True, exist_ok=True)
    raw = images / f"{label}.raw"
    disk = raw if whole else vm.work / "whole.raw"
    run(["qemu-img", "convert", "-O", "raw", str(vm.disk0), str(disk)])
    if not whole:
        table = run(["sfdisk", "--json", str(disk)], capture_output=True).stdout
        start, size = largest_partition(table)
        run(
            [
                "dd",
                f"if={disk}",
                f"of={raw}",
                "bs=4M",
                "iflag=skip_bytes,count_bytes",
                f"skip={start}",
                f"count={size}",
                "conv=sparse",
                "status=none",
            ]
        )
        # conv=sparse leaves a tail of zeros out of the file.
        os.truncate(raw, size)
        disk.unlink()
    log("image kept", raw.name, f"{raw.stat().st_blocks * 512} bytes of data")
    show_logins(raw)


def take_images(vm: VM, qmp: Qmp, images: Path, whole: bool) -> Qmp:
    """Keep the decoy before any session (``before``), and after a boot that
    opened the volume and closed it again but entered no session
    (``control``); then boot it once more with the volume open, for the
    session whose end :func:`cell` keeps as ``after``. The decoy's periodic
    jobs stay off for good, so that none falls into one of the boots alone.
    So does cloud-init, whose work is done: at every boot it writes that
    boot's own timings into its status file."""
    units = " ".join(f"{job}.timer {job}.service" for job in PERIODIC)
    vm.must(f"touch {MNT}/etc/cell-images; {CLOSE}")
    vm.must(CANARY)
    vm.must(PLAIN_LOGINS)
    vm.must(f"systemctl mask --quiet {units}")
    vm.must("touch /etc/cloud/cloud-init.disabled; sync")
    settled(vm)
    power_off(vm, qmp)
    keep_image(vm, images, "before", whole)
    for last in (False, True):
        vm.start(clock=ZONE)
        qmp = Qmp(vm.work / "qmp.sock")
        qmp.call("block-dirty-bitmap-add", node="d0", name=BITMAP, granularity=65536)
        vm.wait_ssh(900)
        settled(vm)
        vm.must(OPEN)
        if not last:
            eject_seed(vm, qmp)
            vm.must(CLOSE)
            power_off(vm, qmp)
            keep_image(vm, images, "control", whole)
    return qmp


def cell(name: str, archive: Path, work: Path, images: Path | None = None) -> None:
    spec = DISTROS[name]
    work.mkdir(parents=True, exist_ok=True)
    image = work / "base.qcow2"
    if spec.get("desktop"):
        fetch_desktop(str(spec["desktop"]), image)
    else:
        url = image_url(spec)
        run(["curl", "-fsSL", "--retry", "3", "-o", str(image), url])
        log(
            "image",
            url,
            run(["sha256sum", str(image)], capture_output=True).stdout.split()[0],
        )
    vm = VM(
        work,
        image,
        bool(spec.get("secure_boot")),
        int(spec.get("memory", 3072)),  # type: ignore[call-overload]
        str(spec.get("disk", "16G")),
        str(spec.get("data", "12G")),
        bool(spec.get("pvpanic")),
        spec.get("ending") == "chord",
    )
    vm.start()
    qmp = Qmp(work / "qmp.sock")
    qmp.call("block-dirty-bitmap-add", node="d0", name=BITMAP, granularity=65536)
    vm.wait_ssh(900)
    vm.must("cloud-init status --wait || true", 1200)
    if spec.get("checks"):
        if wrong := kexec_decoy.cell(vm, programs(archive)):
            raise CellFailed("\n".join(wrong))
        qmp.call("quit")
        return
    if spec.get("calamares"):
        qmp = install_encrypted(vm, qmp, str(spec.get("data", "12G")))
    if spec.get("fedora"):
        # No sssd (a warning of decoy-persistence) and the IOMMU through
        # grubby.
        setup_packages(
            vm, f"dnf -y -q install {spec['packages']}", "dnf clean metadata"
        )
        vm.must(
            "systemctl disable --now sssd.service sssd-kcm.socket >/dev/null 2>&1; "
            "! systemctl is-active -q sssd.service sssd-kcm.socket && "
            "grubby --update-kernel=ALL --args=intel_iommu=on"
        )
    elif spec.get("arch"):
        setup_packages(
            vm,
            f"pacman -Sy --noconfirm --needed {spec['packages']}",
            "rm -rf /var/lib/pacman/sync/* /var/lib/pacman/db.lck",
        )
        # The IOMMU through GRUB, as on Debian; no swap file (the clone
        # refuses a disk swap), and no wait for NTP before time-sync.target,
        # which holds the boot where the runner gives no NTP.
        vm.must(
            "set -e; sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=\"/"
            "&intel_iommu=on console=ttyS0,115200 /' "
            "/etc/default/grub; grep -q intel_iommu=on /etc/default/grub; "
            "grub-mkconfig -o /boot/grub/grub.cfg; "
            "swapoff -a; sed -i '/\\sswap\\s/d' /etc/fstab; "
            "systemctl disable --quiet systemd-time-wait-sync.service"
        )
    else:
        setup_packages(
            vm,
            "export DEBIAN_FRONTEND=noninteractive; apt-get -q update && "
            f"apt-get -q install -y {spec['packages']}",
            "apt-get -q clean; rm -rf /var/lib/apt/lists/*",
        )
        # The decoy's kernel turns the IOMMU on (activate refuses without one).
        vm.must(
            "set -e; mkdir -p /etc/default/grub.d; "
            "echo 'GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX intel_iommu=on\"' "
            "> /etc/default/grub.d/50-iommu.cfg; update-grub"
        )
    vm.ssh("systemctl reboot", timeout=30)
    time.sleep(20)
    vm.wait_ssh(900)
    vm.must(
        'test -n "$(ls -A /sys/class/iommu)" && grep -qw intel_iommu=on /proc/cmdline'
    )
    if spec.get("secure_boot"):
        vm.must("grep -q '\\[integrity\\]' /sys/kernel/security/lockdown")
    if spec.get("fedora"):
        # The decoy's own boot is the baseline: enforcing, no denial. No
        # audit log on the decoy's disk (activate refuses an active auditd):
        # denials then reach the kernel log and the journal.
        vm.must('test "$(getenforce)" = Enforcing')
        vm.must(NO_DENIAL)
        vm.must(
            "systemctl mask auditd && auditctl --signal stop && "
            "for i in $(seq 30); do pgrep -x auditd || break; sleep 1; done; "
            "! pgrep -x auditd"
        )
    # A decoy as NAILS asks for one: a journal in RAM only, no syslog daemon,
    # no core dumps on disk (docs/decoy-requirements.md), set before the
    # volume is made. Ubuntu's cloud images run rsyslog (socket-activated):
    # stopped and masked, socket first; and apport, whose disable sets
    # kernel.core_pattern back to core. Debian's have neither. plocate and
    # sysstat, where installed, are purged (locate-database, log-accounting).
    vm.must(purge("plocate", *([] if spec.get("collector") else ["sysstat"])))
    vm.must(
        "systemctl disable --now apport.service >/dev/null 2>&1; "
        "if grep -q apport /proc/sys/kernel/core_pattern; then exit 1; fi; "
        "set -e; mkdir -p /etc/systemd/coredump.conf.d; "
        "printf '[Coredump]\\nStorage=none\\nProcessSizeMax=0\\n' "
        "> /etc/systemd/coredump.conf.d/50-discard.conf"
    )
    vm.must(
        "systemctl mask --now syslog.socket rsyslog.service >/dev/null 2>&1; "
        "set -e; mkdir -p /etc/systemd/journald.conf.d; "
        "printf '[Journal]\\nStorage=volatile\\n' "
        "> /etc/systemd/journald.conf.d/50-volatile.conf; "
        "systemctl restart systemd-journald; rm -rf /var/log/journal; "
        "! systemctl is-active --quiet rsyslog syslog-ng"
    )
    vm.must(
        f"useradd -m -s /bin/bash op && echo 'op:{DECOY_PASSWORD}' | chpasswd && "
        "mkdir -p /opt/vendor && touch /opt/vendor/agent && "
        "echo 'op ALL=(ALL:ALL) ALL' > /etc/sudoers.d/op && chmod 440 /etc/sudoers.d/op"
    )
    if spec.get("account_local"):
        vm.must(
            "mkdir -p /usr/local/sbin && chown op:op /usr/local /usr/local/sbin && "
            "chmod 775 /usr/local /usr/local/sbin"
        )
    if spec.get("volume_script"):
        volume_by_script(vm, archive)
    else:
        vm.must(
            "set -e; D=$(lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}'); "
            "head -c 64 /dev/urandom > /root/key; "
            "cryptsetup -q luksFormat --type luks2 --key-file /root/key $D; "
            "cryptsetup open --key-file /root/key $D data; "
            "cryptsetup refresh --disable-keyring --key-file /root/key data; "
            f"mkfs.ext4 -q /dev/mapper/data; mkdir -p {MNT}; "
            f"mount /dev/mapper/data {MNT}"
        )
    if spec.get("before"):
        vm.must(str(spec["before"]))
    if spec.get("ending") == "lid":
        # What the decoy's desktop runs and holds, for the log only.
        log(
            "decoy desktop",
            vm.ssh(
                "pgrep -af 'powerdevil|plasmashell'; "
                "systemd-inhibit --list --no-legend",
                60,
            ).stdout,
        )
    log(
        "archive",
        archive.name,
        run(["sha256sum", str(archive)], capture_output=True).stdout.split()[0],
    )
    if not spec.get("volume_script"):
        vm.put(archive.read_bytes(), f"{MNT}/release.tar.gz")
        vm.must(unpack_command(archive.name))
    if spec.get("collector"):
        collector(vm)
    if spec.get("ubuntu"):
        # A running snapd holds its state: the clone refuses and names the
        # way to stop it, then copies once it is stopped.
        vm.must(SNAPD_STAYS)
        busy = vm.ssh(f"cd / && {MNT}/nails init --clone", 300, stdin="")
        if busy.returncode == 0 or "(clone-busy)" not in busy.stdout + busy.stderr:
            raise CellFailed(f"the clone did not refuse a running snapd: {busy}")
        vm.must(
            "systemctl unset-environment SNAPD_STANDBY_WAIT && "
            "systemctl is-active -q snapd.service && "
            "systemctl stop snapd.socket snapd.service"
        )
    # No periodic job of the decoy's own may write inside the setup window.
    vm.must(quiet_command())
    vm.must(still_active_command())
    added = f" --with {spec['with']}" if spec.get("with") else ""
    clone = f"{MNT}/nails init --clone{added}"
    aged = access_times(vm, spec, images)

    def snapshot(name: str) -> str:
        """The snapshot, which reads every directory, without access times
        where the cell compares those."""
        script = SNAPSHOT.format(name=name)
        return str(aged.at.quiet(script)) if aged else script

    if aged:
        # Before the control, which then reads the file as the clone does.
        vm.must(APT_SAYS_NO)
        aged.hold()
        clone = aged.at.watched(clone)
        idle = aged.control()
        aged.watch_devices()
        begun = aged.age()
    # The setup window: every file of the decoy's root file system, with
    # its change and modification times, before and after init --clone.
    vm.must("sync; " + snapshot("before"))
    vm.must(
        f"cd / && {clone}",
        1800,
        stdin=f"{HIDDEN_PASSWORD}\n{HIDDEN_PASSWORD}\n",
    )
    vm.must("sync; " + snapshot("after"))
    if spec.get("ubuntu") and not images:
        # snapd runs on every start of a default Ubuntu, and its audit socket
        # once made `check` and `activate` refuse there. Only the copy needs
        # it stopped, so the entry comes with it running. The image's snapd
        # may be too old for that socket, or end with no snap installed: a
        # second program holds one for certain.
        vm.must("systemctl start snapd.socket snapd.service")
        vm.must(
            "systemd-run --quiet --unit=cell-audit-sender "
            f"python3 -c {shlex.quote(AUDIT_SENDER)}; sleep 2"
        )
    if aged:
        aged.judge("init --clone", aged.stamped(), idle)
        aged.tell_devices()
        aged.drop()
    vm.must(LAYOUT)
    moved = changed(vm.must("cat /run/cell-before"), vm.must("cat /run/cell-after"))
    (work / "setup-window.txt").write_text("\n".join(sorted(moved)) + "\n")
    log("setup window", f"{len(moved)} entries changed: {sorted(moved)[:20]}")
    # A clock convention the clone did not take: activate must carry it.
    # Switched while running, the kernel still writes UTC into the hardware
    # clock while NTP holds it synced (it learns "local" at boot only), and
    # the entry rightly refuses a clock that moves. Setting the time by hand
    # ends that sync.
    vm.must('timedatectl set-ntp false && date -s "@$(date +%s)"')
    vm.must("timedatectl set-local-rtc 1 && timedatectl set-timezone " + ZONE)
    # Not install(1): with SELinux it labels by path, and below /run that is
    # var_run_t. A plain new file takes the label of its folder.
    vm.must(
        f"set -e; f={MNT}/usr/local/sbin/cell-probe; cat > $f; chmod 755 $f",
        stdin=probe(spec),
    )
    vm.must(
        f"set -e; cat > {MNT}/etc/systemd/system/cell-probe.service; "
        f"mkdir -p {MNT}/etc/systemd/system/multi-user.target.wants; "
        "ln -s ../cell-probe.service "
        f"{MNT}/etc/systemd/system/multi-user.target.wants/cell-probe.service; "
        f"touch {MNT}/etc/cell-marker; "
        + (f"touch {MNT}/etc/cell-posture; " if spec.get("posture") else "")
        + (f"touch {MNT}/etc/cell-verbs; " if spec.get("verbs") else "")
        + (
            f"echo {spec['ending']} > {MNT}/etc/cell-ending; "
            if spec.get("ending")
            else ""
        )
        + "sync",
        stdin=UNIT,
    )
    if spec.get("ending") == "lid":
        vm.must(
            f"set -e; f={MNT}/usr/local/sbin/cell-lid; cat > $f; chmod 755 $f",
            stdin=LID,
        )
    # The volume has a LUKS header on its partition: activate asks the
    # settings to accept that (visible-header).
    vm.must(
        f"set -e; mkdir -p {MNT}/etc/nails; "
        f"echo accept-visible-header >> {MNT}/etc/nails/kexec.conf; sync"
    )
    if spec.get("setup"):
        vm.must(str(spec["setup"]))
    if spec.get("upgrade"):
        before = vm.must("uname -r").strip()
        vm.must("export DEBIAN_FRONTEND=noninteractive; " + str(spec["upgrade"]), 1800)
        restart(vm, before)
        vm.must(OPEN)
    whole = bool(spec.get("fedora"))
    if images:
        qmp = take_images(vm, qmp, images, whole)
    if spec.get("pvpanic"):
        # The control for the probe's judgement: this kernel binds both.
        vm.must(f'test "$({PVPANIC_STATE})" = bound,bound,')
    decoy = {
        "release": vm.must("uname -r").strip(),
        "hostkey": vm.must(
            "sha256sum < /etc/ssh/ssh_host_ed25519_key.pub | cut -c1-16"
        ).strip(),
    }
    if aged:
        qmp, ordinary = ordinary_power_off(vm, qmp, aged)
    move = moves(spec, images)
    if move:
        vm.must("cat > /run/cell-move", stdin=MOVE)
        vm.ssh("systemd-run --unit=cell-move sh -e /run/cell-move", timeout=60)
        follow(qmp, vm.port)
        time.sleep(20)
        vm.wait_ssh(300)
        vm.must("! systemctl is-failed -q cell-move")
    decoy |= decoy_identity(vm.must(IDENTITY, 300), move)
    log("decoy", json.dumps(decoy))
    eject_seed(vm, qmp)
    # The session window starts at the kernel's kexec line, a notice, which
    # Arch's default console level hides.
    vm.must("dmesg -n 8")
    if spec.get("refuse"):
        if wrong := setup_verdict(moved):
            raise CellFailed("; ".join(wrong))
        refused(vm, str(spec["refuse"]), work)
        return
    if spec.get("ubuntu") and not images:
        snapd = vm.ssh("systemctl is-active snapd.service").stdout.strip()
        senders = vm.must(AUDIT_SENDERS).split()
        log(f"snapd is {snapd}, ports of audit senders: {senders}")
    # Before any other `check`: a first one could leave what a second does not.
    if spec.get("unchanged") and not images:
        if wrong := kexec_guide.unchanged(vm, DECOY_PASSWORD, work):
            raise CellFailed("; ".join(wrong))
    # The readiness report first, as the guide says: it must say ready.
    ready = vm.ssh(f"systemd-run --scope --quiet {MNT}/nails check 2>&1", timeout=600)
    (work / "check.log").write_text(ready.stdout)
    if ready.returncode != 0:
        raise CellFailed(f"check ended {ready.returncode}: {ready.stdout.strip()}")
    if spec.get("daily"):
        daily(vm, work)
    if not images and (wrong := guide(vm, spec, archive, work)):
        raise CellFailed("; ".join(wrong))
    # The session window: cleared from the serial reader the moment the
    # kexec shows, read once the hidden system has powered off (QEMU stays
    # with -no-shutdown), so it cannot be missed.
    opened: list[str] = []

    def at_kexec(line: str) -> None:
        if not opened and (KEXEC in line or "Linux version" in line):
            clear(qmp)
            opened.append(f"{time.time():.3f} {line.strip()}")
            if spec.get("stuck"):
                # The restart pauses QEMU as a power-off does, with the
                # session's screen in memory.
                qmp.call("set-action", reboot="shutdown")

    activate = f"systemd-run --scope --quiet {MNT}/nails activate"
    entered = len(vm.lines)
    if aged:
        aged.hold()
        activate = aged.at.watched(f"{MNT}/nails activate")
        aged.show_devices()
        begun = aged.age()
    enter = (
        f"nohup sh -c {shlex.quote(f'echo yes | {activate}; echo activate-ended=$?')}"
    )
    if aged:
        enter = aged.at.quiet(enter)
    if spec.get("daily"):
        entry = f"{daily_command('activate', 'yes' + chr(10))}; echo activate-ended=$?"
        enter = f"nohup sh -c {shlex.quote(entry)}"
    if spec.get("keyring") and not images:
        entry = kexec_guide.keyring_entry(vm, DECOY_PASSWORD, DAILY_PASSPHRASE)
        enter = f"nohup sh -c {shlex.quote(f'{entry}; echo activate-ended=$?')}"
    vm.on_line.append(at_kexec)
    # The ending: the host's time of the probe's ready line, and for the
    # chord the keys, twice 0.5 s apart.
    times: dict[str, float] = {}
    # Whether the clock's alarm is on, at the ending's start and the power-off.
    alarm: list[bool] = []

    def press() -> None:
        time.sleep(1)
        for _ in range(2):
            qmp.call(
                "send-key", keys=[{"type": "qcode", "data": k} for k in CHORD_KEYS]
            )
            time.sleep(0.5)

    def at_ending(line: str) -> None:
        if "ready" not in times and line.rstrip().endswith("PROBE ready-ending"):
            # The alarm the probe set is on: what is read at the power-off
            # counts for nothing without that.
            qmp.call("stop")
            alarm.append(alarm_on(qmp))
            qmp.call("cont")
            times["ready"] = time.time()
            if spec.get("ending") == "chord":
                threading.Thread(target=press, daemon=True).start()

    def at_stuck(line: str) -> None:
        if line.rstrip().endswith("PROBE stuck-ready"):
            times["ready"] = time.time()

    if spec.get("ending"):
        vm.on_line.append(at_ending)
    if spec.get("stuck"):
        vm.on_line.append(at_stuck)
    crypt_files = vm.must(CRYPT_FILES) if spec.get("calamares") else ""
    store = vm.vars.read_bytes()
    started = len(vm.lines)
    vm.ssh(f"{enter} > /run/activate.log 2>&1 < /dev/null &", timeout=60)
    end = time.time() + 1800
    # What activate said, and when its end was read.
    said, ended = "", 0.0
    while True:
        status = qmp.call("query-status")
        if isinstance(status, dict) and status.get("status") == "shutdown":
            break
        if vm.wait_exit(5) is not None:
            raise CellFailed("QEMU ended before the guest powered off")
        if time.time() > end:
            raise CellFailed("the guest did not power off within 30 minutes")
        if restarted(vm.lines[started:]):
            raise CellFailed(
                "the session's end restarted the machine instead of powering it off"
            )
        if opened:
            continue
        # Once the end is read the clock runs on, whether ssh answers or not.
        if "activate-ended=" not in said:
            try:
                read = aged.at.quiet(READ_LOG) if aged else READ_LOG
                said = vm.ssh(read, timeout=20).stdout
            except subprocess.TimeoutExpired:
                continue
            ended = time.time()
        if stuck := entry_wrong(said, time.time() - ended):
            (work / "activate.log").write_text(said)
            try:
                log("the decoy's journal", vm.ssh(LOGGED, timeout=60).stdout)
            except subprocess.TimeoutExpired:
                log("the decoy's journal", "ssh does not answer")
            raise CellFailed(stuck)
    session = dirty(qmp) if opened else None
    log(
        "session window",
        f"opened {opened[0] if opened else None}, "
        f"closed {time.time():.3f} at the power-off, {session} bytes",
    )
    screen: set[str] = set()
    if spec.get("posture") or spec.get("ending") or spec.get("stuck"):
        alarm.append(alarm_on(qmp))
        log("the clock's wake alarm", str(alarm))
        memory = work / "memory.elf"
        dump = {"paging": False, "protocol": f"file:{memory}"}
        qmp.call("dump-guest-memory", **dump)
        screen = screen_words(memory)
        if spec.get("ending"):
            took = qmp.off - times["ready"] if qmp.off and "ready" in times else None
            log("the ending", took, "s from ready to off")
            for line in screen_lines(memory)[-12:]:
                log("the ending's screen", line)
        if spec.get("stuck"):
            for line in screen_lines(memory, LAST_RESORT)[-25:]:
                log("the hung power-off's screen", line)
        memory.unlink()
    quit_qemu(vm, qmp)
    if aged:
        aged.log_shown("the entry", entered)
        new = aged.denials("the entry", entered) - aged.usual
        aged.wrong += [f"the entry caused the denial {one}" for one in sorted(new)]
        aged.judge_session(name, aged.on_the_drive(begun), ordinary)
    if images:
        keep_image(vm, images, "after", whole)
    found = probe_results(vm.lines[started:])
    (work / "probe.json").write_text(json.dumps(found, indent=1))
    log("probe", json.dumps(found))
    wrong = (
        verdict(found, wants(spec, decoy))
        + (
            selinux_wrong(found, spec.get("denials", KNOWN_DENIALS))  # type: ignore[arg-type]
            if spec.get("fedora")
            else []
        )
        + setup_verdict(moved)
        + session_verdict(session, opened[0] if opened else None)
        + store_verdict(store, vm.vars.read_bytes())
        + (alarm_wrong(screen) if spec.get("posture") else [])
        + (clock_wrong(alarm, bool(spec.get("ending"))) if alarm else [])
        + (
            ending_wrong(vm.lines[started:], screen, times.get("ready"), qmp.off)
            if spec.get("ending")
            else []
        )
        + (
            stuck_wrong(screen, times.get("ready"), qmp.off)
            if spec.get("stuck")
            else []
        )
        + (["no session data"] if images and "session-data" not in found else [])
        + (aged.wrong if aged else [])
    )
    if wrong:
        raise CellFailed("; ".join(wrong))
    if spec.get("calamares"):
        # And back: the decoy starts as before, its files as it left them.
        qmp = start_again(vm, clock=ZONE)
        vm.must(kexec_calamares.INSTALLED)
        if vm.must(CRYPT_FILES) != crypt_files:
            raise CellFailed("the decoy's crypttab, key file or /boot changed")
        settled(vm)
        power_off(vm, qmp)


#: The files the encrypted decoy starts by, by their contents.
CRYPT_FILES = (
    "sha256sum /etc/crypttab /etc/fstab /crypto_keyfile.bin "
    "$(find /boot -xdev -type f | LC_ALL=C sort)"
)


def start_again(vm: VM, clock: str | None = None) -> Qmp:
    """Start the machine again after QEMU ended, and wait for the decoy."""
    vm.start(clock)
    qmp = Qmp(vm.work / "qmp.sock")
    qmp.call("block-dirty-bitmap-add", node="d0", name=BITMAP, granularity=65536)
    vm.wait_ssh(900)
    return qmp


def install_encrypted(vm: VM, qmp: Qmp, data: str) -> Qmp:
    """Install the decoy onto the second disk as Calamares does, make that
    disk the decoy's and give the machine a new, empty second disk."""
    kexec_calamares.install(vm)
    power_off(vm, qmp)
    vm.disk1.replace(vm.disk0)
    run(["qemu-img", "create", "-q", "-f", "qcow2", str(vm.disk1), data])
    vm.passphrase = kexec_calamares.PASSPHRASE
    fresh = start_again(vm)
    vm.must(kexec_calamares.INSTALLED)
    return fresh


#: The page and the heading above the line that opens the volume each day.
DAILY_PAGE = Path(__file__).resolve().parents[1] / "docs" / "kexec-preview.md"
DAILY_HEADING = "### Each day: the line that opens the volume"
#: The passphrase typed at it, and the script that holds it on the decoy.
DAILY_PASSPHRASE = "daily-volume-pw-3"
DAILY = "/run/cell-daily"
#: Lets the account run sudo without a password. sudo takes the last rule that
#: fits, so the name sorts after the account's own file.
DAILY_SUDO = "/etc/sudoers.d/zz-cell-op"
#: Where the stand-in for the desktop mounts the volume.
DESKTOP = "/run/cell-desktop"


def daily_line(page: str, partition: str, verb: str) -> str:
    """The first command block under :data:`DAILY_HEADING` of ``page``, as it
    stands there but for the partition and, for ``check``, the verb."""
    under = page.split(f"\n{DAILY_HEADING}\n")
    if len(under) != 2:
        raise CellFailed(f"the page has {len(under) - 1} headings {DAILY_HEADING!r}")
    block = re.search(r"^```bash\n(.*?)^```$", under[1].split("\n### ")[0], re.M | re.S)
    line = block[1] if block else ""
    if "/dev/sdX2" not in line or line.count("nails activate") != 1:
        raise CellFailed(f"the page's daily line is not one the cell knows: {line!r}")
    line = line.replace("/dev/sdX2", partition)
    return line.replace("nails activate", f"nails {verb}")


def daily_command(verb: str, answer: str = "") -> str:
    """The daily line for ``verb`` from the login shell of the decoy's
    ordinary account, with the passphrase and ``answer`` on its input."""
    typed = shlex.quote(f"{DAILY_PASSPHRASE}\n{answer}")
    script = f"{DAILY}-{verb}"
    return f'printf %s {typed} | runuser -l op -c "$(cat {script})"'


def daily_wrong(output: str, left: str) -> list[str]:
    """What the daily line with ``check`` gets wrong: its report must be ready
    and nothing of the volume may be ``left`` open or mounted."""
    wrong = []
    if not re.search(r"^Ready: ", output, re.M):
        wrong.append(f"the daily line's check is not ready: {output.strip()}")
    if left.strip():
        wrong.append(f"the daily line left the volume open: {left.strip()}")
    return wrong


def daily_closing(output: str) -> list[str]:
    """The commands that the daily line prints when it cannot close the
    volume, which must be loud and name where the volume is mounted."""
    commands = re.findall(r"^.*: +(sudo .+)$", output, re.M)
    if "STILL OPEN" not in output or DESKTOP not in output or len(commands) != 2:
        raise CellFailed(
            f"the daily line does not say how to close a held volume: {output.strip()}"
        )
    return commands


def daily_refused(output: str) -> None:
    """The check of a held volume must refuse it for the desktop's mount."""
    if not re.search(r"^refused +mount-elsewhere: ", output, re.M):
        raise CellFailed(
            f"check does not refuse a volume mounted elsewhere too: {output.strip()}"
        )


def daily_left(vm: VM) -> str:
    """What of the volume is open or mounted, in any mount namespace. Processes
    come and go during the search, so its own status says nothing. The last
    command does: a decoy that could not be asked has not closed the volume."""
    return vm.must(
        "ls /dev/mapper/data 2>/dev/null; "
        "grep -l '/dev/mapper/data' /proc/[0-9]*/mountinfo 2>/dev/null; "
        "grep -q . /proc/1/mountinfo"
    )


def daily_held(vm: VM, work: Path) -> None:
    """The daily line with ``check`` while the desktop mounts the volume as
    soon as it is open: the check refuses, the line cannot close the volume,
    and the commands it prints then do."""
    vm.must(
        f"mkdir -p {DESKTOP}; nohup sh -c 'for i in $(seq 1200); do "
        f"[ -e /dev/mapper/data ] && mount /dev/mapper/data {DESKTOP} && exit; "
        "sleep 0.1; done' > /dev/null 2>&1 &"
    )
    done = vm.ssh(f"{daily_command('check')} 2>&1", timeout=600)
    (work / "daily-held.log").write_text(done.stdout)
    log("the daily line with a held volume", done.stdout.strip())
    daily_refused(done.stdout)
    for command in daily_closing(done.stdout):
        vm.must(f"runuser -l op -c {shlex.quote(command)}")
    if left := daily_left(vm).strip():
        raise CellFailed(f"the printed commands left the volume open: {left}")


def daily(vm: VM, work: Path) -> None:
    """Close the volume, then run the page's daily line with ``check``, once
    alone and once with the volume held. The script for the entry stays for
    the caller."""
    disk = vm.must("lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}'").strip()
    vm.must(
        f"set -e; cryptsetup luksAddKey --key-file /root/key {disk} /dev/stdin; "
        f"echo 'op ALL=(ALL:ALL) NOPASSWD: ALL' > {DAILY_SUDO}; "
        f"chmod 440 {DAILY_SUDO}; "
        f"umount {MNT}; cryptsetup close data",
        stdin=DAILY_PASSPHRASE,
    )
    page = DAILY_PAGE.read_text(encoding="utf-8")
    for verb in ("check", "activate"):
        vm.must(f"cat > {DAILY}-{verb}", stdin=daily_line(page, disk, verb))
    vm.must(f"cat {DAILY}-check; sudo --version | head -n 1")
    confined = vm.ssh(
        "grep -w unshare /sys/kernel/security/apparmor/profiles; "
        "sysctl kernel.apparmor_restrict_unprivileged_userns"
    )
    log("AppArmor", confined.stdout.strip())
    done = vm.ssh(f"{daily_command('check')} 2>&1", timeout=600)
    (work / "daily-check.log").write_text(done.stdout)
    log("the daily line with check", str(done.returncode), done.stdout.strip())
    if wrong := daily_wrong(done.stdout, daily_left(vm)):
        denied = vm.ssh("dmesg | grep -i 'apparmor=.DENIED' | tail -n 20").stdout
        raise CellFailed(
            "; ".join([*wrong, f"AppArmor: {denied.strip() or 'nothing'}"])
        )
    daily_held(vm, work)


def guide(vm: VM, spec: Mapping[str, object], archive: Path, work: Path) -> list[str]:
    """What fails of the guide's volume in the keyring and of its update, where the
    cell is marked for them. The volume ends open and ready for the entry."""
    wrong = []
    if spec.get("keyring"):
        disk = vm.must("lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}'")
        wrong += kexec_guide.keyring(
            vm, disk.strip(), DECOY_PASSWORD, DAILY_PASSPHRASE, work
        )
    if spec.get("update"):
        wrong += kexec_guide.update(vm, programs(archive), DECOY_PASSWORD, work)
    return wrong


def restart(vm: VM, before: str) -> None:
    """Restart the decoy and wait until it runs a kernel other than
    ``before``."""
    vm.ssh("nohup sh -c 'sleep 2; systemctl reboot' > /dev/null 2>&1 &", timeout=60)
    end = time.time() + 900
    while time.time() < end:
        time.sleep(10)
        try:
            now = vm.ssh("uname -r", timeout=20)
        except subprocess.TimeoutExpired:
            continue
        if now.returncode == 0 and now.stdout.strip() not in ("", before):
            log("restarted into", now.stdout.strip())
            return
    raise CellFailed(f"the decoy did not restart into a kernel other than {before}")


def refused(vm: VM, refusal: str, work: Path) -> None:
    """``activate`` must refuse with ``refusal`` and the decoy stay up."""
    done = vm.ssh(
        "echo yes | systemd-run --scope --quiet "
        f"{MNT}/nails activate 2>&1; echo activate-ended=$?",
        timeout=600,
    )
    (work / "activate.log").write_text(done.stdout)
    log("activate", done.stdout.strip())
    wrong = refusal_wrong(done.stdout, refusal)
    if vm.wait_exit(1) is not None or vm.ssh("true", timeout=30).returncode != 0:
        wrong.append("the decoy did not stay up")
    if wrong:
        raise CellFailed("; ".join(wrong))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ci.kexec_distro")
    sub = parser.add_subparsers(dest="verb", required=True)
    runner = sub.add_parser("run")
    runner.add_argument("cell", choices=sorted(DISTROS))
    runner.add_argument("--archive", type=Path, required=True)
    runner.add_argument("--work", type=Path, required=True)
    runner.add_argument(
        "--images", type=Path, help="keep the decoy's images here for the oracle"
    )
    args = parser.parse_args(argv)
    try:
        cell(args.cell, args.archive, args.work, args.images)
    except (CellFailed, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        log("FAIL", args.cell, e)
        return 1
    finally:
        # Only the logs are kept: the disks and the firmware store are large.
        for pattern in ("*.qcow2", "*.fd", "*.iso", "id", "id.pub"):
            for path in args.work.glob(pattern):
                path.unlink()
    log("PASS", args.cell)
    return 0


if __name__ == "__main__":
    sys.exit(main())
