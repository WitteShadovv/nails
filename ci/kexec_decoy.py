"""The checks cell of the kexec lane: one Debian decoy, booted once, with
what the kept checks must refuse and what ``verify`` must find.

``ci/kexec_distro.py`` boots the cloud image and calls :func:`cell` for a cell
marked ``checks``. It clones nothing and enters nothing: ``check`` and
``activate`` run from an unlocked volume, and every step's findings are
collected, so one run names them all.

1. **Refusals.** Every fault of :data:`FAULTS` is set up at once. ``check``
   and ``activate`` must refuse each by its identifier. Then the faults go
   one at a time by the remedy the program printed (:attr:`Fault.remedy`,
   which must stand in that text), and after each the fault's refusal must be
   gone and every other one still there. With none left, ``activate`` must get
   past the kept checks. With every fault there, ``init --clone`` must refuse
   by the same identifiers, ask for no password and leave the volume as it was.
2. **Warnings** of the same checks that block nothing (:data:`WARNINGS`).
3. **A recorded terminal.** With sudo set to log what it runs, ``check`` and
   ``activate`` must say that alone (:func:`recorded`).
4. **The attach gate.** The program runs from storage the decoy uses
   (:func:`gate_cases`) and must refuse, writing nothing there; from the
   volume of its own it must pass.
5. **A full volume** (:func:`filled`): both verbs refuse it before the
   question and leave it open, and pass it again once a file is deleted.
6. **verify** with no configuration, from the volume laid out as ``init``
   leaves it, must find a file that names the volume (:func:`unnamed`). Then
   live: exit 11 for a critical leftover, 10 for warnings and 0 on
   the cleaned decoy; and over a mounted disk image with the examiner's view:
   nothing on a clean one, every seeded trace on the other, exit 10 and 11,
   and not one byte of the image changed.

A row of the residue catalog that names this cell stands in :data:`ROWS`, and
the cell fails unless a step proved it (:class:`Findings`); a unit test of
nails-forensics holds the two lists together.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ci.kexec_distro import VM

MNT = "/run/data"

#: The residue catalog's rows this cell proves.
ROWS = (
    "persistent-journal",
    "classic-syslog",
    "auditd",
    "sudo-logfile",
    "sudo-io-log",
    "swap-hibernation",
    "crash-dumps",
    "locate-database",
    "shell-history",
    "nails-artifacts",
    "timesync-clock",
    "timer-stamps",
    "unattended-upgrades-run-at-the-switch",
    "lvm-metadata-archive",
    "udisks2-state",
    "crypttab-fstab",
    "luks-headers",
    "high-entropy-space",
    "container-candidates",
    "backend-tooling",
    "container-history",
)

#: The packages the faults and the storage cases need.
PACKAGES = (
    "cryptsetup python3-gi rsyslog auditd plocate btrfs-progs unattended-upgrades"
)


@dataclass(frozen=True)
class Line:
    """One line of ``check``'s report."""

    mark: str
    text: str
    fix: str = ""


def report(output: str) -> dict[str, list[Line]]:
    """``check``'s report by identifier. A text or fix may run over several
    lines; a line that starts no entry belongs to the one before it."""
    entries: list[list[str]] = []
    for raw in output.splitlines():
        if re.match(r"(Ready|Not ready): ", raw):
            break
        if re.match(r"(ready|warning|refused|skipped) +[^:]+: ", raw):
            entries.append([raw])
        elif entries:
            entries[-1].append(raw)
    out: dict[str, list[Line]] = {}
    for lines in entries:
        head = re.match(r"(\w+) +([^:]+): (.*)", "\n".join(lines), re.S)
        assert head
        text, _, fix = head[3].partition("\n         fix: ")
        out.setdefault(head[2], []).append(Line(head[1], text, fix))
    return out


@dataclass(frozen=True)
class Fault:
    """Something wrong with the decoy, and what the program says of it."""

    name: str
    #: The shell line that sets it up.
    setup: str
    #: The kept check that refuses it, and words of its text.
    check: str
    says: str
    #: Words the printed remedy must hold, and the line that follows it.
    remedy: str
    undo: str
    row: str
    #: The check of the window before the entry that refuses it too.
    window: str = ""


#: The second disk.
DISK = "$(lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}')"

#: A daily run's lock, taken as unattended-upgrade takes it (fcntl).
LOCK_HOLDER = (
    "import fcntl, time; f = open('/run/unattended-upgrades.lock', 'w'); "
    "fcntl.lockf(f, fcntl.LOCK_EX); time.sleep(3600)"
)

FAULTS: tuple[Fault, ...] = (
    Fault(
        name="a persistent journal",
        setup="mkdir -p /etc/systemd/journald.conf.d /var/log/journal; "
        "printf '[Journal]\\nStorage=persistent\\n' "
        "> /etc/systemd/journald.conf.d/10-persistent.conf; "
        "systemctl restart systemd-journald; journalctl --flush; "
        "logger 'cell: /run/data/nails activate'",
        check="decoy-persistence",
        says="systemd-journald keeps a persistent journal",
        remedy="Storage=volatile for journald",
        undo="printf '[Journal]\\nStorage=volatile\\n' "
        "> /etc/systemd/journald.conf.d/50-volatile.conf; "
        "systemctl restart systemd-journald; rm -rf /var/log/journal",
        row="persistent-journal",
        window="log-journal",
    ),
    Fault(
        name="a syslog daemon",
        setup="systemctl enable --now rsyslog.service",
        check="decoy-persistence",
        says="rsyslog is active",
        remedy="systemctl mask --now syslog.socket rsyslog.service",
        undo="systemctl mask --now syslog.socket rsyslog.service",
        row="classic-syslog",
        window="log-syslog",
    ),
    Fault(
        name="the audit daemon",
        setup="systemctl enable --now auditd.service",
        check="decoy-persistence",
        says="auditd is active",
        remedy="auditctl --signal stop",
        undo="systemctl disable auditd.service; systemctl mask auditd.service; "
        "auditctl --signal stop; "
        "for i in $(seq 30); do pgrep -x auditd > /dev/null || break; sleep 1; done",
        row="auditd",
        window="log-audit",
    ),
    Fault(
        name="a scheduled updatedb",
        setup="systemctl enable plocate-updatedb.timer; updatedb",
        check="locate-database",
        says="may run updatedb",
        remedy="sudo apt purge plocate",
        undo="DEBIAN_FRONTEND=noninteractive apt-get -q -y purge plocate",
        row="locate-database",
    ),
    Fault(
        name="a daily upgrade run",
        setup="systemd-run --quiet --unit cell-upgrade /usr/bin/python3 -c "
        f'"{LOCK_HOLDER}"; sleep 2',
        check="unattended-upgrade-run",
        says="a daily unattended-upgrade run is in progress",
        remedy="again",
        undo="systemctl stop cell-upgrade.service",
        row="unattended-upgrades-run-at-the-switch",
    ),
    Fault(
        name="a swap file",
        setup="fallocate -l 128M /swapfile; chmod 600 /swapfile; "
        "mkswap -q /swapfile; swapon /swapfile",
        check="swap",
        says="file-backed swap /swapfile",
        remedy="sudo swapoff /swapfile",
        undo="sudo swapoff /swapfile; rm /swapfile",
        row="swap-hibernation",
    ),
    Fault(
        name="a hibernation resume device",
        setup=f"stat -c '%Hr:%Lr' {DISK} > /sys/power/resume",
        check="swap",
        says="hibernation resume device is configured",
        remedy="sudo tee /etc/initramfs-tools/conf.d/resume",
        undo="echo 0:0 > /sys/power/resume",
        row="swap-hibernation",
    ),
    Fault(
        name="a crypttab line for the volume",
        setup="cp -a /etc/crypttab /run/crypttab; "
        f"U=$(cryptsetup luksUUID {DISK}1); "
        'echo "data UUID=$U none luks,noauto" >> /etc/crypttab',
        check="backend-entries",
        says="/etc/crypttab: 'data UUID=",
        remedy="Remove the line",
        undo="cp -a /run/crypttab /etc/crypttab",
        row="crypttab-fstab",
    ),
    Fault(
        name="a noauto fstab line for the volume",
        setup="cp -a /etc/fstab /run/fstab; "
        "echo '/dev/mapper/data /run/data ext4 noauto 0 0' >> /etc/fstab",
        check="backend-entries",
        says="/etc/fstab: '/dev/mapper/data /run/data ext4'",
        remedy="Earlier copies of the file can remain on the disk",
        undo="cp -a /run/fstab /etc/fstab",
        row="crypttab-fstab",
    ),
)


@dataclass
class Findings:
    """What went wrong, and the catalog rows that were proved."""

    wrong: list[str] = field(default_factory=list)
    proved: set[str] = field(default_factory=set)
    failed: set[str] = field(default_factory=set)

    def expect(self, holds: bool, what: str, *rows: str) -> None:
        """Note ``what`` when it does not hold; else the rows it proves."""
        if holds:
            self.proved |= set(rows)
        else:
            self.wrong.append(what)
            self.failed |= set(rows)

    def verdict(self) -> list[str]:
        """Every finding, and each row of :data:`ROWS` no step proved."""
        unproved = [r for r in ROWS if r not in self.proved or r in self.failed]
        return self.wrong + [f"catalog row {row} was not proved" for row in unproved]


def fault_wrong(
    checked: dict[str, list[Line]], fault: Fault, present: bool
) -> list[str]:
    """What ``check``'s report gets wrong about ``fault``: while it is there
    it is refused with its words, its remedy and its window's refusal, and
    once undone it is not."""
    refused = [x for x in checked.get(fault.check, []) if x.mark == "refused"]
    named = [x for x in refused if fault.says in x.text]
    window = [x for x in checked.get(fault.window, []) if x.mark == "refused"]
    wrong = []
    if present:
        if not named:
            wrong.append(f"{fault.check} does not refuse {fault.name}")
        elif fault.remedy not in named[0].fix:
            wrong.append(
                f"{fault.check}'s remedy lacks {fault.remedy!r}: {named[0].fix!r}"
            )
        if fault.window and not window:
            wrong.append(f"{fault.window} does not refuse {fault.name}")
    else:
        if named:
            wrong.append(f"{fault.check} still refuses {fault.name}, undone")
        if fault.window and window:
            wrong.append(f"{fault.window} still refuses {fault.name}, undone")
    return wrong


#: Options and commands no text may name: the program takes none of them.
GONE = re.compile(r"--allow-[a-z-]+|\bnails (?:recover|rehearse|discard)\b")


def activate_wrong(output: str, left: tuple[Fault, ...]) -> list[str]:
    """What ``activate``'s output gets wrong with ``left`` on the decoy: it
    must fail, refused by exactly the checks of ``left``."""
    wrong = []
    if status(output) in (0, -1):
        wrong.append(f"activate ended={status(output)}, want a failure")
    names = {fault.check for fault in left}
    last = re.search(r"refused by (.*) \(kept-check\)", output)
    refused = set(last[1].split(", ")) if last else set()
    if refused != names:
        wrong.append(f"activate is refused by {sorted(refused)}, want {sorted(names)}")
    wrong += [
        f"activate gives no line for {name}"
        for name in sorted(names)
        if not re.search(rf"^{re.escape(name)}: ", output, re.M)
    ]
    return wrong


#: The check of :data:`FAULTS` that only the entry refuses.
AT_THE_ENTRY = "unattended-upgrade-run"


def set_up_wrong(output: str, faults: tuple[Fault, ...]) -> list[str]:
    """What ``init --clone``'s output gets wrong with ``faults`` on the decoy:
    it must fail as ``check`` does, before it asks for the password."""
    wrong = []
    if status(output) in (0, -1) or "(init-not-ready)" not in output:
        wrong.append(f"init --clone ended={status(output)} without init-not-ready")
    if "new password for" in output:
        wrong.append("init --clone asked for a password")
    said = report(output)
    for fault in faults:
        if fault.check != AT_THE_ENTRY:
            wrong += fault_wrong(said, fault, True)
        elif [x.mark for x in said.get(fault.check, [])] != ["warning"]:
            wrong.append(f"init --clone does not only warn of {fault.name}")
    wrong += [
        f"init --clone does not say {words!r}"
        for words in ("logs hold the unlock", "unset HISTFILE")
        if words not in output
    ]
    return wrong


#: The account of the operator, who may run anything through sudo.
OPERATOR = "op"


def program(vm: VM, where: str, verb: str, *, sudo: bool = False) -> str:
    """The output of ``<where>/nails <verb>`` in a scope of its own, as root,
    answered ``no``, with its status in a last line ``ended=``. With ``sudo``
    the operator's account starts it, as a person does: only then does the
    program know whose shell to look at."""
    start = f"systemd-run --scope --quiet {where}/nails {verb}"
    if sudo:
        start = f"runuser -u {OPERATOR} -- sudo -n {start}"
    done = vm.ssh(
        f"cd / && echo no | {start} 2>&1; r=$?; echo; echo ended=$r",
        timeout=300,
    )
    return done.stdout


def status(output: str) -> int:
    """The status :func:`program` put in the output's last line."""
    ended = re.findall(r"^ended=(\d+)$", output, re.M)
    return int(ended[-1]) if ended else -1


#: Open the volume, its key kept out of the kernel's keyring.
OPEN = (
    f"set -e; D={DISK}; "
    "cryptsetup open --disable-keyring --key-file /root/key ${D}1 data; "
)


def prepare(vm: VM, programs: dict[str, bytes]) -> None:
    """The volume and two more file systems of the decoy's fstab on the second
    disk, with the programs on the volume."""
    vm.must(
        "export DEBIAN_FRONTEND=noninteractive; apt-get -q update && "
        f"apt-get -q install -y {PACKAGES}",
        1800,
    )
    # Quiet what would refuse on its own: the faults come one by one.
    vm.must(
        "systemctl disable --now apt-daily.timer apt-daily-upgrade.timer; "
        "systemctl stop apt-daily.service apt-daily-upgrade.service; "
        "mkdir -p /etc/systemd/coredump.conf.d; "
        "printf '[Coredump]\\nStorage=none\\nProcessSizeMax=0\\n' "
        "> /etc/systemd/coredump.conf.d/50-discard.conf; touch /etc/crypttab"
    )
    vm.must(
        f"set -e; D={DISK}; "
        "printf 'label: gpt\\nsize=3G\\nsize=2G\\nsize=1G\\n' | sfdisk -q $D; "
        "udevadm settle; head -c 64 /dev/urandom > /root/key; "
        "cryptsetup -q luksFormat --type luks2 --key-file /root/key ${D}1; "
        "mkfs.ext4 -q ${D}2; mkfs.btrfs -q ${D}3; mkdir -p /pool; udevadm settle; "
        'echo "UUID=$(blkid -s UUID -o value ${D}2) /srv ext4 defaults 0 2" '
        ">> /etc/fstab; "
        'echo "UUID=$(blkid -s UUID -o value ${D}3) /pool btrfs defaults 0 0" '
        ">> /etc/fstab; "
        "systemctl daemon-reload; mount /srv; mount /pool"
    )
    vm.must(
        f"{OPEN}mkfs.ext4 -q /dev/mapper/data; mkdir -p {MNT}; "
        f"mount /dev/mapper/data {MNT}"
    )
    for name, data in programs.items():
        vm.put(data, f"{MNT}/{name}")
    vm.must(
        f"set -e; id {OPERATOR} 2> /dev/null || useradd -m -s /bin/bash {OPERATOR}; "
        f"echo '{OPERATOR} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/{OPERATOR}; "
        f"chmod 440 /etc/sudoers.d/{OPERATOR}"
    )


def refusals(vm: VM, found: Findings) -> None:
    """Step 1: every fault at once, then one less after each remedy."""
    for fault in FAULTS:
        vm.must(fault.setup)
    left = FAULTS
    # What the faults leave, seen by verify while they last.
    code, payload = verify(vm, f"{MNT}/nails", "--deep")
    text = messages(payload)
    found.expect(code == 11, f"verify with a disk swap ends {code}, want 11")
    for row, words in {
        "swap-hibernation": "Swap can leak memory to persistent storage",
        "auditd": "[auditd]",
        "locate-database": "[locate-database]",
        "persistent-journal": 'referencing the tool name ("nails")',
    }.items():
        found.expect(words in text, f"verify does not report {words!r}: {text}", row)
    before = vm.must(f"sync; {LISTING.format(MNT)}")
    output = program(vm, MNT, "init --clone")
    wrong = set_up_wrong(output, FAULTS)
    found.expect(not wrong, f"{'; '.join(wrong)}\n{output}")
    after = vm.must(f"sync; {LISTING.format(MNT)}")
    found.expect(
        before == after,
        f"a refused init --clone changed the volume, from\n{before}\nto\n{after}",
    )
    while True:
        at = f"with {len(left)} faults: "
        output = program(vm, MNT, "check")
        checked = report(output)
        found.expect(status(output) > 0, f"{at}check ends {status(output)}")
        for fault in FAULTS:
            wrong = fault_wrong(checked, fault, fault in left)
            found.expect(not wrong, at + "; ".join(wrong), fault.row)
        # A logger that is off leaves its files: auditd's stay to the end,
        # and the journal's go with its remedy.
        old = "".join(x.text for x in checked.get("old-records", []))
        journal = any(fault.window == "log-journal" for fault in left)
        found.expect(
            "/var/log/audit" in old and ("/var/log/journal" in old) == journal,
            f"{at}check does not name the logs that are left: {old!r}",
        )
        named = sorted(set(GONE.findall(output)))
        found.expect(not named, f"{at}check names what the program refuses: {named}")
        entered = program(vm, MNT, "activate")
        wrong = activate_wrong(entered, left)
        found.expect(not wrong, f"{at}{'; '.join(wrong)}\n{entered}")
        if not left:
            return
        vm.must(left[0].undo)
        left = left[1:]


@dataclass(frozen=True)
class Warned:
    """A setting that a kept check warns of and lets pass."""

    setup: str
    check: str
    says: str
    undo: str
    row: str


WARNINGS = (
    Warned(
        setup="echo 'Defaults logfile=/var/log/sudo.log' > /etc/sudoers.d/cell-log",
        check="decoy-persistence",
        says="sudoers sets logfile=/var/log/sudo.log",
        undo="rm /etc/sudoers.d/cell-log",
        row="sudo-logfile",
    ),
    Warned(
        setup="mkdir -p /var/crash; "
        "cat /proc/sys/kernel/core_pattern > /run/core_pattern; "
        "echo /var/crash/core.%p > /proc/sys/kernel/core_pattern",
        check="decoy-persistence",
        says="kernel.core_pattern writes core dumps to the decoy disk",
        undo="cat /run/core_pattern > /proc/sys/kernel/core_pattern",
        row="crash-dumps",
    ),
    Warned(
        setup=f"cp -a /home/{OPERATOR}/.bashrc /run/bashrc; "
        f"echo \"PROMPT_COMMAND='history -a'\" >> /home/{OPERATOR}/.bashrc",
        check="incremental-history-flush",
        says="history -a",
        undo=f"cp -a /run/bashrc /home/{OPERATOR}/.bashrc",
        row="shell-history",
    ),
    Warned(
        setup="mkdir -p /etc/lvm/archive; echo x > /etc/lvm/archive/hvg_00000-1.vg",
        check="residue-catalog",
        says="lvm-metadata-archive (/etc/lvm/archive)",
        undo="rm -r /etc/lvm/archive",
        row="lvm-metadata-archive",
    ),
    Warned(
        setup="mkdir -p /var/lib/udisks2; echo x > /var/lib/udisks2/drive.conf",
        check="residue-catalog",
        says="udisks2-state (/var/lib/udisks2)",
        undo="rm -r /var/lib/udisks2",
        row="udisks2-state",
    ),
)


def warned(checked: dict[str, list[Line]], entry: Warned) -> bool:
    """Whether ``check`` warns of ``entry`` with its words."""
    lines = checked.get(entry.check, [])
    return any(x.mark == "warning" and entry.says in x.text for x in lines)


def held(vm: VM, found: Findings) -> None:
    """Step 1a: a program that stands on the volume is named before the
    question, since the volume could not be closed, and then no more."""
    vm.must(
        f"systemd-run --quiet --unit cell-holder --working-directory={MNT} sleep 3600"
    )
    line = report(program(vm, MNT, "check")).get("volume-busy", [])
    text = "".join(x.text for x in line)
    found.expect(
        [x.mark for x in line] == ["refused"] and "sleep (process " in text,
        f"check does not name the program that stands on the volume: {line}",
    )
    entered = program(vm, MNT, "activate")
    found.expect(
        status(entered) > 0 and "sleep (process " in entered,
        f"activate does not name the program that stands on the volume: {entered}",
    )
    vm.must("systemctl stop cell-holder.service")
    line = report(program(vm, MNT, "check")).get("volume-busy", [])
    found.expect(not line, f"check still finds the volume busy: {line}")


def linked(vm: VM, found: Findings) -> None:
    """Step 1b: a link on the decoy's PATH that leads to the program."""
    link = "/usr/bin/nails"
    for made in (True, False):
        vm.must(f"ln -s {MNT}/nails {link}" if made else f"rm {link}")
        lines = report(program(vm, MNT, "check")).get("binary-location", [])
        warned = any(x.mark == "warning" and link in x.text for x in lines)
        found.expect(
            warned == made, f"check with the link there ({made}) says: {lines}"
        )


def warnings(vm: VM, found: Findings) -> None:
    """Step 2: each warning is there with its setting on and gone with it."""
    for entry in WARNINGS:
        vm.must(entry.setup)
    checked = report(program(vm, MNT, "check", sudo=True))
    for entry in WARNINGS:
        lines = checked.get(entry.check)
        what = f"{entry.check} does not warn of {entry.says!r}: {lines}"
        found.expect(warned(checked, entry), what, entry.row)
    # A core the kernel writes there, for verify to find.
    vm.must(
        "sh -c 'ulimit -c unlimited; kill -SEGV $$'; sync; "
        'test -n "$(ls -A /var/crash)"'
    )
    for entry in WARNINGS:
        vm.must(entry.undo)
    checked = report(program(vm, MNT, "check", sudo=True))
    for entry in WARNINGS:
        what = f"{entry.check} still warns of {entry.says!r}, undone"
        found.expect(not warned(checked, entry), what, entry.row)


#: What no line may name that a record of the terminal keeps: recorded.rs
#: holds its refusal to checks.rs's ``WITHHELD``.
WITHHELD = ("other system", "hidden", "protected", "written", "nails", "decoy")


#: All that each verb may say there: ``check`` its report, ``activate`` a line.
RECORDED = r"sudo is set to record this terminal \([^)\n]*log_output[^)\n]*\); [^\n]*"
ALONE = {
    "check": rf"refused +terminal-recorded: {RECORDED}\n +fix: [^\n]+\n"
    r"Not ready: 1 refused, 0 not checked\.[^\n]*",
    "activate": rf"{RECORDED} \(terminal-recorded\)\n +fix: [^\n]+",
}


def recorded_wrong(verb: str, output: str) -> list[str]:
    """What ``verb``'s output gets wrong while sudo is set to log the output
    of what it runs: it must fail with that one refusal and name nothing."""
    wrong = []
    if status(output) in (0, -1):
        wrong.append(f"ended={status(output)}, want a failure")
    said = re.sub(r"^ended=\d+$", "", output, flags=re.M).strip()
    if not re.fullmatch(ALONE[verb], said):
        wrong.append(f"not the one refusal terminal-recorded: {said!r}")
    named = [word for word in WITHHELD if word in said.lower()]
    if named:
        wrong.append(f"the record would hold {named}")
    return wrong


def recorded(vm: VM, found: Findings) -> None:
    """Step 3: sudo's I/O logging refuses before anything else is said, and
    no longer once the setting is gone."""
    vm.must("echo 'Defaults log_output' > /etc/sudoers.d/cell-io")
    for verb in ("check", "activate"):
        wrong = recorded_wrong(verb, program(vm, MNT, verb))
        what = f"{verb} with sudo's log_output: {'; '.join(wrong)}"
        found.expect(not wrong, what, "sudo-io-log")
    vm.must("rm /etc/sudoers.d/cell-io")
    after = program(vm, MNT, "check")
    what = f"check still refuses sudo's log_output, undone: {after}"
    found.expect("terminal-recorded" not in after, what, "sudo-io-log")


@dataclass(frozen=True)
class Case:
    """The program run from storage that is no volume of its own."""

    name: str
    setup: str
    #: Where the program lies, and the refusal with its words.
    at: str
    refusal: str
    says: str
    undo: str
    #: The file of the decoy that holds the storage: compared byte by byte.
    image: str = ""


#: Keeps the kernel from filling an ext4 file system in after its first mount,
#: which would change its image behind the comparison.
EAGER = "-E lazy_itable_init=0,lazy_journal_init=0"


def gate_cases() -> tuple[Case, ...]:
    """The storage the attach gate, the volume rule and the stack refuse."""
    return (
        Case(
            name="a folder of a decoy file system",
            setup="mkdir -p /srv/x",
            at="/srv/x",
            refusal="hidden-volume",
            says="it is the filesystem this computer mounts at /srv per /etc/fstab",
            undo="rm -r /srv/x",
        ),
        Case(
            name="a bind mount of a decoy folder",
            setup="mkdir -p /srv/b /mnt/bind; mount --bind /srv/b /mnt/bind",
            at="/mnt/bind",
            refusal="volume-mount",
            says="from the volume's own mount",
            undo="umount /mnt/bind",
        ),
        Case(
            name="a btrfs subvolume of a decoy file system",
            setup="btrfs -q subvolume create /pool/vol; mkdir -p /mnt/sub; "
            "mount -o subvol=vol $(findmnt -no SOURCE /pool) /mnt/sub",
            at="/mnt/sub",
            refusal="volume-mount",
            # btrfs gives a file another device number than its mount.
            says="is not on the mount that holds its path",
            undo="umount /mnt/sub",
        ),
        Case(
            name="an unencrypted image file on a decoy file system",
            setup="truncate -s 64M /srv/plain.img; "
            f"mkfs.ext4 -q {EAGER} /srv/plain.img; "
            "mkdir -p /mnt/plain; mount -o loop /srv/plain.img /mnt/plain",
            at="/mnt/plain",
            refusal="hidden-volume",
            says="it is an unencrypted image file (/srv/plain.img) on /srv",
            undo="umount /mnt/plain; rm /srv/plain.img",
            image="/srv/plain.img",
        ),
        Case(
            name="a LUKS container file on a decoy file system",
            setup="truncate -s 96M /srv/vault.bin; "
            "cryptsetup -q luksFormat --type luks2 --key-file /root/key "
            "/srv/vault.bin; "
            "cryptsetup open --disable-keyring --key-file /root/key "
            f"/srv/vault.bin box; mkfs.ext4 -q {EAGER} /dev/mapper/box; "
            "mkdir -p /mnt/box; mount /dev/mapper/box /mnt/box",
            at="/mnt/box",
            refusal="stack-disk",
            says="",
            undo="umount /mnt/box; cryptsetup close box; rm /srv/vault.bin",
            image="/srv/vault.bin",
        ),
        Case(
            name="the decoy's own root",
            setup="mkdir -p /opt/x",
            at="/opt/x",
            refusal="volume-mount",
            says="from the volume's own mount",
            undo="rm -r /opt/x",
        ),
    )


#: What a refused run must leave as it was: the names, sizes and times.
LISTING = "find {} -xdev -printf '%p %s %T@ %C@\\n' | LC_ALL=C sort"


def state(vm: VM, case: Case) -> str:
    """What a refused run must leave as it was: the listing where the program
    lies, and the size, times and checksum of the file that holds it."""
    seen = vm.must(f"sync; {LISTING.format(case.at)}")
    if case.image:
        seen += vm.must(
            f"stat -c '%n %s bytes, written %y, changed %z' {case.image}; "
            f"sha256sum {case.image}"
        )
    return seen


def opened(vm: VM, case: Case) -> str:
    """The access time of the file that holds the storage. It is told and not
    judged: starting the program from there reads the file through its loop
    device, which can move that time."""
    return vm.must(f"stat -c %x {case.image}").strip() if case.image else ""


def settled(vm: VM, case: Case) -> str:
    """:func:`state` once it stays the same: the program has been run from
    there, so the kernel's own mark of that (the file's access time, which it
    sets when it starts a program) is on the disk, and the journal of the
    file system is written out."""
    vm.ssh(f"cd / && {case.at}/nails --version")
    seen = state(vm, case)
    for _ in range(10):
        vm.must("sleep 6")
        now = state(vm, case)
        if now == seen:
            return now
        seen = now
    return seen


def gate(vm: VM, found: Findings) -> None:
    """Step 4: each case refused by both verbs with nothing written there."""
    for case in gate_cases():
        vm.must(
            f"set -e; {case.setup}; cp {MNT}/nails {MNT}/nails-init {case.at}/; sync"
        )
        before = settled(vm, case)
        read = opened(vm, case)
        output = program(vm, case.at, "check")
        checked = state(vm, case)
        lines = [x for x in report(output).get(case.refusal, []) if x.mark == "refused"]
        found.expect(
            status(output) > 0 and any(case.says in x.text for x in lines),
            f"check from {case.name} does not refuse {case.refusal}: {output}",
        )
        entered = program(vm, case.at, "activate")
        by = "kept-check" if case.refusal == "hidden-volume" else case.refusal
        found.expect(
            status(entered) > 0 and f"({by})" in entered,
            f"activate from {case.name} does not refuse ({by}): {entered}",
        )
        after = state(vm, case)
        if (now := opened(vm, case)) != read:
            print(f"info: {case.image} last read {read}, now {now}", flush=True)
        for verb, old, new in (
            ("check", before, checked),
            ("activate", checked, after),
        ):
            found.expect(
                old == new,
                f"a refused {verb} changed {case.name}, from\n{old}\nto\n{new}",
            )
        vm.must(case.undo)
    # A second mount of the volume of its own refuses; alone it passes.
    second = "/media/op/data"
    vm.must(f"mkdir -p {second}; mount /dev/mapper/data {second}")
    twice = report(program(vm, MNT, "check")).get("hidden-volume", [])
    found.expect(
        any(x.mark == "refused" and f"sudo umount {second}" in x.fix for x in twice),
        f"a second mount of the volume is not refused: {twice}",
    )
    vm.must(f"sudo umount {second}")
    before = vm.must(LISTING.format(MNT))
    alone = report(program(vm, MNT, "check")).get("hidden-volume", [])
    after = vm.must(LISTING.format(MNT))
    found.expect(before == after, f"check wrote to the volume: {before}\nto\n{after}")
    found.expect(
        bool(alone) and all(x.mark == "ready" for x in alone),
        f"the volume of its own does not pass: {alone}",
    )


#: What fills the volume, to the last block root may write, and shows it.
FILL = f"{MNT}/fill"
FULL = (
    f"dd if=/dev/zero of={FILL} bs=1M status=none; "
    f"dd if=/dev/zero of={FILL}.rest bs=4k status=none; sync; "
    f"stat -f -c '%b blocks, %f free, %a for users, %d inodes free' {MNT}; "
    f"if dd if=/dev/zero of={FILL}.one bs=4k count=1 conv=fsync status=none; "
    f"then echo root can still write; exit 1; fi; rm {FILL}.one"
)
#: That the volume is still mounted from its open crypt layer.
OPENED = f'test "$(findmnt -no SOURCE {MNT})" = /dev/mapper/data'


def refused_by(output: str) -> set[str]:
    """What ``check`` refuses, by identifier."""
    lines = report(output)
    return {i for i, seen in lines.items() if any(x.mark == "refused" for x in seen)}


def filled(vm: VM, found: Findings) -> None:
    """Step 5: a full volume is refused before the question and stays open,
    and a deleted file is all it takes to go on."""
    before = refused_by(program(vm, MNT, "check"))
    vm.must(FULL)
    listed = vm.must(LISTING.format(MNT))
    checked = program(vm, MNT, "check")
    lines = report(checked).get("volume-full", [])
    found.expect(
        status(checked) > 0
        and any(x.mark == "refused" and "free space" in x.fix for x in lines),
        f"check does not refuse a full volume: {checked}",
    )
    entered = program(vm, MNT, "activate")
    found.expect(
        status(entered) > 0
        and "(volume-full)" in entered
        and "Type yes" not in entered,
        f"activate does not refuse a full volume before its question: {entered}",
    )
    vm.must(OPENED)
    after = vm.must(LISTING.format(MNT))
    found.expect(
        after == listed, f"a refused run changed the full volume: {listed}\nto\n{after}"
    )
    vm.must(f"rm {FILL} {FILL}.rest; sync")
    checked = program(vm, MNT, "check")
    lines = report(checked).get("journal-write", [])
    found.expect(
        refused_by(checked) == before and [x.mark for x in lines] == ["ready"],
        f"check on the emptied volume differs from before ({before}): {checked}",
    )
    entered = program(vm, MNT, "activate")
    found.expect(
        "(volume-full)" not in entered,
        f"activate still refuses the emptied volume: {entered}",
    )
    vm.must(OPENED)


def verify(
    vm: VM, binary: str, arguments: str, config: bool = True
) -> tuple[int, dict[str, object]]:
    """``verify --json``'s exit status and data (none when it is no JSON);
    without ``config`` as the guides run it, with no file that names the
    volume."""
    vm.must(f"printf 'hidden_volume_root = \"{MNT}\"\\n' > /run/verify.toml")
    named = "--config /run/verify.toml " if config else ""
    done = vm.ssh(
        f"cd / && {binary} {named}verify --json {arguments} 2> /run/verify.err",
        timeout=600,
    )
    try:
        payload = json.loads(done.stdout)
    except json.JSONDecodeError:
        return done.returncode, {}
    return done.returncode, payload.get("data") or {}


def messages(payload: dict[str, object]) -> str:
    """Every finding's severity and message, a line each."""
    findings = payload.get("findings")
    rows = findings if isinstance(findings, list) else []
    return "\n".join(f"{x.get('severity')}: {x.get('message')}" for x in rows)


#: Leftovers verify judges critical, and the ones it warns of.
CRITICAL = (
    "mkdir -p /mnt/nails-pivot /etc/nixos/nails; "
    "touch /etc/nixos/nails/configuration.nix"
)
WARNED = (
    "mkdir -p /run/nails /run/nails-pivot /var/log/sudo-io/00/00/01; "
    "echo log > /var/log/sudo-io/00/00/01/log; "
    "echo 'op : COMMAND=ls' > /var/log/sudo.log"
)


#: A recent-files list that names a file on the volume.
RECENT = "/root/.local/share/recently-used.xbel"
#: What a deep verify lists when it does not know the volume's path.
UNKNOWN = "name the volume only by its mount point"


def unnamed(vm: VM, found: Findings) -> None:
    """Step 6: verify with no configuration, from the volume laid out as
    ``init`` leaves it, finds what names the volume; from the decoy it says
    that it does not know the path."""
    sbin = f"{MNT}/usr/local/sbin"
    vm.must(
        f"set -e; test ! -e {RECENT}; mkdir -p {sbin} $(dirname {RECENT}); "
        f"mv {MNT}/nails {sbin}/nails; ln -s usr/local/sbin/nails {MNT}/nails; "
        f"echo '<bookmark href=\"file://{MNT}/x.odt\"/>' > {RECENT}; "
        f"cp -L {MNT}/nails /root/nails-elsewhere"
    )
    code, payload = verify(vm, f"{MNT}/nails", "--deep", config=False)
    text = messages(payload)
    found.expect(
        code >= 10 and f"references the hidden volume root: {RECENT}" in text,
        f"verify without a configuration misses {RECENT}, ends {code}: {text}",
    )
    areas = str(payload.get("areas_not_checked"))
    found.expect(UNKNOWN not in areas, f"verify does not know the volume: {areas}")
    _, payload = verify(vm, "/root/nails-elsewhere", "--deep", config=False)
    areas = str(payload.get("areas_not_checked"))
    found.expect(UNKNOWN in areas, f"verify hides that it knows no volume: {areas}")
    vm.must(
        f"set -e; rm {RECENT} {MNT}/nails /root/nails-elsewhere; "
        f"mv {sbin}/nails {MNT}/nails; rm -r {MNT}/usr"
    )


def live(vm: VM, found: Findings) -> None:
    """Step 6a: verify on the running decoy, the volume closed."""
    tool = "/usr/local/bin/nails"
    vm.must(f"set -e; cp {MNT}/nails {tool}; umount {MNT}; cryptsetup close data")
    vm.must(f"{CRITICAL}; {WARNED}")
    code, payload = verify(vm, tool, "--deep")
    text = messages(payload)
    found.expect(code == 11, f"verify with critical leftovers ends {code}: {text}")
    for path in (
        "/run/nails",
        "/run/nails-pivot",
        "/mnt/nails-pivot",
        "/etc/nixos/nails/configuration.nix",
    ):
        what = f"verify misses {path}: {text}"
        found.expect(f"Artifact file found: {path}" in text, what, "nails-artifacts")
    vm.must("rm -r /mnt/nails-pivot /etc/nixos/nails")
    code, payload = verify(vm, tool, "--deep")
    text = messages(payload)
    found.expect(code == 10, f"verify with warnings alone ends {code}: {text}")
    for row in ("sudo-logfile", "sudo-io-log", "crash-dumps"):
        found.expect(f"[{row}]" in text, f"verify misses [{row}]: {text}", row)
    vm.must(
        "rm -rf /run/nails /run/nails-pivot /var/log/sudo-io /var/log/sudo.log "
        "/var/crash/*"
    )
    # What the operator removes by hand: the log of the auditd the first step
    # turned off, and the closed volume's empty mount point.
    vm.must(f"set -e; rm -r /var/log/audit; rmdir {MNT}")
    code, payload = verify(vm, tool, "")
    text = messages(payload)
    found.expect(code == 0, f"verify on the cleaned decoy ends {code}: {text}")
    found.expect(bool(payload.get("areas_not_checked")), "a clean verify names no gap")


#: The seized disk: a GPT with an ext4 root (1 to 97 MiB), a gap, a second
#: partition (120 to 152 MiB) and free space, on a loop device.
IMAGE = "/srv/seized.img"
ROOT = "/mnt/seized"
LOOP = "$(cat /run/loop)"
BUILD = (
    f"set -e; R={ROOT}; mkdir -p $R; truncate -s 160M {IMAGE}; "
    "printf 'label: gpt\\nstart=2048, size=196608\\nstart=245760, size=65536\\n' "
    f"| sfdisk -q {IMAGE}; L=$(losetup -P -f --show {IMAGE}); echo $L > /run/loop; "
    "udevadm settle; mkfs.ext4 -q ${L}p1; mkfs.ext4 -q ${L}p2; mount ${L}p1 $R; "
    "mkdir -p $R/etc $R/home/alice $R/root; "
    "printf 'root:x:0:0::/root:/bin/sh\\nalice:x:1000:100::/home/alice:/bin/bash\\n' "
    "> $R/etc/passwd; echo 'LABEL=decoy / ext4 defaults 0 1' > $R/etc/fstab; "
    "echo ls > $R/home/alice/.bash_history; umount $R"
)
SEED = (
    f"set -e; L={LOOP}; R={ROOT}; H=$R/home/alice; mount ${{L}}p1 $R; "
    "echo 'secret /home/alice/vault.hc none tcrypt,veracrypt' > $R/etc/crypttab; "
    "echo '/home/alice/disk.img /mnt/x ext4 loop 0 0' >> $R/etc/fstab; "
    "mkdir -p $R/etc/lvm/archive $R/var/lib/udisks2 $R/usr/bin "
    "$R/var/log/sudo-io/00/00/01 $R/var/crash $R/var/lib/systemd/timesync "
    "$R/var/lib/systemd/timers $H/.local/share $H/.config/VeraCrypt; "
    'printf \'description = "vgcreate hvg /dev/mapper/data"\\n'
    'creation_host = "decoy"\\ncreation_time = 1790000000\\n\\nhvg {\\n}\\n\' '
    "> $R/etc/lvm/archive/hvg_00000-1.vg; "
    "echo '[Drive]' > $R/var/lib/udisks2/drive.conf; "
    "echo '#!/bin/sh' > $R/usr/bin/veracrypt; "
    # A start no known format has: random bytes can open with gzip's two.
    "{ printf '\\001\\002\\003\\004\\005\\006\\007\\010'; "
    "head -c 4194296 /dev/urandom; } > $H/vault.hc; "
    "printf '<xbel>\\n<bookmark href=\"file:///home/alice/vault.hc\"/>\\n</xbel>\\n' "
    "> $H/.local/share/recently-used.xbel; "
    "echo '<history><volume>/home/alice/vault.hc</volume></history>' "
    "> $H/.config/VeraCrypt/History.xml; "
    "echo 'sudo cryptsetup open /dev/sdb2 data' >> $H/.bash_history; "
    "echo 'alice : COMMAND=/mnt/usb/nails' > $R/var/log/sudo.log; "
    "echo log > $R/var/log/sudo-io/00/00/01/log; echo core > $R/var/crash/core.1; "
    "touch $R/var/lib/systemd/timesync/clock "
    "$R/var/lib/systemd/timers/stamp-fstrim.timer; umount $R; "
    # Raw traces: a LUKS2 header on the second partition, random data in the gap.
    "echo -n pass | cryptsetup -q luksFormat --type luks2 --key-file=- ${L}p2; "
    "dd if=/dev/urandom of=$L bs=1M seek=97 count=23 conv=notrunc,fsync status=none"
)
EXAMINED = (
    "luks-headers",
    "high-entropy-space",
    "container-candidates",
    "crypttab-fstab",
    "lvm-metadata-archive",
    "udisks2-state",
    "backend-tooling",
    "container-history",
)
SESSION = (
    "sudo-logfile",
    "sudo-io-log",
    "crash-dumps",
    "timesync-clock",
    "timer-stamps",
)


def examined(payload: dict[str, object]) -> set[str]:
    """The catalog rows of the examiner's findings."""
    view = payload.get("examiner")
    groups = view.get("groups", []) if isinstance(view, dict) else []
    return {x["catalog_id"] for group in groups for x in group["findings"]}


def offline(vm: VM, found: Findings) -> None:
    """Step 6b: the examiner's view of a mounted disk image."""

    def audit() -> tuple[int, dict[str, object]]:
        vm.must(f"mount -o ro,noload {LOOP}p1 {ROOT}")
        before = vm.must(f"sync; sha256sum < {IMAGE}")
        code, payload = verify(
            vm,
            "/usr/local/bin/nails",
            f"--offline --root {ROOT} --examiner --disk {LOOP}",
        )
        after = vm.must(f"sync; sha256sum < {IMAGE}")
        found.expect(before == after, "the audit wrote to the image it inspected")
        vm.must(f"umount {ROOT}")
        return code, payload

    vm.must(BUILD)
    code, payload = audit()
    found.expect(
        code == 0 and "examiner" in payload and not examined(payload),
        f"a clean image ends {code}: {payload.get('examiner')}, {messages(payload)}",
    )
    vm.must(SEED)
    code, payload = audit()
    text = messages(payload)
    found.expect(code == 10, f"the seeded image ends {code}, want 10: {text}")
    seen = examined(payload)
    for row in EXAMINED:
        found.expect(row in seen, f"the audit misses {row}: {sorted(seen)}", row)
    for row in SESSION:
        found.expect(f"[{row}]" in text, f"the scan misses [{row}]: {text}", row)
    vm.must(
        f"set -e; mount {LOOP}p1 {ROOT}; mkdir -p {ROOT}/etc/nixos/nails; "
        f"touch {ROOT}/etc/nixos/nails/configuration.nix; umount {ROOT}"
    )
    code, payload = audit()
    text = messages(payload)
    found.expect(code == 11, f"an image with a NAILS link ends {code}, want 11: {text}")
    vm.must(f"losetup -d {LOOP}; rm {IMAGE}")


def cell(vm: VM, programs: dict[str, bytes]) -> list[str]:
    """Run every step on the booted decoy and give what was wrong."""
    found = Findings()
    prepare(vm, programs)
    refusals(vm, found)
    held(vm, found)
    linked(vm, found)
    warnings(vm, found)
    recorded(vm, found)
    gate(vm, found)
    filled(vm, found)
    unnamed(vm, found)
    live(vm, found)
    offline(vm, found)
    return found.verdict()
