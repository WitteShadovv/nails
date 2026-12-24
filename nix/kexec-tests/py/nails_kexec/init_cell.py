"""The init cell: the real ``nails-kexec init`` as root in the decoy, then one
session of the system it installed (``init-nixos.nix``).

Two boots of the decoy, each under a window over every writable drive:

1. The setup. In the decoy's own boot (``decoy-up``, not judged) the test
   unlocks the volume, makes an empty ext4 on it, mounts it, puts nails-kexec
   and nails-init on it and copies the operator's flake directory to
   ``/etc/nixos``, as an operator does. It also copies the host's expected
   system into the volume's store, from a binary cache on the decoy. Then
   ``setup``: ``init /etc/nixos#host``, which must end
   ``done`` with the host's expected system. Then ``idle``: the decoy left
   alone as long as ``setup`` took. What ``setup`` wrote outside the hidden
   data area, by file and metadata class, must be no more than ``idle`` wrote
   (the setup window judged against an idle control). Then ``down``, the
   decoy's own power-off, not judged.
2. The session, from the first boot's drives: ``activate`` as the flow cells
   run it, and in the hidden system the rows of the installed system: it is
   the one ``init`` named, and the network sees the decoy (host name,
   machine-id, DHCP client id, link-local address and a MAC address that is
   not the card's own). The strict phase (from the decoy's last userspace
   instant) is judged by the strict verdict, with the canary scan. The flow
   cells judge ``activate``'s own ``decoy-down`` phase against a control;
   this cell does not repeat that.
"""

from __future__ import annotations

import json
import os
import secrets
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import bitmaps, flow, verdict
from .layout import load as load_layout

#: The phases of the setup boot after the decoy's own.
SETUP = "setup"
IDLE = "idle"
DOWN = "down"
#: Where the operator's flake lies in the decoy, and the configuration.
OPERATOR = "/etc/nixos"
SOURCE = f"{OPERATOR}#host"
#: The volume's Nix settings directory (nails-kexec's `init_nixos::STATE`).
CONF = "etc/nails/init-state/conf"
#: The hidden accounts, in the order ``init`` asks for them, and the
#: password the cell gives each.
ACCOUNTS = ("operator", "root")
HIDDEN_PASSWORD = "hidden-pass"
#: What ``init`` must say it turned off: the backup's timer and cron.
TURNED_OFF = (
    "turned off: the timer restic-backups-marker.timer (",
    "turned off: cron (",
)
#: The markers the jobs would leave, and how long the session waits for
#: them: past the cron job's minute.
MARKERS = ("/root/kexec-marker-restic", "/root/kexec-marker-cron")
MARKER_WAIT = 70
#: UPower's settings in the session, as init sets them.
UPOWER = ("CriticalPowerAction=PowerOff", "PercentageAction=5")
#: The program on the volume, run by its path: the ``/nails`` link comes
#: only with the install.
PROGRAM = f"{flow.MNT}/usr/local/sbin/nails-kexec"
#: The decoy root's group descriptors: each group's flags and checksum, then
#: its free blocks, free inodes, directories and unused inodes. (``dumpe2fs
#: -g`` prints only where each group's metadata lies, which never changes.)
GROUPS = "dumpe2fs /dev/disk/by-label/decoy 2>/dev/null | grep -E '^Group |free inodes'"
#: A file made just before the setup window, to list what changed after it.
STAMP = "/root/kexec-init-stamp"
#: The address the decoy's card has when the entry starts, as a decoy that
#: randomises it has one: not the card's own.
DECOY_MAC = "02:5a:17:c4:09:3e"
#: The wired card's name.
NIC = "nic=$(basename /sys/bus/pci/drivers/e1000e/*/net/*)"
#: What the local network sees of the running system, one ``key=value`` line
#: each. The DHCP client id holds the DUID, and the link-local address is the
#: stable-privacy one, made from the machine-id.
IDENTITY = f"""{NIC}
for _ in $(seq 90); do
  networkctl status --no-pager "$nic" | grep -q 'DHCPv4 Client ID' &&
    ip -6 -o addr show dev "$nic" scope link | grep -v tentative | grep -q inet6 &&
    break
  sleep 1
done
echo "hostname=$(cat /proc/sys/kernel/hostname)"
echo "static-hostname=$(cat /etc/hostname)"
echo "machine-id=$(cat /etc/machine-id)"
echo "mac=$(cat "/sys/class/net/$nic/address")"
echo "ipv6=$(ip -6 -o addr show dev "$nic" scope link | awk '{{print $4}}')"
echo "dhcp-client=$(networkctl status --no-pager "$nic" |
  sed -n 's/.*DHCPv4 Client ID: *//p')"
"""
#: The keys of ``IDENTITY``.
IDENTITY_KEYS = (
    "hostname",
    "static-hostname",
    "machine-id",
    "mac",
    "ipv6",
    "dhcp-client",
)
#: Seconds ``init`` may take.
INIT_WAIT = 2400


@dataclass(frozen=True)
class Init:
    """The init cell's own inputs."""

    operator: str
    cache: str
    kexec: str
    nails_init: str
    expected: str
    decoy_password: str
    decoy_hash: str

    @classmethod
    def load(cls, path: Path) -> Init:
        raw = json.loads(path.read_text(encoding="utf-8"))["init"]
        return cls(
            str(raw["operator"]),
            str(raw["cache"]),
            str(raw["kexec"]),
            str(raw["nails_init"]),
            str(raw["expected"]),
            str(raw["decoy_password"]),
            str(raw["decoy_hash"]),
        )


def said_done(output: str) -> bool:
    """Whether ``init`` ended by saying ``Done.``."""
    return "Done." in output.splitlines()


def answers(password: str, accounts: tuple[str, ...] = ACCOUNTS) -> str:
    """The lines that give each account ``password``, typed twice."""
    return "".join(f"{password}\n{password}\n" for _ in accounts)


def changed_groups(old: list[str], new: list[str]) -> list[str]:
    """The group descriptor lines of ``dumpe2fs -g`` that differ, as
    ``old -> new``."""
    return [f"{a} -> {b}" for a, b in zip(old, new, strict=False) if a != b]


def beyond_idle(setup: set[str], idle: set[str]) -> list[str]:
    """The failure, if ``setup`` wrote items ``idle`` did not."""
    extra = sorted(setup - idle)
    if extra:
        return ["setup: written beyond the idle control: " + "; ".join(extra)]
    return []


def identity(output: str) -> dict[str, str]:
    """The ``key=value`` lines ``IDENTITY`` prints."""
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def identity_wrong(decoy: dict[str, str], session: dict[str, str]) -> list[str]:
    """Where the network sees the session as another machine than the decoy;
    a value the decoy itself did not give fails too."""
    wrong = [
        f"identity: the decoy gave no {key}"
        for key in IDENTITY_KEYS
        if not decoy.get(key)
    ]
    wrong += [
        f"identity: {key} is {session.get(key)!r} in the session, "
        f"{decoy[key]!r} on the decoy"
        for key in IDENTITY_KEYS
        if decoy.get(key) and session.get(key) != decoy[key]
    ]
    return wrong


def strict_only(reads: bitmaps.Reads) -> bitmaps.Reads:
    """The window's reads with the strict phase alone, for the strict
    verdict of a run whose earlier phases are judged elsewhere."""
    return replace(
        reads,
        phases=[p for p in reads.phases if p == verdict.STRICT_PHASE],
        ranges={k: v for k, v in reads.ranges.items() if k[1] == verdict.STRICT_PHASE},
    )


def _prepare(machine: Any, layout: Any, init: Init) -> None:
    machine.wait_for_unit("multi-user.target")
    mnt = flow.MNT
    machine.succeed(
        f"printf %s {flow.PASSPHRASE} | cryptsetup open --disable-keyring --key-file - "
        f"{flow._hidden_partition(layout)} volume",
        # Every inode table zeroed by mkfs, so that no ext4lazyinit thread
        # is left to write at a time of its own (checked below).
        "mkfs.ext4 -q -F -E nodiscard,lazy_itable_init=0 /dev/mapper/volume",
        f"mkdir -p {mnt}",
        f"mount /dev/mapper/volume {mnt}",
        # The volume is smaller than init's free-space floor for a first
        # build (nails-kexec's ``init_nixos::FLOOR``; unit tests cover it).
        # The copy below gives it a store, and such a volume is not held to
        # the floor.
        f"mkdir -p {mnt}/usr/local/sbin {mnt}/{CONF}",
        f"install -m 0755 {init.kexec} {mnt}/usr/local/sbin/nails-kexec",
        f"install -m 0755 {init.nails_init} {mnt}/usr/local/sbin/nails-init",
        # init writes the volume's Nix settings itself, over any that are
        # there, so no substituter can be named to it. The host's expected
        # system is put into the volume's store instead: init has nothing to
        # build or fetch, and must still name exactly this system.
        "nix --extra-experimental-features nix-command copy --no-check-sigs "
        f"--from file://{init.cache} --to 'local?root={mnt}' {init.expected}",
        f"rm -rf {OPERATOR}",
        f"cp -r --no-preserve=mode {init.operator} {OPERATOR}",
        # The harness's own tools the setup runs around init, run once
        # here, so that the first run's access time on the decoy's root is
        # not counted as init's.
        "set -o pipefail; echo primed | tee /dev/ttyS0 >/dev/null",
        # The decoy's own timers (systemd-tmpfiles-clean fires 15 minutes
        # after boot) would write its root at a time of their own, in setup
        # or in idle: stopped for the whole window, as the flow cells mask a
        # job that races.
        "systemctl stop timers.target '*.timer'",
        # timesyncd makes /var/lib/systemd/timesync/clock at its first sync
        # and touches it at each later one, at times of its own after the
        # network comes up, which falls into setup or idle by chance: a new
        # file in one and not the other. Stopped for the window too, so the
        # two phases differ by what init does alone.
        "systemctl stop systemd-timesyncd.service",
        # The kernel zeroes an inode table mkfs left at its own pace, in
        # setup or in idle by chance (kexec-init-n1 failed so, 1 run in 2):
        # the decoy's images and the volume above leave none.
        "! pgrep -x ext4lazyinit",
        f"{GROUPS} >/dev/null",
        f"touch {STAMP}",
        "sync",
    )


def setup(
    create_machine: Callable[..., Any],
    inputs: flow.Inputs,
    init: Init,
    work: Path,
    log: Callable[[str], None],
) -> tuple[flow.Boot, list[str]]:
    """The setup boot; its drives, and its failures."""
    layout = load_layout(Path(inputs.layout))
    boot = flow._boot(create_machine, inputs, work, "setup", log)
    machine = boot.machine
    failures: list[str] = []
    _prepare(machine, layout, init)
    before = machine.succeed(GROUPS).splitlines()
    boot.window.cut(boot.qmp, SETUP)
    start = time.monotonic()

    def init_with(lines: str, timeout: int) -> tuple[int, str]:
        return machine.execute(
            f"set -o pipefail; printf %s {shlex.quote(lines)} | "
            f"{PROGRAM} init {SOURCE} 2>&1 | tee /dev/ttyS0",
            timeout=timeout,
        )

    # The decoy's password, then two that differ: each refused for its own
    # reason.
    refusals = (
        (answers(init.decoy_password), "opens this computer's account root"),
        ("a\nb\n", "differ"),
    )
    for lines, reason in refusals:
        status, output = init_with(lines, INIT_WAIT)
        if status == 0 or reason not in output or "(init-password)" not in output:
            failures.append(f"init did not refuse with {reason!r}, ended {status}")
    status, output = init_with(answers(HIDDEN_PASSWORD), INIT_WAIT)
    machine.succeed("sync")
    took = time.monotonic() - start
    boot.window.cut(boot.qmp, IDLE)
    after_setup = machine.succeed(GROUPS).splitlines()
    said = f"{bitmaps.MARK}: init:"
    log(f"{said} init took {took:.0f} s and ended {status}")
    if status != 0 or not said_done(output):
        failures.append(f"init ended {status} without done")
    # The system it installed is where the volume's /etc/static leads.
    elif (
        named := machine.succeed(f"readlink {flow.MNT}/etc/static")
        .strip()
        .removesuffix("/etc")
    ) != init.expected:
        failures.append(f"init built {named}, not the host's {init.expected}")
    failures += [
        f"init did not say {said!r}" for said in TURNED_OFF if said not in output
    ]
    time.sleep(took)
    machine.succeed("sync")
    boot.window.cut(boot.qmp, DOWN)
    after_idle = machine.succeed(GROUPS).splitlines()
    for phase, old, new in (
        (SETUP, before, after_setup),
        (IDLE, after_setup, after_idle),
    ):
        log(f"{said} {phase}: group descriptors changed: {changed_groups(old, new)}")
    # Unjudged, for whoever reads a failure: what changed on the decoy's
    # root since the stamp, by file.
    changed = machine.succeed(
        f"find / -xdev -cnewer {STAMP} -printf '%C+ %p\\n' 2>/dev/null "
        "| sort | head -50"
    )
    log(f"{said} changed on the decoy's root since the setup began: {changed!r}")
    machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=flow.POWER_OFF)
    reads = boot.window.finish(boot.qmp)
    flow._quit(boot)
    boot.window.closed()
    if reads.errors:
        failures += [f"the setup's window: {e}" for e in reads.errors]
    expect = [verdict.DECOY_UP_PHASE, SETUP, IDLE, DOWN]
    if reads.phases != expect:
        failures.append(f"the setup's window had the phases {reads.phases}")
    if not reads.ranges.get((flow.DISK, SETUP)):
        failures.append("setup: no write at all: the window was not live")
    setup_items = flow._items(inputs, boot, reads, work, SETUP)
    idle_items = flow._items(inputs, boot, reads, work, IDLE)
    log(f"{said} setup items: {sorted(setup_items)}")
    log(f"{said} idle items: {sorted(idle_items)}")
    failures += beyond_idle(setup_items, idle_items)
    return boot, failures


def session(
    create_machine: Callable[..., Any],
    inputs: flow.Inputs,
    init: Init,
    work: Path,
    log: Callable[[str], None],
    after: flow.Boot,
) -> tuple[list[str], verdict.Verdict]:
    """The session boot from the setup's drives."""
    layout = load_layout(Path(inputs.layout))
    failures: list[str] = []
    token = f"kexec-canary-{secrets.token_hex(16)}"
    boot = flow._boot(create_machine, inputs, work, "session", log, after=after)
    machine = boot.machine
    try:
        flow._open(machine, layout)
        machine.succeed(
            f"printf {flow._settings(inputs.stack)} > {flow.MNT}/etc/nails/kexec.conf",
            f"{NIC}; ip link set dev $nic down && "
            f"ip link set dev $nic address {DECOY_MAC} && ip link set dev $nic up",
            "sync",
        )
        decoy = identity(machine.succeed(IDENTITY))
        log(f"{bitmaps.MARK}: init: the decoy on the network: {decoy}")
        if decoy.get("mac") != DECOY_MAC:
            failures.append(f"identity: the decoy's card has {decoy.get('mac')}")
        boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
        machine.execute(
            f"(printf 'yes\\n' | {flow._scoped(flow.ACTIVATE)}) "
            "</dev/null >/dev/ttyS0 2>&1 &"
        )
        flow._at_hold(boot, verdict.STRICT_PHASE)
        machine.connected = False
        machine.connect()
        machine.wait_for_unit("multi-user.target")
        seen = identity(machine.succeed(IDENTITY))
        log(f"{bitmaps.MARK}: init: the session on the network: {seen}")
        failures += identity_wrong(decoy, seen)
        failures += rows(machine, init)
        machine.succeed(
            "dd if=/dev/urandom of=/root/liveness bs=1M count=200 conv=fsync "
            "status=none",
            f"printf '%s\\n' {shlex.quote(token)} > /root/canary",
            "sync",
        )
        machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/console 2>&1 &")
        boot.window.wait_for_power_off(boot.qmp, timeout=flow.POWER_OFF)
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"the session broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    flow._quit(boot)
    boot.window.closed()
    canaries = flow._scan(inputs, boot, (token,), work)
    expect = verdict.Expect(flow.DISK, layout.data_area(flow.DISK, inputs.stack))
    return failures, verdict.judge(strict_only(reads), expect, canaries=canaries)


def rows(machine: Any, init: Init) -> list[str]:
    """The installed system's rows in the session."""
    failures: list[str] = []
    running = machine.succeed("readlink -f /run/current-system").strip()
    if running != init.expected:
        failures.append(f"the session runs {running}, not {init.expected}")
    shadow = machine.succeed("cat /etc/shadow")
    for account in ACCOUNTS:
        hashes = [
            line.split(":")[1]
            for line in shadow.splitlines()
            if line.split(":")[0] == account
        ]
        own = hashes and hashes[0] != init.decoy_hash and hashes[0].startswith("$y$")
        if not own:
            failures.append(f"{account}: the hidden hash is not init's own")
        for password, opens in ((HIDDEN_PASSWORD, True), (init.decoy_password, False)):
            status, _ = machine.execute(
                f"printf '%s\\n' {shlex.quote(password)} | "
                f"pamtester login {account} authenticate"
            )
            if (status == 0) != opens:
                said = "the hidden password fails" if opens else "the decoy's opens"
                failures.append(f"{account}: {said}")
    conf = machine.succeed("cat /etc/UPower/UPower.conf").splitlines()
    failures += [f"UPower lacks {line}" for line in UPOWER if line not in conf]
    # The action UPower takes at run time, which also needs logind's yes.
    action = machine.succeed(
        "busctl call org.freedesktop.UPower /org/freedesktop/UPower "
        "org.freedesktop.UPower GetCriticalAction"
    ).strip()
    if action != 's "PowerOff"':
        failures.append(f"UPower's critical action in the session: {action}")
    time.sleep(MARKER_WAIT)
    for marker in MARKERS:
        if machine.execute(f"test -e {marker}")[0] == 0:
            failures.append(f"a job ran in the session: {marker}")
    timers = machine.succeed("systemctl list-timers --all --no-legend")
    if "restic" in timers:
        failures.append(f"the backup's timer is in the session: {timers}")
    return failures


def run(
    create_machine: Callable[..., Any],
    path: Path,
    log: Callable[[str], None] = print,
) -> None:
    """Run the init cell whose inputs lie at ``path``, and raise for anything
    that fails."""
    inputs = flow.Inputs.load(path)
    init = Init.load(path)
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-init"
    work.mkdir()
    after, failures = setup(create_machine, inputs, init, work, log)
    if failures:
        for failure in failures:
            log(f"kexec init: {failure}")
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))
    more, judged = session(create_machine, inputs, init, work, log, after)
    failures += more
    for failure in failures:
        log(f"kexec init: {failure}")
    log(f"kexec init: {inputs.cell}: {'fail' if failures else 'pass'}")
    verdict.raise_on_kexec_findings(judged, log)
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))
