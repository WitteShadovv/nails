"""The flow cells: the decoy's own shutdown into the session, judged from the
decoy's last userspace instant.

A flow cell boots the decoy NixOS through OVMF from the flow disk's ESP
(``flow-decoy.nix``) twice, each run under a window over every writable drive,
the firmware's variable store included, whose first phase (``decoy-up``, the
decoy's boot and the test's setup) is never judged:

1. The control: the test script unlocks, mounts, unmounts and closes the
   volume with stock tools, loads the decoy's own kernel with kexec-tools,
   cuts the window (``decoy-down``) and runs ``systemctl kexec``. At the hold
   of the decoy's systemd-shutdown (the decoy's last userspace instant) the
   run ends; what its ``decoy-down`` phase wrote, by file and metadata class,
   is the control's.
2. The entry: the test script unlocks and mounts the volume, writes the
   volume's settings file, cuts the window and runs the volume's own
   ``nails-kexec activate`` in a scope of its own (``systemd-run --scope``),
   confirmed with ``yes``. At the hold the window
   is cut again (``strict``) and the shutdown released: the kexec, nails-init
   and the hidden system, which takes a liveness write and a canary, then a
   power-off. ``decoy-down`` must write nothing beyond the control's, and
   ``strict`` nothing outside the hidden data area (:mod:`verdict`).
3. A cold boot of the decoy from the entry's drives: its root needs no
   journal recovery.

A handover cell does the same with inbound traffic on the decoy's e1000e
during the kexec and QEMU's trace of the card, whose stale receive writes
must be none (:mod:`handover`); its control shows them, so the trace and the
traffic are live.

A session cell does the same with the control's ``systemctl kexec`` and the
entry's ``activate`` typed into an interactive login shell of an ssh login to
the decoy itself, a session logind holds as it holds an operator's, and
judges the time from the reboot to the kexec and what the decoy's journal
says about the session (:mod:`session`).

Every flow cell's entry also marks the unload guard's start and the reboot
call in the kernel log, and fails when the time between them is not well
inside the guard's ten seconds (:func:`session.guard_to_reboot`). The
shutdown stops the entry's scope, or the session cell's login scope, with a
SIGTERM to the guard, and the entry fails when the time from the reboot call
to the hold passes :data:`session.BOUND` (:func:`session.stopping_to_held`):
a guard that does not leave at that SIGTERM holds the scope's stop for 90 s.
"""

from __future__ import annotations

import json
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nails_e2e import blockwrites

from . import bitmaps, handover, session, verdict
from .layout import load as load_layout

#: The hold the decoy's systemd-shutdown prints for a kexec, and the answer.
HOLD = "kexec-flow hold"
RELEASE = "kexec-flow-release"
#: The test volume's passphrase (disks.nix).
PASSPHRASE = "kexec-harness-test"
#: Where the decoy mounts the volume.
MNT = "/mnt/volume"
#: The volume's own nails-kexec, as the entry runs it.
ACTIVATE = f"{MNT}/usr/local/sbin/nails-kexec activate"
#: The flow disk's drive id, and the firmware's variable store's.
DISK = "flow"
VARS = "pflash1"
#: Seconds the decoy has to reach the hold, and the session its power-off.
HOLD_WAIT = 300
POWER_OFF = 300
#: The session cell's login: the FIFO its shell reads the typed lines from,
#: the file it writes logind's view of itself to, and where its key goes.
TYPED = "/run/kexec-flow-typed"
SEEN = "/run/kexec-flow-session"
KEY = "/run/kexec-flow-key"
#: The guest port the traffic connects to (none listens: every SYN is a frame
#: the card receives), and how often.
TRAFFIC_PORT = 9
TRAFFIC_EVERY = 0.05


class FlowError(Exception):
    """A flow cell's run broke off."""


@dataclass(frozen=True)
class Inputs:
    """What flow-lane.nix hands the test."""

    cell: str
    qemu: str
    qemu_img: str
    ovmf_code: str
    ovmf_vars: str
    disk: str
    layout: str
    stack: str
    traffic: bool
    tools: dict[str, str]
    session: bool = False
    ssh_key: str = ""

    @classmethod
    def load(cls, path: Path) -> Inputs:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            str(raw["cell"]),
            str(raw["qemu"]),
            str(raw["qemu_img"]),
            str(raw["ovmf_code"]),
            str(raw["ovmf_vars"]),
            str(raw["disk"]),
            str(raw["layout"]),
            str(raw["stack"]),
            bool(raw["traffic"]),
            {str(k): str(v) for k, v in raw["tools"].items()},
            bool(raw.get("session", False)),
            str(raw.get("ssh_key", "")),
        )


def start_command(
    inputs: Inputs,
    disk: Path,
    variables: Path,
    port: int | None,
    trace: Path | None,
    paused: bool = True,
) -> str:
    """The QEMU command of one boot: OVMF with its own variable store, the
    flow disk on virtio-blk, an e1000e on user networking (with a forwarded
    port for the traffic), QEMU's trace of the card when asked, paused at the
    first instruction for the store's bitmap, and paused at the power-off."""
    net = "user,id=net0"
    if port is not None:
        net += f",hostfwd=tcp:127.0.0.1:{port}-:{TRAFFIC_PORT}"
    argv = [
        inputs.qemu,
        "-machine",
        "q35,accel=kvm:tcg",
        "-cpu",
        "max",
        "-m",
        "3072",
        "-smp",
        "2",
        "-nodefaults",
        "-action",
        "shutdown=pause",
        "-drive",
        f"if=pflash,format=raw,unit=0,readonly=on,file={inputs.ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,unit=1,file={variables}",
        "-drive",
        f"file={disk},if=none,id={DISK},format=qcow2,discard=unmap",
        "-device",
        f"virtio-blk-pci,drive={DISK},bootindex=1",
        "-netdev",
        net,
        "-device",
        "e1000e,netdev=net0",
    ]
    if paused:
        argv.append("-S")
    if trace is not None:
        # QEMU's log backend writes the trace to the log file.
        argv += ["-D", str(trace)]
        for event in handover.EVENTS:
            argv += ["-trace", event]
    return shlex.join(argv)


@dataclass
class Boot:
    """One boot of the decoy: its drives, window and machine."""

    disk: Path
    variables: Path
    window: bitmaps.Window
    machine: Any
    qmp: Any


def _boot(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    work: Path,
    name: str,
    log: Callable[[str], None],
    port: int | None = None,
    trace: Path | None = None,
) -> Boot:
    disk = work / f"{name}.qcow2"
    variables = work / f"{name}-vars.fd"
    subprocess.run(
        [inputs.qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2"]
        + ["-b", inputs.disk, str(disk)],
        check=True,
    )
    shutil.copyfile(inputs.ovmf_vars, variables)
    variables.chmod(0o600)
    window = bitmaps.Window(inputs.qemu_img, log)
    images = [bitmaps.Image(DISK, disk, "qcow2"), bitmaps.Image(VARS, variables, "raw")]
    window.prepare(images, first=verdict.DECOY_UP_PHASE)
    command = start_command(inputs, disk, variables, port, trace)
    machine = create_machine(command, name=name)
    machine.start()
    qmp = bitmaps.DriverQmp(machine)
    window.start(qmp)
    return Boot(disk, variables, window, machine, qmp)


def _quit(boot: Boot) -> None:
    try:
        boot.machine.send_monitor_command("quit")
    except Exception:  # noqa: BLE001 - QEMU may be gone already
        if boot.machine.process is not None:
            boot.machine.process.terminate()
    boot.machine.wait_for_shutdown()


def _hidden_partition(layout: Any) -> str:
    number, _, _ = layout.hidden_range(DISK)
    return f"/dev/disk/by-partuuid/4b455843-0000-4000-8000-00000000000{number}"


def _open(machine: Any, layout: Any) -> None:
    machine.wait_for_unit("multi-user.target")
    machine.succeed(
        f"printf %s {PASSPHRASE} | cryptsetup open --disable-keyring --key-file - "
        f"{_hidden_partition(layout)} volume",
        f"mkdir -p {MNT}",
        f"mount /dev/mapper/volume {MNT}",
    )


def _detached(machine: Any, unit: str, command: str) -> None:
    """Run ``command`` as a transient unit with no default dependencies, so
    that the shutdown's transaction does not stop it: it runs on until it
    ends or systemd-shutdown ends it, as a remote ssh client would. systemd
    leaves the command's ``${...}`` to the shell: it would expand them as
    its own environment variables otherwise."""
    command = f"PATH=/run/current-system/sw/bin; {command}"
    machine.succeed(
        f"systemd-run --quiet --unit={unit} --property=DefaultDependencies=no "
        "--expand-environment=no "
        f"/run/current-system/sw/bin/sh -c {shlex.quote(command)}"
    )


def _scoped(command: str) -> str:
    """``command`` in a transient scope of its own, as an operator starts
    ``activate`` from a shell that runs in a service, where it refuses to
    run: a service can stop once the shell it was started from ends. Made
    this way the scope has systemd's default dependencies, so the shutdown
    stops it with a SIGTERM to every process in it, the unload guard among
    them, as the stop of the session cell's login scope does."""
    return f"systemd-run --scope --quiet {command}"


def _cut_mark(machine: Any) -> None:
    """Right after the cut: keep the kernel's own lines off the console from
    here, so that none splits a journal line, and mark the cut there."""
    mark = shlex.quote(session.mark(session.DOWN))
    machine.succeed("dmesg -n 1", f"echo {mark} > /dev/ttyS0")


def _type(machine: Any, line: str) -> None:
    """Type ``line`` into the session's login shell."""
    machine.succeed(f"printf '%s\\n' {shlex.quote(line)} > {TYPED}")


def _login(machine: Any, inputs: Inputs, first: tuple[str, ...]) -> list[str]:
    """Log in to the decoy itself over ssh as root, into an interactive login
    shell that reads the lines typed into :data:`TYPED`, type ``first``, and
    start the watch that marks ``stopping``. Return the failures of the
    session: it must be logind's, of sshd, in its own scope."""
    machine.succeed(
        "systemctl start sshd.service",
        f"install -m 600 {inputs.ssh_key} {KEY}",
        f"rm -f {TYPED} {SEEN}",
        f"mkfifo -m 600 {TYPED}",
    )
    # A writer that never ends, so the shell never reads the end of its input.
    _detached(machine, "kexec-flow-typed", f"exec sleep infinity > {TYPED}")
    _detached(
        machine,
        "kexec-flow-login",
        f"exec ssh -tt -e none -i {KEY} -o IdentitiesOnly=yes -o BatchMode=yes "
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o GlobalKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1 "
        f"< {TYPED} > /dev/ttyS0 2>&1",
    )
    _type(
        machine,
        f'{{ loginctl show-session "$XDG_SESSION_ID" -p Id -p Scope -p Service '
        f"-p Class -p Remote; cat /proc/self/cgroup; }} > {SEEN}.part "
        f"&& mv {SEEN}.part {SEEN}",
    )
    for line in first:
        _type(machine, line)
    machine.wait_until_succeeds(f"test -s {SEEN}", timeout=120)
    seen = machine.succeed(f"cat {SEEN}")
    listed = machine.succeed("loginctl list-sessions --no-legend")
    machine.log(
        f"kexec flow: the login: {seen.strip()}; logind lists: {listed.strip()}"
    )
    _watch_stopping(machine)
    return session.login_failures(seen, listed)


def _watch_stopping(machine: Any) -> None:
    """Start the watch that marks ``stopping`` in the kernel log at the first
    ``stopping`` that ``systemctl is-system-running`` answers: within a poll
    of 50 ms and one ``systemctl`` call after logind takes the reboot."""
    _detached(
        machine,
        "kexec-flow-stopping",
        'until [ "$(systemctl is-system-running 2>/dev/null)" = stopping ]; '
        "do sleep 0.05; done; "
        f"echo {shlex.quote(session.mark(session.STOPPING))} > /dev/kmsg",
    )


def _watch_guard(machine: Any) -> None:
    """Start the watch that marks the unload guard's start in the kernel
    log (:data:`session.GUARD`): once it finds the guard running (its
    command line is ``copy guard``), the guard's start time from its
    ``stat`` and the uptime then, both on the clock of ``/proc/uptime``.
    The guard runs for a few hundred milliseconds at least, from its start
    until after the reboot call, so a look every 50 ms finds it."""
    _detached(
        machine,
        "kexec-flow-guard",
        "until pid=$(pgrep -o -x -f 'copy guard') "
        '&& { read -r stat < "/proc/$pid/stat"; } 2>/dev/null '
        "&& read -r up _ < /proc/uptime; do sleep 0.05; done; "
        # The fields after the command name, which ends in ") ": the
        # start time is the 22nd field of the line, the 20th of these.
        "set -- ${stat##*) }; shift 19; "
        f'echo "{session.mark(session.GUARD)} $1 $up" > /dev/kmsg',
    )


def _at_hold(boot: Boot, then: str) -> None:
    """Wait for the decoy's hold, cut the window to ``then`` there, and
    release the shutdown."""
    boot.machine.wait_for_console_text(HOLD, timeout=HOLD_WAIT)
    boot.window.cut(boot.qmp, then)
    boot.machine.send_console(f"{RELEASE}\n")


def _items(inputs: Inputs, boot: Boot, reads: bitmaps.Reads, work: Path) -> set[str]:
    """What the ``decoy-down`` phase wrote outside the hidden data area: each
    file and ext4 metadata class of the flow disk, and the variable store."""
    items: set[str] = set()
    layout = load_layout(Path(inputs.layout))
    area = layout.data_area(DISK, inputs.stack)
    ranges = reads.ranges.get((DISK, verdict.DECOY_DOWN_PHASE), [])
    outside = blockwrites.outside(ranges, [(area.offset, area.length)])
    if outside:
        raw = work / "decoy-down.raw"
        subprocess.run(
            [inputs.qemu_img, "convert", "-q", "-O", "raw", str(boot.disk), str(raw)],
            check=True,
        )
        items |= blockwrites.items_of(
            blockwrites.describe(str(raw), outside, inputs.tools)
        )
        raw.unlink()
    if reads.ranges.get((VARS, verdict.DECOY_DOWN_PHASE)):
        items.add("the variable store")
    return items


class Traffic:
    """TCP connects to the decoy's forwarded port, until stopped: each one a
    frame the card receives."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self.done.is_set():
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    pass
            except OSError:
                pass
            time.sleep(TRAFFIC_EVERY)

    def __enter__(self) -> Traffic:
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.done.set()
        self.thread.join()


def _declined(machine: Any) -> list[str]:
    """Run the entry up to its question and answer no, in the decoy's own
    phase: it must stop there, with no kernel left loaded and the crash
    store muted where the kernel has one."""
    status, out = machine.execute(f"printf 'no\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the declined entry said: {out.strip()}")
    failures = []
    if status == 0 or "(not-confirmed)" not in out:
        failures.append(f"the declined entry ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the declined entry left kexec_loaded at {loaded}")
    muted = machine.succeed(
        "cat /sys/module/pstore/parameters/kmsg_bytes 2>/dev/null || echo none"
    ).strip()
    if muted not in ("0", "none"):
        failures.append(f"pstore's kmsg_bytes reads {muted} after the entry's mute")
    return failures


def _unscoped(machine: Any) -> list[str]:
    """Run the entry answered yes straight from the test driver's shell,
    which runs in a service (``backdoor.service``): it must refuse up front,
    naming that unit, with no kernel loaded, the volume still mounted and no
    guard started. Without the refusal the entry would go on to the restart
    and the cell would break off."""
    status, out = machine.execute(f"printf 'yes\\n' | {ACTIVATE} 2>&1")
    machine.log(f"kexec flow: the unscoped entry said: {out.strip()}")
    failures = []
    if status == 0 or "(unit)" not in out or "backdoor.service" not in out:
        failures.append(f"the unscoped entry ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the unscoped entry left kexec_loaded at {loaded}")
    if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
        failures.append("the unscoped entry did not leave the volume mounted")
    if machine.execute("pgrep -x -f 'copy guard'")[0] == 0:
        failures.append("the unscoped entry started a guard")
    return failures


def _wait_for_reset(trace: Path, timeout: float = 180.0) -> handover.Handover:
    """The handover the trace shows once the next kernel reset the card, or
    when ``timeout`` ran out."""
    end = time.monotonic() + timeout
    while True:
        seen = handover.count(trace.read_text(errors="replace").splitlines())
        if seen.reset or time.monotonic() > end:
            return seen
        time.sleep(1)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _shutdown(boot: Boot, failures: list[str], run: str) -> session.Shutdown | None:
    """The session cell's shutdown of ``run`` as its console shows it, or
    ``None`` with a failure when a mark is missing."""
    try:
        return session.read(boot.machine.get_console_log().splitlines(), HOLD)
    except session.SessionError as e:
        failures.append(f"the {run}'s console: {e}")
        return None


@dataclass
class Control:
    """What the control run gives the entry's judgment: its ``decoy-down``
    items, with traffic the handover the trace shows, in a session cell its
    shutdown, and the failures of its login."""

    items: set[str]
    handover: handover.Handover | None
    shutdown: session.Shutdown | None
    failures: list[str]


def control(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    work: Path,
    log: Callable[[str], None],
) -> Control:
    """The control run."""
    layout = load_layout(Path(inputs.layout))
    port = _free_port() if inputs.traffic else None
    trace = work / "control.trace" if inputs.traffic else None
    boot = _boot(create_machine, inputs, work, "control", log, port, trace)
    machine = boot.machine
    _open(machine, layout)
    machine.succeed(
        f"umount {MNT}",
        "cryptsetup close volume",
        "kexec -l /run/current-system/kernel --initrd=/run/current-system/initrd "
        '--append="$(cat /proc/cmdline)"',
    )
    failures: list[str] = []
    if inputs.session:
        # The control's shell writes no history at the shutdown's hangup, so
        # the entry's decoy-down items are held to a stock kexec's that
        # leaves the shell running.
        failures += _login(machine, inputs, ("unset HISTFILE",))
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    if inputs.session:
        _cut_mark(machine)
        _type(machine, "systemctl kexec")
    else:
        machine.execute("(sleep 1; systemctl kexec) </dev/null >/dev/null 2>&1 &")
    seen = None
    if port is not None and trace is not None:
        # The decoy's own kernel starts the card again; wait for its first
        # reset in the trace rather than for the decoy, which a stale write
        # may crash.
        with Traffic(port):
            _at_hold(boot, verdict.STRICT_PHASE)
            seen = _wait_for_reset(trace)
    else:
        _at_hold(boot, verdict.STRICT_PHASE)
    boot.qmp.send("stop")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    if reads.errors:
        raise FlowError("the control's window: " + "; ".join(reads.errors))
    shutdown = _shutdown(boot, failures, "control") if inputs.session else None
    return Control(_items(inputs, boot, reads, work), seen, shutdown, failures)


def run(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None] = print,
) -> None:
    """Run the flow cell ``inputs`` names, and raise for anything that fails."""
    layout = load_layout(Path(inputs.layout))
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-flow"
    work.mkdir()
    ran = control(create_machine, inputs, work, log)
    control_items, control_handover = ran.items, ran.handover
    # Each fact of the flow on an oracle line, which the run's extract keeps.
    said = f"{bitmaps.MARK}: flow:"
    log(f"{said} the control's decoy-down items: {sorted(control_items)}")
    if control_handover is not None:
        log(f"{said} the control's handover: {control_handover}")
    if ran.shutdown is not None:
        log(f"{said} the control's shutdown: {_said(ran.shutdown)}")
    failures: list[str] = list(ran.failures)
    if control_handover is not None and control_handover.stale_writes == 0:
        failures.append("the control's trace shows no stale receive write: not live")
    token = f"kexec-canary-{secrets.token_hex(16)}"
    port = _free_port() if inputs.traffic else None
    trace = work / "entry.trace" if inputs.traffic else None
    boot = _boot(create_machine, inputs, work, "entry", log, port, trace)
    machine = boot.machine
    try:
        _open(machine, layout)
        machine.succeed(
            f"mkdir -p {MNT}/etc/nails",
            f"printf '# written by the harness\\n' > {MNT}/etc/nails/kexec.conf",
        )
        declined = _declined(machine) + _unscoped(machine)
        if declined:
            failures += declined
            raise FlowError(
                "an entry that must stop did not, so the entry is not tried"
            )
        if inputs.session:
            failures += _login(machine, inputs, ())
        else:
            _watch_stopping(machine)
        _watch_guard(machine)
        machine.succeed("sync")
        boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
        if inputs.session:
            _cut_mark(machine)
            _type(machine, f"printf 'yes\\n' | {ACTIVATE}")
        else:
            machine.execute(
                f"(printf 'yes\\n' | {_scoped(ACTIVATE)}) </dev/null >/dev/ttyS0 2>&1 &"
            )
        if port is not None:
            with Traffic(port):
                _at_hold(boot, verdict.STRICT_PHASE)
                machine.connected = False
                machine.connect()
        else:
            _at_hold(boot, verdict.STRICT_PHASE)
            machine.connected = False
            machine.connect()
        machine.wait_for_unit("multi-user.target")
        machine.succeed(
            "dd if=/dev/urandom of=/root/liveness bs=1M count=200 conv=fsync "
            "status=none",
            f"printf '%s\\n' {shlex.quote(token)} > /root/canary",
            "sync",
        )
        machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/console 2>&1 &")
        boot.window.wait_for_power_off(boot.qmp, timeout=POWER_OFF)
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"the run broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    if trace is not None:
        seen = handover.count(trace.read_text(errors="replace").splitlines())
        log(f"{said} the entry's handover: {seen}")
        failures += handover.judge(seen)
    items = _items(inputs, boot, reads, work)
    log(f"{said} the entry's decoy-down items: {sorted(items)}")
    failures += _guard_time(boot, log, said)
    if not inputs.session:
        # The session cell holds both runs to the bound in its judgment.
        failures += _stop_time(boot, log, said)
    if inputs.session:
        shutdown = _shutdown(boot, failures, "entry")
        if shutdown is not None:
            log(f"{said} the entry's shutdown: {_said(shutdown)}")
        if shutdown is not None and ran.shutdown is not None:
            failures += session.judge(ran.shutdown, shutdown)
    failures += _cold_boot(create_machine, inputs, boot, work)
    canaries = _scan(inputs, boot, (token,), work)
    expect = verdict.Expect(DISK, layout.data_area(DISK, inputs.stack))
    decoy_down = verdict.DecoyDown(DISK, frozenset(items), frozenset(control_items))
    judged = verdict.judge(reads, expect, decoy_down=decoy_down, canaries=canaries)
    for failure in failures:
        log(f"kexec flow: {failure}")
    log(f"kexec flow: {inputs.cell}: {'fail' if failures else 'pass'}")
    verdict.raise_on_kexec_findings(judged, log)
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))


def _guard_time(boot: Boot, log: Callable[[str], None], said: str) -> list[str]:
    """The failures of the time from the unload guard's start to the reboot
    call, which the entry's console shows."""
    try:
        seconds = session.guard_to_reboot(boot.machine.get_console_log().splitlines())
    except session.SessionError as e:
        return [f"the entry's console: {e}"]
    log(f"{said} the unload guard's start to the reboot call: {seconds:.3f} s")
    return session.judge_guard(seconds)


def _stop_time(boot: Boot, log: Callable[[str], None], said: str) -> list[str]:
    """The failures of the time from the reboot call to the hold, which the
    entry's console shows."""
    try:
        seconds = session.stopping_to_held(boot.machine.get_console_log().splitlines())
    except session.SessionError as e:
        return [f"the entry's console: {e}"]
    log(f"{said} the entry's reboot call to the hold: {seconds:.3f} s")
    return session.judge_stop(seconds)


def _said(shutdown: session.Shutdown) -> str:
    """A shutdown's facts on one line."""
    lines = " | ".join(line.strip() for line in shutdown.session)
    return (
        f"{shutdown.seconds:.2f} s from the reboot to the kexec; session lines: {lines}"
    )


def _cold_boot(
    create_machine: Callable[..., Any], inputs: Inputs, entry: Boot, work: Path
) -> list[str]:
    """Boot the decoy cold from the entry's drives: its root must need no
    journal recovery."""
    command = start_command(
        inputs, entry.disk, entry.variables, None, None, paused=False
    )
    machine = create_machine(command, name="cold")
    machine.start()
    try:
        machine.wait_for_unit("multi-user.target")
        recovered = machine.succeed(
            "dmesg | grep -c 'recovery complete' || true"
        ).strip()
    finally:
        machine.send_monitor_command("quit")
        machine.wait_for_shutdown()
    if recovered != "0":
        return ["the decoy's cold boot recovered its root's journal"]
    return []


def _scan(
    inputs: Inputs, boot: Boot, tokens: tuple[str, ...], work: Path
) -> verdict.Canaries:
    hits: list[tuple[str, str]] = []
    raw = work / "scan.raw"
    for drive, path, fmt in ((DISK, boot.disk, "qcow2"), (VARS, boot.variables, "raw")):
        subprocess.run(
            [
                inputs.qemu_img,
                "convert",
                "-q",
                "-f",
                fmt,
                "-O",
                "raw",
                str(path),
                str(raw),
            ],
            check=True,
        )
        hits += [(drive, t) for t in sorted(verdict.scan(raw, tokens))]
        raw.unlink()
    scanned = frozenset({DISK, VARS})
    return verdict.Canaries(tokens, scanned, scanned, tuple(hits))
