"""The update cell (``kexec-flow-r1``): the volume's programs go from the
release's version to a later one and back, over three entries.

1. The first session runs the release's own version. An archive with changed
   bytes refuses and leaves nothing behind. The later version's archive is
   laid ready, twice, and ``status`` names it.
2. On the decoy the first two renames of the update are made by hand and the
   volume is filled to its last byte, as if the power had gone there and
   something else had filled it. ``check`` on a terminal finishes the update,
   which frees the replaced program, and goes on as the later version. The
   next ``check`` finds nothing left to do. ``activate`` then enters,
   ``status`` names the later version, and ``update --undo`` lays the first
   one ready.
3. ``check`` without a terminal puts the first version back and stops. Then
   ``activate`` enters, and ``status`` names the first version again.

Every session's strict phase gets the strict verdict and the canary scan, as
the init cell's does.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import bitmaps, flow, update_files, verdict
from .init_cell import strict_only
from .layout import load as load_layout

MNT = flow.MNT
#: The update's folder, from the volume's top.
UPDATES = "etc/nails/update"
#: Where the volume holds the later archive, from its top.
ARCHIVE = "root/later.tar.gz"
CHANGED = "root/changed.tar.gz"
#: ``update`` in a session.
UPDATE = "/nails update"
#: The driver's shell runs on this terminal. ``script`` would give one too, but
#: ``check`` refuses a terminal that a program records.
TERMINAL = "/dev/hvc0"
#: How ``check`` names its stop once an update is in place.
STOPPED = "refused  update-placed: "
#: Bytes sent with one command. The kernel takes 128 KiB for one argument, and
#: base64 makes these 120,000.
PIECE = 90_000

Step = Callable[[Any], None]


def _send(machine: Any, data: bytes, target: str) -> None:
    """Write ``data`` to ``target`` in the guest, over the driver's shell.
    ``execute`` keeps the pieces out of the log, which ``succeed`` does not."""
    machine.succeed(f": > {target}")
    for at in range(0, len(data), PIECE):
        part = base64.b64encode(data[at : at + PIECE]).decode()
        status, output = machine.execute(f"echo {part} | base64 -d >> {target}")
        if status != 0:
            raise flow.FlowError(f"{target} broke off at {at}: {output}")
    digest = hashlib.sha256(data).hexdigest()
    machine.succeed(f"echo '{digest}  {target}' | sha256sum -c -")


def _says(
    machine: Any, command: str, *words: str, fails: bool = False, without: str = ""
) -> None:
    """``command`` must end as ``fails`` says, and say each of ``words``."""
    status, output = machine.execute(f"{command} 2>&1", timeout=600)
    machine.log(f"kexec update: {command} ended {status}: {output.strip()}")
    missing = [word for word in words if word not in output]
    if (status != 0) != fails or missing or (without and without in output):
        raise flow.FlowError(f"{command} ended {status} without {missing}: {output}")


def session(
    create_machine: Callable[..., Any],
    inputs: flow.Inputs,
    work: Path,
    log: Callable[[str], None],
    name: str,
    steps: tuple[Step, Step],
    after: flow.Boot | None,
) -> flow.Boot:
    """One boot of the decoy ``after`` an earlier one, with the volume open
    for the first of ``steps``, then the entry and the second in the session.
    Its drives. It raises for a step that failed, else for the verdict: a boot
    that broke off has none that says more."""
    layout = load_layout(Path(inputs.layout))
    on_the_decoy, in_the_session = steps
    token = f"kexec-canary-{secrets.token_hex(16)}"
    failures: list[str] = []
    boot = flow._boot(create_machine, inputs, work, name, log, after=after)
    machine = boot.machine
    try:
        flow._open(machine, layout, inputs.stack)
        on_the_decoy(machine)
        machine.succeed("sync")
        boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
        machine.execute(
            f"(printf 'yes\\n' | {flow._scoped(flow.ACTIVATE)}) "
            "</dev/null >/dev/ttyS0 2>&1 &"
        )
        flow._at_hold(boot, verdict.STRICT_PHASE)
        machine.connected = False
        machine.connect()
        machine.wait_for_unit("multi-user.target")
        in_the_session(machine)
        machine.succeed(
            "dd if=/dev/urandom of=/root/liveness bs=1M count=200 conv=fsync "
            "status=none",
            f"printf '%s\\n' {shlex.quote(token)} > /root/canary",
            "sync",
        )
        machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/console 2>&1 &")
        boot.window.wait_for_power_off(boot.qmp, timeout=flow.POWER_OFF)
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"{name} broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    flow._quit(boot)
    boot.window.closed()
    canaries = flow._scan(inputs, boot, (token,), work)
    expect = verdict.Expect(flow.DISK, layout.data_area(flow.DISK, inputs.stack))
    judged = verdict.judge(strict_only(reads), expect, canaries=canaries)
    log(f"{bitmaps.MARK}: update: {name}: {'fail' if failures else 'pass'}")
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures))
    verdict.raise_on_kexec_findings(judged, log)
    return boot


def steps(files: update_files.Files, program: bytes) -> dict[str, tuple[Step, Step]]:
    """The cell's three boots by name: what each does on the decoy and in the
    session. ``program`` is the release's own, trusting the test's key."""
    own, later = f"This is version {files.own}", f"This is version {files.later}"
    check = flow._scoped(flow.CHECK)

    def set_up(machine: Any) -> None:
        machine.succeed(
            f"mkdir -p {MNT}/etc/nails {MNT}/root",
            f"printf {flow.SETTINGS_LUKS} > {MNT}/etc/nails/kexec.conf",
        )
        _send(machine, program, f"{MNT}/usr/local/sbin/nails")
        _send(machine, files.update.read_bytes(), f"{MNT}/{ARCHIVE}")
        signature = Path(f"{files.update}.minisig").read_bytes()
        _send(machine, signature, f"{MNT}/{ARCHIVE}.minisig")
        machine.succeed(update_files.changed(f"{MNT}/{ARCHIVE}", f"{MNT}/{CHANGED}"))

    def lay_ready(machine: Any) -> None:
        _says(machine, "/nails status", own, without="is ready on the volume")
        refusal = "(update-signature)"
        _says(machine, f"{UPDATE} --from /{CHANGED}", refusal, fails=True)
        machine.succeed(f"test ! -e /{UPDATES}")
        ready = f"{files.later} is ready on the volume"
        for _ in range(2):
            _says(machine, f"{UPDATE} --from /{ARCHIVE}", ready)
        _says(machine, "/nails status", own, ready)

    def finish(machine: Any) -> None:
        machine.succeed(
            f"cd {MNT}/{UPDATES} && mv ready placing && "
            f"mv placing/nails-init {MNT}/usr/local/sbin/nails-init",
            # A write-back can free blocks again, so more than once.
            f"for n in 1 2 3; do ! dd if=/dev/zero of={MNT}/fill$n bs=1M status=none; "
            "sync; done",
            f"! dd if=/dev/zero of={MNT}/fill4 bs=1 count=1 conv=fsync status=none",
        )
        # On a terminal it runs on as the later version.
        placed = f"Version {files.later}"
        named = f"this is version {files.later}"
        _says(machine, f"{check} <{TERMINAL}", placed, named, "Ready: ")
        machine.succeed(f"rm {MNT}/fill?")
        _says(machine, f"{check} </dev/null", "Ready: ", without=placed)

    def go_back(machine: Any) -> None:
        _says(machine, "/nails status", later)
        _says(machine, f"{UPDATE} --undo", f"{files.own} is ready on the volume")

    def put_back(machine: Any) -> None:
        said = f"Version {files.own}"
        _says(machine, f"{check} </dev/null", said, STOPPED, fails=True)

    def last(machine: Any) -> None:
        _says(machine, "/nails status", own, without="is ready on the volume")
        _says(machine, f"{UPDATE} --undo", "(update-nothing)", fails=True)

    return {
        "first": (set_up, lay_ready),
        "later": (finish, go_back),
        "back": (put_back, last),
    }


def run(
    create_machine: Callable[..., Any],
    inputs: flow.Inputs,
    archive: Path,
    later: Path,
    log: Callable[[str], None] = print,
) -> None:
    """Run the update cell with the release's ``archive`` and the ``later``
    version (flake.nix's ``update-test``), and raise for anything that fails."""
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-update"
    work.mkdir()
    files = update_files.make(archive, later, work / "files")
    program = update_files.program(files.release)
    boot = None
    for name, pair in steps(files, program).items():
        boot = session(create_machine, inputs, work, log, name, pair, after=boot)
