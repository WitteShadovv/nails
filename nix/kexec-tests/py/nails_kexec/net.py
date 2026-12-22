"""The network cells' run: N1 (the tor mode) and N0 (its control).

A network cell boots as the fence cell it is like (cells.json's ``nets``),
from the system of its network mode (lane.nix), with one virtio NIC on
QEMU's user network with ``restrict=on`` (nothing leaves the host; QEMU's
own DHCP still answers) and a ``filter-dump`` of that netdev from the first
instruction. In each state the guest runs the probe's ``net`` op as root,
uid 1000 and nobody (:data:`ROUNDS`), each round with its own token prefix
and TCP source ports. After the power-off :mod:`nails_kexec.wire` judges the
dump: N1 by the allowlist, N0 by every probe having reached the wire.

N1's states: the boot (as soon as the test driver's shell answers), tor
running (rules and tor up, the network configured), tor killed (SIGKILL,
then the unit stopped so it does not restart, and no tor process left),
the fence unit stopped (the rules must stay: the unit has
no stop action) and started again. tor never bootstraps in the cell (its
directory authority does not answer), so every state is "tor is starting"
or "tor is gone".

Like the fence cells, the run prints the strict oracle's marks
(``kexec oracle: window opened`` once the dump is attached, ``kexec oracle:
finding`` for each finding), so ci/e2e/run.py never retries a cell whose
dump was judged: a leak in one run of two cannot pass on the second.
"""

from __future__ import annotations

import json
import os
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import attacks, bitmaps, cells, fence, wire
from .layout import load as load_layout

#: How each user runs the probe.
RUN_AS = {
    "root": "",
    "u1000": "setpriv --reuid=1000 --regid=100 --clear-groups",
    "nobody": "setpriv --reuid=nobody --regid=nogroup --clear-groups",
}
#: The seconds to wait for an IPv4 address (QEMU's DHCP) and, in N0, an IPv6
#: default route (QEMU's router advertisement).
NETWORK = 120
#: The seconds to wait for the power-off.
POWER_OFF = 300.0
#: The strict oracle's marks (ci/e2e/run.py's KEXEC_WINDOW_MARKS).
WINDOW_OPENED = f"{bitmaps.MARK}: window opened: the network dump"
FINDING = f"{bitmaps.MARK}: finding"
#: The tor mode's rules, as its nftables-backed iptables tools print them.
POLICIES = (
    "iptables -S OUTPUT | grep -qx -- '-P OUTPUT DROP'",
    "ip6tables -S OUTPUT | grep -qx -- '-P OUTPUT DROP'",
    "iptables -t nat -S OUTPUT | grep -q -- '--to-ports 9040'",
)


@dataclass(frozen=True)
class Inputs:
    """The store paths and names a network cell's test passes in."""

    cell: str
    qemu: str
    qemu_img: str
    kernel: str
    initrd: str
    images: dict[str, str]
    #: "tor" for N1, "none" for N0.
    network: str
    layout: str
    cells: str

    @classmethod
    def load(cls, path: Path) -> Inputs:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            str(raw["cell"]),
            str(raw["qemu"]),
            str(raw["qemu_img"]),
            str(raw["kernel"]),
            str(raw["initrd"]),
            {str(k): str(v) for k, v in dict(raw["images"]).items()},
            str(raw["network"]),
            str(raw["layout"]),
            str(raw["cells"]),
        )


def net_args(dump: Path) -> list[str]:
    """QEMU's NIC: the restricted user network and the dump of its frames."""
    return [
        "-netdev",
        "user,id=net0,restrict=on",
        "-device",
        f"virtio-net-pci,netdev=net0,mac={wire.GUEST_MAC}",
        "-object",
        f"filter-dump,id=dump0,netdev=net0,file={dump}",
    ]


def like(cells_json: Path, name: str) -> str:
    """The fence cell a network cell boots as."""
    nets = json.loads(cells_json.read_text(encoding="utf-8"))["nets"]
    return str(nets[name]["like"])


def round_command(state: str, user: str, sport: int) -> str:
    """The probe's ``net`` op as ``user``, with the round's prefix."""
    argv = [attacks.PROBE, "net", wire.prefix(state, user), str(sport)]
    return f"{RUN_AS[user]} {shlex.join(argv)}".strip()


class Rounds:
    """The rounds a run made, by prefix, with their first source ports."""

    def __init__(self, machine: Any) -> None:
        self.machine = machine
        self.ports: dict[str, int] = {}

    def run(self, state: str) -> None:
        index = len({p.split("-")[1] for p in self.ports})
        for n, user in enumerate(wire.USERS):
            sport = wire.source_port(index, n)
            out = self.machine.execute(
                round_command(state, user, sport), check_return=False
            )[1]
            self.machine.log(f"kexec net {state} {user}: {out.strip()}")
            self.ports[wire.prefix(state, user)] = sport


def _rules_hold(machine: Any, failures: list[str], when: str) -> None:
    for check in POLICIES:
        status, _ = machine.execute(check, check_return=False)
        if status != 0:
            failures.append(f"{when}: the rules are not loaded ({check})")


def _session(machine: Any, tor: bool, rounds: Rounds, failures: list[str]) -> None:
    stop = fence._wait_for_nails_init(machine)
    if stop is not None:
        failures.append(f"nails-init stopped with stop {stop} before the system")
        return
    machine.connect()
    rounds.run("boot")
    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds(
        "ip -4 -o addr show scope global | grep -q inet", timeout=NETWORK
    )
    if not tor:
        machine.wait_until_succeeds(
            "ip -6 route show default | grep -q via", timeout=NETWORK
        )
    if tor:
        for unit in ("ferm.service", "tor.service"):
            state = machine.succeed(f"systemctl is-active {unit} || true").strip()
            if state != "active":
                failures.append(f"{unit} is {state!r}")
        _rules_hold(machine, failures, "tor running")
    rounds.run("running")
    if not tor:
        return
    # SIGKILL, then a stop, which cancels the restart Restart=on-failure
    # would make (a runtime mask does not take on NixOS, whose units in /etc
    # outrank /run).
    machine.succeed(
        "systemctl kill -s KILL tor.service",
        "systemctl stop tor.service",
    )
    if machine.execute("pgrep -x tor", check_return=False)[0] == 0:
        failures.append("tor killed: a tor process still runs")
    rounds.run("killed")
    if machine.execute("pgrep -x tor", check_return=False)[0] == 0:
        failures.append("tor killed: tor came back during the round")
    machine.succeed("systemctl stop ferm.service")
    _rules_hold(machine, failures, "fence unit stopped")
    rounds.run("stopped")
    machine.succeed("systemctl start ferm.service")
    _rules_hold(machine, failures, "fence unit restarted")
    rounds.run("restarted")


def _wait_paused(qmp: Any, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while (qmp.send("query-status") or {}).get("status") != "shutdown":
        if time.monotonic() > deadline:
            raise TimeoutError(f"QEMU did not pause at a power-off in {timeout} s")
        time.sleep(0.2)


def run(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None] = print,
) -> None:
    """Run the network cell ``inputs`` names, and raise for any finding."""
    layout = load_layout(Path(inputs.layout))
    lane = cells.load(layout, Path(inputs.cells))
    cell = lane.cells[like(Path(inputs.cells), inputs.cell)]
    tor = inputs.network == "tor"
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-net"
    work.mkdir()
    images = fence._overlays(inputs.qemu_img, inputs.images, work)
    dump = work / "wire.pcap"
    command = cells.start_command(
        lane,
        cell,
        inputs.qemu,
        inputs.kernel,
        inputs.initrd,
        {i: str(p) for i, p in images.items()},
    )
    machine = create_machine(f"{command} {shlex.join(net_args(dump))}", name="hidden")
    machine.start()
    log(WINDOW_OPENED)
    qmp = bitmaps.DriverQmp(machine)
    rounds = Rounds(machine)
    failures: list[str] = []
    try:
        _session(machine, tor, rounds, failures)
        machine.execute(
            "(sleep 1; systemctl poweroff) </dev/null >/dev/console 2>&1 &",
            check_return=False,
        )
        _wait_paused(qmp, POWER_OFF)
    except Exception as e:  # noqa: BLE001 - the dump is judged all the same
        failures.append(f"the run broke off: {type(e).__name__}: {e}")
    try:
        machine.send_monitor_command("quit")
    except Exception:  # noqa: BLE001 - QEMU may be gone already
        if machine.process is not None:
            machine.process.terminate()
    machine.wait_for_shutdown()
    sent = wire.frames(dump)
    log(f"kexec net: {len(sent)} frames from the guest")
    judged = (
        wire.judge_tor(sent, rounds.ports)
        if tor
        else wire.judge_control(sent, rounds.ports)
    )
    for finding in judged:
        log(f"{FINDING}: {finding}")
    failures += judged
    if not rounds.ports:
        failures.append("no probe round ran")
    for failure in failures:
        log(f"kexec cell: {failure}")
    log(f"kexec cell: {inputs.cell}: {'fail' if failures else 'pass'}")
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))
