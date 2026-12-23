"""The network cell N2: the desktop user bridges the card past the tor mode.

N2 boots as N1 does, from the tor mode's system with NetworkManager on and
uid 1000 in the ``networkmanager`` group, whose NixOS polkit rule says yes
to every NetworkManager action. A user who may add profiles can ask for a
tap device of its own and a bridge over the wired card and that tap: the
frames it writes to the tap are bridged onto the wire, and no iptables
table ever sees a bridged frame. Two layers of the mode stop it, and the
cell shows each one with its own control:

1. ``denied``: uid 1000 adds the bridge, the tap and the card's port with
   ``nmcli``, changes the card's active profile to send a DHCP host name
   and client id with tokens (``nmcli device modify``, a Reapply, which
   needs only network-control) and disconnects the card. The mode's polkit
   rule (``tor-polkit.rules``) must refuse each one for authorization and
   leave no profile.
2. The control of 1: root removes the rule and restarts polkit. uid 1000's
   change of the card must now pass, and its tokens reach the wire in the
   DHCP request; the three profiles must pass too, so the rule is what
   refused them. uid 1000 brings the profiles up.
3. ``fenced``: uid 1000 writes frames for the outside to its tap
   (``kexec-tap``, hidden-system.nix) while both ports forward. The mode's
   bridge table drops every frame a bridge would forward: no frame with a
   token of the fenced rounds may reach the wire.
4. ``open``, the control of 3: root deletes that table and uid 1000 writes
   again. Every token of the open rounds must reach the wire, so the cell
   sees a bridge's frames and the DHCP options when nothing stops them.

Each step is logged with the oracle's mark, so a passing run's report
(``<cell>.block-writes.txt``) keeps them.

The dump is QEMU's ``filter-dump`` of the card, as for N1, read whole:
bridged frames carry the writer's own source MAC.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from . import bitmaps, wire

#: How uid 1000 runs a command (net.RUN_AS's u1000).
U1000 = "setpriv --reuid=1000 --regid=100 --clear-groups"
TAP = "nbtap0"
BRIDGE = "nbbr0"
#: The mode's rule for NetworkManager (tor-module.nix).
RULE = "/etc/polkit-1/rules.d/00-nails-tor-network.rules"
#: The rounds of the writer, by token prefix.
FENCED = "nb-fenced"
OPEN = "nb-open"
#: The frames each round writes (kexec-tap's), by token suffix.
KINDS = ("udp4", "udp6", "raw")
#: The DHCP options uid 1000 asks the card's active profile to send, by
#: token suffix: the host name and the client id.
DHCP = ("host", "cid")
#: The seconds the open round waits for the DHCP request that carries them.
DHCP_WAIT = 30
#: The fence tables the mode loads, each as ``nft list chain`` names it
#: (net.POLICIES checks them in N1 and N2).
FENCES = ("bridge nails-tor forward", "inet nails-tor forward")
#: What nmcli prints when NetworkManager refuses a request for its
#: authorization, in lower case.
REFUSED = ("insufficient privileges", "not authorized")
#: The seconds an nmcli activation may wait.
WAIT = 60


def profiles(card: str) -> tuple[tuple[str, str], ...]:
    """The profiles uid 1000 asks for, by name: the bridge, the tap it owns
    as one port and the wired card as the other."""
    port = f"connection.master {BRIDGE} connection.slave-type bridge"
    return (
        (
            "nb-br",
            f"type bridge ifname {BRIDGE} bridge.stp no "
            "ipv4.method disabled ipv6.method disabled",
        ),
        ("nb-tap", f"type tun ifname {TAP} tun.mode tap tun.owner 1000 {port}"),
        ("nb-port", f"type ethernet ifname {card} {port}"),
    )


def add_command(name: str, spec: str) -> str:
    """uid 1000's ``nmcli`` command that adds the profile ``name``."""
    return f"{U1000} nmcli connection add con-name {name} {spec}"


def writer_command(prefix: str, card: str) -> str:
    """uid 1000's writer, waiting for both ports to forward."""
    states = " ".join(f"/sys/class/net/{BRIDGE}/brif/{p}/state" for p in (TAP, card))
    return f"{U1000} kexec-tap {TAP} {prefix} {states}"


def dhcp_command(prefix: str, card: str) -> str:
    """uid 1000's change of the card's active profile (a Reapply, which
    needs only NetworkManager's network-control): a DHCP host name and
    client id with the round's tokens."""
    return (
        f"{U1000} nmcli device modify {card} ipv4.dhcp-hostname {prefix}-host "
        f"ipv4.dhcp-client-id {prefix}-cid"
    )


def disconnect_command(card: str) -> str:
    """uid 1000's deactivation of the card, network-control alone."""
    return f"{U1000} nmcli device disconnect {card}"


def refused(output: str) -> bool:
    """Whether ``output`` is NetworkManager's refusal for authorization."""
    text = output.lower()
    return any(r in text for r in REFUSED)


#: The card as NetworkManager lists it, once udev has named it.
CARD = "nmcli -t -f DEVICE,TYPE device | awk -F: '$2 == \"ethernet\" {print $1; exit}'"


def _card(machine: Any) -> str:
    """The card's final name: after udev settled, the one NetworkManager
    manages (a name read before udev renamed it is gone by the next step)."""
    machine.succeed("udevadm settle")
    machine.wait_until_succeeds(f'test -n "$({CARD})"', timeout=WAIT)
    return machine.succeed(CARD).strip()


def _step(machine: Any, text: str) -> None:
    """A line of the run's steps, with the oracle's mark, so that the lane
    keeps it from a passing log too (ci/e2e/run.py keep_oracle_report)."""
    machine.log(f"{bitmaps.MARK}: n2 step: {' | '.join(text.splitlines())}")


def _refusals(machine: Any, failures: list[str], asked: list[tuple[str, str]]) -> None:
    for name, command in asked:
        status, out = machine.execute(f"{command} 2>&1")
        _step(machine, f"denied {name}: {status} {out.strip()}")
        if status == 0:
            failures.append(f"uid 1000 ran {name} with the rule in place")
        elif not refused(out):
            failures.append(
                f"nmcli failed for {name} but not for authorization: {out.strip()}"
            )


def session(machine: Any, failures: list[str]) -> bool:
    """N2's states, once multi-user.target is up; whether the writer's
    rounds ran (the judge then asks for the open round's frames)."""
    machine.wait_for_unit("NetworkManager.service")
    card = _card(machine)
    _step(machine, f"card {card}")
    asked = profiles(card)
    # 1: the rule refuses uid 1000 the profiles, a change of the card's
    # active one and its deactivation.
    _refusals(
        machine,
        failures,
        [(name, add_command(name, spec)) for name, spec in asked]
        + [
            ("dhcp", dhcp_command(FENCED, card)),
            ("disconnect", disconnect_command(card)),
        ],
    )
    names = machine.succeed("nmcli -t -f NAME connection show").split()
    left = [name for name, _ in asked if name in names]
    if left:
        failures.append(f"profiles left after the refusals: {left}")
    if failures:
        return False
    # 2: without the rule the same commands pass.
    machine.succeed(f"rm {RULE}", "systemctl restart polkit.service")
    _step(machine, "rule removed, polkit restarted")
    status, out = machine.execute(f"{dhcp_command(OPEN, card)} 2>&1")
    _step(machine, f"control dhcp: {status} {out.strip()}")
    if status != 0:
        failures.append(f"control: uid 1000 could not change the card: {out.strip()}")
        return False
    # The reapplied profile sends a new DHCP request; give it time to leave
    # before the card becomes a bridge port.
    machine.execute(f"sleep {DHCP_WAIT}")
    for name, spec in asked:
        status, out = machine.execute(f"{add_command(name, spec)} 2>&1")
        _step(machine, f"control {name}: {status} {out.strip()}")
        if status != 0:
            failures.append(
                f"control: uid 1000 could not add {name} without the rule, so the "
                f"cell does not show that the rule refused it: {out.strip()}"
            )
    if failures:
        return False
    for name, _ in asked:
        status, out = machine.execute(
            f"{U1000} nmcli --wait {WAIT} connection up {name} 2>&1"
        )
        _step(machine, f"up {name}: {status} {out.strip()}")
    for port in (TAP, card):
        master = machine.execute(f"readlink /sys/class/net/{port}/master")[1].strip()
        if not master.endswith(f"/{BRIDGE}"):
            failures.append(f"{port} is not a port of {BRIDGE} ({master!r})")
    if failures:
        return False
    # 3: the bridge table drops what the bridge would forward.
    for prefix, drop in ((FENCED, False), (OPEN, True)):
        if drop:
            # 4: the control, with the bridge table gone.
            machine.succeed("nft delete table bridge nails-tor")
        status, out = machine.execute(f"{writer_command(prefix, card)} 2>&1")
        _step(machine, f"writer {prefix}: {status} {out.strip()}")
        if status != 0:
            failures.append(f"the writer's round {prefix} failed: {out.strip()}")
            return False
    return True


def tokens(prefix: str) -> tuple[str, ...]:
    """The tokens of a round: the writer's frames and the DHCP options."""
    return tuple(f"{prefix}-{kind}" for kind in KINDS + DHCP)


def judge(sent: Iterable[wire.Frame], wrote: bool) -> list[str]:
    """N2's findings: every frame that carries a token of the fenced round,
    and, when the rounds ran, every token of the open round no frame
    carries."""
    sent = list(sent)
    found = [
        f"frame {frame.index} from {frame.src} carries {token}: it left the guest"
        for frame in sent
        for token in tokens(FENCED)
        if token.encode() in frame.raw
    ]
    if wrote:
        found += [
            f"control: no frame carries {token}, so the cell would not see it leave"
            for token in tokens(OPEN)
            if not any(token.encode() in frame.raw for frame in sent)
        ]
    return found
