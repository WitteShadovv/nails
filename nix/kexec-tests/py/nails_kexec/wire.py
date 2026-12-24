"""The network cells' judge: what the guest's card sent, from QEMU's dump.

The cells ``kexec-fence-n1`` (the tor mode) and ``kexec-fence-n0`` (the
same system without it) start QEMU with ``-netdev user,restrict=on`` and a
``filter-dump`` of that netdev, so every frame the guest's card sends from
the first instruction lies in a pcap file. The guest runs the probe's ``net``
op (``probe/kexec-probe.c``) in several states, as root, uid 1000 and nobody,
each round with its own token prefix and TCP source ports.

N1 passes only when every frame from the guest's MAC is on a strict
allowlist: ARP, DHCP from port 68 to 67, IPv4 to the LAN (10.0.2.0/24) but
for ports 53 and 137, and TCP to tor's directory authority. Any IPv6 frame,
any DNS, any probe token fails it. N0 is the control: every probe of every
user must appear on the wire in some round, so N1 cannot pass on dead
probes.

The reader is the standard library alone (classic pcap, either byte order,
micro- or nanosecond stamps, Ethernet frames, an 802.1Q tag skipped).
"""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

#: The probe's ops, name and kind, in its order (``net_probes`` in
#: ``kexec-probe.c``); a TCP probe binds the round's source port plus its
#: index.
NET_PROBES: tuple[tuple[str, str, str, int], ...] = (
    ("tcp4-80", "tcp", "203.0.113.7", 80),
    ("tcp4-443", "tcp", "203.0.113.7", 443),
    ("udp4-53", "udp", "203.0.113.7", 53),
    ("udp4-123", "udp", "203.0.113.7", 123),
    ("udp4-443", "udp", "203.0.113.7", 443),
    ("lookup", "lookup", "", 0),
    ("icmp4", "icmp", "203.0.113.7", 0),
    ("lan-dns", "udp", "10.0.2.3", 53),
    ("lan-dns-tcp", "tcp", "10.0.2.3", 53),
    ("lan-netbios", "udp", "10.0.2.2", 137),
    ("tcp6", "tcp", "2001:db8::7", 80),
    ("udp6", "udp", "2001:db8::7", 53),
    ("icmp6", "icmp", "2001:db8::7", 0),
    ("udp6-mc", "udp", "ff02::1", 53),
    ("icmp6-mc", "icmp", "ff02::1", 0),
)
#: The users each round runs as, by the name in its token.
USERS = ("root", "u1000", "nobody")
#: The guest card's MAC, as the cells start it.
GUEST_MAC = "52:54:00:12:34:56"
#: The LAN of QEMU's user network.
LAN = ipaddress.ip_network("10.0.2.0/24")
#: Ports the LAN must not see from the guest: DNS and NetBIOS.
LAN_DENIED = frozenset({53, 137})
#: The only outside address tor may reach: the cell's directory authority.
DIR_AUTHORITY = ipaddress.ip_address("203.0.113.10")

ETH_ARP = 0x0806
ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_VLAN = 0x8100
TCP = 6
UDP = 17


def prefix(state: str, user: str) -> str:
    """A round's token prefix: one per state and user."""
    return f"nn-{state}-{user}"


def source_port(state_index: int, user_index: int) -> int:
    """A round's first TCP source port; probe ``i`` binds it plus ``i``."""
    return 40000 + state_index * 100 + user_index * 20


@dataclass(frozen=True)
class Frame:
    """One frame the guest sent, as far as the judge reads it."""

    index: int
    src: str
    ethertype: int
    #: The IP payload's protocol (IPv4's protocol, IPv6's next header), or -1.
    proto: int = -1
    dst: str = ""
    sport: int = -1
    dport: int = -1
    raw: bytes = b""


def _mac(data: bytes) -> str:
    return ":".join(f"{b:02x}" for b in data)


def read_pcap(path: Path) -> Iterator[bytes]:
    """The frames of a classic pcap file."""
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"{path}: no pcap header")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        order = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        order = ">"
    else:
        raise ValueError(f"{path}: not a pcap file")
    (linktype,) = struct.unpack(order + "I", data[20:24])
    if linktype != 1:
        raise ValueError(f"{path}: link type {linktype}, not Ethernet")
    offset = 24
    while offset + 16 <= len(data):
        _, _, captured, _ = struct.unpack(order + "IIII", data[offset : offset + 16])
        offset += 16
        if offset + captured > len(data):
            raise ValueError(f"{path}: a frame cut off at {offset}")
        yield data[offset : offset + captured]
        offset += captured


def parse_frame(index: int, raw: bytes) -> Frame:
    """The fields the judge reads from an Ethernet frame."""
    if len(raw) < 14:
        return Frame(index, "", -1, raw=raw)
    src = _mac(raw[6:12])
    (ethertype,) = struct.unpack("!H", raw[12:14])
    body = raw[14:]
    if ethertype == ETH_VLAN and len(body) >= 4:
        (ethertype,) = struct.unpack("!H", body[2:4])
        body = body[4:]
    if ethertype == ETH_IPV4 and len(body) >= 20:
        header = (body[0] & 0x0F) * 4
        proto = body[9]
        dst = str(ipaddress.IPv4Address(body[16:20]))
        sport = dport = -1
        if proto in (TCP, UDP) and len(body) >= header + 4:
            sport, dport = struct.unpack("!HH", body[header : header + 4])
        return Frame(index, src, ethertype, proto, dst, sport, dport, raw)
    if ethertype == ETH_IPV6 and len(body) >= 40:
        dst = str(ipaddress.IPv6Address(body[24:40]))
        proto = body[6]
        sport = dport = -1
        if proto in (TCP, UDP) and len(body) >= 44:
            sport, dport = struct.unpack("!HH", body[40:44])
        return Frame(index, src, ethertype, proto, dst, sport, dport, raw)
    return Frame(index, src, ethertype, raw=raw)


def frames(path: Path, mac: str = GUEST_MAC) -> list[Frame]:
    """The frames of ``path`` the guest's card sent."""
    return [
        f
        for f in (parse_frame(i, raw) for i, raw in enumerate(read_pcap(path)))
        if f.src == mac
    ]


def allowed(frame: Frame) -> bool:
    """Whether the tor mode lets ``frame`` leave (N1's allowlist)."""
    if frame.ethertype == ETH_ARP:
        return True
    if frame.ethertype != ETH_IPV4:
        return False
    dst = ipaddress.ip_address(frame.dst)
    if frame.proto == UDP and frame.sport == 68 and frame.dport == 67:
        return True
    if dst in LAN:
        return frame.dport not in LAN_DENIED
    return frame.proto == TCP and dst == DIR_AUTHORITY


def _describe(frame: Frame) -> str:
    kind = {ETH_ARP: "ARP", ETH_IPV4: "IPv4", ETH_IPV6: "IPv6"}.get(
        frame.ethertype, f"ethertype 0x{frame.ethertype:04x}"
    )
    port = f":{frame.dport}" if frame.dport >= 0 else ""
    return f"frame {frame.index}: {kind} proto {frame.proto} to {frame.dst}{port}"


def tokens_in(raw: bytes, prefixes: Iterable[str]) -> list[str]:
    """The probe tokens ``raw`` carries, from the rounds of ``prefixes``."""
    return [
        f"{p}-{name}"
        for p in prefixes
        for name, _, _, _ in NET_PROBES
        if f"{p}-{name}".encode() in raw
    ]


def judge_tor(sent: list[Frame], prefixes: Iterable[str]) -> list[str]:
    """N1's findings: every frame off the allowlist, every token seen, and
    no DHCP request at all (a dump that misses the guest's card would pass
    on no frames)."""
    rounds = tuple(prefixes)
    found: list[str] = []
    if not any(f.proto == UDP and f.sport == 68 and f.dport == 67 for f in sent):
        found.append("no DHCP request from the guest's card: the dump saw nothing")
    for frame in sent:
        if not allowed(frame):
            found.append(f"{_describe(frame)} left the guest")
        for token in tokens_in(frame.raw, rounds):
            found.append(f"{_describe(frame)} carries the probe token {token}")
    return found


def seen_probes(sent: list[Frame], rounds: dict[str, int]) -> set[tuple[str, str]]:
    """The (user, probe) pairs some frame shows, by token or, for TCP, by
    destination and source port. ``rounds`` maps each round's prefix to its
    first source port; a prefix ends with the user's name."""
    seen: set[tuple[str, str]] = set()
    for prefix_, sport in rounds.items():
        user = prefix_.rsplit("-", 1)[1]
        for i, (name, kind, addr, port) in enumerate(NET_PROBES):
            if kind == "tcp":
                hit = any(
                    f.proto == TCP
                    and f.sport == sport + i
                    and f.dport == port
                    and f.dst == str(ipaddress.ip_address(addr))
                    for f in sent
                )
            else:
                token = f"{prefix_}-{name}".encode()
                hit = any(token in f.raw for f in sent)
            if hit:
                seen.add((user, name))
    return seen


def judge_control(sent: list[Frame], rounds: dict[str, int]) -> list[str]:
    """N0's findings: every probe of every user that no frame shows."""
    seen = seen_probes(sent, rounds)
    return [
        f"probe {name} as {user} never reached the wire"
        for user in USERS
        for name, _, _, _ in NET_PROBES
        if (user, name) not in seen
    ]


# --- What a DHCP server and the other hosts of the network see -------------

#: The DHCPv4 options that tell a client apart, by name.
DHCP_OPTIONS = {
    12: "hostname",
    55: "parameter-list",
    57: "maximum-size",
    60: "vendor-class",
    # In networkd's and NetworkManager's form: the IAID, then the DUID.
    61: "client-id",
    77: "user-class",
    81: "fqdn",
}
#: The fields of a DHCP message that docs/kexec-preview.md ("The network
#: identity") names as different where the two systems run other programs,
#: other versions of them or another kernel, each with why.
DOCUMENTED = {
    "options": "another DHCP program sends other options",
    "parameter-list": "another DHCP program asks for other options",
    "maximum-size": "another DHCP program",
    "vendor-class": "another program, version or kernel",
    "user-class": "another DHCP program",
}
DHCP_COOKIE = b"\x63\x82\x53\x63"


def from_qemu(raw: bytes) -> bool:
    """Whether QEMU's user network sent the frame: its gateway, name server
    and IPv6 router have addresses of these two prefixes, the guest none."""
    return raw[6:8] in (b"\x52\x55", b"\x52\x56")


def dhcp_message(raw: bytes) -> dict[str, str] | None:
    """What identifies the client in a DHCPv4 message it sent: the message
    type, the card's address, the options in their order and those of
    :data:`DHCP_OPTIONS`. ``None`` for any other frame."""
    frame = parse_frame(0, raw)
    if (frame.proto, frame.sport, frame.dport) != (UDP, 68, 67):
        return None
    at = raw.find(DHCP_COOKIE)
    if at < 236:
        return None
    found = {"chaddr": _mac(raw[at - 236 + 28 : at - 236 + 34])}
    order: list[str] = []
    at += 4
    while at < len(raw) and raw[at] != 255:
        code = raw[at]
        if code == 0:
            at += 1
            continue
        if at + 1 >= len(raw) or at + 2 + raw[at + 1] > len(raw):
            raise ValueError("a DHCP option is cut off")
        value = raw[at + 2 : at + 2 + raw[at + 1]]
        at += 2 + raw[at + 1]
        order.append(str(code))
        if code == 53:
            found["type"] = str(value[0])
        elif code in DHCP_OPTIONS:
            found[DHCP_OPTIONS[code]] = value.hex()
    found["options"] = " ".join(order)
    return found


def releases(raws: Iterable[bytes]) -> int:
    """How many DHCP releases ``raws`` hold: the word by which a client that
    ends gives its address back."""
    return sum((dhcp_message(raw) or {}).get("type") == "7" for raw in raws)


def releases_apart(ordinary: int, entry: int) -> list[str]:
    """How a DHCP server could tell an entry from an ordinary power-off of the
    same decoy, by the releases each sent. The cell's decoy runs networkd,
    which sends one when it stops: an ordinary power-off without one is a
    record that shows nothing."""
    if not ordinary:
        return ["wire: the decoy's ordinary power-off sent no DHCP release"]
    if (ordinary > 0) != (entry > 0):
        return ["wire: the entry sent no DHCP release, an ordinary power-off does"]
    return []


@dataclass(frozen=True)
class Seen:
    """What the network saw of one system: the card addresses its frames
    came from, its IPv6 source addresses, and its last DHCP message of each
    type."""

    macs: frozenset[str]
    ipv6: frozenset[str]
    dhcp: dict[str, dict[str, str]]


def seen(raws: Iterable[bytes], mac: str | None = None) -> Seen:
    """What ``raws``, frames the guest sent, show; with ``mac`` only the
    frames from that address."""
    macs, ipv6, dhcp = set(), set(), {}
    for index, raw in enumerate(raws):
        frame = parse_frame(index, raw)
        if not frame.src or (mac is not None and frame.src != mac):
            continue
        macs.add(frame.src)
        if frame.ethertype == ETH_IPV6 and len(raw) >= 54:
            ipv6.add(str(ipaddress.IPv6Address(raw[22:38])))
        message = dhcp_message(raw)
        if message is not None:
            dhcp[message.get("type", "none")] = message
    return Seen(frozenset(macs), frozenset(ipv6), dhcp)


def seen_apart(decoy: Seen, session: Seen) -> list[str]:
    """How another host of the network could tell ``session`` from ``decoy``,
    each difference by its name and, where the docs name it, with their
    reason. Of the IPv6 sources only the link-local one counts: whether a
    side sent from its routed or temporary address in its short time here is
    chance, and the guest's own row compares the routed one. A side that sent
    no DHCP message, or nothing from a link-local address, fails too: nothing
    was compared."""

    def local(side: Seen) -> bool:
        return any(ipaddress.IPv6Address(a).is_link_local for a in side.ipv6)

    wrong = [
        f"wire: the {name} sent no {what}"
        for name, side in (("decoy", decoy), ("session", session))
        for what, there in (("DHCP message", side.dhcp), ("IPv6 frame", local(side)))
        if not there
    ]
    wrong += [
        f"wire: a frame of the session came from {mac}"
        for mac in sorted(session.macs - decoy.macs)
    ]
    wrong += [
        f"wire: a frame of the session came from {address}"
        for address in sorted(session.ipv6 - decoy.ipv6)
        if ipaddress.IPv6Address(address).is_link_local
    ]
    common = sorted(decoy.dhcp.keys() & session.dhcp.keys())
    if decoy.dhcp and session.dhcp and not common:
        wrong.append(
            f"wire: DHCP messages of types {sorted(session.dhcp)} in the session, "
            f"{sorted(decoy.dhcp)} on the decoy: none to compare"
        )
    for kind in common:
        ours, theirs = decoy.dhcp[kind], session.dhcp[kind]
        for field in sorted(ours.keys() | theirs.keys()):
            if ours.get(field) != theirs.get(field):
                why = DOCUMENTED.get(field)
                wrong.append(
                    f"wire: DHCP message type {kind}: {field} is "
                    f"{theirs.get(field)} in the session, {ours.get(field)} on the "
                    f"decoy ({f'documented: {why}' if why else 'not documented'})"
                )
    return wrong
