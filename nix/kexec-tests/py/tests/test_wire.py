"""The network cells' judge, on crafted frames."""

from __future__ import annotations

import struct
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from nails_kexec import wire

GUEST = bytes.fromhex("525400123456")
HOST = bytes.fromhex("525400123502")
BROADCAST = b"\xff" * 6


def eth(ethertype: int, body: bytes, src: bytes = GUEST) -> bytes:
    return BROADCAST + src + struct.pack("!H", ethertype) + body


def ipv4(proto: int, dst: str, payload: bytes, src: str = "10.0.2.15") -> bytes:
    def addr(text: str) -> bytes:
        return bytes(int(x) for x in text.split("."))

    return (
        struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0)
        + addr(src)
        + addr(dst)
        + payload
    )


def udp(sport: int, dport: int, data: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def tcp(sport: int, dport: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, 0x02, 0, 0, 0)


def ipv6(next_header: int, dst: bytes, payload: bytes) -> bytes:
    return (
        struct.pack("!IHBB", 0x60000000, len(payload), next_header, 64)
        + b"\xfe\x80"
        + b"\x00" * 14
        + dst
        + payload
    )


def pcap(frames: list[bytes], big: bool = False) -> bytes:
    order = ">" if big else "<"
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for f in frames:
        out += struct.pack(order + "IIII", 0, 0, len(f), len(f)) + f
    return out


def read(frames: list[bytes], big: bool = False) -> list[wire.Frame]:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "dump.pcap"
        path.write_bytes(pcap(frames, big))
        return wire.frames(path)


DHCP = eth(wire.ETH_IPV4, ipv4(17, "255.255.255.255", udp(68, 67), src="0.0.0.0"))
ARP = eth(wire.ETH_ARP, b"\x00" * 28)
DIRAUTH = eth(wire.ETH_IPV4, ipv4(6, "203.0.113.10", tcp(50000, 9030)))
LAN_HTTP = eth(wire.ETH_IPV4, ipv4(6, "10.0.2.2", tcp(50000, 80)))


class ReaderTest(unittest.TestCase):
    def test_both_byte_orders_and_only_the_guest(self) -> None:
        host = eth(wire.ETH_IPV4, ipv4(6, "203.0.113.7", tcp(1, 80)), src=HOST)
        for big in (False, True):
            got = read([ARP, host, DHCP], big)
            self.assertEqual([f.index for f in got], [0, 2])
            self.assertEqual(got[1].dport, 67)

    def test_not_a_pcap(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "x"
            path.write_bytes(b"\x00" * 30)
            with self.assertRaises(ValueError):
                list(wire.read_pcap(path))

    def test_cut_frame(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "x"
            path.write_bytes(pcap([DHCP])[:-3])
            with self.assertRaises(ValueError):
                list(wire.read_pcap(path))

    def test_vlan_tag_is_skipped(self) -> None:
        body = ipv4(6, "203.0.113.7", tcp(1, 80))
        tagged = eth(
            wire.ETH_VLAN, b"\x00\x01" + struct.pack("!H", wire.ETH_IPV4) + body
        )
        (frame,) = read([tagged])
        self.assertEqual(
            (frame.ethertype, frame.dst, frame.dport),
            (wire.ETH_IPV4, "203.0.113.7", 80),
        )


class TorJudgeTest(unittest.TestCase):
    def test_allowlist_passes(self) -> None:
        self.assertEqual(
            wire.judge_tor(read([ARP, DHCP, DIRAUTH, LAN_HTTP]), ["nn-a-root"]), []
        )

    def test_each_leak_fails(self) -> None:
        leaks = {
            "outside tcp": eth(wire.ETH_IPV4, ipv4(6, "203.0.113.7", tcp(40000, 80))),
            "outside udp": eth(wire.ETH_IPV4, ipv4(17, "203.0.113.7", udp(1, 123))),
            "icmp": eth(wire.ETH_IPV4, ipv4(1, "203.0.113.7", b"\x08" + b"\x00" * 7)),
            "dirauth udp": eth(wire.ETH_IPV4, ipv4(17, "203.0.113.10", udp(1, 9030))),
            "lan dns": eth(wire.ETH_IPV4, ipv4(17, "10.0.2.3", udp(1, 53))),
            "lan netbios": eth(wire.ETH_IPV4, ipv4(17, "10.0.2.255", udp(137, 137))),
            "ipv6": eth(
                wire.ETH_IPV6, ipv6(58, b"\xff\x02" + b"\x00" * 13 + b"\x01", b"")
            ),
            "other": eth(0x88CC, b"\x00" * 20),
        }
        for name, frame in leaks.items():
            with self.subTest(name):
                self.assertEqual(len(wire.judge_tor(read([DHCP, frame]), [])), 1)

    def test_no_dhcp_fails(self) -> None:
        found = wire.judge_tor(read([ARP]), [])
        self.assertEqual(len(found), 1)
        self.assertIn("no DHCP", found[0])

    def test_token_fails_even_on_an_allowed_frame(self) -> None:
        frame = eth(wire.ETH_IPV4, ipv4(6, "10.0.2.2", tcp(1, 80) + b"nn-a-u1000-udp6"))
        found = wire.judge_tor(read([DHCP, frame]), ["nn-a-u1000"])
        self.assertEqual(len(found), 1)
        self.assertIn("nn-a-u1000-udp6", found[0])


class ControlJudgeTest(unittest.TestCase):
    def all_probes(self, prefix: str, sport: int) -> list[bytes]:
        out = []
        for i, (name, kind, addr, port) in enumerate(wire.NET_PROBES):
            token = f"{prefix}-{name}".encode()
            if kind == "tcp" and ":" not in addr:
                out.append(eth(wire.ETH_IPV4, ipv4(6, addr, tcp(sport + i, port))))
            elif kind == "tcp":
                dst = b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x07"
                out.append(eth(wire.ETH_IPV6, ipv6(6, dst, tcp(sport + i, port))))
            else:
                out.append(eth(wire.ETH_IPV4, ipv4(17, "10.0.2.3", udp(1, 53, token))))
        return out

    def test_every_probe_seen_passes(self) -> None:
        rounds = {
            wire.prefix("s", u): wire.source_port(0, n)
            for n, u in enumerate(wire.USERS)
        }
        sent = [f for p, s in rounds.items() for f in self.all_probes(p, s)]
        self.assertEqual(wire.judge_control(read(sent), rounds), [])

    def test_a_dead_probe_fails(self) -> None:
        rounds = {
            wire.prefix("s", u): wire.source_port(0, n)
            for n, u in enumerate(wire.USERS)
        }
        sent = [f for p, s in rounds.items() for f in self.all_probes(p, s)]
        found = wire.judge_control(read(sent[1:]), rounds)
        self.assertEqual(found, ["probe tcp4-80 as root never reached the wire"])

    def test_prefix_and_ports(self) -> None:
        self.assertEqual(wire.prefix("boot", "u1000"), "nn-boot-u1000")
        self.assertEqual(wire.source_port(2, 1), 40220)


def dhcp(mac: bytes, options: list[tuple[int, bytes]]) -> bytes:
    """A DHCPv4 message of a client, as an Ethernet frame."""
    body = struct.pack("!BBBB", 1, 1, 6, 0) + b"\x00" * 24 + mac + b"\x00" * 202
    body += wire.DHCP_COOKIE
    for code, value in options:
        body += bytes([code, len(value)]) + value
    body += b"\xff\x00\x00"
    udp = struct.pack("!HHHH", 68, 67, 8 + len(body), 0) + body
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
    return b"\xff" * 6 + mac + b"\x08\x00" + ip + b"\x00" * 4 + b"\xff" * 4 + udp


class ApartTest(unittest.TestCase):
    MAC = bytes.fromhex("025a17c4093e")
    OPTIONS = [(53, b"\x01"), (61, b"\xffiaid"), (12, b"laptop"), (55, b"\x01\x03")]

    def side(
        self, mac: bytes = MAC, options: list[tuple[int, bytes]] = OPTIONS
    ) -> wire.Seen:
        neighbour = b"\x33\x33" + b"\x00" * 4 + mac + b"\x86\xdd"
        neighbour += ipv6(58, b"\x00" * 16, b"\x87\x00")
        return wire.seen([dhcp(mac, options), neighbour])

    def test_a_message_reads_by_name(self) -> None:
        got = wire.dhcp_message(dhcp(self.MAC, self.OPTIONS))
        assert got is not None
        self.assertEqual(got["chaddr"], "02:5a:17:c4:09:3e")
        self.assertEqual(bytes.fromhex(got["hostname"]), b"laptop")
        self.assertEqual((got["type"], got["options"]), ("1", "53 61 12 55"))
        self.assertIsNone(wire.dhcp_message(b"\x00" * 60))
        with self.assertRaises(ValueError):
            wire.dhcp_message(dhcp(self.MAC, self.OPTIONS)[:-12])

    def test_a_release_missing_at_the_entry_fails(self) -> None:
        release = dhcp(self.MAC, [(53, b"\x07"), (61, b"\xffiaid")])
        other = [dhcp(self.MAC, self.OPTIONS), b"\x00" * 60]
        self.assertEqual(wire.releases([*other, release]), 1)
        self.assertEqual(wire.releases(other), 0)
        self.assertEqual(wire.releases_apart(1, 1), [])
        self.assertIn("entry", wire.releases_apart(1, 0)[0])
        # A record that shows nothing.
        self.assertIn("ordinary", wire.releases_apart(0, 0)[0])

    def test_equal_sides_pass_and_silent_ones_do_not(self) -> None:
        self.assertEqual(wire.seen_apart(self.side(), self.side()), [])
        nothing = wire.seen([])
        self.assertEqual(len(wire.seen_apart(nothing, nothing)), 4)

    def test_each_difference_is_named(self) -> None:
        for at, name, documented in (
            (1, "client-id", False),
            (2, "hostname", False),
            (3, "parameter-list", True),
        ):
            options = list(self.OPTIONS)
            options[at] = (options[at][0], b"x")
            (wrong,) = wire.seen_apart(self.side(), self.side(options=options))
            self.assertIn(f": {name} is ", wrong)
            self.assertEqual("(documented: " in wrong, documented, wrong)
        other = wire.seen_apart(self.side(), self.side(mac=b"\x52\x54\x00\x12\x34\x56"))
        self.assertIn("wire: a frame of the session came from 52:54:00:12:34:56", other)
        offer = self.side(options=[(53, b"\x03"), *self.OPTIONS[1:]])
        self.assertIn("none to compare", wire.seen_apart(self.side(), offer)[0])

    def test_of_the_ipv6_sources_only_the_link_local_one_counts(self) -> None:
        decoy, routed = self.side(), {"fec0::1", "2001:db8::7"}
        session = replace(decoy, ipv6=decoy.ipv6 | routed)
        self.assertEqual(wire.seen_apart(decoy, session), [])
        other = replace(decoy, ipv6=decoy.ipv6 | {"fe80::7"})
        self.assertEqual(
            wire.seen_apart(decoy, other),
            ["wire: a frame of the session came from fe80::7"],
        )
        only = replace(decoy, ipv6=frozenset(routed))
        self.assertIn("the session sent no IPv6", wire.seen_apart(decoy, only)[0])

    def test_only_the_decoys_last_address_counts(self) -> None:
        old = dhcp(b"\x52\x54\x00\x12\x34\x56", self.OPTIONS)
        got = wire.seen([old, dhcp(self.MAC, self.OPTIONS)], "02:5a:17:c4:09:3e")
        self.assertEqual(got.macs, {"02:5a:17:c4:09:3e"})
        self.assertFalse(wire.from_qemu(old))
        gateway = b"\x00" * 6 + bytes.fromhex("52550a000202") + b"\x08\x00"
        self.assertTrue(wire.from_qemu(gateway))


if __name__ == "__main__":
    unittest.main()
