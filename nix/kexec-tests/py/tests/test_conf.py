"""The golden configuration writer."""

from __future__ import annotations

import dataclasses
import json
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any

from nails_kexec import conf

KEY = bytes(range(64)).hex()
#: nails-fence's golden configuration, written by the entry's writer for the
#: inputs of :func:`example`.
GOLDEN = Path(__file__).resolve().parents[4] / "nails-fence/tests/fixtures/nails.conf"
#: The crypt parameters nails-fence's parser takes and refuses, one case a
#: line, which its own tests read too.
CASES = GOLDEN.with_name("crypt-params.txt")
TABLE = f"0 2064384 crypt aes-xts-plain64 {KEY} 0 252:0 32768 1 sector_size:4096"
#: The entry's golden configuration, written by nails-kexec's composition
#: and nails-fence's writer for the inputs beside it, which its own test
#: reads too.
ENTRY = Path(__file__).resolve().parents[4] / "nails-kexec/tests/fixtures/entry.conf"
ENTRY_INPUTS = ENTRY.with_name("entry-inputs.txt")
CELLS = Path(__file__).resolve().parents[2] / "cells.json"


def example() -> conf.Conf:
    """The inputs of nails-fence's own golden file."""
    return conf.Conf(
        session=b"\x5a" * 16,
        capacity=4194304,
        partition=2,
        start=1050624,
        sectors=2097152,
        first=bytes(i % 251 for i in range(4096)),
        crypt=(conf.crypt_from_table(TABLE),),
        init="/nix/var/nix/profiles/system/init",
        hook="/etc/systemd/system-shutdown/nails-poweroff",
        rtc=1767225600,
        rtc_modules=("/lib/modules/rtc-cmos.ko",),
        modules=(
            "/lib/modules/virtio_blk.ko",
            "/lib/modules/dm-mod.ko",
            "/lib/modules/dm-crypt.ko",
            "/lib/modules/ext4.ko",
        ),
        providers=("/lib/modules/nvme-auth.ko", "/lib/modules/nvme-core.ko"),
        noproviders=("mtd", "rpmb"),
    )


class WriteTest(unittest.TestCase):
    def test_the_format_line_by_line(self) -> None:
        text = conf.write(example()).decode()
        lines = text.splitlines()
        self.assertEqual(lines[0], "nails.conf 2")
        self.assertEqual(lines[1], "session " + "5a" * 16)
        self.assertEqual(lines[2], "rtc 1767225600")
        self.assertEqual(lines[3], "disk 4194304 2 1050624 2097152")
        self.assertEqual(len(lines[4]), len("match ") + 8192)
        self.assertEqual(
            lines[5],
            f"crypt 0 2064384 aes-xts-plain64 {KEY} 0 32768 1 sector_size:4096",
        )
        self.assertEqual(
            lines[6:11],
            [
                "fs ext4",
                "init /nix/var/nix/profiles/system/init",
                "hook /etc/systemd/system-shutdown/nails-poweroff",
                "rtcmodule /lib/modules/rtc-cmos.ko",
                "module /lib/modules/virtio_blk.ko",
            ],
        )
        self.assertEqual(lines[-3:], ["noprovider mtd", "noprovider rpmb", "end 8843"])
        # The end line counts every byte above it, newlines included.
        body = text[: text.rindex("end ")]
        self.assertEqual(len(body.encode()), 8843)
        self.assertTrue(text.endswith("\n"))

    def test_the_bytes_equal_the_entry_s_golden_file_for_the_same_inputs(
        self,
    ) -> None:
        # Two writers kept apart give one file: nails-fence's golden
        # configuration for these inputs.
        self.assertEqual(conf.write(example()), GOLDEN.read_bytes())

    def test_refusals(self) -> None:
        good = example()
        for bad in (
            conf.Conf(**{**good.__dict__, "session": b"\0" * 15}),
            conf.Conf(**{**good.__dict__, "first": b"\0" * 4095}),
            conf.Conf(**{**good.__dict__, "crypt": ()}),
            conf.Conf(
                **{
                    **good.__dict__,
                    "crypt": (
                        conf.Crypt(0, 8, "aes-xts-plain64 k 0 0 1 allow_discards"),
                    ),
                }
            ),
            conf.Conf(
                **{
                    **good.__dict__,
                    "crypt": (conf.Crypt(0, 8, "aes k 0 0 1 integrity:28:aead"),),
                }
            ),
            conf.Conf(**{**good.__dict__, "crypt": (conf.Crypt(0, 8, "aes  k"),)}),
            conf.Conf(
                **{
                    **good.__dict__,
                    "crypt": (conf.Crypt(0, 8, "aes k 0 0 1 ALLOW_DISCARDS"),),
                }
            ),
            conf.Conf(
                **{
                    **good.__dict__,
                    "crypt": (conf.Crypt(0, 8, "aes k 0 0 1\tallow_discards"),),
                }
            ),
            conf.Conf(
                **{
                    **good.__dict__,
                    "crypt": (conf.Crypt(0, 8, "aes k 0 0 1 allow\\_discards"),),
                }
            ),
            conf.Conf(
                **{**good.__dict__, "crypt": (conf.Crypt(0, 8, "aes k 0 0\n1"),)}
            ),
            conf.Conf(**{**good.__dict__, "noproviders": ("watchdog",)}),
            conf.Conf(**{**good.__dict__, "init": "relative/init"}),
            conf.Conf(**{**good.__dict__, "hook": "relative/hook"}),
            conf.Conf(**{**good.__dict__, "modules": ("/lib/modules/a b.ko",)}),
            conf.Conf(**{**good.__dict__, "rtc_modules": ("lib/rtc-cmos.ko",)}),
            conf.Conf(**{**good.__dict__, "rtc": -1}),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    conf.write(bad)

    def test_a_crypt_layer_comes_from_its_table_line_without_the_device(self) -> None:
        layer = conf.crypt_from_table(TABLE)
        self.assertEqual((layer.start, layer.sectors), (0, 2064384))
        self.assertNotIn("252:0", layer.params)
        with self.assertRaises(ValueError):
            conf.crypt_from_table("0 8 linear 252:0 0")


def shared_cases() -> list[tuple[bool, str]]:
    """The cases of nails-fence's ``crypt-params.txt``: whether each is
    taken, and its parameters, ``{xx}`` read as the byte of hex ``xx``."""
    cases: list[tuple[bool, str]] = []
    for line in CASES.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        verdict, spelled = line.split(" ", 1)
        if verdict not in ("take", "refuse"):
            raise ValueError(f"a case is take or refuse: {line!r}")
        raw = re.sub(
            rb"\{([0-9a-f]{2})\}",
            lambda m: bytes.fromhex(m.group(1).decode()),
            spelled.encode(),
        )
        cases.append((verdict == "take", raw.decode("utf-8")))
    return cases


class CryptParamsTest(unittest.TestCase):
    def test_every_shared_case_is_written_as_nails_fence_reads_it(self) -> None:
        # nails-fence's parser gives every case of the same file the same
        # verdict, so the two copies of the rule refuse the same lines.
        cases = shared_cases()
        self.assertGreaterEqual(len([c for c in cases if c[0]]), 5)
        self.assertGreaterEqual(len([c for c in cases if not c[0]]), 30)
        good = example()
        for take, params in cases:
            with self.subTest(params=params):
                self.assertEqual(conf.crypt_params_taken(params), take)
                crypt = (conf.Crypt(0, 8, params),)
                layer = conf.Conf(**{**good.__dict__, "crypt": crypt})
                if take:
                    self.assertIn(f"crypt 0 8 {params}\n".encode(), conf.write(layer))
                else:
                    with self.assertRaises(ValueError):
                        conf.write(layer)

    def test_the_options_are_lower_case_and_none_is_refused(self) -> None:
        self.assertEqual(len(conf.OPTIONS), len(set(conf.OPTIONS)))
        for option in conf.OPTIONS:
            with self.subTest(option=option):
                self.assertEqual(option, option.lower())
                self.assertNotEqual(option, "allow_discards")
                self.assertFalse(option.startswith("integrity"))
                self.assertTrue(conf.crypt_params_taken(f"aes k 0 0 1 {option}"))

    def test_a_table_line_s_options_are_taken_in_the_kernel_s_order(self) -> None:
        layer = conf.crypt_from_table(
            "0 8 crypt aes-xts-plain64 00 0 252:0 0 2 same_cpu_crypt sector_size:4096"
        )
        self.assertTrue(conf.crypt_params_taken(layer.params))
        with self.assertRaises(ValueError):
            conf.write(
                conf.Conf(
                    **{
                        **example().__dict__,
                        "crypt": (
                            conf.crypt_from_table(
                                "0 8 crypt aes 00 0 252:0 0 1 allow_discards"
                            ),
                        ),
                    }
                )
            )


def placed(conf_: conf.Conf) -> conf.Conf:
    """``conf_`` as the entry places it: the range from the layer's offset
    into the partition, for the layer's length, and the layer's offset 0."""
    return dataclasses.replace(
        conf_,
        start=conf_.start + 32768,
        sectors=2064384,
        crypt=(
            conf.Crypt(0, 2064384, f"aes-xts-plain64 {KEY} 0 0 1 sector_size:4096"),
        ),
    )


def table(offset: int, sectors: int, *options: str) -> str:
    words = f" {len(options)} {' '.join(options)}" if options else ""
    return f"0 {sectors} crypt aes-xts-plain64 {KEY} 0 252:0 {offset}{words}"


class PlaceTest(unittest.TestCase):
    def test_the_range_starts_at_the_bottom_layer_s_offset(self) -> None:
        disk, crypt = conf.place([4194304, 2, 1050624, 2097152], [TABLE])
        self.assertEqual(disk, (4194304, 2, 1083392, 2064384))
        self.assertEqual(crypt, placed(example()).crypt)
        disk, crypt = conf.place([8388608, 0, 0, 8388608], [table(0, 8388608)])
        self.assertEqual(disk, (8388608, 0, 0, 8388608))
        self.assertEqual(crypt[0].params, f"aes-xts-plain64 {KEY} 0 0")

    def test_an_upper_layer_keeps_its_offset(self) -> None:
        upper = table(4096, 2060288)
        _, crypt = conf.place([4194304, 2, 1050624, 2097152], [TABLE, upper])
        self.assertEqual(
            crypt[1], conf.Crypt(0, 2060288, f"aes-xts-plain64 {KEY} 0 4096")
        )

    def test_kept_words_stay_in_the_kernel_s_order_and_dropped_ones_go(self) -> None:
        line = table(
            32768,
            2064384,
            "allow_discards",
            "same_cpu_crypt",
            "iv_large_sectors",
            "sector_size:4096",
            "sector_size:512",
        )
        _, crypt = conf.place([4194304, 2, 1050624, 2097152], [line])
        self.assertEqual(
            crypt[0].params,
            f"aes-xts-plain64 {KEY} 0 0 2 sector_size:4096 iv_large_sectors",
        )

    def test_refusals(self) -> None:
        disk = [4194304, 2, 1050624, 2097152]
        for tables in (
            [],
            [table(32768, 2064384, "integrity:28:aead")],
            [f"0 2064384 crypt aes-xts-plain64 {KEY} 0 252:0 32768 2 sector_size:4096"],
            [table(32768, 2064385)],
            [TABLE.replace(" crypt ", " linear ")],
        ):
            with self.subTest(tables=tables), self.assertRaises(ValueError):
                conf.place(disk, tables)


class EntryGoldenTest(unittest.TestCase):
    """The entry's configuration equals the harness's for the same inputs."""

    def test_the_harness_writes_the_entry_s_golden_file(self) -> None:
        lines = ENTRY_INPUTS.read_text(encoding="utf-8").splitlines()
        lane = json.loads(CELLS.read_text(encoding="utf-8"))
        lists: dict[str, list[str]] = {
            "table": [],
            "module": [],
            "provider": [],
            "noprovider": [],
            "rtcmodule": [],
        }
        spec: dict[str, Any] = {"init": lane["init"], "hook": lane["hook"]}
        for line in lines:
            if not line or line.startswith("#"):
                continue
            key, _, value = line.partition(" ")
            if key == "disk":
                spec["disk"] = [int(v) for v in value.split()]
            elif key in ("session", "first"):
                spec[key] = value
            elif key == "rtc":
                spec["rtc"] = "1970-01-01T00:00:00"
                spec["rtc_offset"] = int(value)
            elif key in lists:
                lists[key].append(value)
            else:
                self.fail(f"an unknown input line: {line[:40]!r}")
        spec["crypt"] = lists["table"]
        spec["rtc_modules"] = lists["rtcmodule"]
        spec["modules"] = lists["module"]
        spec["providers"] = lists["provider"]
        spec["noproviders"] = lists["noprovider"]
        self.assertEqual(conf.write(conf.from_spec(spec)), ENTRY.read_bytes())


class ClockTest(unittest.TestCase):
    def test_a_spec_s_clock_is_read_as_utc_and_moved_by_its_offset(self) -> None:
        self.assertEqual(conf.rtc_seconds("1970-01-01T00:00:00"), 0)
        self.assertEqual(conf.rtc_seconds("2026-01-01T00:00:00"), 1767225600)
        self.assertEqual(conf.rtc_seconds("2000-02-29T23:59:59"), 951868799)
        for bad in ("2026-01-01", "2026-02-30T00:00:00", "2026-01-01 00:00:00"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                conf.rtc_seconds(bad)


class ScriptTest(unittest.TestCase):
    def test_the_build_script_writes_the_spec_s_file(self) -> None:
        good = example()
        spec = {
            "session": good.session.hex(),
            "disk": [good.capacity, good.partition, good.start, good.sectors],
            "first": good.first.hex(),
            "crypt": [TABLE],
            "init": good.init,
            "hook": good.hook,
            "rtc": "2026-01-01T00:00:00",
            "rtc_modules": list(good.rtc_modules),
            "modules": list(good.modules),
            "providers": list(good.providers),
            "noproviders": list(good.noproviders),
        }
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "spec.json"
            source.write_text(json.dumps(spec), encoding="utf-8")
            out = Path(tmp) / "nails.conf"
            self.assertEqual(conf.main(["conf.py", str(source), str(out)]), 0)
            # The spec names the partition; the entry places the range in it.
            good = placed(good)
            self.assertEqual(out.read_bytes(), conf.write(good))
            self.assertEqual(conf.main(["conf.py"]), 2)
            (Path(tmp) / "first.hex").write_text(good.first.hex() + "\n", "utf-8")
            (Path(tmp) / "crypt").write_text(TABLE + "\n", encoding="utf-8")
            from_files = dict(spec, first_file=str(Path(tmp) / "first.hex"))
            from_files["crypt_file"] = str(Path(tmp) / "crypt")
            del from_files["first"], from_files["crypt"]
            self.assertEqual(conf.write(conf.from_spec(from_files)), conf.write(good))
            (Path(tmp) / "order.json").write_text(
                json.dumps(
                    {
                        "rtc_modules": list(good.rtc_modules),
                        "modules": list(good.modules),
                        "providers": list(good.providers),
                        "noproviders": list(good.noproviders),
                    }
                ),
                encoding="utf-8",
            )
            ordered = dict(from_files, order_file=str(Path(tmp) / "order.json"))
            for key in ("rtc_modules", "modules", "providers", "noproviders"):
                del ordered[key]
            self.assertEqual(conf.write(conf.from_spec(ordered)), conf.write(good))
            for offset in (-3600, 3600):
                moved = conf.from_spec(dict(spec, rtc_offset=offset))
                self.assertEqual(moved.rtc, good.rtc + offset)
            flipped = conf.from_spec(dict(spec, flip_first=True))
            self.assertEqual(flipped.first[0], good.first[0] ^ 0xFF)
            self.assertEqual(flipped.first[1:], good.first[1:])
            spec["first"] = good.first.hex().upper()
            source.write_text(json.dumps(spec), encoding="utf-8")
            with self.assertRaises(ValueError):
                conf.main(["conf.py", str(source), str(out)])


if __name__ == "__main__":
    unittest.main()
