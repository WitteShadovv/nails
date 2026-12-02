"""The golden configuration writer."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nails_kexec import conf

KEY = bytes(range(64)).hex()
#: nails-fence's golden configuration, written by the entry's writer for the
#: inputs of :func:`example`.
GOLDEN = Path(__file__).resolve().parents[4] / "nails-fence/tests/fixtures/nails.conf"
TABLE = f"0 2064384 crypt aes-xts-plain64 {KEY} 0 252:0 32768 1 sector_size:4096"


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
        self.assertEqual(lines[0], "nails.conf 1")
        self.assertEqual(lines[1], "session " + "5a" * 16)
        self.assertEqual(lines[2], "disk 4194304 2 1050624 2097152")
        self.assertEqual(len(lines[3]), len("match ") + 8192)
        self.assertEqual(
            lines[4],
            f"crypt 0 2064384 aes-xts-plain64 {KEY} 0 32768 1 sector_size:4096",
        )
        self.assertEqual(
            lines[5:8],
            [
                "fs ext4",
                "init /nix/var/nix/profiles/system/init",
                "hook /etc/systemd/system-shutdown/nails-poweroff",
            ],
        )
        self.assertEqual(lines[-3:], ["noprovider mtd", "noprovider rpmb", "end 8793"])
        # The end line counts every byte above it, newlines included.
        body = text[: text.rindex("end ")]
        self.assertEqual(len(body.encode()), 8793)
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
            conf.Conf(**{**good.__dict__, "noproviders": ("watchdog",)}),
            conf.Conf(**{**good.__dict__, "init": "relative/init"}),
            conf.Conf(**{**good.__dict__, "hook": "relative/hook"}),
            conf.Conf(**{**good.__dict__, "modules": ("/lib/modules/a b.ko",)}),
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
            "modules": list(good.modules),
            "providers": list(good.providers),
            "noproviders": list(good.noproviders),
        }
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "spec.json"
            source.write_text(json.dumps(spec), encoding="utf-8")
            out = Path(tmp) / "nails.conf"
            self.assertEqual(conf.main(["conf.py", str(source), str(out)]), 0)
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
                        "modules": list(good.modules),
                        "providers": list(good.providers),
                        "noproviders": list(good.noproviders),
                    }
                ),
                encoding="utf-8",
            )
            ordered = dict(from_files, order_file=str(Path(tmp) / "order.json"))
            for key in ("modules", "providers", "noproviders"):
                del ordered[key]
            self.assertEqual(conf.write(conf.from_spec(ordered)), conf.write(good))
            flipped = conf.from_spec(dict(spec, flip_first=True))
            self.assertEqual(flipped.first[0], good.first[0] ^ 0xFF)
            self.assertEqual(flipped.first[1:], good.first[1:])
            spec["first"] = good.first.hex().upper()
            source.write_text(json.dumps(spec), encoding="utf-8")
            with self.assertRaises(ValueError):
                conf.main(["conf.py", str(source), str(out)])


if __name__ == "__main__":
    unittest.main()
