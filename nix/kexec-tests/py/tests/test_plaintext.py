"""The build VM's check of the hidden volume's stack and the plaintext tables."""

from __future__ import annotations

import unittest

from nails_kexec import plaintext

KEY = "00" * 64
BOTTOM = f"0 6291200 crypt serpent-xts-plain64 {KEY} 2096896 253:0 2096896"
TOP = f"0 6291200 crypt aes-xts-plain64 {KEY} 2096896 254:0 0"
STACK = {"offset": 2096896, "tail": 512, "layers": 2, "sectors": 8388608, "key": KEY}


class PlaintextTest(unittest.TestCase):
    def test_a_cascade_that_is_the_layouts_passes(self) -> None:
        self.assertEqual(
            plaintext.check(plaintext.parse(f"{BOTTOM}\n{TOP}\n"), STACK), []
        )

    def test_each_difference_is_named(self) -> None:
        layers = plaintext.parse(f"{BOTTOM}\n")
        self.assertEqual(plaintext.check(layers, STACK), ["1 layers, not 2"])
        shifted = BOTTOM.replace(" 253:0 2096896", " 253:0 2096897")
        self.assertIn(
            "the bottom layer is at 2096897, not 2096896",
            plaintext.check(plaintext.parse(f"{shifted}\n{TOP}"), STACK),
        )
        short = BOTTOM.replace("0 6291200", "0 6291199", 1)
        self.assertIn(
            "the bottom layer is 6291199 sectors, not 6291200",
            plaintext.check(plaintext.parse(f"{short}\n{TOP}"), STACK),
        )
        other = TOP.replace(KEY, "11" * 64)
        self.assertIn(
            "layer 1 does not carry the test key",
            plaintext.check(plaintext.parse(f"{BOTTOM}\n{other}"), STACK),
        )
        self.assertEqual(
            plaintext.check(
                plaintext.parse(f"{BOTTOM}\n{other}"), {**STACK, "key": None}
            ),
            [],
        )
        discards = f"{TOP} 1 allow_discards"
        self.assertIn(
            "layer 1 passes discards",
            plaintext.check(plaintext.parse(f"{BOTTOM}\n{discards}"), STACK),
        )

    def test_a_target_that_is_not_crypt_refuses(self) -> None:
        with self.assertRaises(ValueError):
            plaintext.parse("0 100 linear 253:0 0")

    def test_the_translated_stack_maps_the_data_area_and_puts_the_bottom_at_zero(
        self,
    ) -> None:
        commands = plaintext.tables(
            plaintext.parse(f"{BOTTOM}\n{TOP} 1 sector_size:4096"), "/dev/vda", "tr"
        )
        self.assertEqual(
            commands,
            [
                "dmsetup create tr-d0 --table '0 6291200 linear /dev/vda 2096896'",
                "dmsetup create tr-1 --table "
                f"'0 6291200 crypt serpent-xts-plain64 {KEY} 2096896 "
                "/dev/mapper/tr-d0 0'",
                "dmsetup create tr-top --table "
                f"'0 6291200 crypt aes-xts-plain64 {KEY} 2096896 "
                "/dev/mapper/tr-1 0 1 sector_size:4096'",
            ],
        )
        self.assertEqual(plaintext.names(2, "tr"), ["tr-d0", "tr-1", "tr-top"])

    def test_one_layer_is_named_top(self) -> None:
        commands = plaintext.tables(
            plaintext.parse(f"0 100 crypt aes-xts-plain64 {KEY} 0 253:0 32"),
            "/dev/vda",
            "tr",
        )
        self.assertEqual(
            commands[0], "dmsetup create tr-d0 --table '0 100 linear /dev/vda 32'"
        )
        self.assertIn("tr-top", commands[1])
        self.assertIn("/dev/mapper/tr-d0 0", commands[1])


if __name__ == "__main__":
    unittest.main()
