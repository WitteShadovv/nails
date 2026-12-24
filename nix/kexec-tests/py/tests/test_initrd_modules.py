"""The initrd's module plan, resolved as nails-fence's provider table does."""

from __future__ import annotations

import json
import lzma
import tempfile
import unittest
from pathlib import Path

from nails_kexec import initrd_modules

BUILTIN = """kernel/drivers/block/loop.ko
kernel/block/bsg.ko
kernel/drivers/char/tpm/tpm.ko
"""
DEP = """kernel/drivers/virtio/virtio.ko.xz:
kernel/drivers/virtio/virtio_ring.ko.xz:
kernel/drivers/block/virtio_blk.ko.xz: kernel/drivers/virtio/virtio_ring.ko.xz \
kernel/drivers/virtio/virtio.ko.xz
kernel/drivers/md/dm-mod.ko.xz:
kernel/drivers/md/dm-crypt.ko.xz: kernel/drivers/md/dm-mod.ko.xz
kernel/drivers/scsi/sg.ko.xz: kernel/drivers/scsi/scsi_mod.ko.xz \
kernel/drivers/scsi/scsi_common.ko.xz
kernel/drivers/scsi/scsi_mod.ko.xz: kernel/drivers/scsi/scsi_common.ko.xz
kernel/drivers/scsi/scsi_common.ko.xz:
kernel/drivers/nvme/host/nvme-core.ko.xz: kernel/drivers/nvme/common/nvme-auth.ko.xz
kernel/drivers/nvme/common/nvme-auth.ko.xz:
kernel/drivers/vfio/vfio.ko.xz:
kernel/drivers/uio/uio.ko.zst:
kernel/drivers/rtc/rtc-cmos.ko.xz:
"""


class PlanTest(unittest.TestCase):
    def test_modules_load_their_dependencies_first_and_once(self) -> None:
        index = initrd_modules.Index.parse(BUILTIN, DEP)
        found = initrd_modules.plan(index, ["loop", "virtio_blk", "dm_crypt", "dm-mod"])
        self.assertEqual(
            found.modules,
            [
                "kernel/drivers/virtio/virtio.ko.xz",
                "kernel/drivers/virtio/virtio_ring.ko.xz",
                "kernel/drivers/block/virtio_blk.ko.xz",
                "kernel/drivers/md/dm-mod.ko.xz",
                "kernel/drivers/md/dm-crypt.ko.xz",
            ],
        )

    def test_providers_and_the_names_this_kernel_lacks(self) -> None:
        index = initrd_modules.Index.parse(BUILTIN, DEP)
        found = initrd_modules.plan(index, [])
        self.assertEqual(
            found.providers,
            [
                "kernel/drivers/scsi/scsi_common.ko.xz",
                "kernel/drivers/scsi/scsi_mod.ko.xz",
                "kernel/drivers/scsi/sg.ko.xz",
                "kernel/drivers/nvme/common/nvme-auth.ko.xz",
                "kernel/drivers/nvme/host/nvme-core.ko.xz",
                "kernel/drivers/vfio/vfio.ko.xz",
                "kernel/drivers/uio/uio.ko.zst",
            ],
        )
        self.assertEqual(found.noproviders, ["mtd", "rpmb", "firewire", "dax"])

    def test_a_root_takes_the_first_of_its_names_the_kernel_has(self) -> None:
        index = initrd_modules.Index.parse(BUILTIN, DEP)
        found = initrd_modules.plan(index, ["aes_generic|dm_crypt|virtio_blk"])
        self.assertEqual(
            found.modules,
            ["kernel/drivers/md/dm-mod.ko.xz", "kernel/drivers/md/dm-crypt.ko.xz"],
        )
        self.assertEqual(initrd_modules.plan(index, ["nvme|loop"]).modules, [])
        with self.assertRaisesRegex(ValueError, "no module nvme|aes"):
            initrd_modules.plan(index, ["nvme|aes"])

    def test_a_module_the_disk_needs_and_the_kernel_lacks_is_an_error(self) -> None:
        index = initrd_modules.Index.parse(BUILTIN, DEP)
        with self.assertRaisesRegex(ValueError, "no module nvme"):
            initrd_modules.plan(index, ["nvme"])

    def test_the_clock_s_driver_comes_first_and_only_once(self) -> None:
        index = initrd_modules.Index.parse(BUILTIN, DEP)
        found = initrd_modules.plan(index, ["rtc_cmos", "dm_crypt"], "rtc_cmos")
        self.assertEqual(found.rtc_modules, ["kernel/drivers/rtc/rtc-cmos.ko.xz"])
        self.assertEqual(
            found.modules,
            ["kernel/drivers/md/dm-mod.ko.xz", "kernel/drivers/md/dm-crypt.ko.xz"],
        )
        # A clock driver the kernel has built in needs no module.
        self.assertEqual(initrd_modules.plan(index, [], "loop").rtc_modules, [])
        self.assertEqual(initrd_modules.plan(index, [], "rtc_x|loop").rtc_modules, [])
        with self.assertRaisesRegex(ValueError, "no module rtc_x"):
            initrd_modules.plan(index, [], "rtc_x")
        # A provider the clock's driver loaded already is not listed again.
        shared = initrd_modules.plan(index, [], "vfio")
        self.assertEqual(shared.rtc_modules, ["kernel/drivers/vfio/vfio.ko.xz"])
        self.assertNotIn("kernel/drivers/vfio/vfio.ko.xz", shared.providers)

    def test_bad_index_lines_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            initrd_modules.Index.parse("", "kernel/a.ko.xz\n")
        with self.assertRaises(ValueError):
            initrd_modules.Index.parse("", "kernel/a.ko.xz:\nkernel/b/a.ko.xz:\n")
        with self.assertRaises(ValueError):
            initrd_modules.module_name("kernel/a.txt")

    def test_targets_keep_the_file_s_own_name(self) -> None:
        self.assertEqual(
            initrd_modules.target("kernel/drivers/md/dm-crypt.ko.xz"),
            "/lib/modules/dm-crypt.ko",
        )


class ScriptTest(unittest.TestCase):
    def test_writes_decompressed_modules_and_their_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "lib/modules/6.12.112"
            for line in DEP.splitlines():
                path = tree / line.partition(":")[0]
                path.parent.mkdir(parents=True, exist_ok=True)
                body = f"module {path.name}".encode()
                if path.name.endswith(".xz"):
                    path.write_bytes(lzma.compress(body))
                else:
                    path.write_bytes(body)
            (tree / "modules.builtin").write_text(BUILTIN, encoding="utf-8")
            (tree / "modules.dep").write_text(
                DEP.replace("kernel/drivers/uio/uio.ko.zst:\n", ""), encoding="utf-8"
            )
            out = Path(tmp) / "out"
            self.assertEqual(
                initrd_modules.main(
                    ["initrd_modules.py", str(tree), str(out), "rtc_cmos", "dm_crypt"]
                ),
                0,
            )
            order = json.loads((out / "order.json").read_text(encoding="utf-8"))
            self.assertEqual(order["rtc_modules"], ["/lib/modules/rtc-cmos.ko"])
            self.assertEqual(
                order["modules"], ["/lib/modules/dm-mod.ko", "/lib/modules/dm-crypt.ko"]
            )
            self.assertEqual(
                (out / "lib/modules/rtc-cmos.ko").read_bytes(), b"module rtc-cmos.ko.xz"
            )
            self.assertEqual(
                order["noproviders"], ["mtd", "uio", "rpmb", "firewire", "dax"]
            )
            self.assertEqual(
                (out / "lib/modules/dm-crypt.ko").read_bytes(), b"module dm-crypt.ko.xz"
            )
            self.assertEqual(initrd_modules.main(["initrd_modules.py"]), 2)
            self.assertEqual(
                initrd_modules.main(["initrd_modules.py", str(tree), str(out)]), 2
            )


if __name__ == "__main__":
    unittest.main()
