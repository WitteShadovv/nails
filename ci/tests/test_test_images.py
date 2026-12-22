"""The test-images workflow's planner (ci/test_images.py)."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout

from ci import test_images


class PlanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.known = test_images.images()

    def families(self, event: str, spec: str = "all", changed=()) -> list[str]:
        return [i["family"] for i in test_images.plan(event, spec, changed, self.known)]

    def test_every_family_of_owner_decision_b4_has_an_image(self) -> None:
        for family in (
            "arch-install",
            "arch-gnome",
            "debian-13-gnome",
            "ubuntu-24.04-gnome",
            "ubuntu-26.04-gnome",
            "fedora-44-gnome",
            "fedora-45-gnome",
            "fedora-44-kde",
            "nixos-gnome",
        ):
            self.assertIn(family, self.known)

    def test_a_schedule_builds_everything(self) -> None:
        self.assertEqual(self.families("schedule"), sorted(self.known))

    def test_a_dispatch_builds_what_it_names(self) -> None:
        self.assertEqual(self.families("workflow_dispatch"), sorted(self.known))
        self.assertEqual(
            self.families("workflow_dispatch", "fedora-44-kde, nixos-gnome"),
            ["fedora-44-kde", "nixos-gnome"],
        )
        with self.assertRaises(test_images.PlanError):
            self.families("workflow_dispatch", "windows-11")

    def test_a_change_builds_what_it_touches(self) -> None:
        pr = "pull_request"
        self.assertEqual(self.families(pr, changed=["README.md"]), [])
        self.assertEqual(
            self.families(pr, changed=["nix/distro-tests/arch-install/install.sh"]),
            ["arch-install"],
        )
        self.assertEqual(
            self.families(
                pr, changed=["nix/distro-tests/desktop/images/debian-13-gnome.json"]
            ),
            ["debian-13-gnome"],
        )
        self.assertEqual(
            self.families(pr, changed=["nix/distro-tests/desktop/nixos.nix"]),
            ["nixos-gnome"],
        )
        cloud = self.families(pr, changed=["nix/distro-tests/desktop/guest/install.sh"])
        self.assertNotIn("nixos-gnome", cloud)
        self.assertNotIn("arch-install", cloud)
        self.assertIn("fedora-44-kde", cloud)
        desktop = self.families(pr, changed=["nix/distro-tests/desktop/build.sh"])
        self.assertEqual(desktop, sorted(set(self.known) - {"arch-install"}))
        self.assertEqual(
            self.families("push", changed=[".github/workflows/test-image.yml"]),
            sorted(self.known),
        )

    def test_entries_carry_what_the_workflow_reads(self) -> None:
        for entry in test_images.plan("schedule", "all", [], self.known):
            self.assertEqual(set(entry), {"family", "builder", "version", "title"})
            self.assertNotIn("/", entry["version"])
        nixos = self.known["nixos-gnome"]
        self.assertEqual(nixos["builder"], 'desktop-image-builders."nixos-gnome"')
        ubuntu = self.known["ubuntu-24.04-gnome"]
        quoted = 'desktop-image-builders."ubuntu-24.04-gnome"'
        self.assertEqual(ubuntu["builder"], quoted)

    def test_main_prints_one_json_line(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = test_images.main(["plan", "--event", "schedule"])
        self.assertEqual(code, 0)
        matrix = json.loads(out.getvalue())
        self.assertEqual(len(matrix["include"]), len(self.known))


if __name__ == "__main__":
    unittest.main()
