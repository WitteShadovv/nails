"""Plan the test-images workflow: which test images a run builds.

The images the project builds itself (nix/distro-tests/mirrors.nix names the
assets repository they are published to):

- ``arch-install``: the archinstall image (nix/distro-tests/arch-install);
- one desktop image per file of nix/distro-tests/desktop/images (GNOME on
  each family plus one KDE).

    python3 -m ci.test_images plan --event EVENT [--images SPEC]
        [--changed FILE]

prints the workflow's matrix as one JSON line: ``{"include": [...]}``, one
entry per image with its ``family``, the flake attribute of its ``builder``,
the ``version`` its asset name carries and a ``title``. A schedule builds
every image; a dispatch the ones ``--images`` names (``all`` by default); a
pull request or a push the ones its changed files (``--changed``, one path a
line) touch.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ARCH_INSTALL = "nix/distro-tests/arch-install/"
DESKTOP = "nix/distro-tests/desktop/"
#: Files whose change rebuilds every image.
EVERY_IMAGE = (
    ".github/workflows/test-images.yml",
    ".github/workflows/test-image.yml",
    "ci/test_images.py",
)


class PlanError(Exception):
    """The images asked for are not the workflow's."""


def images(repo: Path = REPO) -> dict[str, dict[str, str]]:
    """Every image the workflow builds, by family."""
    arch = json.loads((repo / ARCH_INSTALL / "inputs.json").read_text("utf-8"))
    found = {
        "arch-install": {
            "family": "arch-install",
            "builder": "arch-install-image-builder",
            "version": arch["iso"]["version"],
            "title": "archinstall image",
            "kind": "install",
        }
    }
    for path in sorted((repo / DESKTOP / "images").glob("*.json")):
        image = json.loads(path.read_text("utf-8"))
        family = image["family"]
        if family != path.stem:
            raise PlanError(f"{path.name} names the family {family}")
        version = image.get("packages", {}).get("snapshot", "nixpkgs")
        found[family] = {
            "family": family,
            # Quoted: a family such as ubuntu-24.04-gnome has dots in it.
            "builder": f'desktop-image-builders."{family}"',
            "version": version.replace("/", "-"),
            "title": f"{family} desktop image",
            "kind": image["kind"],
        }
    return found


def touched(changed: Iterable[str], known: dict[str, dict[str, str]]) -> list[str]:
    """The images a change of these files rebuilds."""
    picked: set[str] = set()
    desktop = [f for f, i in known.items() if i["kind"] in ("cloud", "nixos")]
    for path in changed:
        path = path.strip()
        if not path:
            continue
        if path in EVERY_IMAGE:
            picked.update(known)
        elif path.startswith(ARCH_INSTALL):
            picked.add("arch-install")
        elif path.startswith(DESKTOP + "images/"):
            family = Path(path).stem
            if family in known:
                picked.add(family)
        elif path == DESKTOP + "nixos.nix":
            picked.update(f for f in desktop if known[f]["kind"] == "nixos")
        elif path == DESKTOP + "guest/install.sh":
            picked.update(f for f in desktop if known[f]["kind"] == "cloud")
        elif path.startswith(DESKTOP):
            picked.update(desktop)
    return sorted(picked)


def plan(
    event: str, spec: str, changed: Sequence[str], known: dict[str, dict[str, str]]
) -> list[dict[str, str]]:
    if event == "schedule":
        names = sorted(known)
    elif event == "workflow_dispatch":
        words = spec.replace(",", " ").split()
        if words in ([], ["all"]):
            names = sorted(known)
        else:
            unknown = [w for w in words if w not in known]
            if unknown:
                asked = ", ".join(unknown)
                listed = ", ".join(sorted(known))
                raise PlanError(f"unknown images: {asked} (known: {listed})")
            names = sorted(set(words))
    else:
        names = touched(changed, known)
    return [{k: v for k, v in known[name].items() if k != "kind"} for name in names]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ci.test_images")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--event", required=True)
    p.add_argument("--images", default="all")
    p.add_argument("--changed", type=Path)
    args = parser.parse_args(argv)
    changed = args.changed.read_text("utf-8").splitlines() if args.changed else []
    try:
        include = plan(args.event, args.images, changed, images())
    except PlanError as error:
        print(f"ci.test_images: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"include": include}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
