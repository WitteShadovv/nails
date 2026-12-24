"""Write the licence notices of what is linked into the release's programs.

Every crate that `cargo tree` lists as a normal, not proc-macro, dependency of
a shipped program, with the licence files of its package, then the code that is
linked in and is no crate of ours to list: the Rust standard library and musl.
Fails on a crate whose licence the cargo-deny policy does not allow, or that
has no licence text. Offline; the output depends on its inputs alone.
"""

from __future__ import annotations

import argparse
import html.parser
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

LICENCE_FILE = re.compile(r"(?i)(licen[cs]e|copying|copyright|notice|unlicense)")
# Folders of a crate whose files are not linked into anything.
UNSHIPPED = {"tests", "test", "benches", "examples"}
# Crates whose package holds no licence file, each with the folder of texts/
# that holds the files of its project's repository.
NO_FILE = {
    "accesskit": "accesskit",
    "accesskit_atspi_common": "accesskit",
    "accesskit_consumer": "accesskit",
    "accesskit_unix": "accesskit",
    "accesskit_winit": "accesskit",
    "lyon_algorithms": "lyon",
    "lyon_extra": "lyon",
    "lyon_geom": "lyon",
    "lyon_path": "lyon",
    "taffy": "taffy",
}


def fail(message: str) -> None:
    raise SystemExit(f"third-party licences: {message}")


def satisfies(expression: str, allowed: set[str]) -> bool:
    """Whether the licences in `allowed` satisfy the SPDX expression."""
    words = re.findall(r"\(|\)|[^\s()]+", expression.replace("/", " OR "))

    def either() -> bool:
        value = both()
        while words and words[0] == "OR":
            words.pop(0)
            value = both() or value
        return value

    def both() -> bool:
        value = one()
        while words and words[0] == "AND":
            words.pop(0)
            value = one() and value
        return value

    def one() -> bool:
        word = words.pop(0)
        if word == "(":
            value = either()
            words.pop(0)
            return value
        if words and words[0] == "WITH":
            words.pop(0)
            word = f"{word} WITH {words.pop(0)}"
        return word in allowed

    value = either()
    if words:
        fail(f"cannot read the licence expression {expression!r}")
    return value


def cargo(args: argparse.Namespace, vendor: str, *command: str) -> str:
    return subprocess.run(
        [
            "cargo",
            "--config",
            "source.crates-io.replace-with='vendor'",
            "--config",
            f"source.vendor.directory='{vendor}'",
            *command,
            "--offline",
            "--locked",
        ],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout


def licence_files(folder: Path) -> list[Path]:
    found = []
    for root, folders, files in os.walk(folder):
        folders[:] = sorted(set(folders) - UNSHIPPED)
        for name in sorted(files):
            if LICENCE_FILE.match(name) or Path(root).name == "LICENSES":
                if not name.endswith(".rs"):
                    found.append(Path(root, name))
    return found


class Texts:
    """Each licence text once, numbered in the order it was first named."""

    def __init__(self) -> None:
        self.numbers: dict[str, int] = {}

    def add(self, path: Path) -> int:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        text = "\n".join(line.rstrip() for line in lines).strip("\n")
        if not text:
            fail(f"{path} is empty")
        return self.numbers.setdefault(text, len(self.numbers) + 1)


def program(
    args: argparse.Namespace,
    texts: Texts,
    unused: set[str],
    *,
    manifest: str,
    vendor: str,
    package: str,
    features: str,
    target: str,
    deny: str,
) -> list[str]:
    """The lines that list the third-party crates linked into one program."""
    policy = tomllib.loads(Path(deny).read_text(encoding="utf-8"))["licenses"]
    exceptions = {e["crate"]: e["allow"] for e in policy.get("exceptions", [])}
    metadata = json.loads(
        cargo(
            args, vendor, "metadata", "--format-version", "1",
            "--manifest-path", manifest, "--filter-platform", target,
        )
    )  # fmt: skip
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    tree = cargo(
        args, vendor, "tree", "--manifest-path", manifest, "--package", package,
        "--features", features, "--target", target,
        "--edges", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}",
    )  # fmt: skip
    linked = sorted({(w[0], w[1][1:]) for w in map(str.split, tree.splitlines()) if w})
    lines = []
    for name, version in linked:
        crate = packages[name, version]
        folder = Path(crate["manifest_path"]).parent
        # The project's own crates; the patched Slint crate is not one.
        if crate["source"] is None and folder.parent.name != "patches":
            continue
        expression = crate["license"]
        if not expression:
            fail(f"{name} {version} names no SPDX licence")
        allowed = set(policy["allow"]) | set(exceptions.get(name, []))
        if not satisfies(expression, allowed):
            fail(f"{name} {version}: {deny} does not allow {expression!r}")
        files = licence_files(folder)
        if name in NO_FILE:
            unused.discard(name)
            if files:
                fail(f"{name} {version} now has licence files: drop it from NO_FILE")
            files = licence_files(Path(args.texts, NO_FILE[name]))
        # Slint offers GPL-3.0-only or licences of its own, and the window
        # takes the first: the texts of the others do not apply.
        if "LicenseRef-Slint" in expression:
            files = [f for f in files if not f.name.startswith("LicenseRef-")]
            files.append(Path(args.gpl3))
        if not files:
            fail(f"{name} {version} has no licence text")
        numbers = sorted({texts.add(f) for f in files})
        authors = ", ".join(crate["authors"]) or "not named"
        source = (
            f"https://crates.io/crates/{name}/{version}"
            if crate["source"]
            else "gui/patches in the source of NAILS (changed by NAILS)"
        )
        lines += [
            f"{name} {version}",
            f"  Licence: {expression}",
            f"  Authors: {authors}",
            f"  Source:  {source}",
            f"  Texts:   {' '.join(f'[{n}]' for n in numbers)}",
        ]
    if not lines:
        fail(f"no third-party crate found for {package}")
    return lines


class Plain(html.parser.HTMLParser):
    """The text of the toolchain's COPYRIGHT-library.html."""

    BLOCKS = {"p", "div", "br", "h1", "h2", "h3", "h4", "li", "pre", "summary"}

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: object) -> None:
        self.hidden += tag in ("style", "script", "head")
        if tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        self.hidden -= tag in ("style", "script", "head")
        if tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)

    def text(self) -> str:
        lines = [line.rstrip() for line in "".join(self.parts).splitlines()]
        return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip("\n")


def heading(title: str) -> list[str]:
    return ["", "=" * 78, title, "=" * 78, ""]


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in (
        "src", "gui-src", "vendor", "gui-vendor", "texts", "gpl3",
        "rust-doc", "musl-copyright", "musl-version", "output",
    ):  # fmt: skip
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    texts = Texts()
    unused = set(NO_FILE)
    musl = "x86_64-unknown-linux-musl"
    engine = dict(
        manifest=f"{args.src}/Cargo.toml",
        vendor=args.vendor,
        target=musl,
        deny=f"{args.src}/deny.toml",
    )
    programs = [
        ("nails", dict(engine, package="nails-cli", features="gui")),
        ("nails-init", dict(engine, package="nails-init", features="")),
        (
            "gui/libexec/session, the window",
            dict(
                manifest=f"{args.gui_src}/gui/Cargo.toml",
                vendor=args.gui_vendor,
                package="nails-gui",
                features="",
                target="x86_64-unknown-linux-gnu",
                deny=f"{args.gui_src}/gui/deny.toml",
            ),
        ),
    ]
    out = [
        "Third-party licences of NAILS",
        "",
        "NAILS is GPL-3.0-or-later, its window GPL-3.0-only (see LICENSE). This",
        "file holds the notices of other projects' code that is linked into the",
        "release's programs: nails, nails-init, gui/bin/session and",
        "gui/libexec/session. The shared libraries in the window's gui/lib have",
        "theirs in gui/share/licenses, listed in gui/share/doc/libraries.json.",
        "",
        "Where a crate offers a choice of licences, NAILS takes one that its",
        "licence policy allows. A number such as [3] names a text at the end.",
    ]
    for title, options in programs:
        out += heading(f"Rust crates in {title}")
        out += program(args, texts, unused, **options)
    if unused:
        fail(f"NO_FILE names crates no program links: {sorted(unused)}")

    out += heading(f"musl {args.musl_version}: nails, nails-init, gui/bin/session")
    out += [f"See text [{texts.add(Path(args.musl_copyright))}]."]
    # Apache-2.0 with the LLVM exception, which libunwind and parts of the
    # standard library come under, and the standard library's two choices.
    rust = Path(args.rust_doc)
    apache, llvm, mit = (
        texts.add(rust / "licenses" / f"{name}.txt")
        for name in ("Apache-2.0", "LLVM-exception", "MIT")
    )
    out += heading("LLVM libunwind: nails, nails-init")
    out += [
        "Part of the LLVM Project, under the Apache License v2.0 with LLVM",
        f"Exceptions: texts [{apache}] and [{llvm}].",
    ]
    out += heading("Start files of GCC and glibc: every program")
    out += [
        "The programs hold the start-up objects of GCC (GPL-3.0-or-later with the",
        "GCC Runtime Library Exception) and the window also glibc's (LGPL-2.1-or-",
        "later with its exception for these files). Both exceptions let a program",
        "that holds them be distributed on the program's own terms.",
    ]
    out += heading("The Rust standard library and what it links: every Rust program")
    out += [f"MIT [{mit}], Apache-2.0 [{apache}], LLVM exception [{llvm}].", ""]
    plain = Plain()
    plain.feed((rust / "COPYRIGHT-library.html").read_text(encoding="utf-8"))
    out += [plain.text()]

    out += heading("Licence texts")
    for text, number in texts.numbers.items():
        out += [f"---- [{number}] " + "-" * 60, "", text, ""]
    Path(args.output).write_text("\n".join(out), encoding="utf-8")


if __name__ == "__main__":
    main()
