#!/usr/bin/env python3
"""Check a release tag against its tree, write its notes, complete its SBOM.

release.yml runs ``check`` from a checkout of the tag. sbom.yml, which
release.yml and ci.yml call, runs the SBOM subcommands from a checkout of the
commit it writes the SBOM of. The subcommands:

check
    Fails unless the tag is ``v`` plus the workspace version, that version is
    not a ``-dev`` version, every workspace package in Cargo.lock carries it,
    and CHANGELOG.md has a section for it with at least one entry, short
    enough for a release page (``NOTES_LIMIT``), nothing left under
    [Unreleased], and no link to a file the tree does not hold.
    ``RELEASE_KEYS`` must hold two keys, the release key and its spare,
    so that ``nails update`` can take a later release. Writes the
    release notes (that section, its relative links made links into the tag,
    a line for a prerelease and a pointer to docs/verify-release.md) to ``--notes`` and
    prints ``version=`` and ``prerelease=`` lines, the format of
    ``$GITHUB_OUTPUT``.
known-open
    Fails while the kexec harness lists a trace of a session that is known and
    not fixed (nails_kexec/known_open.py). Its cells print such a path and stay
    green, so the release must refuse it.
sbom-release
    Prints the ``version=`` and ``tag=`` lines of the release an SBOM of the
    tree is written for: the workspace version and ``v`` plus it. A release
    passes its tag, which must be that one and, as for ``check``, not a
    ``-dev`` version. Without a tag, as in ci.yml, a ``-dev`` version is
    accepted: such a run writes the SBOM that a tag of the tree would get,
    and publishes nothing.
sbom-libc
    Adds musl to the CycloneDX SBOM of the nails binary. cargo-cyclonedx only
    sees crates, but the release binary links musl statically, so the C
    library it ships would otherwise be missing from the bill of materials.
    The musl component carries a CPE, so scanners match it against
    vulnerability data. Each ``--musl-cve`` names a vulnerability that the
    linked musl is patched against on top of its release; the SBOM records it
    as a backported fix in the component's pedigree. Also gives the SBOM the
    serial number that actions/attest requires and cargo-cyclonedx leaves out
    under SOURCE_DATE_EPOCH: a UUIDv5 of the file's download URL on the
    release, the same on every run for the tag.
sbom-check
    Fails unless actions/attest accepts the SBOM as CycloneDX: a JSON object
    of at most 16 MiB with a non-empty ``bomFormat``, ``serialNumber`` and
    ``specVersion``, the rules of the release that ``ATTEST_VERSION`` names.
    The attest job would otherwise fail only after the E2E suite.
sbom-init
    Adds nails-init to the completed SBOM: the release ships it beside the
    binary. Its crates come from cargo-cyclonedx's SBOM of that program
    (``--init-sbom``), merged by ``bom-ref`` with the binary's, and it
    depends on the same musl, which ``sbom-libc`` must have added.
sbom-window
    Adds the window to the completed SBOM: the release archive carries it in
    ``gui/`` beside the binary. Its crates come from cargo-cyclonedx's SBOM
    of the window's program (``--window-sbom``, for the glibc target), merged
    by ``bom-ref`` with the binary's, and the C libraries its bundle carries
    from ``--libraries``, the list nix/gui-bundle records
    (``nix eval --json .#nails-gui-bundle.passthru.libraries``): each one a
    component with its version, its SPDX licence expression and its source,
    and a dependency of the window.
musl-vex
    Writes an OpenVEX document that marks each ``--musl-cve`` as fixed in the
    linked musl. Scanners ignore the SBOM's pedigree, so without this
    document they report the patched CVEs as open (``grype --vex`` reads it).

``known-open`` and ``check`` run before the first build and ``sbom-check``
before the E2E suite, so a mistake costs one short job instead of a release
run. ci.yml runs the SBOM steps, ``sbom-check`` among them, on main and on
pull requests too, so a broken SBOM shows before a tag is pushed.

Exit status: 0 on success, 1 when a check fails, 2 when an input is missing
or unreadable.
"""

from __future__ import annotations

import argparse
import json
import re
import runpy
import sys
import tomllib
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Semantic versioning without build metadata, which a tag cannot express
# usefully and cargo ignores for ordering.
_VERSION = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
)
# A Keep a Changelog release heading: "## [0.3.0] - 2026-10-02"; the date is
# optional so a forgotten one never costs a version number.
_SECTION = re.compile(r"##\s+\[(?P<version>[^\]]+)\](?:\s+-\s+\S.*)?\s*")
# The next section, or the link reference definitions that end the file.
_SECTION_END = re.compile(r"(##\s|\[[^\]]+\]:\s)")
_LIST_ITEM = re.compile(r"([-*+]|\d+[.)])\s")
# A Markdown link target that is a path of the tree: not a URL, not an anchor.
_RELATIVE_LINK = re.compile(
    r"\]\((?![a-z][a-z0-9+.-]*:|#)(?P<path>[^)#\s]+)(?P<anchor>#[^)\s]*)?\)"
)
_MUSL_VERSION = re.compile(r"\d+\.\d+\.\d+")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")

TARGET_TRIPLE = "x86_64-unknown-linux-musl"
SBOM_ASSET = "sbom.cdx.json"
VEX_ASSET = "musl.openvex.json"
_OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
BINARY = "nails"
INIT = "nails-init"
_TRIPLE_PROPERTY = "cdx:rustc:sbom:target:triple"
# What actions/attest requires of an SBOM (src/sbom.ts): at most 16 MiB, and
# for CycloneDX these three fields, each with a value. Of a predicate file such
# as the VEX document (src/predicate.ts) it requires JSON of at most 16 MiB,
# which musl-vex always writes. The rules were read at this release and commit
# of the action, which the workflows pin. When a pin moves, as a Dependabot
# update moves it, ci/tests/test_release.py fails until the new release has
# been read for changed rules and these two follow it.
ATTEST_VERSION = "v4.2.2"
ATTEST_COMMIT = "1e69f48acb82d1966a394da916b4c1698aa569d6"  # pragma: allowlist secret
ATTEST_MAX_SBOM_BYTES = 16 * 1024 * 1024
ATTEST_CYCLONEDX_FIELDS = ("bomFormat", "serialNumber", "specVersion")


# The public keys the program takes an update from.
RELEASE_KEYS = Path("nails-kexec/src/release-keys.txt")
# Test keys, whose secret keys are no secret.
TEST_KEYS = Path("nails-kexec/tests/fixtures/update")


class ReleaseError(Exception):
    """The tag, the tree or the SBOM is not fit for a release."""


@dataclass(frozen=True)
class Release:
    tag: str
    version: str
    prerelease: bool


def _toml(text: str, name: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise ReleaseError(f"{name} is not valid TOML: {err}") from err


def workspace_version(cargo_toml: str) -> str:
    """Return ``[workspace.package] version`` of the root Cargo.toml."""
    workspace = _toml(cargo_toml, "Cargo.toml").get("workspace", {})
    version = workspace.get("package", {}).get("version")
    if not isinstance(version, str):
        raise ReleaseError("Cargo.toml has no [workspace.package] version")
    return version


def check_version(tag: str, version: str) -> Release:
    """Match the tag with the version and classify the release."""
    match = _VERSION.fullmatch(version)
    if not match:
        raise ReleaseError(f"workspace version {version!r} is not X.Y.Z[-pre]")
    if tag != f"v{version}":
        raise ReleaseError(
            f"tag {tag!r} does not match the workspace version {version!r}; "
            f"the tag for this tree is v{version}"
        )
    pre = match["pre"]
    if pre is not None and "dev" in pre.split("."):
        raise ReleaseError(
            f"{version} marks main between releases and is never released; "
            "set the release version (X.Y.Z or X.Y.Z-rc.N) first"
        )
    return Release(tag=tag, version=version, prerelease=pre is not None)


def stale_lock_packages(cargo_lock: str, version: str) -> list[str]:
    """Name the workspace packages whose Cargo.lock entry lacks ``version``.

    Packages without a ``source`` are the workspace's own. A version bump
    committed without Cargo.lock leaves them behind, and the release build
    runs cargo with --locked, so it would fail an hour later.
    """
    packages = _toml(cargo_lock, "Cargo.lock").get("package", [])
    local = [p for p in packages if isinstance(p, dict) and "source" not in p]
    if not local:
        raise ReleaseError("Cargo.lock lists no workspace package")
    return sorted(
        f"{p.get('name')} {p.get('version')}"
        for p in local
        if p.get("version") != version
    )


def changelog_section(changelog: str, version: str) -> str:
    """Return the body of the ``## [version]`` section of CHANGELOG.md."""
    lines = changelog.splitlines()
    start = next(
        (
            index
            for index, line in enumerate(lines)
            if (match := _SECTION.fullmatch(line)) and match["version"] == version
        ),
        None,
    )
    if start is None:
        raise ReleaseError(
            f"CHANGELOG.md has no '## [{version}] - YYYY-MM-DD' section; "
            "rename [Unreleased] to it before tagging"
        )
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if _SECTION_END.match(lines[index])
        ),
        len(lines),
    )
    body = "\n".join(lines[start + 1 : end]).strip()
    if not _has_entries(body):
        raise ReleaseError(f"the CHANGELOG.md section for {version} is empty")
    return body


def check_keys(keys: str, tests: set[str]) -> None:
    """Fail without two release keys, or with a key of the tests among them."""
    found = {line for line in keys.splitlines() if line and not line.startswith("#")}
    if len(found) < 2:
        raise ReleaseError(
            f"{RELEASE_KEYS} holds {len(found)} of the two keys it needs, the "
            "release key and its spare"
        )
    if found & tests:
        raise ReleaseError(f"{RELEASE_KEYS} holds a key of the tests")


def _has_entries(body: str) -> bool:
    """Whether a section holds anything but blank lines and headings."""
    return any(line.strip() and not line.startswith("#") for line in body.splitlines())


def check_nothing_unreleased(changelog: str) -> None:
    """Fail when [Unreleased] holds entries: the notes would leave them out."""
    lines = changelog.splitlines()
    if "## [Unreleased]" not in lines:
        return
    rest = lines[lines.index("## [Unreleased]") + 1 :]
    end = next(
        (i for i, line in enumerate(rest) if _SECTION_END.match(line)), len(rest)
    )
    if _has_entries("\n".join(rest[:end])):
        raise ReleaseError(
            "CHANGELOG.md still has entries under [Unreleased], which the release "
            "notes would leave out; move them into the version's section"
        )


def check_links(section: str, source: Path) -> None:
    """Fail when a relative link of the section names a file the tree lacks."""
    missing = sorted(
        {
            match["path"]
            for match in _RELATIVE_LINK.finditer(section)
            if not (source / match["path"]).is_file()
        }
    )
    if missing:
        raise ReleaseError(
            f"the CHANGELOG.md section links to {', '.join(missing)}, which the "
            "tree does not hold"
        )


def unwrap(markdown: str) -> str:
    """Join the indented continuation lines of hard-wrapped list items.

    CHANGELOG.md wraps at 100 columns, but a release page renders every
    newline as a line break, which would split each long entry mid-sentence.
    Fenced code blocks and new list items stay as they are.
    """
    out: list[str] = []
    fenced = False
    for line in markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            fenced = not fenced
        elif (
            not fenced
            and line[:1].isspace()
            and stripped
            and out
            and out[-1].strip()
            and not out[-1].lstrip().startswith("```")
            and not _LIST_ITEM.match(stripped)
        ):
            out[-1] = f"{out[-1]} {stripped}"
            continue
        out.append(line)
    return "\n".join(out)


# GitHub refuses a release body over 125,000 characters, and the release run
# would only find out after building and testing the tag. The project keeps
# each section under 100,000, so the margin leaves room for later fixes.
NOTES_LIMIT = 100_000


def release_notes(section: str, tag: str, repo: str) -> str:
    """Turn a CHANGELOG section into release notes.

    A release page has no tree, so relative links become links into the tag.
    Appends a line for a prerelease and the verification pointer. Fails when the
    notes reach ``NOTES_LIMIT`` characters.
    """
    tree = f"https://github.com/{repo}/blob/{tag}"
    guide = f"{tree}/docs/verify-release.md"
    body = _RELATIVE_LINK.sub(
        lambda match: f"]({tree}/{match['path']}{match['anchor'] or ''})",
        unwrap(section),
    )
    prerelease = "This is a prerelease.\n\n" if "-" in tag else ""
    notes = (
        f"{body}\n\n"
        "---\n\n"
        f"{prerelease}"
        "Verify what you download before you run it, and not on the decoy "
        f"system: see [docs/verify-release.md]({guide}).\n"
    )
    if len(notes) >= NOTES_LIMIT:
        raise ReleaseError(
            f"the release notes for {tag} are {len(notes):,} characters, and "
            f"must stay under {NOTES_LIMIT:,}; shorten the CHANGELOG.md section"
        )
    return notes


def check_release(source: Path, tag: str) -> tuple[Release, str]:
    """Run every check on the tree at ``source``; return the release and section."""
    try:
        cargo_toml = (source / "Cargo.toml").read_text(encoding="utf-8")
        cargo_lock = (source / "Cargo.lock").read_text(encoding="utf-8")
        changelog = (source / "CHANGELOG.md").read_text(encoding="utf-8")
        keys = (source / RELEASE_KEYS).read_text(encoding="utf-8")
        tests = {
            file.read_text(encoding="utf-8").strip()
            for file in (source / TEST_KEYS).glob("*.pub")
        }
    except (OSError, UnicodeDecodeError) as err:
        raise OSError(f"cannot read the release inputs: {err}") from err
    release = check_version(tag, workspace_version(cargo_toml))
    stale = stale_lock_packages(cargo_lock, release.version)
    if stale:
        raise ReleaseError(
            f"Cargo.lock still records {', '.join(stale)}; run 'cargo update "
            f"--workspace' and commit Cargo.lock with the {release.version} bump"
        )
    section = changelog_section(changelog, release.version)
    check_nothing_unreleased(changelog)
    check_links(section, source)
    check_keys(keys, tests)
    return release, section


def sbom_release(cargo_toml: str, tag: str | None = None) -> tuple[str, str]:
    """Return the version and the tag of the release an SBOM is written for.

    Both follow from the workspace version. A release's ``tag`` must be ``v``
    plus that version, which must not be a ``-dev`` version, as for
    ``check_version``. Without a tag, a ``-dev`` version is accepted: the SBOM
    is then the one that a tag of the tree would get, and is never published.
    """
    version = workspace_version(cargo_toml)
    if tag is not None:
        return version, check_version(tag, version).tag
    if not _VERSION.fullmatch(version):
        raise ReleaseError(f"workspace version {version!r} is not X.Y.Z[-pre]")
    return version, f"v{version}"


def _check_musl(musl_version: str, cves: Sequence[str]) -> None:
    if not _MUSL_VERSION.fullmatch(musl_version):
        raise ReleaseError(f"musl version {musl_version!r} is not X.Y.Z")
    for cve in cves:
        if not _CVE.fullmatch(cve):
            raise ReleaseError(f"{cve!r} is not a CVE ID")


def musl_purl(musl_version: str) -> str:
    return f"pkg:generic/musl@{musl_version}"


def musl_cpe(musl_version: str) -> str:
    """The CPE under which NVD lists musl's vulnerabilities."""
    return f"cpe:2.3:a:musl-libc:musl:{musl_version}:*:*:*:*:*:*:*"


def add_musl(
    sbom: dict[str, Any],
    version: str,
    musl_version: str,
    cves: Sequence[str] = (),
) -> None:
    """Record musl as a statically linked dependency of the nails binary.

    ``cves`` are the vulnerabilities the linked musl carries fixes for on top
    of ``musl_version``; each becomes a backported patch in its pedigree.
    """
    _check_musl(musl_version, cves)
    root = sbom.get("metadata", {}).get("component", {})
    if root.get("name") != BINARY or root.get("version") != version:
        raise ReleaseError(
            f"the SBOM describes {root.get('name')} {root.get('version')}, "
            f"not {BINARY} {version}"
        )
    triples = {
        prop.get("value")
        for prop in sbom.get("metadata", {}).get("properties", [])
        if prop.get("name") == _TRIPLE_PROPERTY
    }
    if triples != {TARGET_TRIPLE}:
        raise ReleaseError(
            f"the SBOM was generated for {sorted(map(str, triples))}, "
            f"not {TARGET_TRIPLE}"
        )
    components = sbom.setdefault("components", [])
    if any(component.get("name") == "musl" for component in components):
        raise ReleaseError("the SBOM already lists musl")

    ref = musl_purl(musl_version)
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": ref,
        "name": "musl",
        "version": musl_version,
        "description": (
            f"C standard library, statically linked into {BINARY} ({TARGET_TRIPLE})"
        ),
        "scope": "required",
        "licenses": [{"license": {"id": "MIT"}}],
        "purl": ref,
        "cpe": musl_cpe(musl_version),
        "externalReferences": [
            {"type": "website", "url": "https://musl.libc.org"},
            {
                "type": "distribution",
                "url": f"https://musl.libc.org/releases/musl-{musl_version}.tar.gz",
            },
        ],
    }
    if cves:
        component["pedigree"] = {
            "patches": [
                {
                    "type": "backport",
                    "resolves": [
                        {
                            "type": "security",
                            "id": cve,
                            "source": {
                                "name": "NVD",
                                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                            },
                        }
                    ],
                }
                for cve in sorted(set(cves))
            ],
            "notes": (
                f"The release links musl {musl_version} as nixpkgs builds it, "
                "with these fixes applied on top of the release."
            ),
        }
    components.append(component)
    dependencies = sbom.setdefault("dependencies", [])
    entry = next((d for d in dependencies if d.get("ref") == root["bom-ref"]), None)
    if entry is None:
        entry = {"ref": root["bom-ref"], "dependsOn": []}
        dependencies.append(entry)
    entry.setdefault("dependsOn", []).append(ref)
    dependencies.append({"ref": ref, "dependsOn": []})


# cargo-cyclonedx names an SBOM of binaries after the binary: the window's
# program is called `session`, its neutral app id.
WINDOW = "session"
WINDOW_TRIPLE = "x86_64-unknown-linux-gnu"
_LIBRARY_KEYS = {"name", "version", "license", "homepage", "source"}


def library_purl(name: str, version: str) -> str:
    return f"pkg:generic/{name}@{version}"


def _triples(sbom: dict[str, Any]) -> set[Any]:
    return {
        prop.get("value")
        for prop in sbom.get("metadata", {}).get("properties", [])
        if prop.get("name") == _TRIPLE_PROPERTY
    }


def _merge_program(
    sbom: dict[str, Any], program_sbom: dict[str, Any], description: str
) -> dict[str, Any]:
    """Add the program ``program_sbom`` describes, its crates and their
    dependencies to ``sbom``, each once by its ``bom-ref``; the program's
    component is returned."""
    program = dict(program_sbom["metadata"]["component"])
    components = sbom.setdefault("components", [])
    refs = {component.get("bom-ref") for component in components}
    if program.get("bom-ref") in refs:
        raise ReleaseError(f"the SBOM already lists {program.get('name')}")
    program["description"] = description
    for component in [program, *program_sbom.get("components", [])]:
        if component.get("bom-ref") not in refs:
            components.append(component)
            refs.add(component.get("bom-ref"))
    dependencies = sbom.setdefault("dependencies", [])
    by_ref = {entry.get("ref"): entry for entry in dependencies}
    for entry in program_sbom.get("dependencies", []):
        known = by_ref.get(entry["ref"])
        if known is None:
            known = {"ref": entry["ref"], "dependsOn": []}
            dependencies.append(known)
            by_ref[entry["ref"]] = known
        depends = known.setdefault("dependsOn", [])
        depends.extend(d for d in entry.get("dependsOn", []) if d not in depends)
    if program["bom-ref"] not in by_ref:
        dependencies.append({"ref": program["bom-ref"], "dependsOn": []})
    return program


def add_init(
    sbom: dict[str, Any], version: str, init_sbom: dict[str, Any], musl_version: str
) -> None:
    """Record nails-init, its crates and the musl it links.

    ``init_sbom`` is cargo-cyclonedx's SBOM of nails-init for the musl
    target. nails boots only the nails-init of its own version.
    """
    program = init_sbom.get("metadata", {}).get("component", {})
    if program.get("name") != INIT or program.get("version") != version:
        raise ReleaseError(
            f"nails-init's SBOM describes {program.get('name')} "
            f"{program.get('version')}, not {INIT} {version}"
        )
    if _triples(init_sbom) != {TARGET_TRIPLE}:
        raise ReleaseError(
            f"nails-init's SBOM was generated for "
            f"{sorted(map(str, _triples(init_sbom)))}, not {TARGET_TRIPLE}"
        )
    musl = musl_purl(musl_version)
    if all(c.get("bom-ref") != musl for c in sbom.get("components", [])):
        raise ReleaseError(
            f"the SBOM lists no musl {musl_version}; run sbom-libc first"
        )
    added = _merge_program(
        sbom,
        init_sbom,
        f"The PID 1 of the volume's system, shipped beside {BINARY} ({TARGET_TRIPLE})",
    )
    entry = next(d for d in sbom["dependencies"] if d["ref"] == added["bom-ref"])
    entry["dependsOn"].append(musl)


def add_window(
    sbom: dict[str, Any],
    version: str,
    window_sbom: dict[str, Any],
    libraries: Sequence[dict[str, Any]],
) -> None:
    """Record the window, its crates and its bundle's C libraries.

    ``window_sbom`` is cargo-cyclonedx's SBOM of the window's program, for
    the glibc target. The window has a version of its own (gui/Cargo.toml);
    the hello handshake ties it to the engine's release.
    ``libraries`` are the bundle's projects as nix/gui-bundle lists them.
    """
    root = sbom.get("metadata", {}).get("component", {})
    if root.get("name") != BINARY or root.get("version") != version:
        raise ReleaseError(
            f"the SBOM describes {root.get('name')} {root.get('version')}, "
            f"not {BINARY} {version}"
        )
    window = dict(window_sbom.get("metadata", {}).get("component", {}))
    if window.get("name") != WINDOW or not window.get("version"):
        raise ReleaseError(
            f"the window's SBOM describes {window.get('name')} "
            f"{window.get('version')}, not the window's program {WINDOW}"
        )
    if _triples(window_sbom) != {WINDOW_TRIPLE}:
        raise ReleaseError(
            f"the window's SBOM was generated for "
            f"{sorted(map(str, _triples(window_sbom)))}, not {WINDOW_TRIPLE}"
        )
    components = sbom.setdefault("components", [])
    refs = {component.get("bom-ref") for component in components}
    if window.get("bom-ref") in refs:
        raise ReleaseError("the SBOM already lists the window")
    window["description"] = (
        f"The window of {BINARY}, in the release archive's gui/ with its own "
        "loader and libraries"
    )
    components.append(window)
    refs.add(window.get("bom-ref"))
    for crate in window_sbom.get("components", []):
        if crate.get("bom-ref") not in refs:
            components.append(crate)
            refs.add(crate.get("bom-ref"))

    dependencies = sbom.setdefault("dependencies", [])
    by_ref = {entry.get("ref"): entry for entry in dependencies}

    def depend(ref: str, on: Sequence[str]) -> None:
        entry = by_ref.get(ref)
        if entry is None:
            entry = {"ref": ref, "dependsOn": []}
            dependencies.append(entry)
            by_ref[ref] = entry
        known = entry.setdefault("dependsOn", [])
        known.extend(dep for dep in on if dep not in known)

    for entry in window_sbom.get("dependencies", []):
        depend(entry["ref"], entry.get("dependsOn", []))

    bundled = []
    for library in libraries:
        missing = {"name", "version", "license"} - library.keys()
        unknown = library.keys() - _LIBRARY_KEYS
        if missing or unknown:
            raise ReleaseError(
                f"bundled library {library.get('name')!r}: "
                f"missing {sorted(missing)}, unknown {sorted(unknown)}"
            )
        name, lib_version = str(library["name"]), str(library["version"])
        if not name or not lib_version or not library["license"]:
            raise ReleaseError(f"bundled library {name!r} has an empty field")
        ref = library_purl(name, lib_version)
        if ref in refs:
            raise ReleaseError(f"the SBOM already lists {name} {lib_version}")
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": name,
            "version": lib_version,
            "description": (
                "C library bundled with the window in gui/lib, loaded by its program"
            ),
            "scope": "required",
            "licenses": [{"expression": str(library["license"])}],
            "purl": ref,
        }
        external = []
        if library.get("homepage"):
            external.append({"type": "website", "url": str(library["homepage"])})
        if library.get("source"):
            external.append({"type": "distribution", "url": str(library["source"])})
        if external:
            component["externalReferences"] = external
        components.append(component)
        refs.add(ref)
        bundled.append(ref)
        depend(ref, [])
    depend(window["bom-ref"], bundled)


def asset_url(repo: str, tag: str, asset: str) -> str:
    """Where ``asset`` of the release ``tag`` is downloaded once published."""
    return f"https://github.com/{repo}/releases/download/{tag}/{asset}"


def sbom_serial_number(repo: str, tag: str) -> str:
    """The serial number of the release's SBOM, as a ``urn:uuid:`` URN.

    cargo-cyclonedx leaves out its random serial number under
    SOURCE_DATE_EPOCH to keep the file reproducible, and actions/attest
    refuses a CycloneDX SBOM without one. A UUIDv5 of the file's download URL
    is the same on every run for the tag and differs from release to release.
    """
    name = asset_url(repo, tag, SBOM_ASSET)
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, name)}"


def with_serial_number(sbom: dict[str, Any], serial: str) -> dict[str, Any]:
    """Return ``sbom`` with ``serial`` as its serial number.

    The field goes after ``version``, where cargo-cyclonedx writes it. A
    serial number already there is replaced, so the result does not depend on
    whether the generator wrote a random one.
    """
    completed: dict[str, Any] = {}
    for key, value in sbom.items():
        if key != "serialNumber":
            completed[key] = value
        if key == "version":
            completed["serialNumber"] = serial
    completed.setdefault("serialNumber", serial)
    return completed


def check_attestable(sbom: Any, size: int) -> None:
    """Fail unless actions/attest accepts ``sbom`` as a CycloneDX SBOM.

    ``size`` is the file's size in bytes. The action refuses a file over
    16 MiB, and takes a JSON document for CycloneDX only when ``bomFormat``,
    ``serialNumber`` and ``specVersion`` all have a value, here a non-empty
    string as the CycloneDX schema has them.
    """
    if size > ATTEST_MAX_SBOM_BYTES:
        raise ReleaseError(
            f"the SBOM has {size} bytes; actions/attest takes at most "
            f"{ATTEST_MAX_SBOM_BYTES}"
        )
    if not isinstance(sbom, dict):
        raise ReleaseError("the SBOM is not a JSON object")
    missing = [
        field
        for field in ATTEST_CYCLONEDX_FIELDS
        if not isinstance(sbom.get(field), str) or not sbom[field]
    ]
    if missing:
        raise ReleaseError(
            f"the SBOM has no {' and no '.join(missing)}: actions/attest accepts "
            "CycloneDX only with a bomFormat, a serialNumber and a specVersion"
        )


def musl_vex(
    musl_version: str, cves: Sequence[str], repo: str, tag: str, epoch: int
) -> dict[str, Any]:
    """An OpenVEX document that marks each CVE as fixed in the linked musl.

    The product is musl itself, not nails: grype applies a statement only to
    the package it names. ``epoch`` is the tagged commit's time, so the
    document is the same for every run on the tag.
    """
    _check_musl(musl_version, cves)
    purl = musl_purl(musl_version)
    return {
        "@context": _OPENVEX_CONTEXT,
        "@id": asset_url(repo, tag, VEX_ASSET),
        "author": f"https://github.com/{repo}",
        "timestamp": datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": cve},
                "products": [
                    {
                        "@id": purl,
                        "identifiers": {"purl": purl, "cpe23": musl_cpe(musl_version)},
                    }
                ],
                "status": "fixed",
                "status_notes": (
                    f"{BINARY} {tag} links musl {musl_version} as nixpkgs builds "
                    "it, with a backported fix for this vulnerability."
                ),
            }
            for cve in sorted(set(cves))
        ],
    }


def _check(args: argparse.Namespace) -> int:
    release, section = check_release(args.source, args.tag)
    notes = release_notes(section, release.tag, args.repo)
    args.notes.write_text(notes, encoding="utf-8")
    print(f"version={release.version}")
    print(f"prerelease={'true' if release.prerelease else 'false'}")
    kind = "prerelease" if release.prerelease else "release"
    print(f"{release.tag}: {kind} {release.version}", file=sys.stderr)
    return 0


KNOWN_OPEN = Path("nix/kexec-tests/py/nails_kexec/known_open.py")


def known_open(source: Path) -> dict[str, tuple[str, ...]]:
    """The lists of known, unfixed traces in the tree at ``source``."""
    lists: object = runpy.run_path(str(source / KNOWN_OPEN)).get("KNOWN_OPEN")
    if not isinstance(lists, dict):
        raise ReleaseError(f"{KNOWN_OPEN} has no KNOWN_OPEN lists")
    return lists


def check_known_open(lists: Mapping[str, Sequence[str]]) -> None:
    """Refuse a release while a cell's list holds a path."""
    found = [f"{cell}: {path}" for cell, paths in lists.items() for path in paths]
    if found:
        raise ReleaseError(
            f"{len(found)} traces of a session are known and not fixed, so there "
            f"is no release ({KNOWN_OPEN}):\n  " + "\n  ".join(found)
        )


def _known_open(args: argparse.Namespace) -> int:
    check_known_open(known_open(args.source))
    print("no known open trace", file=sys.stderr)
    return 0


def _sbom_release(args: argparse.Namespace) -> int:
    try:
        cargo_toml = (args.source / "Cargo.toml").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise OSError(f"cannot read the workspace manifest: {err}") from err
    version, tag = sbom_release(cargo_toml, args.tag)
    print(f"version={version}")
    print(f"tag={tag}")
    if args.tag is None:
        note = f"no tag given: the SBOM that {tag} would get, nails {version}"
    else:
        note = f"{tag}: the SBOM of nails {version}"
    print(note, file=sys.stderr)
    return 0


def _sbom_libc(args: argparse.Namespace) -> int:
    if args.tag != f"v{args.version}":
        raise ReleaseError(
            f"tag {args.tag!r} is not v{args.version}, the tag of nails {args.version}"
        )
    try:
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise OSError(f"cannot read {args.sbom}: {err}") from err
    add_musl(sbom, args.version, args.musl_version, args.musl_cve)
    serial = sbom_serial_number(args.repo, args.tag)
    sbom = with_serial_number(sbom, serial)
    args.output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    fixes = f" with fixes for {', '.join(args.musl_cve)}" if args.musl_cve else ""
    print(
        f"{args.output}: added musl {args.musl_version}{fixes}; serial number {serial}",
        file=sys.stderr,
    )
    return 0


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise OSError(f"cannot read {path}: {err}") from err


def _sbom_init(args: argparse.Namespace) -> int:
    sbom = _read_json(args.sbom)
    add_init(sbom, args.version, _read_json(args.init_sbom), args.musl_version)
    args.output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"{args.output}: added {INIT} {args.version}", file=sys.stderr)
    return 0


def _sbom_window(args: argparse.Namespace) -> int:
    sbom = _read_json(args.sbom)
    window_sbom = _read_json(args.window_sbom)
    libraries = _read_json(args.libraries)
    if not isinstance(libraries, list) or not libraries:
        raise ReleaseError(f"{args.libraries} lists no bundled library")
    add_window(sbom, args.version, window_sbom, libraries)
    args.output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(
        f"{args.output}: added {WINDOW} {args.version} and "
        f"{len(libraries)} bundled libraries",
        file=sys.stderr,
    )
    return 0


def _sbom_check(args: argparse.Namespace) -> int:
    try:
        size = args.sbom.stat().st_size
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise OSError(f"cannot read {args.sbom}: {err}") from err
    check_attestable(sbom, size)
    print(
        f"{args.sbom}: actions/attest accepts it as CycloneDX "
        f"{sbom['specVersion']}, serial number {sbom['serialNumber']}",
        file=sys.stderr,
    )
    return 0


def _musl_vex(args: argparse.Namespace) -> int:
    vex = musl_vex(args.musl_version, args.musl_cve, args.repo, args.tag, args.epoch)
    args.output.write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")
    fixed = ", ".join(s["vulnerability"]["name"] for s in vex["statements"])
    print(
        f"{args.output}: musl {args.musl_version} fixed: {fixed or 'none'}",
        file=sys.stderr,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="check the tag and write the notes")
    check.add_argument("--tag", required=True, help="the release tag, vX.Y.Z")
    check.add_argument(
        "--source", type=Path, default=Path("."), help="checkout of the tag"
    )
    check.add_argument("--repo", required=True, help="OWNER/NAME on GitHub")
    check.add_argument(
        "--notes", type=Path, required=True, help="where to write the notes"
    )
    check.set_defaults(run=_check)

    traces = sub.add_parser(
        "known-open", help="refuse while a known trace of a session is not fixed"
    )
    traces.add_argument(
        "--source", type=Path, default=Path("."), help="checkout of the tag"
    )
    traces.set_defaults(run=_known_open)

    named = sub.add_parser(
        "sbom-release", help="print the version and tag the SBOM is written for"
    )
    named.add_argument(
        "--tag", help="the release tag, v<version>; omit it for a run without one"
    )
    named.add_argument(
        "--source", type=Path, default=Path("."), help="checkout of the tree"
    )
    named.set_defaults(run=_sbom_release)

    libc = sub.add_parser(
        "sbom-libc", help="add musl and the serial number to the SBOM"
    )
    libc.add_argument("--sbom", type=Path, required=True, help="cargo-cyclonedx output")
    libc.add_argument("--version", required=True, help="the nails version")
    libc.add_argument("--musl-version", required=True, help="the linked musl")
    libc.add_argument(
        "--musl-cve",
        action="append",
        default=[],
        help="a CVE the linked musl is patched against; repeatable",
    )
    libc.add_argument("--repo", required=True, help="OWNER/NAME on GitHub")
    libc.add_argument("--tag", required=True, help="the release tag, v<version>")
    libc.add_argument("--output", type=Path, required=True, help="completed SBOM")
    libc.set_defaults(run=_sbom_libc)

    init = sub.add_parser("sbom-init", help="add nails-init and its crates")
    init.add_argument("--sbom", type=Path, required=True, help="the completed SBOM")
    init.add_argument("--version", required=True, help="the nails version")
    init.add_argument(
        "--init-sbom",
        type=Path,
        required=True,
        help="cargo-cyclonedx output for nails-init",
    )
    init.add_argument("--musl-version", required=True, help="the linked musl")
    init.add_argument("--output", type=Path, required=True, help="completed SBOM")
    init.set_defaults(run=_sbom_init)

    win = sub.add_parser(
        "sbom-window", help="add the window, its crates and its libraries"
    )
    win.add_argument("--sbom", type=Path, required=True, help="the completed SBOM")
    win.add_argument("--version", required=True, help="the nails version")
    win.add_argument(
        "--window-sbom",
        type=Path,
        required=True,
        help="cargo-cyclonedx output for the window's program",
    )
    win.add_argument(
        "--libraries",
        type=Path,
        required=True,
        help="the bundle's libraries, as nix/gui-bundle lists them",
    )
    win.add_argument("--output", type=Path, required=True, help="completed SBOM")
    win.set_defaults(run=_sbom_window)

    attest = sub.add_parser(
        "sbom-check", help="check that actions/attest accepts the SBOM"
    )
    attest.add_argument("--sbom", type=Path, required=True, help="the completed SBOM")
    attest.set_defaults(run=_sbom_check)

    vex = sub.add_parser("musl-vex", help="mark musl's patched CVEs as fixed")
    vex.add_argument("--musl-version", required=True, help="the linked musl")
    vex.add_argument(
        "--musl-cve",
        action="append",
        default=[],
        help="a CVE the linked musl is patched against; repeatable",
    )
    vex.add_argument("--repo", required=True, help="OWNER/NAME on GitHub")
    vex.add_argument("--tag", required=True, help="the release tag, vX.Y.Z")
    vex.add_argument(
        "--epoch", type=int, required=True, help="the tagged commit's Unix time"
    )
    vex.add_argument("--output", type=Path, required=True, help="the document")
    vex.set_defaults(run=_musl_vex)

    args = parser.parse_args(argv)
    try:
        return int(args.run(args))
    except ReleaseError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
