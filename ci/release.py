#!/usr/bin/env python3
"""Check a release tag against its tree, write its notes, complete its SBOM.

release.yml runs ``check`` from a checkout of the tag, and ci.yml runs
``notes-length`` on every change to the Markdown. sbom.yml, which release.yml
and ci.yml call, runs the SBOM subcommands from a checkout of the commit it
writes the SBOM of. Six subcommands:

check
    Fails unless the tag is ``v`` plus the workspace version, that version is
    not a ``-dev`` version, every workspace package in Cargo.lock carries it,
    and CHANGELOG.md has a non-empty section for it whose notes GitHub takes
    as a release body. Writes the release notes (that section and a pointer to
    docs/verify-release.md) to ``--notes`` and prints ``version=`` and
    ``prerelease=`` lines, the format of ``$GITHUB_OUTPUT``.
notes-length
    Fails when the notes of any section of CHANGELOG.md, [Unreleased]
    included, would be too long for the body of a GitHub release. The draft
    would otherwise fail at the end of a release run, after the tag is pushed.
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
musl-vex
    Writes an OpenVEX document that marks each ``--musl-cve`` as fixed in the
    linked musl. Scanners ignore the SBOM's pedigree, so without this
    document they report the patched CVEs as open (``grype --vex`` reads it).

``check`` runs before the first build and ``sbom-check`` before the E2E
suite, so a mistake costs one short job instead of a release run.
``notes-length`` fails a changelog section too long for a release on the pull
request that writes it. ci.yml runs the SBOM steps, ``sbom-check`` among
them, on main and on pull requests too, so a broken SBOM shows before a tag is
pushed.

Exit status: 0 on success, 1 when a check fails, 2 when an input is missing
or unreadable.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
import uuid
from collections.abc import Sequence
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
_MUSL_VERSION = re.compile(r"\d+\.\d+\.\d+")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")

TARGET_TRIPLE = "x86_64-unknown-linux-musl"
SBOM_ASSET = "sbom.cdx.json"
VEX_ASSET = "musl.openvex.json"
_OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
BINARY = "nails"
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
# GitHub refuses a release whose body is longer: "body is too long (maximum is
# 125000 characters)". The notes are counted in UTF-8 bytes, never fewer than
# their characters, so they fit whichever of the two GitHub counts.
RELEASE_BODY_LIMIT = 125_000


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


def changelog_sections(changelog: str) -> list[tuple[str, str]]:
    """Return the name and the body of each ``## [...]`` section of CHANGELOG.md.

    The name is what the brackets hold, a version or ``Unreleased``; a body
    may be empty.
    """
    lines = changelog.splitlines()
    sections = []
    for start, line in enumerate(lines):
        if not (match := _SECTION.fullmatch(line)):
            continue
        end = next(
            (
                index
                for index in range(start + 1, len(lines))
                if _SECTION_END.match(lines[index])
            ),
            len(lines),
        )
        sections.append((match["version"], "\n".join(lines[start + 1 : end]).strip()))
    return sections


def changelog_section(changelog: str, version: str) -> str:
    """Return the body of the ``## [version]`` section of CHANGELOG.md."""
    body = next(
        (body for name, body in changelog_sections(changelog) if name == version),
        None,
    )
    if body is None:
        raise ReleaseError(
            f"CHANGELOG.md has no '## [{version}] - YYYY-MM-DD' section; "
            "rename [Unreleased] to it before tagging"
        )
    if not body:
        raise ReleaseError(f"the CHANGELOG.md section for {version} is empty")
    return body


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


def release_notes(section: str, tag: str, repo: str) -> str:
    """Append the verification pointer to a CHANGELOG section."""
    guide = f"https://github.com/{repo}/blob/{tag}/docs/verify-release.md"
    return (
        f"{unwrap(section)}\n\n"
        "---\n\n"
        "Verify what you download before you run it, and not on the decoy "
        f"system: see [docs/verify-release.md]({guide}).\n"
    )


def notes_size(notes: str) -> int:
    """The size of release notes as the limit counts it, in UTF-8 bytes."""
    return len(notes.encode("utf-8"))


def check_notes_size(notes: str) -> None:
    """Fail unless GitHub takes ``notes`` as the body of a release."""
    size = notes_size(notes)
    if size > RELEASE_BODY_LIMIT:
        raise ReleaseError(
            f"the release notes have {size} bytes, and GitHub takes at most "
            f"{RELEASE_BODY_LIMIT} characters in a release body; shorten the "
            "CHANGELOG.md section and leave the detail to the docs"
        )


def sections_notes_sizes(
    changelog: str, version: str, repo: str
) -> list[tuple[str, int]]:
    """Return the size of the release notes of each CHANGELOG.md section.

    A section named after a version gets the pointer of its own tag;
    [Unreleased], whose tag is not known yet, gets the pointer of ``v`` plus
    ``version``, the workspace version. An empty section has no notes: 0.
    """
    sizes = []
    for name, body in changelog_sections(changelog):
        tag = f"v{name}" if _VERSION.fullmatch(name) else f"v{version}"
        sizes.append((name, notes_size(release_notes(body, tag, repo)) if body else 0))
    return sizes


def check_release(source: Path, tag: str) -> tuple[Release, str]:
    """Run every check on the tree at ``source``; return the release and section."""
    try:
        cargo_toml = (source / "Cargo.toml").read_text(encoding="utf-8")
        cargo_lock = (source / "Cargo.lock").read_text(encoding="utf-8")
        changelog = (source / "CHANGELOG.md").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise OSError(f"cannot read the release inputs: {err}") from err
    release = check_version(tag, workspace_version(cargo_toml))
    stale = stale_lock_packages(cargo_lock, release.version)
    if stale:
        raise ReleaseError(
            f"Cargo.lock still records {', '.join(stale)}; run 'cargo update "
            f"--workspace' and commit Cargo.lock with the {release.version} bump"
        )
    return release, changelog_section(changelog, release.version)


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
    check_notes_size(notes)
    args.notes.write_text(notes, encoding="utf-8")
    print(f"version={release.version}")
    print(f"prerelease={'true' if release.prerelease else 'false'}")
    kind = "prerelease" if release.prerelease else "release"
    print(f"{release.tag}: {kind} {release.version}", file=sys.stderr)
    return 0


def _notes_length(args: argparse.Namespace) -> int:
    try:
        cargo_toml = (args.source / "Cargo.toml").read_text(encoding="utf-8")
        changelog = (args.source / "CHANGELOG.md").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise OSError(f"cannot read the changelog: {err}") from err
    sizes = sections_notes_sizes(changelog, workspace_version(cargo_toml), args.repo)
    if not sizes:
        raise ReleaseError("CHANGELOG.md has no '## [...]' section")
    too_long = [
        f"[{name}] ({size} bytes)" for name, size in sizes if size > RELEASE_BODY_LIMIT
    ]
    for name, size in sizes:
        print(
            f"CHANGELOG.md [{name}]: release notes of {size} bytes, "
            f"at most {RELEASE_BODY_LIMIT}",
            file=sys.stderr,
        )
    if too_long:
        raise ReleaseError(
            f"the notes of CHANGELOG.md {', '.join(too_long)} exceed the "
            f"{RELEASE_BODY_LIMIT} characters GitHub takes in a release body; "
            "shorten the section and leave the detail to the docs"
        )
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

    length = sub.add_parser(
        "notes-length", help="check that every changelog section fits a release"
    )
    length.add_argument(
        "--source", type=Path, default=Path("."), help="checkout of the tree"
    )
    length.add_argument("--repo", required=True, help="OWNER/NAME on GitHub")
    length.set_defaults(run=_notes_length)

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
