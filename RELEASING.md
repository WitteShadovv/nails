# Releasing NAILS

A release is one annotated `v*` tag on `main` (a prerelease may also be tagged on `next`). Pushing it starts
`.github/workflows/release.yml`, which builds, tests and attests the files and drafts the GitHub
release. Signing the draft and publishing it are the manual steps after the tag.
[docs/ci.md](docs/ci.md#release-workflow) describes the jobs, and
[docs/verify-release.md](docs/verify-release.md) is what users run on the result.

## Versions

- `X.Y.Z` is a stable release and `X.Y.Z-rc.N` a release candidate, published as a prerelease.
- Between releases, `main` carries the next version with a `-dev` suffix, for example
  `0.4.0-dev`. The release workflow refuses to release a `-dev` version.
- The tag is always `v` plus the version in `Cargo.toml`, such as `v0.3.0` or `v0.3.0-rc.1`.

## Checklist

1. **Set the version.** On a branch, set `version` under `[workspace.package]` in `Cargo.toml`
   to the release version. Run `cargo update --workspace`, `just fuzz-lock` and `just gui-lock`.
   Commit `Cargo.toml` together with `Cargo.lock`, `fuzz/Cargo.lock` and `gui/Cargo.lock`
   (the window's workspace links `nails-api`, which takes the root version). The release build runs
   cargo with `--locked` and fails on a stale `Cargo.lock`. The `lint` job of `ci.yml` fails on a
   stale lock of any of the three. `cargo metadata --locked` (with `--manifest-path` for the other
   two) shows the same failure locally.
2. **Refresh the help capture.** `docs/using-nails.md` shows `nails -h`. A test fails when
   `docs/assets/screenshots/help.txt` is stale. Run
   `REGENERATE_CLI_DOCS=1 cargo test -p nails-cli --test cli_reference`, then
   `scripts/render-terminal-svg.py --all docs/assets/screenshots`, and commit both files. The
   README has no recording of a session yet ([docs/media/README.md](docs/media/README.md)).
   Go through [Open findings](docs/threat-model.md#open-findings) and
   [Where the evidence ends](docs/threat-model.md#where-the-evidence-ends) too and
   take out what is no longer true.
3. **Write the changelog.** In `CHANGELOG.md`, rename `## [Unreleased]` to
   `## [X.Y.Z] - YYYY-MM-DD` and open a new, empty `## [Unreleased]` above it. That section
   becomes the release notes word for word, so write it for users.
4. **Merge** the pull request into `main` once `gate` and `e2e-result` are green.
5. **Wait for the runs on `main`.** The push of the merge commit starts `ci.yml`, whose `sbom`
   job writes and checks the SBOM as the release run will, and `e2e.yml` with every flow cell.
   The push run takes a cell that passed before from the binary cache and covers neither the
   clone and fence cells nor the forensic oracle. The release run needs all of them to pass. So
   before you tag, start them on `main` and wait until all four runs are green:

   ```bash
   gh workflow run e2e.yml --ref main -f cells=all -f cache=false
   gh workflow run distro-e2e.yml --ref main -f cells=all
   gh workflow run kexec.yml --ref main -f cells=all -f group=fence
   gh workflow run oracle-real-nightly.yml --ref main
   ```

   A cell that fails there costs a fix on `main`. One that fails in the release run costs the
   version, because a pushed tag is never re-created (see
   [When something fails](#when-something-fails)).
6. **Tag** the merge commit with an annotated tag and push only that tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "nails X.Y.Z"
   git push origin vX.Y.Z
   ```

   A lightweight tag fails the first job.
7. **Watch the run.** The first job fails within seconds when the tag, `Cargo.lock` or the
   changelog section is wrong, and the `sbom` job within minutes, before the VM cells start,
   when `actions/attest` would refuse the SBOM. Every flow, fence and clone cell and the forensic
   oracle run on the tagged commit. Nothing is attested unless each of them passed.
   A failed run opens or comments on the `CI red: Release` issue.
8. **Review the draft** on the Releases page. Read the notes and check the ten assets (the archive,
   `nails`, `nails-init`, `THIRD-PARTY-LICENSES.txt`, `checksums.txt`, `sbom.cdx.json`, `musl.openvex.json` and the Sigstore bundles
   `provenance.sigstore.json`, `sbom.sigstore.json`, `vex.sigstore.json`). Drafts are visible to
   maintainers only, and the download URLs work only once a release is published. So download
   the archive, `checksums.txt` and `provenance.sigstore.json` from the draft and follow
   [docs/verify-release.md](docs/verify-release.md) from step 2.
9. **Sign** the archive on the computer that holds the release key, never on a build machine:

   ```bash
   scripts/sign-release.sh vX.Y.Z <secret key file>
   ```

   It checks the draft's build provenance first, signs the archive with minisign and adds the two
   `.minisig` files that `nails update` reads. The draft then has twelve assets.
10. **Publish** the draft. Once published, a release, its assets and its tag never change. For a
   candidate, keep "Set as a pre-release", which the workflow ticks for `-rc.N` versions.
11. **Open the next cycle.** Bump `main` to the next `-dev` version (for example `0.4.1-dev` or
    `0.5.0-dev`) with `Cargo.lock`, `fuzz/Cargo.lock` (`just fuzz-lock`) and `gui/Cargo.lock`
    (`just gui-lock`), in a pull request of its own.

## When something fails

- **An infrastructure failure** (runner, network, flaky test): re-run the failed jobs from the run
  page, or dispatch the workflow again. A dispatch must run from the tag itself, so that the
  provenance names the tag:

  ```bash
  gh workflow run release.yml --ref vX.Y.Z -f tag=vX.Y.Z
  ```

  The workflow never touches an existing release, so delete a draft left by an earlier attempt
  first.
- **A problem in the code, the version or the changelog**: never move or re-create a pushed tag.
  Delete the draft, fix the problem on `main`, and release the next version: a new `-rc.N`, or the
  next patch version.

## The release keys

`nails update` takes an archive only when a key in `nails-kexec/src/release-keys.txt` signed it.
That file must hold two public keys before a release: the release key and a spare. The release
workflow refuses a tag without both. Make each pair with `minisign -G` on a computer that is not
used for building, and keep the spare's secret key somewhere else. If the release key is lost or
stolen, sign the next release with the spare and put a new pair of keys in that release.

## One-time repository setup

These steps protect the tags and the releases. They need admin rights on the repository and are not automated.

1. Add a tag ruleset (Settings, Rules, Rulesets, New tag ruleset) that targets `refs/tags/v*`,
   restricts creation, update and deletion to maintainers, and blocks force pushes. Rulesets cannot
   require annotated tags, so the release workflow refuses lightweight ones. It also refuses a tag on a
   commit that is not on `main` (or, for a prerelease, on `next`).
2. Enable release immutability (Settings, General, Releases), so a published release, its assets
   and its tag can no longer change.
