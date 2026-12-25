# Verify a release

Each release on the [Releases page](https://github.com/WitteShadovv/nails/releases) holds these
files:

| File | What it is |
|---|---|
| `nails` | The static `x86_64-unknown-linux-musl` binary |
| `nails-init` | The first program of the volume's system, static too, which `nails` needs beside it from the same release |
| `nails-<version>-x86_64-unknown-linux-musl.tar.gz` | The same two programs with `LICENSE`, `THIRD-PARTY-LICENSES.txt`, `README.md`, the man page, the operator docs and the window's folder `gui/` ([docs/gui.md](gui.md#installing-the-window)) |
| `nails-<version>-x86_64-unknown-linux-musl.tar.gz.minisig` | The project's signature of the archive, which `nails update` checks. Releases before that command, such as 0.4.0-rc.1, have none. |
| `update.minisig` | The same signature under a name that stays, so `nails update` finds the newest version |
| `THIRD-PARTY-LICENSES.txt` | The licence notices of the code linked into the programs |
| `checksums.txt` | SHA-256 of the two programs, the archive and `THIRD-PARTY-LICENSES.txt` |
| `provenance.sigstore.json` | The signed build provenance of the two programs and the archive |
| `sbom.cdx.json` | CycloneDX SBOM of `nails` and `nails-init`: every crate they are built from, and musl. It also covers the window in the archive's `gui/`, with its crates and every C library its bundle carries |
| `sbom.sigstore.json` | The signed attestation that binds the SBOM to the two programs and the archive |
| `musl.openvex.json` | OpenVEX statements that the musl in both programs is patched against the CVEs it names |
| `vex.sigstore.json` | The signed attestation that binds the VEX document to the two programs and the archive |

The three `.sigstore.json` files are Sigstore bundles. Each holds one attestation and its signature.
It also holds the certificate of the release run that signed it and the proof that the signature is in
Sigstore's public transparency log. With them you need no GitHub account to check a release.

## Where to verify

Never download or verify a release on the decoy system. A copy of `nails` on the decoy disk, even
a deleted one, can be recovered and identifies the tool (see
[Keeping NAILS off the decoy](operator-guide.md#keeping-nails-off-the-decoy)). The
browser's download history and the shell history would point to it as well. So would the files the
tools below keep in the home directory. cosign keeps a copy of Sigstore's public keys in
`~/.sigstore`. The GitHub CLI keeps its copy in `~/.cache/gh` and its login token in `~/.config/gh`.

- **First installation:** boot a live environment that keeps nothing. Open and mount the hidden
  volume there and download into it. [First install from Tails](install-from-tails.md) goes
  through it with Tails.
- **Updates:** run [`nails update`](kexec-install.md#a-new-release) in a hidden session. It checks the
  signature for you.

The examples assume the hidden volume is mounted at `/mnt/data` and the release is
`v0.4.0`. Until that release is published, the download below answers 404. Use the
newest release, because only that one [gets fixes](../SECURITY.md#supported-versions).

## 1. Download

Take the release archive, `checksums.txt` and `provenance.sigstore.json`. The archive holds
everything you install: both programs, the guides and the window. Download the three files from
the release page with the browser of the live environment into a new folder, or:

```bash
mkdir release && cd release
tag=v0.4.0
archive=nails-${tag#v}-x86_64-unknown-linux-musl.tar.gz
for file in "$archive" checksums.txt provenance.sigstore.json; do
  curl -fsSLO "https://github.com/WitteShadovv/nails/releases/download/$tag/$file"
done
```

Neither way needs a GitHub account. The commands below use `$tag` and `$archive` as well. Never
download straight onto the volume's top. On a volume that is set up, `nails` there is a link, and a
download by that name would write through it into the volume's system.

`nails` and `nails-init` are on the release page as files of their own too. They are the same two
programs as in the archive, and you need neither.

If you downloaded into a folder of the mounted volume, type `cd /` when every check is done. The
volume can't be unmounted while a terminal stands in one of its folders.

## 2. Check the checksum

```bash
sha256sum --check --ignore-missing checksums.txt
```

It prints the archive's name and `OK`. `--ignore-missing` skips the entries of `checksums.txt`
whose files you did not download. The command still fails when none of them is present.

A matching checksum shows that the download is complete and unchanged relative to
`checksums.txt`. It says nothing about who built the file, because `checksums.txt` comes from the
same page. The next step does.

## 3. Check the provenance

### Get cosign

[cosign](https://github.com/sigstore/cosign), the Sigstore project's command-line tool, checks the
bundles. Use cosign 3.1.3 or later, or 2.6.5 or later on the older 2.x line. Earlier releases can
print `Verified OK` for an attestation that the command below must refuse
([GHSA-w6c6-c85g-mmv6](https://github.com/sigstore/cosign/security/advisories/GHSA-w6c6-c85g-mmv6),
[GHSA-fx35-mq7g-6g98](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98)).
`cosign version` prints the release you have. NixOS 26.05 has 3.1.3. The packages of Debian 13
(2.5.0), Ubuntu 26.04 (2.6.2) and Ubuntu 26.10 (3.1.1) are too old.
[Sigstore's installation guide](https://docs.sigstore.dev/cosign/system_config/installation/)
lists the other ways to get it. One is the static `cosign-linux-amd64` binary from cosign's
[releases](https://github.com/sigstore/cosign/releases). The guide also says how to check that binary.

cosign fetches Sigstore's current public keys from `tuf-repo-cdn.sigstore.dev` each time it runs,
so it needs a network connection. It asks GitHub for nothing. To check without a connection, give
it the keys as a file instead (see [Without a network connection](#without-a-network-connection)).

### Check the archive

```bash
identity="https://github.com/WitteShadovv/nails/.github/workflows/release.yml@refs/tags/$tag"
cosign verify-blob-attestation \
  --bundle provenance.sigstore.json \
  --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "$identity" \
  --check-claims=true \
  "$archive"
```

It prints `Verified OK` only when all of this holds:

- The certificate in the bundle was issued to a GitHub Actions run (`--certificate-oidc-issuer`)
  of the release workflow of this repository for the tag you downloaded
  (`--certificate-identity`, with the identity set on the first line). The attestation is
  signed with it, and the signature is in Sigstore's transparency log.
- The attestation is build provenance (`--type slsaprovenance1`) and no other kind of signed
  statement.
- The attestation names the SHA-256 of the file you check (`--check-claims=true`, which is also
  cosign's default). Never set it to `false`, because cosign then checks only the signature and any
  file passes.

The identity must name the tag exactly as you downloaded it. An attestation from a run for another
tag or for a branch does not match.

The archive is what the check covers, so it covers every file in it, `nails` and `nails-init`
among them. Unpack the programs from the archive you checked, as
[The programs](kexec-install.md#the-programs) says.

### Check the SBOM and the VEX document

`sbom.sigstore.json` contains the SBOM and binds it to the two programs and the archive.
`vex.sigstore.json` does the same for the VEX document. To check them, download them as in step 1.
Run the same command with their bundle and type in the same shell as above:

```bash
cosign verify-blob-attestation \
  --bundle sbom.sigstore.json \
  --type cyclonedx \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "$identity" \
  --check-claims=true \
  "$archive"

cosign verify-blob-attestation \
  --bundle vex.sigstore.json \
  --type https://openvex.dev/ns/v0.2.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "$identity" \
  --check-claims=true \
  "$archive"
```

The VEX document needs the full type. cosign's short name `openvex` stands for
`https://openvex.dev/ns`, without the version the attestation names.

These checks cover the SBOM and the VEX document inside the bundles. `sbom.cdx.json` and
`musl.openvex.json` are the same documents as plain files, which the release workflow compared
with the bundles before it drafted the release. To use the checked copy itself, take it out of
its bundle (with `jq`):

```bash
jq -r .dsseEnvelope.payload sbom.sigstore.json | base64 -d | jq .predicate > sbom.checked.cdx.json
jq -r .dsseEnvelope.payload vex.sigstore.json | base64 -d | jq .predicate > musl.checked.openvex.json
```

### Without a network connection

cosign can also check the bundles on a computer without a network connection, if it gets
Sigstore's public keys as a file. Fetch them once where you have a connection, into the directory
of the downloads:

```bash
TUF_ROOT="$PWD/sigstore" cosign initialize
cp sigstore/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
```

`cosign initialize` downloads the keys and checks their signatures against the root of trust that
is built into cosign. `TUF_ROOT` keeps them out of `~/.sigstore`. Take `trusted_root.json` along
with the release files, and add `--trusted-root trusted_root.json` to each
`cosign verify-blob-attestation` command above. cosign then needs no connection and writes nothing
to the home directory. Sigstore adds new keys from time to time, so fetch a fresh copy before you
check a newer release.

### With the GitHub CLI instead

`gh` checks the same bundle:

```bash
identity="https://github.com/WitteShadovv/nails/.github/workflows/release.yml@refs/tags/$tag"
gh attestation verify "$archive" --repo WitteShadovv/nails \
  --bundle provenance.sigstore.json \
  --cert-identity "$identity"
```

With `sbom.sigstore.json`, add `--predicate-type https://cyclonedx.org/bom`. With
`vex.sigstore.json`, add `--predicate-type https://openvex.dev/ns/v0.2.0`. Without `--bundle`, `gh`
fetches the attestation from GitHub instead, which needs a GitHub login (`gh auth login`).

## What the checks prove

- **Integrity:** The file is the one the release lists (step 2).
- **Provenance:** The release workflow of this repository built the file from the tagged commit on a
  GitHub-hosted runner, after the whole E2E suite passed on that commit (step 3). This is GitHub
  artifact attestation, which meets SLSA v1.0 Build Level 2 (signed provenance from a hosted build
  platform). It is not Build Level 3, because the build does not run in an isolated reusable
  workflow. Before it drafted the release, the workflow checked every bundle
  with the commands above.
- **Reproducibility:** Before attesting, the release workflow built the programs and the archive a
  second time on a fresh runner and compared them and `checksums.txt` byte for byte. To repeat
  that comparison yourself, see [release-artifact-reproducibility.md](release-artifact-reproducibility.md).

Once a release is published, GitHub lets no one change its files or move its tag.

None of these checks says that the code is free of flaws. The [threat model](threat-model.md) says
what NAILS protects against.
