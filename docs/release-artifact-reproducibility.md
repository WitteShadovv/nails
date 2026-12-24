# Release artifact reproducibility

NAILS verifies deterministic release artifacts for one canonical target:

- flake attribute: `.#nails-release`
- target triple: `x86_64-unknown-linux-musl`
- artifact: `nails-<version>-x86_64-unknown-linux-musl.tar.gz`, next to the bare `nails` binary
  and `checksums.txt`

## What the release workflow checks

For every release, the release workflow:

- builds the canonical release bundle with Nix, with the project binary cache disabled, so the
  `nails` binary is compiled from source instead of being fetched
- builds the same bundle again, independently, on a fresh GitHub-hosted runner
- compares the two byte for byte: the binary, the archive and `checksums.txt`

Two runners compile the binary separately and produce the same bytes. The same comparison runs every
week on `main`, so a regression shows up before the next release.

`nix-store --realise --check` is not part of this evidence. It rebuilds only the archive packaging on
the same machine and from the same compiled binary, so at most it shows that the packaging is
deterministic.

The evidence holds for the pinned source revision, flake inputs, build instructions and CI build
environment.

## What this does not show

It does not show that someone else gets identical bytes with another build definition. That needs the
same source, build environment and build instructions.

## Rebuild a release locally

Check out the release tag in a clean clone, so that the archive gets the commit time of the tag
as its file times, then build:

```bash
git clone https://github.com/WitteShadovv/nails && cd nails
git checkout vX.Y.Z
nix build -L .#nails-release -o result --option accept-flake-config false
```

Compare the result with the `checksums.txt` of the release:

```bash
diff result/checksums.txt /path/to/downloaded/checksums.txt
```

No output means that your build produced the same binary and archive as the release. The same
OPSEC rules as for verifying a download apply. Do this in a live environment or an active hidden
session, never on the decoy system (see [verify-release.md](verify-release.md#where-to-verify)).

## Attestation vs reproducibility

An attestation says which GitHub workflow produced the published file. Reproducibility says that the
same source, build instructions and build environment give the same bytes. One does not prove the
other.
[verify-release.md](verify-release.md) describes how to check the attestation.
