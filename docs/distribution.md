# Distribution channels

How you install NAILS decides what traces it leaves. A package manager writes to
the decoy's disk, records the install in its database and often keeps a cached
copy. Any such trace on the decoy gives NAILS away (see
[Keeping NAILS off the decoy](operator-guide.md#keeping-nails-off-the-decoy)).

## Supported

- **The release's static programs, verified off the decoy.** Download and verify
  the published bundle outside the decoy system. Use a live environment that keeps
  nothing or a separate computer, and follow
  [Verify a release](verify-release.md). Then copy `nails` and `nails-init`
  onto the mounted volume.
- **A build from source** on a separate computer or inside a hidden session. Never
  build on the decoy, because every build cache (`~/.cargo`, `/nix/store`, the
  `result` link) would name NAILS there.

## Unsupported

NAILS is not offered through any of these. Each one leaves a lasting record on the
decoy or in a public index:

- **crates.io.** Every workspace crate sets `publish = false`. A crate on a registry is a
  permanent, indexed record, and `cargo install` writes to the decoy's
  `~/.cargo`.
- **nixpkgs.** A nixpkgs package leaves `nails`-named `/nix/store` paths and is a
  public record in the package set.
- **`.deb` / `.rpm` packages.** A system package manager records the install in
  its database and caches the archive on the decoy disk.
- **Any decoy-side NixOS module or overlay.** NAILS exposes no `nixosModules`
  flake output. A module imported into a decoy's configuration would name the
  tool in the system's own configuration and store.

## Platform support

The [requirements of Using NAILS](using-nails.md#requirements) list the supported
systems.
