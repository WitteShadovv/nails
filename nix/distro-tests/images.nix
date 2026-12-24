# The distribution image table: a pin of each distribution's cloud image.
#
# The table itself is plain data in images.json, so a pin can be bumped by a
# script (`python3 -m ci.distro_images`) without touching Nix. No VM test reads
# it: the clone cells name their images in ci/kexec_distro.py. The
# `distro-images` flake check evaluates the assertions below, and the weekly
# link check probes the pins.
#
# Each entry carries:
#   osId           the /etc/os-release ID ("debian", "ubuntu", "fedora", "arch");
#   release        the distribution's own version string, for diagnostics;
#   rootfs         the root filesystem the cloud image ships ("ext4", "btrfs");
#   enforcing      whether SELinux is enforcing in it (Fedora);
#   memory         guest RAM in MiB;
#   enabled        false for a staged image; the link check needs one that is
#                  true;
#   upstreamUntil  the date the pinned upstream image is expected to lapse from
#                  its download mirror, or null when no date is known. For a
#                  Fedora release it is the end of life: release engineering
#                  then stages the release to the archive, and its tree leaves
#                  the main mirrors about two weeks later. An arch-boxes build
#                  is dated 80 days after it was built, inside the 90 days
#                  after which arch-boxes deletes a release; to move to a newer
#                  build, set source.release to its date (or "latest") and
#                  then run `repin`, which re-resolves a dated release as it
#                  stands. A self-hosted mirror asset carries no date;
#   firmware       optional: "uefi" boots the image with OVMF, for an image
#                  that has no BIOS boot loader (the archinstall image's
#                  systemd-boot); absent or "bios", QEMU's default SeaBIOS;
#   source         where the image comes from (see below).
#
# A `source` is one of:
#   { kind = "upstream"; url; name; sha256; } a hash-pinned upstream cloud image;
#   { kind = "mirror"; family; asset; sha256; }
#                                             an image with no upstream URL, from
#                                             the assets-repo mirror (mirrors.nix):
#                                             the release of `family` holds the
#                                             asset. `asset` and `sha256` are both
#                                             null until it is first pinned;
#   { kind = "pending"; }                     declared but not pinned yet (a
#                                             pre-release distro, or an image the
#                                             hosting does not produce yet).
#
# An entry with `role = "desktop"` is no row of this table: it pins a desktop
# test image (./desktop) in the assets repository, a mirror source whose
# `parts` list the files of an image published in parts, so that the prune of
# the test-images workflow keeps the build. It is left out here;
# ci/distro_images.py checks its shape and probes its files.
{ pkgs }:
let
  inherit (pkgs) lib;

  table = lib.filterAttrs (_: entry: (entry.role or null) != "desktop") (
    lib.importJSON ./images.json
  );

  knownOsIds = [
    "debian"
    "ubuntu"
    "fedora"
    "arch"
  ];
  knownFirmware = [
    "bios"
    "uefi"
  ];
  knownKinds = [
    "upstream"
    "mirror"
    "pending"
  ];

  # Fail at evaluation with a message that names the offending entry, so a
  # malformed table is caught by any `nix eval` of it rather than in a
  # build.
  checkEntry =
    name: entry:
    let
      kind = entry.source.kind;
      requires =
        field:
        lib.assertMsg (
          entry.source ? ${field} && entry.source.${field} != null
        ) "distro image ${name}: an ${kind} source needs a non-null ${field}";
    in
    assert lib.assertMsg (
      lib.isString entry.osId && builtins.elem entry.osId knownOsIds
    ) "distro image ${name}: osId must be one of ${lib.concatStringsSep ", " knownOsIds}";
    assert lib.assertMsg (lib.isBool entry.enabled) "distro image ${name}: enabled must be a boolean";
    assert lib.assertMsg (
      lib.isInt entry.memory && entry.memory > 0
    ) "distro image ${name}: memory must be a positive integer (MiB)";
    assert lib.assertMsg (builtins.elem kind knownKinds)
      "distro image ${name}: source.kind must be one of ${lib.concatStringsSep ", " knownKinds}";
    assert lib.assertMsg (
      entry.upstreamUntil == null || builtins.isString entry.upstreamUntil
    ) "distro image ${name}: upstreamUntil must be null or a YYYY-MM-DD string";
    assert lib.assertMsg (builtins.elem (entry.firmware or "bios")
      knownFirmware
    ) "distro image ${name}: firmware must be one of ${lib.concatStringsSep ", " knownFirmware}";
    # A pin that is still the placeholder hash may not be enabled: it
    # would fail its own fetch.
    assert lib.assertMsg (
      !(entry.enabled && kind == "pending")
    ) "distro image ${name}: a pending source cannot be enabled";
    assert lib.assertMsg (!(entry.enabled && kind == "upstream" && entry.source.sha256 == lib.fakeHash))
      "distro image ${name}: still has the placeholder hash; run `python3 -m ci.distro_images repin ${name}` before enabling it";
    assert (kind == "upstream") -> (requires "url" && requires "name" && requires "sha256");
    # A mirror pin names its asset and that asset's hash together, or neither
    # while the image is not hosted yet; only a pinned one may be enabled.
    assert (kind == "mirror") -> requires "family";
    assert lib.assertMsg (
      kind != "mirror"
      || ((entry.source.asset or null) == null) == ((entry.source.sha256 or null) == null)
    ) "distro image ${name}: a mirror source names its asset and its sha256 together, or neither";
    assert lib.assertMsg (
      kind != "mirror"
      || (entry.source.sha256 or null) == null
      || lib.hasPrefix "sha256-" entry.source.sha256
    ) "distro image ${name}: a mirror sha256 must be an SRI hash (sha256-...)";
    assert lib.assertMsg (
      !(entry.enabled && kind == "mirror" && (entry.source.asset or null) == null)
    ) "distro image ${name}: a mirror source cannot be enabled before its asset is pinned";
    entry;
in
lib.mapAttrs checkEntry table
