# shellcheck shell=bash
# Build one desktop test image (see default.nix, which wraps this script and
# sets IMAGE, VERIFY and OVMF_FD, and BASE and GUEST for a cloud image or
# NIXOS for the NixOS one).
#
#   build-desktop-<image> <out-dir> <asset-name>
#
# A cloud image (kind "cloud" in images/<image>.json): it boots the pinned
# cloud image (BASE) in QEMU with a cloud-init seed disk that holds
# guest/install.sh and the image's JSON (IMAGE). The install turns the cloud
# image into a desktop install from the pinned package snapshot, with a test
# user that the display manager logs in at boot, and powers off. The NixOS
# image (kind "nixos") is a derivation already (nixos.nix), copied as it is.
#
# Then the disk boots once more the way the kexec cells boot a decoy (UEFI,
# the q35 machine, a SATA disk, the standard VGA card), with every write
# thrown away, and verify.py logs in on the serial line and waits for the
# test user's graphical session and its desktop shell, which it records with
# a screenshot. Writes into <out-dir>:
#
#   <asset-name>          the image, a compressed qcow2, or for one of 2 GiB
#                         and more its parts <asset-name>.partNN, each under
#                         2 GiB (the manifest's "parts")
#   <asset-name>.sha256   its SHA-256 in sha256sum's format
#   <asset-name>.json     the manifest: the hash in Nix's SRI form, the size,
#                         the pinned inputs, the session the check saw and the
#                         installed packages
#   logs/                 the serial logs, what install.sh wrote, the
#                         session check and its screenshot
#
# Needs /dev/kvm. Nothing here reads a secret.
set -euo pipefail

die() {
  echo "build-desktop-image: $*" >&2
  exit 1
}

[ "$#" -eq 2 ] || die "usage: build-<image> <out-dir> <asset-name>"
asset=$2
family=$(jq -er .family "$IMAGE")
case "$asset" in
  "$family"-*.qcow2) ;;
  *) die "the asset name must be $family-<something>.qcow2, not '$asset'" ;;
esac
case "$asset" in
  */* | *[[:space:]]*) die "the asset name must be a plain file name" ;;
esac
if ! [ -r /dev/kvm ] || ! [ -w /dev/kvm ]; then
  die "/dev/kvm is not usable"
fi

mkdir -p "$1/logs"
out=$(realpath "$1")
logs=$out/logs
work=$(mktemp -d "${TMPDIR:-/tmp}/desktop-image.XXXXXX")
install_pid=
cleanup() {
  [ -z "$install_pid" ] || kill "$install_pid" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
export MTOOLS_SKIP_CHECK=1
started=$(date +%s)

kind=$(jq -er .kind "$IMAGE")
case "$kind" in
  cloud)
    # The working disk: the cloud image, grown to the image's size. cloud-init
    # grows the root partition into it at the first boot.
    qemu-img convert -O qcow2 "$BASE" "$work/disk.qcow2"
    qemu-img resize -q "$work/disk.qcow2" "$(jq -er .disk.size "$IMAGE")"

    # The cloud-init seed (NoCloud reads a disk labelled CIDATA): no default
    # user, nothing from the network, and install.sh from this disk.
    mkdir "$work/seed"
    cp "$GUEST/install.sh" "$work/seed/install.sh"
    cp "$IMAGE" "$work/seed/image.json"
    cat >"$work/seed/meta-data" <<EOF
instance-id: nails-desktop-$family
local-hostname: $(jq -er .hostname "$IMAGE")
EOF
    cat >"$work/seed/user-data" <<'EOF'
#cloud-config
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
runcmd:
  - [/bin/sh, -c, "mkdir -p /run/nails-seed && mount -o ro /dev/disk/by-label/CIDATA /run/nails-seed && exec /bin/bash /run/nails-seed/install.sh"]
EOF
    truncate -s 8M "$work/seed.img"
    mkfs.vfat -n CIDATA "$work/seed.img" >/dev/null
    mcopy -i "$work/seed.img" "$work/seed"/* ::

    truncate -s 256M "$work/out.img"
    mkfs.vfat -n NAILSOUT "$work/out.img" >/dev/null

    # A disk for dnf's downloads, thrown away with the build: install.sh says
    # why they must not touch the image's own disk. Sparse, so it takes only
    # what is downloaded.
    truncate -s 16G "$work/cache.img"

    # The install VM: the disk on virtio-scsi, where it is /dev/sda as in the
    # tests, and the seed, output and download disks on virtio-blk.
    echo "Installing $family from $(basename "$BASE")"
    qemu-system-x86_64 \
      -machine "pc,accel=kvm" \
      -cpu max \
      -m 6144 \
      -smp "$(nproc)" \
      -device virtio-rng-pci \
      -netdev "user,id=net0" \
      -device "virtio-net-pci,netdev=net0" \
      -device virtio-scsi-pci,id=scsi0 \
      -drive "file=$work/disk.qcow2,format=qcow2,if=none,id=root,discard=unmap,detect-zeroes=unmap" \
      -device scsi-hd,drive=root,bus=scsi0.0 \
      -drive "file=$work/seed.img,format=raw,if=virtio,readonly=on" \
      -drive "file=$work/out.img,format=raw,if=virtio" \
      -drive "file=$work/cache.img,format=raw,if=none,id=cache" \
      -device virtio-blk-pci,drive=cache,serial=nailscache \
      -display none \
      -monitor none \
      -no-reboot \
      -serial file:"$logs/install-serial.log" &
    install_pid=$!

    # Stop after 100 minutes in any case, rather than wait out the job's timeout.
    for _ in $(seq 6000); do
      kill -0 "$install_pid" 2>/dev/null || break
      if grep -q -e 'Kernel panic' -e 'end Kernel panic' "$logs/install-serial.log" 2>/dev/null; then
        kill "$install_pid" 2>/dev/null || true
        wait "$install_pid" 2>/dev/null || true
        tail -n 60 "$logs/install-serial.log" >&2 || true
        die "the install VM's kernel panicked (see logs/install-serial.log)"
      fi
      sleep 1
    done
    if kill -0 "$install_pid" 2>/dev/null; then
      kill "$install_pid" 2>/dev/null || true
      wait "$install_pid" 2>/dev/null || true
      tail -n 80 "$logs/install-serial.log" >&2 || true
      die "the install VM did not finish within 100 minutes (see logs/install-serial.log)"
    fi
    wait "$install_pid" || die "the install VM failed (see logs/install-serial.log)"
    install_pid=
    installed=$(date +%s)

    mcopy -s -n -i "$work/out.img" '::*' "$logs/" || true
    status=$(cat "$logs/status" 2>/dev/null || echo "no status written")
    [ "$status" = ok ] || {
      tail -n 80 "$logs/install-serial.log" >&2 || true
      die "the install did not finish: $status"
    }

    ;;
  nixos)
    qemu-img convert -O qcow2 "$NIXOS/nixos.qcow2" "$work/disk.qcow2"
    cp "$NIXOS/facts.txt" "$NIXOS/packages.txt" "$logs/"
    installed=$(date +%s)
    ;;
  *) die "unknown image kind '$kind'" ;;
esac

# One boot as the tests boot it, with every write thrown away.
echo "Booting the installed image and waiting for the desktop session"
python3 "$VERIFY" \
  --disk "$work/disk.qcow2" \
  --firmware "$OVMF_FD" \
  --image "$IMAGE" \
  --logs "$logs" \
  --work "$work" ||
  die "the installed image did not reach the test user's desktop session (see logs/verify-serial.log)"
verified=$(date +%s)

echo "Compressing"
qemu-img convert -c -O qcow2 -o compression_type=zstd "$work/disk.qcow2" "$out/$asset"
size=$(stat -c %s "$out/$asset")
virtual=$(qemu-img info --output=json "$out/$asset" | jq -er '."virtual-size"')
hex=$(sha256sum "$out/$asset" | cut -d' ' -f1)
printf '%s  %s\n' "$hex" "$asset" >"$out/$asset.sha256"

# A release asset must stay under 2 GiB. A desktop whose file system
# compresses already (Fedora's btrfs) stays larger than that however qemu-img
# compresses it, so such an image is published in parts of 1536 MiB,
# <asset>.part00 and on, which `cat` joins into the file the .sha256 names.
limit=$((2 * 1024 * 1024 * 1024))
parts_json='[]'
if [ "$size" -ge "$limit" ]; then
  (cd "$out" && split -b 1536M -d -a 2 "$asset" "$asset.part")
  rm "$out/$asset"
  parts_json=$(cd "$out" && for part in "$asset".part*; do
    jq -n --arg name "$part" --argjson size "$(stat -c %s "$part")" \
      --arg sha256Hex "$(sha256sum "$part" | cut -d' ' -f1)" \
      '{name: $name, size: $size, sha256Hex: $sha256Hex}'
  done | jq -s .)
  echo "Split $asset into $(jq length <<<"$parts_json") parts"
fi
finished=$(date +%s)
sri=$(python3 -c 'import base64, sys; print("sha256-" + base64.b64encode(bytes.fromhex(sys.argv[1])).decode())' "$hex")
fact() { sed -n "s/^$1=//p" "$logs/facts.txt" | head -n 1; }
jq -n \
  --arg asset "$asset" \
  --arg sha256 "$sri" \
  --arg sha256Hex "$hex" \
  --argjson size "$size" \
  --argjson virtualSize "$virtual" \
  --argjson parts "$parts_json" \
  --arg built "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg builder "${BUILDER_COMMIT:-}" \
  --arg kernel "$(fact kernel)" \
  --arg desktopVersion "$(fact desktop-version)" \
  --argjson rootUsed "$(fact root-size)" \
  --slurpfile image "$IMAGE" \
  --slurpfile session "$logs/session.json" \
  --rawfile packages "$logs/packages.txt" \
  --argjson installSeconds "$((installed - started))" \
  --argjson verifySeconds "$((verified - installed))" \
  --argjson compressSeconds "$((finished - verified))" \
  '{
    asset: $asset,
    sha256: $sha256,
    sha256Hex: $sha256Hex,
    size: $size,
    virtualSize: $virtualSize,
    parts: $parts,
    rootUsed: $rootUsed,
    built: $built,
    builderCommit: $builder,
    image: $image[0],
    kernel: $kernel,
    desktopVersion: $desktopVersion,
    session: $session[0],
    seconds: {install: $installSeconds, verify: $verifySeconds, compress: $compressSeconds},
    installed: ($packages | split("\n") | map(select(. != "")))
  }' >"$out/$asset.json"

echo "Built $asset: $size bytes, sha256 $hex ($sri)"
echo "install $((installed - started)) s, verify $((verified - installed)) s, compress $((finished - verified)) s"
