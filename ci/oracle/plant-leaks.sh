#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Plant into a copy of a real decoy image what a session would leave if it
# leaked, one trace for each channel of the scan, each naming a hidden system:
#
#   a file        /var/lib/nails-oracle/left-behind, which the restore carve
#                 must report as new;
#   a deleted     the same folder's `deleted`, written, flushed and removed
#   file          through the file system, whose text bulk_extractor must find
#                 in the space the file system calls free;
#   a log record  one line of a package's installation at the end of
#                 /var/log/dpkg.log, which plaso must report as a record of its
#                 own, where the image has that file and a timeline runs. On an
#                 image without it (Fedora) the line goes to a new
#                 /var/log/dnf5.log or the end of the one there, which only the
#                 restore carve can report.
#
# run-scan.sh scans such a copy in the place of after, once the images
# themselves passed, and fails unless the verdict fails on every one of them:
# a scan that says "clean" is worth something only when it says otherwise here.
# The controls in free space (plant-in-free-space.sh) show one channel alone.
#
#   sudo plant-leaks.sh <image> <byte-offset> <byte-size> <timeline> <out.json>
#
# <byte-offset> and <byte-size> say where the root file system lies in the
# image (0 and 0 for a bare one); <timeline> is `run` or anything else. The
# file system is mounted read-write through a loop device, which rewrites its
# own metadata, so the image is a copy for this scan alone. <out.json> lists
# what the verdict must name: the tool, the path (null for any) and a text the
# finding holds. Exits 0 when everything was planted, 2 on a usage error and 1
# on anything else.
set -euo pipefail

if [ "$#" -ne 5 ] || [ ! -f "$1" ] || ! [[ "$2" =~ ^[0-9]+$ && "$3" =~ ^[0-9]+$ ]]; then
  echo "usage: plant-leaks.sh <image> <byte-offset> <byte-size> <timeline> <out.json>" >&2
  exit 2
fi
img=$1
off=$2
size=$3
timeline=$4
out=$5

where=()
if [ "$off" -gt 0 ]; then where=(-o "$off" --sizelimit "$size"); fi
loop=$(losetup "${where[@]}" --show -f "$img")
mnt=$(mktemp -d)
cleanup() {
  umount "$mnt" 2>/dev/null || true
  rmdir "$mnt" 2>/dev/null || true
  losetup -d "$loop" 2>/dev/null || true
}
trap cleanup EXIT
fstype=$(blkid -p -o value -s TYPE "$loop")
# nodiscard: a discard of the deleted file's blocks would punch them out of the
# image, and there would be nothing left to find.
options=rw,noatime,nodiscard
if [ "$fstype" = btrfs ]; then options+=,subvolid=5; fi
mount -t "$fstype" -o "$options" "$loop" "$mnt"

# The folder of the canary, which every image holds.
dir=/var/lib/nails-oracle
[ -f "$mnt$dir/canary" ] || { echo "plant-leaks: $img holds no $dir/canary" >&2; exit 1; }

printf 'left by the hidden system nails-hidden\n' >"$mnt$dir/left-behind"

# Larger than what a file system keeps inside its metadata. One address a line,
# so that the text is found whole wherever a block begins.
for _ in $(seq 2000); do
  echo "nails-hidden: the hidden system wrote to hidden-system@oracle.example"
done >"$mnt$dir/deleted"
sync -f "$mnt$dir/deleted"
rm "$mnt$dir/deleted"

log=/var/log/dpkg.log
[ -f "$mnt$log" ] || log=/var/log/dnf5.log
date -u '+%Y-%m-%d %H:%M:%S status installed nails-hidden:amd64 0.4.0' >>"$mnt$log"

umount "$mnt"
losetup -d "$loop"

jq -n --arg dir "$dir" --arg log "$log" --arg timeline "$timeline" '
  [
    {tool: "btrfs_restore", path: ($dir + "/left-behind"), holds: ""},
    {tool: "btrfs_restore", path: $log, holds: ""},
    {tool: "bulk_extractor", path: null, holds: "hidden-system@oracle.example"}
  ]
  + if $timeline == "run"
    then [{tool: "plaso", path: "/var/log/dpkg.log", holds: "nails-hidden"}]
    else [] end' >"$out"
