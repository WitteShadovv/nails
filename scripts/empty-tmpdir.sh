#!/usr/bin/env bash
# Run a command with a private TMPDIR and fail when it leaves a file there:
#
#   ./scripts/empty-tmpdir.sh cargo nextest run
#
# A test that leaks temp files makes the suite depend on its order. The folder
# lies under /tmp, as in CI, since a kernel test cannot use one under /home.
# When the command itself fails, its exit code is the result.

set -euo pipefail

dir="$(mktemp -d /tmp/tests.XXXXXX)"
trap 'rm -rf "$dir"' EXIT

TMPDIR="$dir" "$@"

left="$(find "$dir" -mindepth 1)"
if [ -n "$left" ]; then
  {
    echo "error: the tests left files in TMPDIR:"
    printf '%s\n' "$left" | sed 's/^/  /'
    echo "Hold a tempfile::TempDir guard instead of calling keep() or mem::forget."
  } >&2
  exit 1
fi
